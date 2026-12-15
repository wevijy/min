// SPDX-License-Identifier: Apache-2.0
//! TASK-737: two lanes in a peer's outbound queue, so a text does not wait
//! behind the parts of a file.
//!
//! A Resource window goes out at once: up to 75 parts of the Link MTU, some
//! 300 KB on a wire. Behind them in one queue, a text, a receipt or a Link's
//! own request waited for the whole window to cross (measured over a 250
//! kbit/s wire: the median of a long text 730 ms beside a file against 66 ms
//! without). Telegram keeps media on connections of their own; a mesh link
//! has one radio or one socket, so the split is in the queue: the node puts
//! the parts of a large Resource in the [`Lane::Bulk`] lane, everything else
//! goes in [`Lane::Interactive`], and the writer takes the interactive lane
//! first.
//!
//! The file does not starve: while a bulk frame waits, at most
//! [`INTERACTIVE_RUN_MAX`] interactive frames go in a row before it.

use tokio::sync::mpsc;

/// Which lane of a peer's queue a frame waits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Texts, receipts, a Link's control, a Resource's own requests and
    /// proofs, announces: whatever a person waits for.
    Interactive,
    /// The parts of a large Resource: a file, a picture.
    Bulk,
}

/// TASK-737: how many interactive frames may go in a row while a bulk frame
/// waits. Chat traffic is a few frames per message, so a message goes whole
/// before the next part; a flood of interactive frames still lets one part
/// through in every `INTERACTIVE_RUN_MAX + 1`.
pub const INTERACTIVE_RUN_MAX: u32 = 8;

/// The writer's choice between two waiting lanes, kept between choices.
#[derive(Debug, Default, Clone, Copy)]
pub struct LaneTurn {
    /// Interactive frames taken in a row while a bulk frame waited.
    run: u32,
}

impl LaneTurn {
    /// The lane the next frame comes from, given which lanes hold one;
    /// `None` when neither does.
    pub fn next(&mut self, interactive_waits: bool, bulk_waits: bool) -> Option<Lane> {
        match (interactive_waits, bulk_waits) {
            (false, false) => None,
            (true, false) => {
                self.run = 0;
                Some(Lane::Interactive)
            }
            (false, true) => {
                self.run = 0;
                Some(Lane::Bulk)
            }
            (true, true) if self.run >= INTERACTIVE_RUN_MAX => {
                self.run = 0;
                Some(Lane::Bulk)
            }
            (true, true) => {
                self.run += 1;
                Some(Lane::Interactive)
            }
        }
    }
}

/// The sending half of a peer's two-lane queue. Each lane holds up to the
/// capacity given to [`lane_channel`], so a full bulk lane never refuses a
/// text.
#[derive(Debug)]
pub struct LaneTx<T> {
    interactive: mpsc::Sender<T>,
    bulk: mpsc::Sender<T>,
}

impl<T> Clone for LaneTx<T> {
    fn clone(&self) -> Self {
        Self {
            interactive: self.interactive.clone(),
            bulk: self.bulk.clone(),
        }
    }
}

impl<T> LaneTx<T> {
    fn lane(&self, lane: Lane) -> &mpsc::Sender<T> {
        match lane {
            Lane::Interactive => &self.interactive,
            Lane::Bulk => &self.bulk,
        }
    }

    /// Queue `item` in `lane` without waiting for room.
    pub fn try_send(&self, lane: Lane, item: T) -> Result<(), mpsc::error::TrySendError<T>> {
        self.lane(lane).try_send(item)
    }

    /// Queue `item` in `lane`, waiting for room.
    pub async fn send(&self, lane: Lane, item: T) -> Result<(), mpsc::error::SendError<T>> {
        self.lane(lane).send(item).await
    }

    /// A weak handle that names this queue ([`Self::is_queue_of`]) without
    /// keeping it open.
    pub fn downgrade(&self) -> mpsc::WeakSender<T> {
        self.interactive.downgrade()
    }

    /// Whether `other`, upgraded from [`Self::downgrade`], names this queue.
    pub fn is_queue_of(&self, other: &mpsc::Sender<T>) -> bool {
        self.interactive.same_channel(other)
    }
}

/// The writer's half of a peer's two-lane queue.
#[derive(Debug)]
pub struct LaneRx<T> {
    interactive: mpsc::Receiver<T>,
    bulk: mpsc::Receiver<T>,
    turn: LaneTurn,
}

impl<T> LaneRx<T> {
    /// The next frame by [`LaneTurn`]; waits while both lanes are empty.
    /// `None` once every sender is gone and both lanes are drained.
    /// Cancel-safe, as `mpsc::Receiver::recv` is.
    pub async fn recv(&mut self) -> Option<T> {
        if let Some(item) = self.take_ready() {
            return Some(item);
        }
        tokio::select! {
            biased;
            Some(item) = self.interactive.recv() => {
                self.turn.next(true, false);
                Some(item)
            }
            Some(item) = self.bulk.recv() => {
                self.turn.next(false, true);
                Some(item)
            }
            else => None,
        }
    }

    /// A frame that is waiting now, without waiting.
    pub fn try_recv(&mut self) -> Option<T> {
        self.take_ready()
    }

    fn take_ready(&mut self) -> Option<T> {
        match self
            .turn
            .next(!self.interactive.is_empty(), !self.bulk.is_empty())?
        {
            Lane::Interactive => self.interactive.try_recv().ok(),
            Lane::Bulk => self.bulk.try_recv().ok(),
        }
    }
}

/// TASK-737: the most bytes a TCP socket holds unsent
/// (`TCP_NOTSENT_LOWAT`). The kernel's send buffer grows to megabytes on a
/// fast link, and what sits there is past any lane: a whole window would
/// wait in it ahead of a text. Bounded, the window waits in the bulk lane
/// instead, where a text overtakes it. One part of the TCP Link MTU (4096)
/// and change, so a wire is never idle for want of a frame.
pub const TCP_UNSENT_MAX: u32 = 8 * 1024;

/// TASK-737: bound the bytes `stream` holds unsent at [`TCP_UNSENT_MAX`].
/// Best effort, as `TCP_USER_TIMEOUT` is: a refused option leaves the lanes
/// to order only what waits behind the kernel's buffer.
pub(crate) fn bound_unsent_bytes(stream: &tokio::net::TcpStream) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_notsent_lowat(TCP_UNSENT_MAX) {
        tracing::debug!(error = %e, "TCP_NOTSENT_LOWAT not set");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
}

/// A peer's two-lane queue, `capacity` frames per lane.
pub fn lane_channel<T>(capacity: usize) -> (LaneTx<T>, LaneRx<T>) {
    let (interactive_tx, interactive) = mpsc::channel(capacity);
    let (bulk_tx, bulk) = mpsc::channel(capacity);
    (
        LaneTx {
            interactive: interactive_tx,
            bulk: bulk_tx,
        },
        LaneRx {
            interactive,
            bulk,
            turn: LaneTurn::default(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-737: a text queued behind a window of parts goes first.
    #[tokio::test]
    async fn an_interactive_frame_overtakes_waiting_bulk_frames() {
        let (tx, mut rx) = lane_channel::<u32>(128);
        for part in 0..75 {
            tx.try_send(Lane::Bulk, part).unwrap();
        }
        tx.try_send(Lane::Interactive, 1_000).unwrap();
        assert_eq!(rx.recv().await, Some(1_000));
        assert_eq!(rx.recv().await, Some(0));
    }

    /// TASK-737: the file does not starve — a flood of interactive frames
    /// lets a bulk frame through in every `INTERACTIVE_RUN_MAX + 1`.
    #[tokio::test]
    async fn a_bulk_frame_is_not_starved_by_interactive_ones() {
        let (tx, mut rx) = lane_channel::<u32>(1_024);
        for part in 0..10 {
            tx.try_send(Lane::Bulk, part).unwrap();
        }
        for text in 1_000..1_100 {
            tx.try_send(Lane::Interactive, text).unwrap();
        }
        let first: Vec<u32> = {
            let mut v = Vec::new();
            for _ in 0..(2 * (INTERACTIVE_RUN_MAX + 1)) {
                v.push(rx.recv().await.unwrap());
            }
            v
        };
        let bulk_at: Vec<usize> = first
            .iter()
            .enumerate()
            .filter(|(_, x)| **x < 1_000)
            .map(|(i, _)| i)
            .collect();
        let run = INTERACTIVE_RUN_MAX as usize;
        assert_eq!(bulk_at, vec![run, 2 * run + 1], "order {first:?}");
    }

    /// `recv` ends once the senders are gone and both lanes are drained.
    #[tokio::test]
    async fn the_queue_ends_after_both_lanes_drain() {
        let (tx, mut rx) = lane_channel::<u32>(4);
        tx.try_send(Lane::Bulk, 1).unwrap();
        tx.try_send(Lane::Interactive, 2).unwrap();
        drop(tx);
        assert_eq!(rx.recv().await, Some(2));
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(rx.recv().await, None);
    }
}
