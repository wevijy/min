// SPDX-License-Identifier: Apache-2.0
//! Where a send waits for its peer's bundle (`plans/pq-pair-envelope.md`
//! §7.1; TASK-170 step 5): the funnel found no prekey fit to carry a pair and
//! no confirmed pair, so the message waits per peer while part B is pulled.
//! Memory only: this traffic did not survive a restart before either.
//!
//! A payload is shared (`Arc`) and counts once against
//! [`NEEDS_BUNDLE_BYTES_MAX`] however many peers wait for it.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

type Address = [u8; ADDRESS_LEN];

/// Messages one peer may hold while its bundle is pulled.
pub(crate) const NEEDS_BUNDLE_PER_PEER_MSGS: usize = 64;

/// Unique payload bytes all peers together may hold.
pub(crate) const NEEDS_BUNDLE_BYTES_MAX: usize = 4 * 1024 * 1024;

/// How long a peer's queue lives past the last progress of its pull, as
/// `PENDING_INVITE_TTL_MS`.
pub(crate) const NEEDS_BUNDLE_TTL: Duration =
    Duration::from_millis(crate::group_session::PENDING_INVITE_TTL_MS as u64);

/// How long one message may wait at all, progress or not.
pub(crate) const NEEDS_BUNDLE_HARD_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Why a message left the queue unsent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitDropped {
    /// The peer's queue or the byte ceiling is full.
    Cap,
}

/// A counter of the wait; each feeds one metric (`EventSink::note_bundle_wait`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitCounter {
    Queued,
    Released,
    DroppedTtl,
    DroppedCap,
}

struct Waiting {
    payload: Arc<[u8]>,
    queued_at: Instant,
}

struct PeerWait {
    items: VecDeque<Waiting>,
    /// The queue's start, or the last progress of the peer's pull.
    progress_at: Instant,
}

/// The per-peer queues of this node.
#[derive(Default)]
pub(crate) struct BundleWait {
    peers: HashMap<Address, PeerWait>,
    /// Waiting holders of each payload, by its address, and its length.
    payloads: HashMap<usize, (usize, usize)>,
    bytes: usize,
}

impl BundleWait {
    /// Queue `payload` for `dest` at `now`.
    pub(crate) fn push(
        &mut self,
        dest: Address,
        payload: Arc<[u8]>,
        now: Instant,
    ) -> Result<(), WaitDropped> {
        if self
            .peers
            .get(&dest)
            .is_some_and(|p| p.items.len() >= NEEDS_BUNDLE_PER_PEER_MSGS)
        {
            return Err(WaitDropped::Cap);
        }
        let key = payload_key(&payload);
        if !self.payloads.contains_key(&key) {
            if self.bytes + payload.len() > NEEDS_BUNDLE_BYTES_MAX {
                return Err(WaitDropped::Cap);
            }
            self.bytes += payload.len();
        }
        self.payloads.entry(key).or_insert((0, payload.len())).0 += 1;
        self.peers
            .entry(dest)
            .or_insert_with(|| PeerWait {
                items: VecDeque::new(),
                progress_at: now,
            })
            .items
            .push_back(Waiting {
                payload,
                queued_at: now,
            });
        Ok(())
    }

    /// The pull for `dest` moved at `now`: its queue's soft term restarts.
    pub(crate) fn note_progress(&mut self, dest: &Address, now: Instant) {
        if let Some(peer) = self.peers.get_mut(dest) {
            peer.progress_at = peer.progress_at.max(now);
        }
    }

    /// The peers that hold messages.
    pub(crate) fn peers(&self) -> impl Iterator<Item = &Address> {
        self.peers.keys()
    }

    /// Whether `dest` holds messages.
    pub(crate) fn holds(&self, dest: &Address) -> bool {
        self.peers.contains_key(dest)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Take `dest`'s messages out, oldest first, to send them.
    pub(crate) fn take(&mut self, dest: &Address) -> Vec<Arc<[u8]>> {
        let Some(peer) = self.peers.remove(dest) else {
            return Vec::new();
        };
        peer.items
            .into_iter()
            .map(|w| {
                self.release(&w.payload);
                w.payload
            })
            .collect()
    }

    /// Drop what waited past its term at `now`: a peer's whole queue past
    /// [`NEEDS_BUNDLE_TTL`] from its last progress, any message past
    /// [`NEEDS_BUNDLE_HARD_TTL`]. The number of messages dropped.
    pub(crate) fn expire(&mut self, now: Instant) -> usize {
        let mut dropped = Vec::new();
        self.peers.retain(|_, peer| {
            if now.saturating_duration_since(peer.progress_at) >= NEEDS_BUNDLE_TTL {
                dropped.extend(peer.items.drain(..).map(|w| w.payload));
                return false;
            }
            while peer.items.front().is_some_and(|w| {
                now.saturating_duration_since(w.queued_at) >= NEEDS_BUNDLE_HARD_TTL
            }) {
                dropped.extend(peer.items.pop_front().map(|w| w.payload));
            }
            !peer.items.is_empty()
        });
        for payload in &dropped {
            self.release(payload);
        }
        dropped.len()
    }

    fn release(&mut self, payload: &Arc<[u8]>) {
        let key = payload_key(payload);
        let Some((holders, len)) = self.payloads.get_mut(&key) else {
            return;
        };
        *holders -= 1;
        if *holders == 0 {
            self.bytes -= *len;
            self.payloads.remove(&key);
        }
    }
}

fn payload_key(payload: &Arc<[u8]>) -> usize {
    Arc::as_ptr(payload).cast::<u8>() as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEST: Address = [0xB0; ADDRESS_LEN];
    const OTHER: Address = [0xC0; ADDRESS_LEN];

    fn payload(len: usize) -> Arc<[u8]> {
        Arc::from(vec![0x5A; len])
    }

    #[test]
    fn a_peer_holds_up_to_its_cap_in_order() {
        let mut wait = BundleWait::default();
        let now = Instant::now();
        let sent: Vec<_> = (0..NEEDS_BUNDLE_PER_PEER_MSGS)
            .map(|_| payload(1))
            .collect();
        for p in &sent {
            assert_eq!(wait.push(DEST, Arc::clone(p), now), Ok(()));
        }
        assert_eq!(wait.push(DEST, payload(1), now), Err(WaitDropped::Cap));
        assert_eq!(wait.push(OTHER, payload(1), now), Ok(()), "per peer");
        let taken = wait.take(&DEST);
        assert_eq!(taken.len(), NEEDS_BUNDLE_PER_PEER_MSGS);
        assert!(taken.iter().zip(&sent).all(|(a, b)| Arc::ptr_eq(a, b)));
        assert!(wait.take(&DEST).is_empty());
    }

    #[test]
    fn a_shared_payload_counts_once_against_the_byte_ceiling() {
        let mut wait = BundleWait::default();
        let now = Instant::now();
        let big = payload(NEEDS_BUNDLE_BYTES_MAX);
        assert_eq!(wait.push(DEST, Arc::clone(&big), now), Ok(()));
        assert_eq!(wait.push(OTHER, Arc::clone(&big), now), Ok(()), "shared");
        assert_eq!(wait.push(OTHER, payload(1), now), Err(WaitDropped::Cap));
        wait.take(&DEST);
        assert_eq!(
            wait.push(DEST, payload(1), now),
            Err(WaitDropped::Cap),
            "OTHER still holds it"
        );
        wait.take(&OTHER);
        assert_eq!(wait.push(DEST, payload(1), now), Ok(()), "bytes freed");
    }

    #[test]
    fn the_soft_term_runs_from_the_last_progress() {
        let mut wait = BundleWait::default();
        let now = Instant::now();
        wait.push(DEST, payload(1), now).unwrap();
        wait.push(DEST, payload(1), now).unwrap();
        wait.push(OTHER, payload(1), now).unwrap();
        wait.note_progress(&DEST, now + NEEDS_BUNDLE_TTL / 2);
        assert_eq!(wait.expire(now + NEEDS_BUNDLE_TTL), 1, "OTHER's one");
        assert_eq!(wait.peers().collect::<Vec<_>>(), vec![&DEST]);
        assert_eq!(wait.expire(now + NEEDS_BUNDLE_TTL * 3 / 2), 2);
        assert!(wait.is_empty());
        assert_eq!(
            wait.push(DEST, payload(NEEDS_BUNDLE_BYTES_MAX), now),
            Ok(())
        );
    }

    #[test]
    fn progress_does_not_hold_a_message_past_the_hard_term() {
        let mut wait = BundleWait::default();
        let start = Instant::now();
        wait.push(DEST, payload(1), start).unwrap();
        let later = start + NEEDS_BUNDLE_HARD_TTL / 2;
        wait.push(DEST, payload(1), later).unwrap();
        let end = start + NEEDS_BUNDLE_HARD_TTL;
        wait.note_progress(&DEST, end);
        assert_eq!(wait.expire(end), 1, "the first one only");
        assert_eq!(wait.take(&DEST).len(), 1);
    }
}
