// SPDX-License-Identifier: Apache-2.0
//! What a radio shares between its roles: the routing of outbound chunks to
//! the link that carries a label, and the pump that drains the transport's
//! outbound queue (the counterpart of `startOutboundPump` in
//! `BleRadioManager.kt`).
//!
//! A peer may be reachable over two links, one per role, each under its own
//! label (`BleRadioManager.kt:105-112`); the transport keys them apart, so the
//! hub never has to choose between them.

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Notify};
use tracing::{debug, warn};

use crate::ble::handshake::{HandshakeCrypto, Label, SystemCrypto};
use crate::ble::peripheral::{hex_label, PeripheralCore};
use crate::ble::transport_handle::{BleOutbound, WORST_CHUNKS_PER_PACKET};

/// Depth of one link's outbound lane. Small on purpose: the shared queue of
/// the transport does the buffering and the per-peer accounting; a chunk
/// moved into a lane keeps its accounting slot until the link drops it.
pub const LINK_LANE_DEPTH: usize = 8;

/// How many chunks one link may have waiting behind its lane, in its own
/// forwarder (TASK-640): one worst-case packet, so a burst to a link that
/// drains is never cut. Past it the link is a whole packet behind and its
/// chunks are dropped; no other link waits for it.
pub const LINK_FORWARD_DEPTH: usize = WORST_CHUNKS_PER_PACKET;

/// How many connections may wait parked at once (TASK-476), apart from the
/// dial budget. The label that parks one is read in clear, so a device that
/// overheard it can fill the pool; full, a newcomer is closed at once as
/// before parking, and dialing other peers is never held up.
pub const MAX_PARKED: usize = 2;

/// The routing state of one radio.
pub struct RadioHub<A, C = SystemCrypto> {
    /// The GATT server.
    pub peripheral: PeripheralCore<A, C>,
    central_links: HashMap<Label, mpsc::Sender<BleOutbound>>,
    /// TASK-472: wakes the central link of a label to ask its peer whether
    /// it still holds the link.
    doubts: HashMap<Label, Arc<Notify>>,
    parked: usize,
}

/// The hub behind a lock that is never held across an `.await`.
pub type SharedHub<A, C = SystemCrypto> = Arc<Mutex<RadioHub<A, C>>>;

impl<A: Clone + Eq + Hash + fmt::Display, C: HandshakeCrypto> RadioHub<A, C> {
    /// A hub with an empty GATT server using `crypto`.
    pub fn new(crypto: C) -> Self {
        Self {
            peripheral: PeripheralCore::new(crypto),
            central_links: HashMap::new(),
            doubts: HashMap::new(),
            parked: 0,
        }
    }

    /// Wrap into a [`SharedHub`].
    pub fn shared(self) -> SharedHub<A, C> {
        Arc::new(Mutex::new(self))
    }

    /// TASK-277 `claimCentralLabel`: take the central slot for `label`. The
    /// label is the peripheral's to mint, so a second connection presenting a
    /// label overheard on the air must not take a live link's slot: `false`
    /// tells the caller to drop the newcomer. Nor a label our own GATT
    /// server minted for a connected central (TASK-488): one label, one
    /// connection, so a `PeerDisconnected` names only the link that ends.
    pub fn claim_central(&mut self, label: Label, lane: mpsc::Sender<BleOutbound>) -> bool {
        if self.central_held(&label) {
            return false;
        }
        self.central_links.insert(label, lane);
        true
    }

    /// Whether `label` is taken: by a live central link, or by a
    /// connection to our GATT server (TASK-488).
    pub fn central_held(&self, label: &Label) -> bool {
        self.peripheral.holds_label(label)
            || self
                .central_links
                .get(label)
                .is_some_and(|held| !held.is_closed())
    }

    /// Release the slot — only if `lane` is the one holding it.
    pub fn release_central(&mut self, label: &Label, lane: &mpsc::Sender<BleOutbound>) {
        if self
            .central_links
            .get(label)
            .is_some_and(|held| held.same_channel(lane))
        {
            self.central_links.remove(label);
            self.doubts.remove(label);
        }
    }

    /// What the central link that claimed `label` waits on for
    /// [`Self::doubt_central`].
    pub fn doubts_of(&mut self, label: Label) -> Arc<Notify> {
        Arc::clone(self.doubts.entry(label).or_default())
    }

    /// TASK-472: the central link that claimed `label` asks its peer now.
    pub fn doubt_central(&self, label: &Label) {
        if let Some(doubt) = self.doubts.get(label) {
            doubt.notify_one();
        }
    }

    /// TASK-472: a connection of ours ended, whatever became of it. A phone
    /// dialled under a new address takes that for our end and forgets the
    /// link it holds; which phone it was is not known before the IDENTITY
    /// read, so every central link asks its peer.
    pub fn doubt_centrals(&self) {
        for doubt in self.doubts.values() {
            doubt.notify_one();
        }
    }

    /// How many central links hold a slot.
    pub fn central_count(&self) -> usize {
        self.central_links.len()
    }

    /// Take a place in the parking pool; `false` when it is full.
    pub fn try_park(&mut self) -> bool {
        let room = self.parked < MAX_PARKED;
        if room {
            self.parked += 1;
        }
        room
    }

    /// Give a parking place back.
    pub fn unpark(&mut self) {
        self.parked = self.parked.saturating_sub(1);
    }

    /// How many connections are parked.
    pub fn parked_count(&self) -> usize {
        self.parked
    }

    /// The lane of the link that carries `label`: a central link first, then
    /// the peripheral's egress gate.
    pub fn route(&self, label: &Label) -> Option<mpsc::Sender<BleOutbound>> {
        self.central_links
            .get(label)
            .cloned()
            .or_else(|| self.peripheral.route(label))
    }
}

impl<A: Clone + Eq + Hash + fmt::Display> Default for RadioHub<A> {
    fn default() -> Self {
        Self::new(SystemCrypto)
    }
}

/// Lock the hub, surviving a poisoned lock (a panicked callback must not take
/// the radio down with it).
pub fn lock<A, C>(hub: &SharedHub<A, C>) -> std::sync::MutexGuard<'_, RadioHub<A, C>> {
    hub.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Drain the transport's outbound queue into the lanes of the links. A chunk
/// for a label no link carries is dropped (`no connection — chunk dropped`
/// on Android). Returns when the transport is gone.
///
/// The pump never waits on a link (TASK-640): each link has its own
/// forwarder, a queue of [`LINK_FORWARD_DEPTH`] chunks with a task that
/// moves them into the lane, and the pump only hands a chunk over. A link
/// whose writes stall, or that reads a chunk now and then, fills its own
/// forwarder and loses its own chunks; it holds up no one else. The
/// forwarders end with the pump.
pub async fn run_outbound_pump<A, C>(
    mut outbound_rx: mpsc::Receiver<BleOutbound>,
    hub: SharedHub<A, C>,
) where
    A: Clone + Eq + Hash + fmt::Display,
    C: HandshakeCrypto,
{
    let mut forwarders: HashMap<Label, Forwarder> = HashMap::new();
    while let Some(out) = outbound_rx.recv().await {
        let to = out.to;
        let Some(lane) = lock(&hub).route(&to) else {
            forwarders.remove(&to);
            debug!(peer = %hex_label(&to), "BLE: no link for peer, chunk dropped");
            continue;
        };
        if !forwarders.get(&to).is_some_and(|f| f.serves(&lane)) {
            forwarders.retain(|_, f| f.alive());
            forwarders.insert(to, Forwarder::spawn(&lane));
        }
        let Some(forwarder) = forwarders.get(&to) else {
            continue;
        };
        match forwarder.tx.try_send(out) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                debug!(peer = %hex_label(&to), "BLE: link a whole packet behind, chunk dropped");
            }
            Err(TrySendError::Closed(_)) => {
                debug!(peer = %hex_label(&to), "BLE: link lane closed, chunk dropped");
            }
        }
    }
    warn!("BLE: transport outbound queue closed, pump stops");
}

/// One link's forwarder: a queue in front of its lane and the task that
/// drains it. It holds the lane weakly, and strongly only while a send is
/// in flight, so a lane its link's owner drops still closes.
struct Forwarder {
    lane: mpsc::WeakSender<BleOutbound>,
    tx: mpsc::Sender<BleOutbound>,
}

impl Forwarder {
    fn spawn(lane: &mpsc::Sender<BleOutbound>) -> Self {
        let (tx, mut rx) = mpsc::channel::<BleOutbound>(LINK_FORWARD_DEPTH);
        let weak = lane.downgrade();
        let task_lane = weak.clone();
        tokio::spawn(async move {
            while let Some(out) = rx.recv().await {
                let Some(lane) = task_lane.upgrade() else {
                    break;
                };
                if lane.send(out).await.is_err() {
                    break;
                }
            }
        });
        Self { lane: weak, tx }
    }

    /// Whether this forwarder still feeds `lane` (a label can come back
    /// on a new link, with a new lane).
    fn serves(&self, lane: &mpsc::Sender<BleOutbound>) -> bool {
        !self.tx.is_closed()
            && self
                .lane
                .upgrade()
                .is_some_and(|held| held.same_channel(lane))
    }

    /// Whether its link is still held by anyone but the forwarder itself.
    fn alive(&self) -> bool {
        !self.tx.is_closed() && self.lane.strong_count() > 0
    }
}

/// `true` if a chunk fits one ATT operation of a link whose backend takes at
/// most `limit` bytes. The fragmenter is told the capacity, so a miss here is
/// a bug in what the radio announced, and the chunk is dropped rather than
/// cut short on the air.
pub fn chunk_fits(chunk: &[u8], limit: usize) -> bool {
    chunk.len() <= limit
}

#[cfg(test)]
mod tests;
