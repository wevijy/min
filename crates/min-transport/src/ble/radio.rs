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
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tracing::{debug, warn};

use crate::ble::handshake::{HandshakeCrypto, Label, SystemCrypto};
use crate::ble::peripheral::{hex_label, PeripheralCore};
use crate::ble::transport_handle::BleOutbound;

/// Depth of one link's outbound lane. Small on purpose: the shared queue of
/// the transport does the buffering and the per-peer accounting; a chunk
/// moved into a lane keeps its accounting slot until the link drops it.
pub const LINK_LANE_DEPTH: usize = 8;

/// How long the pump waits for room in one link's full lane before it drops
/// the chunk and marks the link stalled (TASK-640). One pump serves every
/// link, so this is the most one stuck link can hold up the others, once per
/// stall: while a link stays stalled its chunks are dropped at once. A link
/// that drains takes a chunk in tens of milliseconds even at the smallest
/// MTU, far inside this bound, so it loses nothing.
pub const LANE_SEND_WAIT: Duration = Duration::from_secs(1);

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
/// A full lane is waited on for at most [`LANE_SEND_WAIT`]; past that the
/// link is stalled, and its chunks are dropped without waiting until its
/// lane takes one again (TASK-640). The others are never held longer.
pub async fn run_outbound_pump<A, C>(
    mut outbound_rx: mpsc::Receiver<BleOutbound>,
    hub: SharedHub<A, C>,
) where
    A: Clone + Eq + Hash + fmt::Display,
    C: HandshakeCrypto,
{
    // The lanes found stalled. Weak, so the pump never keeps a link's lane
    // open; a lane under a reused label is told apart by its channel.
    let mut stalled: HashMap<Label, mpsc::WeakSender<BleOutbound>> = HashMap::new();
    while let Some(out) = outbound_rx.recv().await {
        let to = out.to;
        let Some(lane) = lock(&hub).route(&to) else {
            stalled.remove(&to);
            debug!(peer = %hex_label(&to), "BLE: no link for peer, chunk dropped");
            continue;
        };
        let out = match lane.try_send(out) {
            Ok(()) => {
                stalled.remove(&to);
                continue;
            }
            Err(TrySendError::Closed(_)) => {
                debug!(peer = %hex_label(&to), "BLE: link lane closed, chunk dropped");
                continue;
            }
            Err(TrySendError::Full(out)) => out,
        };
        let still_stalled = stalled
            .get(&to)
            .and_then(mpsc::WeakSender::upgrade)
            .is_some_and(|held| held.same_channel(&lane));
        if still_stalled {
            debug!(peer = %hex_label(&to), "BLE: link stalled, chunk dropped");
            continue;
        }
        match tokio::time::timeout(LANE_SEND_WAIT, lane.send(out)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => debug!(peer = %hex_label(&to), "BLE: link lane closed, chunk dropped"),
            Err(_) => {
                warn!(peer = %hex_label(&to), "BLE: link lane stayed full, chunk dropped, link stalled");
                stalled.retain(|_, held| held.strong_count() > 0);
                stalled.insert(to, lane.downgrade());
            }
        }
    }
    warn!("BLE: transport outbound queue closed, pump stops");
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
