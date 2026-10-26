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

use tokio::sync::{mpsc, Notify};
use tracing::{debug, warn};

use crate::ble::handshake::{HandshakeCrypto, Label, SystemCrypto};
use crate::ble::peripheral::{hex_label, PeripheralCore};
use crate::ble::transport_handle::BleOutbound;

/// Depth of one link's outbound lane. Small on purpose: the shared queue of
/// the transport does the buffering and the per-peer accounting; a chunk
/// moved into a lane keeps its accounting slot until the link drops it.
pub const LINK_LANE_DEPTH: usize = 8;

/// The routing state of one radio.
pub struct RadioHub<A, C = SystemCrypto> {
    /// The GATT server.
    pub peripheral: PeripheralCore<A, C>,
    central_links: HashMap<Label, CentralSlot>,
}

/// One central link's slot: its outbound lane, and the signal that tells it
/// to close because a newer connection reached the same peer.
struct CentralSlot {
    lane: mpsc::Sender<BleOutbound>,
    superseded: Arc<Notify>,
}

/// The hub behind a lock that is never held across an `.await`.
pub type SharedHub<A, C = SystemCrypto> = Arc<Mutex<RadioHub<A, C>>>;

impl<A: Clone + Eq + Hash + fmt::Display, C: HandshakeCrypto> RadioHub<A, C> {
    /// A hub with an empty GATT server using `crypto`.
    pub fn new(crypto: C) -> Self {
        Self {
            peripheral: PeripheralCore::new(crypto),
            central_links: HashMap::new(),
        }
    }

    /// Wrap into a [`SharedHub`].
    pub fn shared(self) -> SharedHub<A, C> {
        Arc::new(Mutex::new(self))
    }

    /// TASK-277 `claimCentralLabel`: take the central slot for `label`. The
    /// label is the peripheral's to mint, so a second connection presenting a
    /// label overheard on the air must not take a live link's slot: `false`
    /// tells the caller to drop the newcomer. `superseded` is how
    /// [`Self::supersede_central`] tells this link to close.
    pub fn claim_central(
        &mut self,
        label: Label,
        lane: mpsc::Sender<BleOutbound>,
        superseded: Arc<Notify>,
    ) -> bool {
        match self.central_links.get(&label) {
            Some(held) if !held.lane.is_closed() => false,
            _ => {
                self.central_links
                    .insert(label, CentralSlot { lane, superseded });
                true
            }
        }
    }

    /// TASK-476: a new connection read `label` from IDENTITY while a live
    /// link holds it — the same peer under another address. Tell the held
    /// link to close; `false` if no live link holds the label. The slot stays
    /// with the held link until it releases it, so the newcomer still has to
    /// win it through the handshake.
    pub fn supersede_central(&self, label: &Label) -> bool {
        match self.central_links.get(label) {
            Some(held) if !held.lane.is_closed() => {
                held.superseded.notify_one();
                true
            }
            _ => false,
        }
    }

    /// Release the slot — only if `lane` is the one holding it.
    pub fn release_central(&mut self, label: &Label, lane: &mpsc::Sender<BleOutbound>) {
        if self
            .central_links
            .get(label)
            .is_some_and(|held| held.lane.same_channel(lane))
        {
            self.central_links.remove(label);
        }
    }

    /// How many central links hold a slot.
    pub fn central_count(&self) -> usize {
        self.central_links.len()
    }

    /// The lane of the link that carries `label`: a central link first, then
    /// the peripheral's egress gate.
    pub fn route(&self, label: &Label) -> Option<mpsc::Sender<BleOutbound>> {
        self.central_links
            .get(label)
            .map(|held| held.lane.clone())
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
pub async fn run_outbound_pump<A, C>(
    mut outbound_rx: mpsc::Receiver<BleOutbound>,
    hub: SharedHub<A, C>,
) where
    A: Clone + Eq + Hash + fmt::Display,
    C: HandshakeCrypto,
{
    while let Some(out) = outbound_rx.recv().await {
        let lane = lock(&hub).route(&out.to);
        match lane {
            Some(lane) => {
                let to = out.to;
                if lane.send(out).await.is_err() {
                    debug!(peer = %hex_label(&to), "BLE: link lane closed, chunk dropped");
                }
            }
            None => debug!(peer = %hex_label(&out.to), "BLE: no link for peer, chunk dropped"),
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
