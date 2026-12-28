// SPDX-License-Identifier: Apache-2.0
//! The central half of a BLE radio: one GATT client link to a peripheral,
//! from the IDENTITY read to the end of the connection.
//!
//! TASK-459: the desktop counterpart of the `gattCallback` chain in
//! `BleRadioManager.kt` (`onMtuChanged` → IDENTITY read → AUTH_RESPONSE
//! subscribe → AUTH_CHALLENGE → proof → `finishCentralHandshake`). The GATT
//! operations are behind [`CentralGatt`] so the same link runs over BlueZ
//! (`ble::bluez`) and over the mock pair in tests.
//!
//! Every handshake step received and sent is logged at `info` with its length.

use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::time::Duration;

use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::ble::handshake::{CentralHandshake, HandshakeCrypto, HandshakeError, Label, LabelOrder};
use crate::ble::link_policy::{chunk_capacity, identity_fits, mint_label};
use crate::ble::peripheral::hex_label;
use crate::ble::profile::GattChar;
use crate::ble::radio::{chunk_fits, lock, SharedHub, LINK_LANE_DEPTH};
use crate::ble::transport_handle::BleInbound;

/// How often a parked connection looks whether the link it waits on is
/// still up (TASK-476). Short: when the held link ends, the parked one must
/// go before the phone dials us again, or its close lands on the new link.
pub const PARK_POLL: Duration = Duration::from_millis(250);

/// How long the peer has to answer whether it still holds the link
/// (TASK-472): the read queues behind the data of the connection.
///
/// A phone that holds it answers in 0.1 s, 0.3 s at most (field 2026-12-28,
/// 83 answers); one that does not is silent, and the link stays dead until
/// it is remade.
pub const HELD_ANSWER_WAIT: Duration = Duration::from_secs(5);

/// The least time between two such questions on one link. An outsider can
/// bring them up at will; one that comes sooner waits, it is not lost.
pub const HELD_ASK_GAP: Duration = Duration::from_secs(10);

/// A failed GATT operation of the backend, as text (the backends' error types
/// differ and the link only logs them).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct GattError(pub String);

/// The GATT client operations one link needs, on one connected peripheral.
pub trait CentralGatt: Send {
    /// The negotiated ATT MTU of the connection.
    fn att_mtu(&self) -> u16;
    /// Read a characteristic value.
    fn read(&mut self, ch: GattChar) -> impl Future<Output = Result<Vec<u8>, GattError>> + Send;
    /// Write with response (a handshake step: we must know it arrived).
    fn write(
        &mut self,
        ch: GattChar,
        value: &[u8],
    ) -> impl Future<Output = Result<(), GattError>> + Send;
    /// Enable notifications; each value arrives on the returned channel, which
    /// closes when the connection is gone.
    fn subscribe(
        &mut self,
        ch: GattChar,
    ) -> impl Future<Output = Result<mpsc::Receiver<Vec<u8>>, GattError>> + Send;
    /// Prepare the data path to RX; returns the largest value it takes in one
    /// operation.
    fn open_data(&mut self) -> impl Future<Output = Result<usize, GattError>> + Send;
    /// Write one chunk to RX on the data path.
    fn write_data(&mut self, chunk: &[u8]) -> impl Future<Output = Result<(), GattError>> + Send;
    /// Whether the connection is still up; asked only of a parked one.
    fn is_up(&mut self) -> impl Future<Output = bool> + Send;
}

/// How a link behaves.
#[derive(Debug, Clone, Copy)]
pub struct CentralLinkConfig {
    /// When our label goes to RX.
    pub label_order: LabelOrder,
    /// The whole handshake, IDENTITY read to TX subscription, must fit this.
    pub handshake_timeout: Duration,
}

impl Default for CentralLinkConfig {
    fn default() -> Self {
        Self {
            label_order: LabelOrder::default(),
            handshake_timeout: Duration::from_secs(15),
        }
    }
}

/// Why a link never carried data, or stopped.
#[derive(Debug, Error)]
pub enum CentralLinkError {
    /// The label does not fit one READ at this MTU (`BLE-IDENTITY-CHAR-MTU`).
    #[error("ATT MTU {0} too small for the IDENTITY read")]
    MtuTooSmall(u16),
    /// Not even a fragment header fits one ATT value.
    #[error("no room for a fragment: ATT MTU {att_mtu}, io limit {limit}")]
    NoFragmentRoom {
        /// The ATT MTU.
        att_mtu: u16,
        /// The data path limit.
        limit: usize,
    },
    /// A GATT operation failed.
    #[error("GATT: {0}")]
    Gatt(#[from] GattError),
    /// The peripheral failed the handshake.
    #[error("handshake: {0}")]
    Handshake(#[from] HandshakeError),
    /// AUTH_RESPONSE never came, or the whole handshake ran out of time.
    #[error("handshake timed out")]
    Timeout,
    /// The connection closed during the handshake.
    #[error("connection closed during the handshake")]
    Closed,
    /// Another live link holds the label: seen at the IDENTITY read, before
    /// any handshake step (TASK-476), or at the claim (`claimCentralLabel`).
    #[error("label already held by a live link")]
    LabelHeld,
    /// The peer took the link for closed while the connection stayed up
    /// (TASK-472).
    #[error("the peer no longer holds this link")]
    Forgotten,
    /// The transport is gone.
    #[error("transport closed")]
    TransportClosed,
}

/// How the handshake came out.
enum Handshook {
    /// The link passed it.
    Up(Established),
    /// The peer is held by a live central link under this label: the
    /// connection is kept, unused, until that link ends (TASK-476).
    Parked(Label),
}

/// A link that passed the handshake.
struct Established {
    peer: Label,
    notifications: mpsc::Receiver<Vec<u8>>,
    capacity: u16,
}

/// Run one central link to the peripheral at `addr` until it ends. Raises
/// `PeerConnected` (keyed by the peripheral's IDENTITY label, as Android
/// does), forwards TX notifications as chunks, writes the chunks the hub
/// routes to it, and raises `PeerDisconnected` at the end.
pub async fn run_central_link<G, C, A, HC>(
    mut gatt: G,
    addr: impl fmt::Display,
    mut crypto: C,
    cfg: CentralLinkConfig,
    inbound_tx: mpsc::Sender<BleInbound>,
    hub: SharedHub<A, HC>,
) -> Result<(), CentralLinkError>
where
    G: CentralGatt,
    C: HandshakeCrypto + Send,
    A: Clone + Eq + Hash + fmt::Display,
    HC: HandshakeCrypto,
{
    let addr = addr.to_string();
    let established = match tokio::time::timeout(
        cfg.handshake_timeout,
        handshake(&mut gatt, &addr, &mut crypto, cfg.label_order, &hub),
    )
    .await
    {
        Ok(Ok(Handshook::Up(established))) => established,
        Ok(Ok(Handshook::Parked(label))) => {
            let _place = ParkingPlace(&hub);
            park(&mut gatt, &addr, &label, &hub).await;
            return Err(CentralLinkError::LabelHeld);
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            warn!(%addr, "BLE central: handshake timed out");
            return Err(CentralLinkError::Timeout);
        }
    };
    let Established {
        peer,
        mut notifications,
        capacity,
    } = established;

    let (lane_tx, mut lane_rx) = mpsc::channel(LINK_LANE_DEPTH);
    if !lock(&hub).claim_central(peer, lane_tx.clone()) {
        warn!(%addr, peer = %hex_label(&peer), "BLE central: label already held by a live link, drop");
        return Err(CentralLinkError::LabelHeld);
    }
    let doubt = lock(&hub).doubts_of(peer);
    info!(%addr, peer = %hex_label(&peer), att_mtu = gatt.att_mtu(), chunk = capacity, "BLE central: peer connected");
    let mut result = inbound_tx
        .send(BleInbound::PeerConnected {
            peer,
            mtu: capacity,
        })
        .await
        .map_err(|_| CentralLinkError::TransportClosed);

    // Counted for the close line: the field proof that data moved, and that
    // no write exceeded one ATT value.
    let (mut chunks_in, mut chunks_out, mut max_out) = (0usize, 0usize, 0usize);
    let mut next_ask = tokio::time::Instant::now();
    while result.is_ok() {
        tokio::select! {
            note = notifications.recv() => match note {
                Some(chunk) => {
                    chunks_in += 1;
                    debug!(%addr, len = chunk.len(), "BLE central: data in");
                    if inbound_tx.send(BleInbound::Chunk { from: peer, chunk }).await.is_err() {
                        result = Err(CentralLinkError::TransportClosed);
                    }
                }
                None => break,
            },
            Some(out) = lane_rx.recv() => {
                if !chunk_fits(&out.chunk, usize::from(capacity)) {
                    warn!(%addr, len = out.chunk.len(), capacity, "BLE central: chunk larger than one ATT value, dropped");
                    continue;
                }
                if let Err(e) = gatt.write_data(&out.chunk).await {
                    warn!(%addr, error = %e, "BLE central: data write failed");
                    result = Err(e.into());
                } else {
                    chunks_out += 1;
                    max_out = max_out.max(out.chunk.len());
                    debug!(%addr, len = out.chunk.len(), "BLE central: data out");
                }
            }
            () = async {
                tokio::time::sleep_until(next_ask).await;
                doubt.notified().await;
            } => {
                match ask_held(&mut gatt, &addr, &peer, &mut notifications, &inbound_tx, &mut chunks_in).await {
                    Ok(HeldLink::Up) => {
                        debug!(%addr, peer = %hex_label(&peer), "BLE central: the held link stays");
                    }
                    Ok(HeldLink::Forgotten) => result = Err(CentralLinkError::Forgotten),
                    Ok(HeldLink::Closed) => break,
                    Err(e) => result = Err(e),
                }
                next_ask = tokio::time::Instant::now() + HELD_ASK_GAP;
            }
        }
    }

    lock(&hub).release_central(&peer, &lane_tx);
    info!(%addr, peer = %hex_label(&peer), chunks_in, chunks_out, max_out, capacity, "BLE central: link closed");
    // Best effort: a gone transport has no peers to forget.
    let _ = inbound_tx.send(BleInbound::PeerDisconnected { peer }).await;
    result
}

async fn handshake<G, A, HC>(
    gatt: &mut G,
    addr: &str,
    crypto: &mut impl HandshakeCrypto,
    label_order: LabelOrder,
    hub: &SharedHub<A, HC>,
) -> Result<Handshook, CentralLinkError>
where
    G: CentralGatt,
    A: Clone + Eq + Hash + fmt::Display,
    HC: HandshakeCrypto,
{
    let att_mtu = gatt.att_mtu();
    if !identity_fits(att_mtu) {
        warn!(%addr, att_mtu, "BLE central: MTU too small for the IDENTITY read");
        return Err(CentralLinkError::MtuTooSmall(att_mtu));
    }
    let identity = gatt.read(GattChar::Identity).await?;
    info!(%addr, len = identity.len(), att_mtu, "BLE central: IDENTITY read");
    let (mut hs, nonce) = CentralHandshake::start(&identity, crypto).inspect_err(|e| {
        warn!(%addr, error = %e, "BLE central: IDENTITY value refused");
    })?;
    // TASK-488: a label our own server gave out is never a peer's IDENTITY:
    // whoever presents it overheard it. Dropped at once.
    let label = hs.peer_label();
    if lock(hub).peripheral.holds_label(&label) {
        info!(%addr, peer = %hex_label(&label), "BLE central: IDENTITY label is one our server gave out, dropping the new connection");
        return Err(CentralLinkError::LabelHeld);
    }
    // TASK-476: a live central link's label here is the same peer under
    // another address (a phone advertises under one address, dials under
    // another, and keys its GATT state by ours) — or a replay: the label is
    // read in clear and no handshake step binds it (one-off signing pairs).
    // Either way this connection is sent nothing, and the held link is never
    // closed on a signal an outsider can forge. Nor is this connection
    // closed while the held link lives: a challenge on it resets the phone's
    // state for our address (`OUT_OF_ORDER`), and so does its close — the
    // phone reports either as the PC gone and drops its links to us
    // (field 2026-11-03: both, in the same millisecond).
    if lock(hub).central_held(&label) {
        if !lock(hub).try_park() {
            info!(%addr, peer = %hex_label(&label), "BLE central: IDENTITY label held by a live link and no room to park, dropping the new connection");
            return Err(CentralLinkError::LabelHeld);
        }
        info!(%addr, peer = %hex_label(&label), "BLE central: IDENTITY label held by a live link, parking the new connection");
        // TASK-472: some phones carry one connection per address of ours, the
        // newest, and hear nothing on the held one from here on (Redmi Note 8
        // Pro, 2026-12-28, 6 of 6). The held link proves itself or ends; a
        // replayed label costs it one read.
        lock(hub).doubt_central(&label);
        return Ok(Handshook::Parked(label));
    }
    // `BLE-IDENTITY-CHAR-WORLD-READABLE`: our RX label is a one-off of this
    // connection, never the node's address.
    let own_label = mint_label();

    if label_order == LabelOrder::BeforeChallenge {
        write_label(gatt, addr, &own_label, label_order).await?;
    }
    let mut responses = gatt.subscribe(GattChar::AuthResponse).await?;
    info!(%addr, "BLE central: AUTH_RESPONSE subscribed");
    // TX before the proof: the Android peripheral sends its first chunk as
    // soon as the proof lands and drops it while our TX CCCD is off.
    let notifications = gatt.subscribe(GattChar::Tx).await?;
    info!(%addr, "BLE central: TX subscribed");
    gatt.write(GattChar::AuthChallenge, &nonce).await?;
    info!(%addr, len = nonce.len(), "BLE central: AUTH_CHALLENGE sent");

    let response = responses.recv().await.ok_or(CentralLinkError::Closed)?;
    info!(%addr, len = response.len(), "BLE central: AUTH_RESPONSE received");
    let proof = hs.on_response(&response, crypto).inspect_err(|e| {
        warn!(%addr, error = %e, "BLE central: peripheral failed the handshake");
    })?;
    gatt.write(GattChar::AuthPeerResponse, &proof).await?;
    info!(%addr, len = proof.len(), "BLE central: AUTH_PEER_RESPONSE sent");

    if label_order == LabelOrder::AfterProof {
        write_label(gatt, addr, &own_label, label_order).await?;
    }
    let limit = gatt.open_data().await?;
    info!(%addr, limit, "BLE central: data path open");
    let capacity = chunk_capacity(att_mtu, Some(limit))
        .ok_or(CentralLinkError::NoFragmentRoom { att_mtu, limit })?;
    let peer = hs.authed_label().ok_or(CentralLinkError::Closed)?;
    Ok(Handshook::Up(Established {
        peer,
        notifications,
        capacity,
    }))
}

/// Gives the parking place back however the parked wait ends, cancelled
/// with its task included.
struct ParkingPlace<'a, A, HC>(&'a SharedHub<A, HC>)
where
    A: Clone + Eq + Hash + fmt::Display,
    HC: HandshakeCrypto;

impl<A, HC> Drop for ParkingPlace<'_, A, HC>
where
    A: Clone + Eq + Hash + fmt::Display,
    HC: HandshakeCrypto,
{
    fn drop(&mut self) {
        lock(self.0).unpark();
    }
}

/// Keep a parked connection until the link holding `label` ends or the
/// connection itself is gone; the caller then closes it.
async fn park<G, A, HC>(gatt: &mut G, addr: &str, label: &Label, hub: &SharedHub<A, HC>)
where
    G: CentralGatt,
    A: Clone + Eq + Hash + fmt::Display,
    HC: HandshakeCrypto,
{
    let mut tick = tokio::time::interval(PARK_POLL);
    loop {
        tick.tick().await;
        if !lock(hub).central_held(label) {
            info!(%addr, peer = %hex_label(label), "BLE central: the held link ended, closing the parked connection");
            return;
        }
        if !gatt.is_up().await {
            info!(%addr, peer = %hex_label(label), "BLE central: the parked connection is gone");
            return;
        }
    }
}

/// What the peer's side of a held link looks like from here.
enum HeldLink {
    /// The peer holds it, as far as this side can tell.
    Up,
    /// The peer took it for closed, or neither answers nor sends.
    Forgotten,
    /// The connection itself is gone.
    Closed,
}

/// TASK-472: ask the peer, over the link's own connection, whether it still
/// holds the link under `label`. Android reports the close of any connection
/// from our address as us gone, forgets the held link with it and mints the
/// next IDENTITY anew, while the held connection stays up and says nothing.
///
/// An outsider can bring the question up (a replayed label, parked and then
/// dropped), so only another label settles it alone. A failed or missing
/// answer counts only when nothing came in meanwhile: a slow peer that still
/// sends keeps its link. What comes in goes on to the core as ever.
async fn ask_held<G: CentralGatt>(
    gatt: &mut G,
    addr: &str,
    label: &Label,
    notifications: &mut mpsc::Receiver<Vec<u8>>,
    inbound_tx: &mpsc::Sender<BleInbound>,
    chunks_in: &mut usize,
) -> Result<HeldLink, CentralLinkError> {
    let read = tokio::time::timeout(HELD_ANSWER_WAIT, gatt.read(GattChar::Identity));
    tokio::pin!(read);
    let mut heard = false;
    let answer = loop {
        tokio::select! {
            answer = &mut read => break answer,
            note = notifications.recv() => {
                let Some(chunk) = note else {
                    return Ok(HeldLink::Closed);
                };
                heard = true;
                *chunks_in += 1;
                debug!(%addr, len = chunk.len(), "BLE central: data in");
                inbound_tx
                    .send(BleInbound::Chunk { from: *label, chunk })
                    .await
                    .map_err(|_| CentralLinkError::TransportClosed)?;
            }
        }
    };
    let why = match answer {
        Ok(Ok(now)) if now == label.as_slice() => return Ok(HeldLink::Up),
        Ok(Ok(_)) => {
            warn!(%addr, "BLE central: the peer gives a new label on a held link, it forgot the link");
            return Ok(HeldLink::Forgotten);
        }
        Ok(Err(e)) => e.to_string(),
        Err(_) => "no answer".to_owned(),
    };
    warn!(%addr, error = %why, heard, "BLE central: the IDENTITY read on a held link failed");
    Ok(if heard {
        HeldLink::Up
    } else {
        HeldLink::Forgotten
    })
}

/// The one RX label write of the connection. Never repeated: the Android
/// peripheral takes a second 24-byte RX write after the label as data.
async fn write_label<G: CentralGatt>(
    gatt: &mut G,
    addr: &str,
    label: &Label,
    order: LabelOrder,
) -> Result<(), GattError> {
    gatt.write(GattChar::Rx, label).await?;
    info!(%addr, len = label.len(), ?order, "BLE central: RX label sent");
    Ok(())
}

#[cfg(test)]
mod tests;
