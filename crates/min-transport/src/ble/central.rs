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
    /// Another live link holds the label (`claimCentralLabel`).
    #[error("label already held by a live link")]
    LabelHeld,
    /// The transport is gone.
    #[error("transport closed")]
    TransportClosed,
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
        handshake(&mut gatt, &addr, &mut crypto, cfg.label_order),
    )
    .await
    {
        Ok(r) => r?,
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
        }
    }

    lock(&hub).release_central(&peer, &lane_tx);
    info!(%addr, peer = %hex_label(&peer), chunks_in, chunks_out, max_out, capacity, "BLE central: link closed");
    // Best effort: a gone transport has no peers to forget.
    let _ = inbound_tx.send(BleInbound::PeerDisconnected { peer }).await;
    result
}

async fn handshake<G: CentralGatt>(
    gatt: &mut G,
    addr: &str,
    crypto: &mut impl HandshakeCrypto,
    label_order: LabelOrder,
) -> Result<Established, CentralLinkError> {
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
    Ok(Established {
        peer,
        notifications,
        capacity,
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
