// SPDX-License-Identifier: Apache-2.0
//! The peripheral half of a BLE radio (GATT server), sans-io: what to answer
//! on each ATT operation of each connected central, and which inbound events
//! it raises.
//!
//! TASK-459: the desktop counterpart of `gattServerCallback` in
//! `BleRadioManager.kt`. The radio backend (`ble::bluez`, or the mock GATT
//! in tests) turns ATT callbacks into calls here, sends the returned
//! [`BleInbound`] events to the [`crate::BleRadioPort`], and owns the
//! per-device notification channels it registers with
//! [`PeripheralCore::subscribe_tx`] / [`PeripheralCore::subscribe_auth`].
//!
//! Every handshake step received and sent is logged at `info` with its length
//! (TASK-461: a field run must tell what the phone did).

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::ble::handshake::{HandshakeCrypto, Label, PeripheralHandshake, RxWrite, SystemCrypto};
use crate::ble::link_policy::{
    att_read_slice, chunk_capacity, mint_label, write_disposition, WriteDisposition,
};
use crate::ble::profile::GattChar;
use crate::ble::transport_handle::{BleInbound, BleOutbound};

/// TASK-494: how long a central that reached our GATT server may take to
/// prove its pair before its connection is dropped. The desktop central gives
/// its whole handshake as long (`CentralLinkConfig::handshake_timeout`), and
/// so does the Android peripheral (`PROOF_TIMEOUT_MS`); an honest handshake
/// takes a few connection intervals.
pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(15);

/// An ATT error answer to the central.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttError {
    /// `REQUEST_NOT_SUPPORTED`: prepared/long writes, unknown operations.
    NotSupported,
    /// `INVALID_OFFSET`: a read past the end of the value.
    InvalidOffset,
}

/// What one write did.
#[derive(Debug)]
pub struct WriteOutcome {
    /// The ATT answer; `Ok` also for a refused handshake step, as on Android
    /// (the link is dropped instead, see `disconnect`).
    pub result: Result<(), AttError>,
    /// Events to hand to the transport, in order.
    pub inbound: Vec<BleInbound>,
    /// The handshake was refused: drop the connection.
    pub disconnect: bool,
}

impl WriteOutcome {
    fn with(result: Result<(), AttError>) -> Self {
        Self {
            result,
            inbound: Vec::new(),
            disconnect: false,
        }
    }

    fn ok() -> Self {
        Self::with(Ok(()))
    }
}

struct Conn {
    handshake: PeripheralHandshake,
    att_mtu: u16,
    tx: Option<(mpsc::Sender<BleOutbound>, usize)>,
    auth_tx: Option<mpsc::Sender<Vec<u8>>>,
    announced: bool,
    /// TASK-494: the central's first ATT operation here.
    opened: Instant,
}

/// The GATT-server state of one radio: a connection per central address.
///
/// The address is the stack's address of the connection, never anything the
/// central claims (`BLE-CENTRAL-FSM-KEYED-BY-CLAIMED-ID`); the peer key handed
/// to the transport is our own one-off label of that connection.
pub struct PeripheralCore<A, C = SystemCrypto> {
    conns: HashMap<A, Conn>,
    crypto: C,
}

impl<A: Clone + Eq + Hash + fmt::Display> Default for PeripheralCore<A> {
    fn default() -> Self {
        Self::new(SystemCrypto)
    }
}

impl<A: Clone + Eq + Hash + fmt::Display, C: HandshakeCrypto> PeripheralCore<A, C> {
    /// An empty server with this crypto.
    pub fn new(crypto: C) -> Self {
        Self {
            conns: HashMap::new(),
            crypto,
        }
    }

    fn conn(&mut self, addr: &A, att_mtu: u16) -> &mut Conn {
        conn_in(&mut self.conns, addr, att_mtu)
    }

    /// READ of IDENTITY at `offset`: our one-off label of this connection,
    /// the same bytes at every offset (`attReadSlice`).
    pub fn read_identity(
        &mut self,
        addr: &A,
        offset: u16,
        att_mtu: u16,
    ) -> Result<Vec<u8>, AttError> {
        let label = self.conn(addr, att_mtu).handshake.label();
        let tail = att_read_slice(&label, usize::from(offset)).ok_or(AttError::InvalidOffset)?;
        info!(%addr, offset, len = tail.len(), att_mtu, "BLE peripheral: IDENTITY read, label sent");
        Ok(tail.to_vec())
    }

    /// A write request to one of our characteristics.
    pub fn write(
        &mut self,
        addr: &A,
        ch: GattChar,
        value: &[u8],
        offset: u16,
        prepared: bool,
        att_mtu: u16,
    ) -> WriteOutcome {
        if write_disposition(offset, prepared) == WriteDisposition::RejectUnsupported {
            warn!(%addr, ?ch, offset, prepared, "BLE peripheral: prepared/offset write rejected");
            return WriteOutcome::with(Err(AttError::NotSupported));
        }
        match ch {
            GattChar::Rx => self.on_rx(addr, value, att_mtu),
            GattChar::AuthChallenge => self.on_challenge(addr, value, att_mtu),
            GattChar::AuthPeerResponse => self.on_peer_proof(addr, value, att_mtu),
            GattChar::Tx | GattChar::Identity | GattChar::AuthResponse => {
                warn!(%addr, ?ch, len = value.len(), "BLE peripheral: write to a non-writable characteristic");
                WriteOutcome::with(Err(AttError::NotSupported))
            }
        }
    }

    fn on_rx(&mut self, addr: &A, value: &[u8], att_mtu: u16) -> WriteOutcome {
        let conn = self.conn(addr, att_mtu);
        let mut out = WriteOutcome::ok();
        match conn.handshake.on_rx_write(value) {
            RxWrite::Label => info!(
                %addr,
                len = value.len(),
                state = conn.handshake.state_name(),
                "BLE peripheral: RX label received"
            ),
            RxWrite::Data(from) => out.inbound.push(BleInbound::Chunk {
                from,
                chunk: value.to_vec(),
            }),
            RxWrite::DropPreAuth => debug!(
                %addr,
                len = value.len(),
                state = conn.handshake.state_name(),
                "BLE peripheral: RX data before auth dropped"
            ),
        }
        out
    }

    fn on_challenge(&mut self, addr: &A, value: &[u8], att_mtu: u16) -> WriteOutcome {
        let conn = conn_in(&mut self.conns, addr, att_mtu);
        info!(
            %addr,
            len = value.len(),
            label_seen = conn.handshake.label_write_seen(),
            state = conn.handshake.state_name(),
            "BLE peripheral: AUTH_CHALLENGE received"
        );
        let mut out = WriteOutcome::ok();
        match conn.handshake.on_challenge(value, &mut self.crypto) {
            Ok(response) => match &conn.auth_tx {
                Some(tx) if tx.try_send(response.to_vec()).is_ok() => {
                    info!(%addr, len = response.len(), "BLE peripheral: AUTH_RESPONSE notified");
                }
                Some(_) => {
                    warn!(%addr, "BLE peripheral: AUTH_RESPONSE notify channel full or closed")
                }
                None => warn!(%addr, "BLE peripheral: AUTH_RESPONSE subscriber missing"),
            },
            Err(e) => {
                warn!(%addr, error = %e, "BLE peripheral: challenge rejected");
                out.disconnect = true;
            }
        }
        out
    }

    fn on_peer_proof(&mut self, addr: &A, value: &[u8], att_mtu: u16) -> WriteOutcome {
        let conn = self.conn(addr, att_mtu);
        info!(%addr, len = value.len(), state = conn.handshake.state_name(), "BLE peripheral: AUTH_PEER_RESPONSE received");
        let mut out = WriteOutcome::ok();
        match conn.handshake.on_peer_proof(value) {
            Ok(()) => {
                info!(%addr, label = %hex_label(&conn.handshake.label()), "BLE peripheral: central authenticated");
                out.inbound.extend(Self::announce(addr, conn));
            }
            Err(e) => {
                warn!(%addr, error = %e, "BLE peripheral: peer proof rejected");
                out.disconnect = true;
            }
        }
        out
    }

    /// `PeerConnected` once the link can carry data both ways: the central is
    /// authenticated AND subscribed to TX. Android announces at the proof and
    /// drops what the node sends before the TX subscription; waiting for both
    /// means the node's first announce has somewhere to go.
    fn announce(addr: &A, conn: &mut Conn) -> Option<BleInbound> {
        if conn.announced || !conn.handshake.is_authed() {
            return None;
        }
        let (_, limit) = conn.tx.as_ref()?;
        let Some(mtu) = chunk_capacity(conn.att_mtu, Some(*limit)) else {
            warn!(%addr, att_mtu = conn.att_mtu, limit, "BLE peripheral: no room for a fragment, link unusable");
            return None;
        };
        conn.announced = true;
        info!(%addr, att_mtu = conn.att_mtu, chunk = mtu, "BLE peripheral: peer connected");
        Some(BleInbound::PeerConnected {
            peer: conn.handshake.label(),
            mtu,
        })
    }

    /// The central subscribed to TX; `limit` is the largest value the
    /// backend's notification path takes in one operation.
    pub fn subscribe_tx(
        &mut self,
        addr: &A,
        sink: mpsc::Sender<BleOutbound>,
        limit: usize,
        att_mtu: u16,
    ) -> Option<BleInbound> {
        let conn = self.conn(addr, att_mtu);
        info!(%addr, limit, "BLE peripheral: TX subscribed");
        conn.tx = Some((sink, limit));
        Self::announce(addr, conn)
    }

    /// The central subscribed to AUTH_RESPONSE.
    pub fn subscribe_auth(&mut self, addr: &A, sink: mpsc::Sender<Vec<u8>>, att_mtu: u16) {
        let conn = self.conn(addr, att_mtu);
        info!(%addr, "BLE peripheral: AUTH_RESPONSE subscribed");
        conn.auth_tx = Some(sink);
    }

    /// The connection is gone. `PeerDisconnected` only for a peer the
    /// transport was told about (`BLE-PEER-DISCONNECT-UNAUTHENTICATED`).
    pub fn disconnect(&mut self, addr: &A) -> Option<BleInbound> {
        let conn = self.conns.remove(addr)?;
        info!(%addr, state = conn.handshake.state_name(), "BLE peripheral: central disconnected");
        conn.announced.then(|| BleInbound::PeerDisconnected {
            peer: conn.handshake.label(),
        })
    }

    /// `BLE-EGRESS-NO-AUTH-GATE`: where a chunk for `label` goes — only to an
    /// authenticated central subscribed to TX.
    pub fn route(&self, label: &Label) -> Option<mpsc::Sender<BleOutbound>> {
        self.conns
            .values()
            .find(|c| c.handshake.label() == *label && c.handshake.is_authed())
            .and_then(|c| c.tx.as_ref().map(|(tx, _)| tx.clone()))
    }

    /// The addresses with a connection here.
    pub fn addresses(&self) -> Vec<A> {
        self.conns.keys().cloned().collect()
    }

    /// TASK-488: whether a connection here, announced or not, holds `label`.
    pub fn holds_label(&self, label: &Label) -> bool {
        self.conns.values().any(|c| c.handshake.label() == *label)
    }

    /// TASK-494: the connections that have not proven their pair within
    /// `deadline` of their first ATT operation. A central that never
    /// challenges would otherwise hold a connection slot for good; an
    /// authenticated one is never listed, however quiet it is.
    pub fn overdue_handshakes(&self, now: Instant, deadline: Duration) -> Vec<A> {
        self.conns
            .iter()
            .filter(|(_, c)| !c.handshake.is_authed())
            .filter(|(_, c)| now.saturating_duration_since(c.opened) > deadline)
            .map(|(addr, _)| addr.clone())
            .collect()
    }

    /// Whether the address has a connection here.
    pub fn knows(&self, addr: &A) -> bool {
        self.conns.contains_key(addr)
    }

    /// How many centrals are connected.
    pub fn len(&self) -> usize {
        self.conns.len()
    }

    /// No central is connected.
    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }
}

/// The connection of `addr`, opened with a fresh label on first contact.
fn conn_in<'a, A: Clone + Eq + Hash + fmt::Display>(
    conns: &'a mut HashMap<A, Conn>,
    addr: &A,
    att_mtu: u16,
) -> &'a mut Conn {
    let conn = conns.entry(addr.clone()).or_insert_with(|| {
        info!(%addr, att_mtu, "BLE peripheral: new central connection");
        Conn {
            handshake: PeripheralHandshake::new(mint_label()),
            att_mtu,
            tx: None,
            auth_tx: None,
            announced: false,
            opened: Instant::now(),
        }
    });
    conn.att_mtu = att_mtu;
    conn
}

/// A label in hex, for the log.
pub fn hex_label(label: &Label) -> String {
    label.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
