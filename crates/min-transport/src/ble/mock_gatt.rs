// SPDX-License-Identifier: Apache-2.0
//! A mock GATT link between two desktop radios: the central's [`CentralGatt`]
//! calls straight into the peer's [`crate::ble::peripheral::PeripheralCore`],
//! so a pair of [`BleTransportHandle`]s runs the real handshake, the real
//! routing and the real chunk sizes — everything except the air.
//!
//! TASK-459 step 0. Unlike [`crate::ble::mock`], no `PeerConnected` is
//! injected: each side learns of the other only through the handshake.
//! Compiled only under `cfg(any(test, feature = "test-support"))`, for the
//! same reason as the mock pair.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::ble::central::{
    run_central_link, CentralGatt, CentralLinkConfig, CentralLinkError, GattError,
};
use crate::ble::handshake::SystemCrypto;
use crate::ble::link_policy::mint_label;
use crate::ble::peripheral::AttError;
use crate::ble::profile::GattChar;
use crate::ble::radio::{lock, run_outbound_pump, RadioHub, SharedHub};
use crate::ble::transport_handle::{
    start_ble_transport, BleInbound, BleOutbound, BleTransportHandle,
};

/// The address the peripheral sees the mock central under.
pub const MOCK_CENTRAL_ADDR: &str = "mock-central";
/// The address the central dials.
pub const MOCK_PERIPHERAL_ADDR: &str = "mock-peripheral";

/// The largest chunk each direction put on the mock air.
#[derive(Debug, Default)]
pub struct AirStats {
    /// Largest RX data write, central → peripheral.
    pub max_write: AtomicUsize,
    /// Largest TX notification, peripheral → central.
    pub max_notify: AtomicUsize,
}

impl AirStats {
    fn record(slot: &AtomicUsize, len: usize) {
        slot.fetch_max(len, Ordering::Relaxed);
    }
}

/// How the peer answers the IDENTITY read on the first connection from now
/// on (TASK-472). Its notifications stay open in every case: nothing else
/// tells the central that it was forgotten.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HeldAnswer {
    /// With the label of the connection.
    #[default]
    Kept,
    /// With a new label: the peer took the connection for closed.
    Renewed,
    /// Not at all.
    Mute,
}

/// The central's view of the peer's GATT server.
pub struct MockGatt {
    peer: SharedHub<String>,
    peer_inbound: mpsc::Sender<BleInbound>,
    att_mtu: u16,
    io_limit: usize,
    stats: Arc<AirStats>,
    ops: GattOps,
    held_answer: Arc<Mutex<HeldAnswer>>,
}

/// The central's handshake reads, writes and subscriptions, in the order made.
pub type GattOps = Arc<Mutex<Vec<String>>>;

fn att_err(e: AttError) -> GattError {
    GattError(format!("ATT error {e:?}"))
}

impl MockGatt {
    fn addr() -> String {
        MOCK_CENTRAL_ADDR.to_owned()
    }

    fn record(&self, op: &str, ch: GattChar) {
        self.ops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!("{op} {ch:?}"));
    }

    async fn deliver(&self, events: Vec<BleInbound>) -> Result<(), GattError> {
        for ev in events {
            self.peer_inbound
                .send(ev)
                .await
                .map_err(|_| GattError("peer transport closed".into()))?;
        }
        Ok(())
    }

    async fn write_rx(&self, ch: GattChar, value: &[u8]) -> Result<(), GattError> {
        let outcome =
            lock(&self.peer)
                .peripheral
                .write(&Self::addr(), ch, value, 0, false, self.att_mtu);
        self.deliver(outcome.inbound).await?;
        outcome.result.map_err(att_err)?;
        if outcome.disconnect {
            let gone = lock(&self.peer).peripheral.disconnect(&Self::addr());
            self.deliver(gone.into_iter().collect()).await?;
            return Err(GattError("peer dropped the link".into()));
        }
        Ok(())
    }
}

impl Drop for MockGatt {
    fn drop(&mut self) {
        if let Some(ev) = lock(&self.peer).peripheral.disconnect(&Self::addr()) {
            let _ = self.peer_inbound.try_send(ev);
        }
    }
}

impl CentralGatt for MockGatt {
    fn att_mtu(&self) -> u16 {
        self.att_mtu
    }

    async fn read(&mut self, ch: GattChar) -> Result<Vec<u8>, GattError> {
        self.record("read", ch);
        let answer = *self
            .held_answer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match answer {
            HeldAnswer::Kept => {}
            HeldAnswer::Renewed => return Ok(mint_label().to_vec()),
            HeldAnswer::Mute => std::future::pending().await,
        }
        match ch {
            GattChar::Identity => lock(&self.peer)
                .peripheral
                .read_identity(&Self::addr(), 0, self.att_mtu)
                .map_err(att_err),
            other => Err(GattError(format!("{other:?} is not readable"))),
        }
    }

    async fn write(&mut self, ch: GattChar, value: &[u8]) -> Result<(), GattError> {
        self.record("write", ch);
        self.write_rx(ch, value).await
    }

    async fn subscribe(&mut self, ch: GattChar) -> Result<mpsc::Receiver<Vec<u8>>, GattError> {
        self.record("subscribe", ch);
        let (tx, rx) = mpsc::channel(8);
        match ch {
            GattChar::AuthResponse => {
                lock(&self.peer)
                    .peripheral
                    .subscribe_auth(&Self::addr(), tx, self.att_mtu);
            }
            GattChar::Tx => {
                let (sink, mut sink_rx) = mpsc::channel::<BleOutbound>(8);
                let stats = Arc::clone(&self.stats);
                tokio::spawn(async move {
                    while let Some(out) = sink_rx.recv().await {
                        AirStats::record(&stats.max_notify, out.chunk.len());
                        if tx.send(out.chunk).await.is_err() {
                            break;
                        }
                    }
                });
                let ev = lock(&self.peer).peripheral.subscribe_tx(
                    &Self::addr(),
                    sink,
                    self.io_limit,
                    self.att_mtu,
                );
                self.deliver(ev.into_iter().collect()).await?;
            }
            other => return Err(GattError(format!("{other:?} does not notify"))),
        }
        Ok(rx)
    }

    async fn open_data(&mut self) -> Result<usize, GattError> {
        Ok(self.io_limit)
    }

    async fn write_data(&mut self, chunk: &[u8]) -> Result<(), GattError> {
        AirStats::record(&self.stats.max_write, chunk.len());
        self.write_rx(GattChar::Rx, chunk).await
    }

    /// The mock air never drops a connection by itself.
    async fn is_up(&mut self) -> bool {
        true
    }
}

/// Two transports joined by one mock GATT link: `a` is the central, `b` the
/// peripheral.
pub struct MockGattPair {
    /// The central's transport.
    pub a: BleTransportHandle,
    /// The peripheral's transport.
    pub b: BleTransportHandle,
    /// The largest chunks on the mock air.
    pub stats: Arc<AirStats>,
    /// The central link; its result says why it ended.
    pub link: JoinHandle<Result<(), CentralLinkError>>,
    /// The central's handshake reads, writes and subscriptions.
    pub ops: GattOps,
    /// The central's radio.
    pub hub_a: SharedHub<String>,
    /// The peripheral's radio.
    pub hub_b: SharedHub<String>,
    /// How the peer answers for the first connection.
    pub held_answer: Arc<Mutex<HeldAnswer>>,
    redial: Redial,
    _pumps: [JoinHandle<()>; 2],
}

/// What a second connection of the same central needs.
struct Redial {
    inbound_a: mpsc::Sender<BleInbound>,
    inbound_b: mpsc::Sender<BleInbound>,
    att_mtu: u16,
    io_limit: usize,
    cfg: CentralLinkConfig,
}

impl MockGattPair {
    /// Dial the peripheral again over a second mock connection, while the
    /// first may still be up. The peripheral sees it under the same central
    /// address, as a phone sees the PC when the PC dials the phone's rotated
    /// address (TASK-476): its per-address state answers the IDENTITY read
    /// with the label it gave the first connection.
    pub fn redial(&self) -> (JoinHandle<Result<(), CentralLinkError>>, GattOps) {
        let ops = GattOps::default();
        let gatt = MockGatt {
            peer: Arc::clone(&self.hub_b),
            peer_inbound: self.redial.inbound_b.clone(),
            att_mtu: self.redial.att_mtu,
            io_limit: self.redial.io_limit,
            stats: Arc::clone(&self.stats),
            ops: Arc::clone(&ops),
            held_answer: Arc::default(),
        };
        (self.central_link(gatt), ops)
    }

    /// Run another central link of `a` over any backend, such as a fake
    /// peripheral in a test. Its end is told to the held links, as
    /// `bluez::client::dial` does.
    pub fn central_link<G: CentralGatt + 'static>(
        &self,
        gatt: G,
    ) -> JoinHandle<Result<(), CentralLinkError>> {
        let hub = Arc::clone(&self.hub_a);
        let link = run_central_link(
            gatt,
            MOCK_PERIPHERAL_ADDR,
            SystemCrypto,
            self.redial.cfg,
            self.redial.inbound_a.clone(),
            Arc::clone(&hub),
        );
        tokio::spawn(async move {
            let result = link.await;
            lock(&hub).doubt_centrals();
            result
        })
    }
}

/// Raise a pair over a link with this ATT MTU and data path limit, with the
/// central writing its label in `cfg.label_order`.
pub fn mock_gatt_pair(att_mtu: u16, io_limit: usize, cfg: CentralLinkConfig) -> MockGattPair {
    let (a, port_a) = start_ble_transport();
    let (b, port_b) = start_ble_transport();
    let hub_a: SharedHub<String> = RadioHub::default().shared();
    let hub_b: SharedHub<String> = RadioHub::default().shared();
    let pumps = [
        tokio::spawn(run_outbound_pump(port_a.outbound_rx, Arc::clone(&hub_a))),
        tokio::spawn(run_outbound_pump(port_b.outbound_rx, Arc::clone(&hub_b))),
    ];
    let stats = Arc::new(AirStats::default());
    let ops = GattOps::default();
    let held_answer = Arc::<Mutex<HeldAnswer>>::default();
    let redial = Redial {
        inbound_a: port_a.inbound_tx.clone(),
        inbound_b: port_b.inbound_tx.clone(),
        att_mtu,
        io_limit,
        cfg,
    };
    let gatt = MockGatt {
        peer: Arc::clone(&hub_b),
        peer_inbound: port_b.inbound_tx,
        att_mtu,
        io_limit,
        stats: Arc::clone(&stats),
        ops: Arc::clone(&ops),
        held_answer: Arc::clone(&held_answer),
    };
    let link = tokio::spawn(run_central_link(
        gatt,
        MOCK_PERIPHERAL_ADDR,
        SystemCrypto,
        cfg,
        port_a.inbound_tx,
        Arc::clone(&hub_a),
    ));
    MockGattPair {
        a,
        b,
        stats,
        link,
        ops,
        hub_a,
        hub_b,
        held_answer,
        redial,
        _pumps: pumps,
    }
}
