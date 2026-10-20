// SPDX-License-Identifier: Apache-2.0
//! `TRANSPORT-BATTERY-AWARE` — proves the two real relay-gate call sites
//! (`node::node_loop`'s main receive arm and
//! `node::recv_announce::on_held_announce_release`) actually consult
//! `power::relay_egress`, not just that the pure function is correct in
//! isolation (that's `min_node::power`'s own unit tests, incl.
//! `minutes_relay_active_per_day_by_scenario`).
//!
//! Differential design, one packet fed twice: `Platform::NoBattery` is the
//! positive control (proves the packet is otherwise relayable — a
//! `HasBattery` block that never fires would be indistinguishable from a
//! packet that just never reaches relay), `Platform::HasBattery` with no
//! `NodeCommand::SetPowerState` ever pushed is the case under test
//! (fail-closed by default, no stale reading needed — there is no reading at
//! all). Only the main receive arm is exercised here: driving a real
//! `node_loop` through `on_held_announce_release`'s held/delayed path would
//! need a second scene (a delayed announce release) on top of this one, and
//! that call site shares the identical `power::relay_egress(...)` expression
//! copied from the one proven here — see its comment in `recv_announce.rs`.
//!
//! Deliberately NOT covered here: a live `NodeCommand::SetPowerState` push
//! flipping the gate open mid-run. That needs an ordering barrier between the
//! `commands` channel and the `transport` channel that `node_loop` has no
//! ack for, and would either race or need new test-only plumbing; the
//! favorable-reading-allows-relay case is already exhaustively covered by
//! `power`'s own unit tests, and since TASK-435 a live push opening the
//! gate runs end to end in `min-sim/tests/relay_egress_policy_sim.rs`. A
//! named simplification, not an
//! oversight.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::power::Platform;
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Mirrors `relay_hop_gates_uniform.rs`'s `CountingTransport` — only `recv`
/// and `broadcast_except` (the announce-relay send path) matter here.
struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

/// Feeds one in-hop-limit announce through a real `node_loop` (relay mode
/// on, given `platform`) and returns the `announce_relayed` delta.
///
/// **Fails** if the marker barrier doesn't arrive: `node_loop` drains events
/// strictly one at a time, so a `PeerConnected` after the packet proves the
/// packet was fully handled first — without the barrier, a 0 could just mean
/// "not processed yet".
async fn announce_relay_delta(platform: Platform) -> u64 {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let stranger = PrivateIdentity::generate();
    let stranger_dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"])
        .expect("stranger destination");
    let mut announce = AnnouncePacket::build(&stranger, &stranger_dest, [7u8; 10], b"power-gate");
    announce.hops = 3; // comfortably under the hop-limit gate (literal 128 elsewhere)

    let mut config = Config::default();
    config.transport.mode = TransportMode::On;
    config.announce.self_interval_secs = 3600;
    config.power.platform = platform;

    let metrics = Arc::new(Metrics::default());
    let before = metrics.snapshot().announce_relayed;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(64);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "power-gate".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join =
        tokio::spawn(async move { node_loop(CountingTransport { rx: transport_rx }, ctx).await });

    let from = TransportAddr::Udp {
        addr: "fe80::2".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    transport_tx
        .send(TransportEvent::Packet {
            from,
            packet: Box::new(IncomingPacket::Announce(announce)),
        })
        .await
        .expect("node_loop alive");
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop alive");

    let barrier = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(ev) = events_rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        matches!(barrier, Ok(true)),
        "marker barrier never arrived ({barrier:?}): node_loop did not finish the announce"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    metrics.snapshot().announce_relayed - before
}

/// Positive control: `Platform::NoBattery` has no battery concept, so the
/// gentle-relay gate is a no-op and `TransportMode::On` relays as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_battery_platform_relays_as_before() {
    let delta = announce_relay_delta(Platform::NoBattery).await;
    assert_eq!(
        delta, 1,
        "NoBattery must relay an otherwise-valid in-hop-limit announce"
    );
}

/// Case under test: `Platform::HasBattery` boots with no
/// `NodeCommand::SetPowerState` ever pushed — `PowerState::relay_egress`
/// fail-closes on "no reading", and the SAME packet that just relayed under
/// `NoBattery` above must now be blocked before it reaches the transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn has_battery_with_no_reading_blocks_relay() {
    let delta = announce_relay_delta(Platform::HasBattery).await;
    assert_eq!(
        delta, 0,
        "HasBattery with no power reading must fail-closed and block relay"
    );
}
