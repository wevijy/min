// SPDX-License-Identifier: Apache-2.0
//! TASK-649: the responder of a Link notices a dead transit as soon as the
//! initiator does.
//!
//! The scene is a line A — R — B over BLE, R relays. A writes B first, so
//! A initiates the Link and B answers it. Then the A–R edge drops and comes
//! back: R forgets what it kept under A's BLE address (TASK-488), and the
//! confirmed Link path through R loses its initiator side for good.
//!
//! Arms, registered before the run:
//! - `a_responder_heals_a_dead_transit` — after the gap B writes A. The
//!   suspicion (read from `LinkTable::tick`, where only an initiator gets
//!   the waiting keepalive): B waits on the plain keepalive (360 s) and
//!   STALE (720 + 5 s), so A gets the message after 120 s or never. Green:
//!   not later than [`HEAL_WINDOW`].
//! - `the_initiator_heals_a_dead_transit` — after the gap A writes B: the
//!   initiator's waiting keepalive (TASK-233) heals it. It proves the scene
//!   can heal at all.
//!
//! Measured 2026-12-06, 5 runs each: green, the responder in 32.5–38.5 s,
//! the initiator in 30.5–34.5 s. The trace shows why: B's first frames go
//! down the old Link and R drops them (not on its chain), then B opens a
//! Link of its own, as initiator, and the message goes through. The
//! suspicion is refuted for 1-to-1 messages; the scene stays as the guard.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{plain_send_lxmf, LinkModel, LossModel, MtuPolicy, NodeId, SimNet};
use min_store::Store;
use min_transport::InterfaceKind;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const A: NodeId = NodeId(0);
const R: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// How long the first message may take to set the Link up.
const SETUP_WINDOW: Duration = Duration::from_secs(180);
/// How long the A–R edge stays down.
const GAP: Duration = Duration::from_secs(2);
/// How long a message after the gap may take.
const HEAL_WINDOW: Duration = Duration::from_secs(60);
/// How long the scene waits for it at all, so a red arm says how late.
const WATCH_WINDOW: Duration = Duration::from_secs(900);

struct Node {
    dest_hash: [u8; ADDRESS_LEN],
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

fn link() -> LinkModel {
    LinkModel {
        latency_ms: 20,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn spawn_node(name: &str, iface: min_sim::SimInterface, relay: bool) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let dest_hash = my_lxmf_dest.hash;
    let mut config = Config::default();
    // TASK-592: the nodes are built by hand and meet by announce.
    min_sim::met_by_announce(&mut config);
    config.announce.self_interval_secs = 2;
    config.outbox.tick_interval_secs = 1;
    if relay {
        config.transport.mode = TransportMode::On;
    }
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(4096);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open_in_memory().unwrap(),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(iface, ctx).await });
    Node {
        dest_hash,
        cmd_tx,
        ev_rx,
        cancel,
        join,
    }
}

/// How long `node` takes to receive a message, `None` past `window`.
async fn received_within(node: &mut Node, window: Duration) -> Option<Duration> {
    let start = Instant::now();
    let deadline = tokio::time::sleep(window);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return None,
            ev = node.ev_rx.recv() => match ev {
                Some(NodeEvent::LxmfReceived { .. }) => return Some(start.elapsed()),
                Some(_) => {}
                None => return None,
            },
        }
    }
}

/// Runs the scene; after the gap `writer` writes the other end. Returns
/// how long that message took, `None` past [`WATCH_WINDOW`].
async fn after_the_gap(writer: NodeId) -> Option<Duration> {
    let net = SimNet::new(649);
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    net.set_trace(trace_tx);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    net.connect_via(A, R, link(), InterfaceKind::Ble);
    net.connect_via(R, B, link(), InterfaceKind::Ble);
    let mut nodes: Vec<Node> = ifaces
        .into_iter()
        .zip([("a", false), ("r", true), ("b", false)])
        .map(|(iface, (name, relay))| spawn_node(name, iface, relay))
        .collect();
    // Announces cross R.
    tokio::time::sleep(Duration::from_secs(20)).await;

    // A writes first: A initiates the Link, B answers it.
    let to_b = nodes[B.0 as usize].dest_hash;
    nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("first", to_b, b"hello".to_vec()))
        .await
        .expect("send");
    let setup = received_within(&mut nodes[B.0 as usize], SETUP_WINDOW).await;
    assert!(setup.is_some(), "scene: the first message must reach B");

    // The A–R edge drops and comes back.
    while trace_rx.try_recv().is_ok() {}
    net.disconnect(A, R);
    tokio::time::sleep(GAP).await;
    net.connect_via(A, R, link(), InterfaceKind::Ble);

    let (from, to) = if writer == B { (B, A) } else { (A, B) };
    let to_hash = nodes[to.0 as usize].dest_hash;
    nodes[from.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("after", to_hash, b"still there?".to_vec()))
        .await
        .expect("send");
    let took = received_within(&mut nodes[to.0 as usize], WATCH_WINDOW).await;
    println!("TASK-649 writer={writer:?}: the message after the gap took {took:?}");
    // What crossed each edge after the gap: who opened a Link, and whether
    // R carried B's Link traffic on.
    let mut seen: std::collections::BTreeMap<String, u32> = Default::default();
    while let Ok(rec) = trace_rx.try_recv() {
        if let TraceEvent::Pkt {
            from,
            to,
            class,
            ctx,
            outcome,
            ..
        } = rec.event
        {
            *seen
                .entry(format!("{from}->{to} {class:?}/{ctx:?} {outcome:?}"))
                .or_default() += 1;
        }
    }
    for (what, n) in &seen {
        println!("  {what}: {n}");
    }

    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    took
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

/// TASK-649 AC#1.
#[test]
fn a_responder_heals_a_dead_transit() {
    let took = paused().block_on(after_the_gap(B));
    assert!(
        took.is_some_and(|t| t <= HEAL_WINDOW),
        "B (the Link's responder) wrote after the transit died: {took:?}, \
         expected within {HEAL_WINDOW:?}"
    );
}

/// The live control: the initiator heals the same gap.
#[test]
fn the_initiator_heals_a_dead_transit() {
    let took = paused().block_on(after_the_gap(A));
    assert!(
        took.is_some_and(|t| t <= HEAL_WINDOW),
        "A (the Link's initiator) wrote after the transit died: {took:?}, \
         expected within {HEAL_WINDOW:?}"
    );
}
