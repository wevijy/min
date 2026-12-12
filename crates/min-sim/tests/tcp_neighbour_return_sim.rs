// SPDX-License-Identifier: Apache-2.0
//! TASK-709: a TCP neighbour that comes back raises the Links that ran
//! through it again only when they ran through a relay.
//!
//! A TCP client that reconnects to a hub comes back from a new port, and
//! the hub's transit for a Link through it stays on the dead one; so the
//! node raises such a Link again when the connection is back. A Link to the
//! neighbour itself has no transit to lose and must be left alone: raising
//! it costs a handshake and splits what is in flight on it.
//!
//! The simulator keeps a TCP address across a reconnect, so the hub's
//! transit here survives; the scene counts what the node does, not whether
//! the old Link would have died.
//!
//! Topology: `relayed` — A — R — B over TCP, R relays; otherwise A — B.
//! A writes B, A's TCP edge to its neighbour drops and comes back, B writes
//! A. Registered before the first run: with a direct neighbour no node
//! sends a `LinkRequest` after the return; through a relay A sends at least
//! one (the live control); both ways B's message reaches A. The first run
//! narrowed the count: B's own send opens a Link of B's ~20 ms after it,
//! in both arms, so only the `LinkRequest`s between the return and B's
//! send count; a relink leaves at the return itself.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::trace::{PktClass, TraceEvent, TraceRecord};
use min_sim::{plain_send_lxmf, LinkModel, LossModel, MtuPolicy, NodeId, SimNet};
use min_store::Store;
use min_transport::InterfaceKind;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const A: NodeId = NodeId(0);
const R: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// How long the first message may take to set the Link up.
const SETUP_WINDOW: Duration = Duration::from_secs(180);
/// How long A's edge stays down.
const GAP: Duration = Duration::from_secs(2);
/// A pause after the edge is back, before B writes.
const SETTLE: Duration = Duration::from_secs(1);
/// How long B's message after the return may take.
const HEAL_WINDOW: Duration = Duration::from_secs(5);
/// How long after the return the `LinkRequest`s are counted.
const COUNT_WINDOW: Duration = Duration::from_secs(20);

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

/// Whether `node` receives a message within `window`.
async fn received_within(node: &mut Node, window: Duration) -> bool {
    tokio::time::timeout(window, async {
        while let Some(ev) = node.ev_rx.recv().await {
            if matches!(ev, NodeEvent::LxmfReceived { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

/// What the scene saw after A's edge came back.
struct Seen {
    /// B's message reached A within [`HEAL_WINDOW`].
    healed: bool,
    /// `LinkRequest`s A sent between the return and B's send.
    lr_from_a: usize,
    /// `LinkRequest`s B sent between the return and B's send.
    lr_from_b: usize,
}

async fn edge_returns(relayed: bool) -> Seen {
    let net = SimNet::new(709);
    let (trace_tx, mut trace_rx) = mpsc::unbounded_channel::<TraceRecord>();
    net.set_trace(trace_tx);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    let near = if relayed { R } else { B };
    net.connect_via(A, near, link(), InterfaceKind::Tcp);
    if relayed {
        net.connect_via(R, B, link(), InterfaceKind::Tcp);
    }
    let mut nodes: Vec<Node> = ifaces
        .into_iter()
        .zip([("a", false), ("r", true), ("b", false)])
        .map(|(iface, (name, relay))| spawn_node(name, iface, relay))
        .collect();
    tokio::time::sleep(Duration::from_secs(20)).await;

    let to_b = nodes[B.0 as usize].dest_hash;
    let to_a = nodes[A.0 as usize].dest_hash;
    nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("first", to_b, b"hello".to_vec()))
        .await
        .expect("send");
    assert!(
        received_within(&mut nodes[B.0 as usize], SETUP_WINDOW).await,
        "scene: the first message must reach B"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;

    net.disconnect_via(A, near, InterfaceKind::Tcp);
    tokio::time::sleep(GAP).await;
    let back_at = net.now_ms();
    net.connect_via(A, near, link(), InterfaceKind::Tcp);
    tokio::time::sleep(SETTLE).await;

    nodes[B.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("after", to_a, b"still there?".to_vec()))
        .await
        .expect("send");
    let healed = received_within(&mut nodes[A.0 as usize], HEAL_WINDOW).await;
    tokio::time::sleep(COUNT_WINDOW).await;

    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    let (mut lr_from_a, mut lr_from_b) = (0, 0);
    let mut lr_at = Vec::new();
    while let Ok(rec) = trace_rx.try_recv() {
        let TraceEvent::Pkt { from, class, .. } = rec.event else {
            continue;
        };
        if rec.t < back_at || class != PktClass::LinkRequest {
            continue;
        }
        lr_at.push((from, rec.t - back_at));
        if rec.t - back_at >= SETTLE.as_millis() as u64 {
            continue;
        }
        if from == A.0 {
            lr_from_a += 1;
        } else if from == B.0 {
            lr_from_b += 1;
        }
    }
    println!(
        "TASK-709 relayed={relayed}: healed={healed}, LinkRequests before B's send \
         from A {lr_from_a}, from B {lr_from_b}; all after the return (node, ms) {lr_at:?}"
    );
    Seen {
        healed,
        lr_from_a,
        lr_from_b,
    }
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

/// TASK-709: the neighbour that comes back is the peer itself: its Link
/// had no relay to lose a transit at, and nobody raises it again.
#[test]
fn a_returning_direct_neighbour_raises_no_link() {
    let seen = paused().block_on(edge_returns(false));
    assert!(seen.healed, "B's message after the return reaches A");
    assert_eq!(
        (seen.lr_from_a, seen.lr_from_b),
        (0, 0),
        "no LinkRequest after a direct neighbour's return"
    );
}

/// TASK-709, the live control: the Link ran through a relay, and A raises
/// it again when its edge to the relay is back.
#[test]
fn a_returning_relay_raises_the_link_through_it() {
    let seen = paused().block_on(edge_returns(true));
    assert!(seen.healed, "B's message after the return reaches A");
    assert!(
        seen.lr_from_a >= 1,
        "A raises the Link through the relay again, {} LinkRequests",
        seen.lr_from_a
    );
}
