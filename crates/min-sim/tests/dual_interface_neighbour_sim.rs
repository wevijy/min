// SPDX-License-Identifier: Apache-2.0
//! TASK-652 p.1: a neighbour on two interfaces loses one of them while a
//! Link runs through it.
//!
//! The scene is a line A — R — B; A and R share BLE and TCP (a phone with
//! both radios), R and B only TCP, R relays. A writes B first, so a Link
//! runs A — R — B. Then one of the A–R interfaces drops for good, and B
//! writes A, then A writes B.
//!
//! Outcomes, registered before the first run: delivered within
//! [`HEAL_WINDOW`] both ways for both interfaces — the node handles a
//! neighbour that changes address; not delivered, or later — the sim
//! names the defect TASK-652 p.1 suspected (`LinkPathTable::next_hop`
//! keeps the dead address).

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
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
/// A pause after the drop, before B writes.
const GAP: Duration = Duration::from_secs(2);
/// TASK-654: how long a message may take once its Link is raised again at
/// the drop: a handshake and a send, not the TASK-371 window.
const RELINK_WINDOW: Duration = Duration::from_secs(5);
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

/// Runs the scene; `lost` is the A–R interface that drops. Returns how
/// long B's message to A and then A's message to B took after the drop.
async fn after_losing(lost: InterfaceKind, direct: bool) -> (Option<Duration>, Option<Duration>) {
    let net = SimNet::new(652);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    // `direct`: A and B are the two phones, both radios in common; R stays
    // apart. Otherwise A shares both with R, and R reaches B over TCP.
    let near = if direct { B } else { R };
    net.connect_via(A, near, link(), InterfaceKind::Ble);
    net.connect_via(A, near, link(), InterfaceKind::Tcp);
    if !direct {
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
    let setup = received_within(&mut nodes[B.0 as usize], SETUP_WINDOW).await;
    assert!(setup.is_some(), "scene: the first message must reach B");

    net.disconnect_via(A, near, lost);
    tokio::time::sleep(GAP).await;

    nodes[B.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("b-to-a", to_a, b"still there?".to_vec()))
        .await
        .expect("send");
    let back = received_within(&mut nodes[A.0 as usize], WATCH_WINDOW).await;
    nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("a-to-b", to_b, b"yes".to_vec()))
        .await
        .expect("send");
    let forth = received_within(&mut nodes[B.0 as usize], WATCH_WINDOW).await;
    println!("TASK-652 direct={direct} lost={lost:?}: B to A took {back:?}, A to B took {forth:?}");

    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    (back, forth)
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

fn heals((back, forth): (Option<Duration>, Option<Duration>)) -> bool {
    [back, forth]
        .iter()
        .all(|t| t.is_some_and(|t| t <= HEAL_WINDOW))
}

/// TASK-652 p.1, TASK-654 AC#1: the A–R BLE edge, the one the Link went
/// over, drops; TCP stays. Before TASK-654 the first writer waited for the
/// TASK-371 window, 31.5–37.5 s; now A raises the restore-Link at the drop,
/// and B, writing [`GAP`] later, goes over it.
#[test]
fn a_link_survives_losing_the_ble_of_a_dual_neighbour() {
    let (back, forth) = paused().block_on(after_losing(InterfaceKind::Ble, false));
    assert!(
        [back, forth]
            .iter()
            .all(|t| t.is_some_and(|t| t <= RELINK_WINDOW)),
        "{:?}, expected both within {RELINK_WINDOW:?}",
        (back, forth)
    );
}

/// TASK-652 p.1: the A–R TCP edge drops, BLE stays.
#[test]
fn a_link_survives_losing_the_tcp_of_a_dual_neighbour() {
    let took = paused().block_on(after_losing(InterfaceKind::Tcp, false));
    assert!(
        heals(took),
        "{took:?}, expected both within {HEAL_WINDOW:?}"
    );
}

/// TASK-654: two phones with both radios in common talk directly; the BLE
/// edge the Link went over drops, Wi-Fi stays.
#[test]
fn a_direct_link_survives_losing_the_ble_of_a_dual_neighbour() {
    let took = paused().block_on(after_losing(InterfaceKind::Ble, true));
    assert!(
        heals(took),
        "{took:?}, expected both within {HEAL_WINDOW:?}"
    );
}
