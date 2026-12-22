// SPDX-License-Identifier: Apache-2.0
//! TASK-643: two neighbours hold a direct Link and lose sight of each other,
//! while a relay stays next to both.
//!
//! A, R and B all hear each other; A and B talk, so their Link runs with no
//! relay on it. Then the A–B edge drops for good. The relay never carried
//! that Link and drops its frames, so what A writes is lost until A raises a
//! Link through the relay. On the emulator stand (scene 643) A kept writing
//! into the dead Link for three minutes, until B happened to seek A.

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
/// How long a message written after the loss may take: a short ACK wait, one
/// delivery tick, a handshake through the relay.
const HEAL_WINDOW: Duration = Duration::from_secs(25);
/// How long the scene waits at all, so a red arm says how late.
const WATCH_WINDOW: Duration = Duration::from_secs(900);

struct Node {
    dest_hash: [u8; ADDRESS_LEN],
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

/// The A–B edge: slow, as BLE between phones is. The keepalive of a Link grows
/// with the RTT it was raised at, 5 s to 360 s; on a fast edge it finds the
/// dead Link by itself and hides the defect.
const DIRECT_LATENCY_MS: u64 = 900;
/// The edges to the relay.
const RELAY_LATENCY_MS: u64 = 20;

fn link(latency_ms: u64) -> LinkModel {
    LinkModel {
        latency_ms,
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

/// Runs the scene with the A–B edge of `kind`; `lose` drops it before the
/// second message, `gap` later A writes. Returns how long that message took.
async fn second_message(
    kind: InterfaceKind,
    lose: bool,
    gap: Duration,
    seed: u64,
) -> Option<Duration> {
    let net = SimNet::new(seed);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    net.connect_via(A, B, link(DIRECT_LATENCY_MS), kind);
    let mut nodes: Vec<Node> = ifaces
        .into_iter()
        .zip([("a", false), ("r", true), ("b", false)])
        .map(|(iface, (name, relay))| spawn_node(name, iface, relay))
        .collect();
    tokio::time::sleep(Duration::from_secs(20)).await;
    let to_b = nodes[B.0 as usize].dest_hash;
    nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("first", to_b, b"hello".to_vec()))
        .await
        .expect("send");
    let setup = received_within(&mut nodes[B.0 as usize], SETUP_WINDOW).await;
    assert!(setup.is_some(), "scene: the first message must reach B");
    // B answers: the session is confirmed at both ends, as in any chat that
    // has gone both ways. An unconfirmed one is dropped by TASK-371 anyway.
    let to_a = nodes[A.0 as usize].dest_hash;
    nodes[B.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("answer", to_a, b"hi".to_vec()))
        .await
        .expect("send");
    let answer = received_within(&mut nodes[A.0 as usize], SETUP_WINDOW).await;
    assert!(answer.is_some(), "scene: B's answer must reach A");
    // The relay comes up only now: the Link of A and B cannot run through it.
    net.connect_via(A, R, link(RELAY_LATENCY_MS), InterfaceKind::Tcp);
    net.connect_via(R, B, link(RELAY_LATENCY_MS), InterfaceKind::Tcp);
    tokio::time::sleep(Duration::from_secs(60)).await;
    if lose {
        net.disconnect_via(A, B, kind);
    }
    tokio::time::sleep(gap).await;
    nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("second", to_b, b"still there?".to_vec()))
        .await
        .expect("send");
    let took = received_within(&mut nodes[B.0 as usize], WATCH_WINDOW).await;
    println!("TASK-643 kind={kind:?} lose={lose} gap={gap:?} seed={seed}: took {took:?}");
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

/// TASK-643: the neighbour a direct Link ran to is gone, a relay is there:
/// the message goes round through the relay soon, not when the Link goes
/// stale (725 s) or the peer happens to write.
#[test]
fn a_message_goes_round_a_relay_when_the_direct_neighbour_is_gone() {
    for kind in [InterfaceKind::Ble, InterfaceKind::Tcp] {
        for seed in 643..646 {
            let took = paused().block_on(second_message(kind, true, Duration::from_secs(30), seed));
            assert!(
                took.is_some_and(|t| t <= HEAL_WINDOW),
                "{kind:?}, seed {seed}: {took:?}, expected within {HEAL_WINDOW:?}"
            );
        }
    }
}

/// The control: with the edge in place the same message goes at once.
#[test]
fn a_message_to_a_present_neighbour_goes_at_once() {
    let took = paused().block_on(second_message(
        InterfaceKind::Tcp,
        false,
        Duration::from_secs(30),
        643,
    ));
    assert!(
        took.is_some_and(|t| t <= Duration::from_secs(2)),
        "{took:?}"
    );
}
