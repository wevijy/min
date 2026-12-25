// SPDX-License-Identifier: Apache-2.0
//! TASK-889: one lost message frame between two neighbours that hold a live
//! Link. The frame went again only when the 30 s ACK window ran out and the
//! 10 s queue tick came: on two phones side by side 2 messages of 12 took 36
//! and 40 s, the others 1 s.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::trace::PktCtx;
use min_sim::{plain_send_lxmf, LinkModel, LossModel, MtuPolicy, NodeId, SimNet};
use min_store::Store;
use min_transport::InterfaceKind;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// How long the first message may take to set the Link up.
const SETUP_WINDOW: Duration = Duration::from_secs(180);
/// How long a message whose first frame was lost may take.
const RETRY_WINDOW: Duration = Duration::from_secs(8);
/// Below this no frame was lost, and the arm proves nothing.
const LOSS_SHOWS: Duration = Duration::from_secs(2);

struct Node {
    dest_hash: [u8; ADDRESS_LEN],
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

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

fn spawn_node(name: &str, iface: min_sim::SimInterface) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let dest_hash = my_lxmf_dest.hash;
    let mut config = Config::default();
    min_sim::met_by_announce(&mut config);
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

/// A and B talk over an edge of `latency_ms`, then A writes once more and the
/// first `lost` frames of it do not arrive. Returns how long it took and how
/// many ratchet frames A sent from the message on.
async fn message_after_loss(latency_ms: u64, lost: usize, seed: u64) -> (Option<Duration>, usize) {
    let net = SimNet::new(seed);
    let ifaces: Vec<_> = (0..2).map(|_| net.add_node().1).collect();
    net.connect_via(A, B, link(latency_ms), InterfaceKind::Tcp);
    let mut nodes: Vec<Node> = ifaces
        .into_iter()
        .zip(["a", "b"])
        .map(|(iface, name)| spawn_node(name, iface))
        .collect();
    tokio::time::sleep(Duration::from_secs(20)).await;
    for (from, to) in [(0, 1), (1, 0)] {
        let dest = nodes[to].dest_hash;
        nodes[from]
            .cmd_tx
            .send(plain_send_lxmf("setup", dest, b"hello".to_vec()))
            .await
            .expect("send");
        let setup = received_within(&mut nodes[to], SETUP_WINDOW).await;
        assert!(setup.is_some(), "scene: the session must come up both ways");
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    net.tap_wire();
    let ratchet_frames = || {
        net.tapped_wire_from()
            .iter()
            .filter(|(from, ctx, _)| *from == A && *ctx == PktCtx::Ratchet)
            .count()
    };
    let before = ratchet_frames();
    if lost > 0 {
        net.drop_pkts_to_with_ctx(B, PktCtx::Ratchet, lost);
    }
    let to_b = nodes[1].dest_hash;
    nodes[0]
        .cmd_tx
        .send(plain_send_lxmf("lost", to_b, b"are you there?".to_vec()))
        .await
        .expect("send");
    let took = received_within(&mut nodes[1], Duration::from_secs(300)).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    let frames = ratchet_frames() - before;
    println!("TASK-889 latency={latency_ms} lost={lost} seed={seed}: {took:?}, {frames} frames");
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    (took, frames)
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

/// TASK-889: the lost frame goes again within seconds, once.
#[test]
fn a_lost_frame_to_a_neighbour_goes_again_within_seconds() {
    for latency_ms in [20, 200] {
        for seed in 889..892 {
            let (took, frames) = paused().block_on(message_after_loss(latency_ms, 1, seed));
            let took = took.expect("the message must arrive");
            assert!(took >= LOSS_SHOWS, "scene: no frame was lost, {took:?}");
            assert!(took <= RETRY_WINDOW, "seed {seed}: {took:?}");
            assert_eq!(frames, 2, "seed {seed}: the first frame and one retry");
        }
    }
}

/// The control: a frame that arrives is not sent twice, also on a slow edge
/// whose answer comes after the shortest wait.
#[test]
fn a_frame_that_arrives_is_not_sent_again() {
    for latency_ms in [20, 900, 2_000] {
        let (took, frames) = paused().block_on(message_after_loss(latency_ms, 0, 889));
        assert!(took.is_some());
        assert_eq!(frames, 1, "latency {latency_ms} ms");
    }
}
