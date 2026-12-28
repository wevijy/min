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
    after_losing_detected(lost, direct, None, 652, false).await
}

/// [`after_losing`] with the way the drop is learnt: `None` — at once, as
/// `disconnect_via`; `Some(d)` — TASK-652 p.3, the edge stops carrying at
/// once and its ends hear `PeerDisconnected` only `d` later, as a phone
/// learns of a peer gone out of range.
async fn after_losing_detected(
    lost: InterfaceKind,
    direct: bool,
    detect_after: Option<Duration>,
    seed: u64,
    tcp_after_setup: bool,
) -> (Option<Duration>, Option<Duration>) {
    let net = SimNet::new(seed);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    // `direct`: A and B are the two phones, both radios in common; R stays
    // apart. Otherwise A shares both with R, and R reaches B over TCP.
    let near = if direct { B } else { R };
    net.connect_via(A, near, link(), InterfaceKind::Ble);
    // `tcp_after_setup`: the Link is raised over BLE alone and the second
    // radio comes up only then, so the Link is known to ride BLE.
    if !tcp_after_setup {
        net.connect_via(A, near, link(), InterfaceKind::Tcp);
    }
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
    if tcp_after_setup {
        net.connect_via(A, near, link(), InterfaceKind::Tcp);
        tokio::time::sleep(GAP).await;
    }

    match detect_after {
        None => net.disconnect_via(A, near, lost),
        Some(d) => net.disconnect_via_detected_after(A, near, lost, d),
    }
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
    println!(
        "TASK-652 direct={direct} lost={lost:?} detect_after={detect_after:?} seed={seed} \
         tcp_after_setup={tcp_after_setup}: \
         B to A took {back:?}, A to B took {forth:?}"
    );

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

/// TASK-652 p.1: the A–R TCP edge drops, BLE stays. TASK-739: the Link
/// rides the TCP edge, and A raises the restore-Link over BLE at the drop;
/// before, the first writer waited for the TASK-371 window, 30.5–33.5 s
/// (5 seeds of 5).
#[test]
fn a_link_survives_losing_the_tcp_of_a_dual_neighbour() {
    let (back, forth) = paused().block_on(after_losing(InterfaceKind::Tcp, false));
    assert!(
        [back, forth]
            .iter()
            .all(|t| t.is_some_and(|t| t <= RELINK_WINDOW)),
        "{:?}, expected both within {RELINK_WINDOW:?}",
        (back, forth)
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

/// TASK-652 p.3: a drop the ends learn of late. The Link rides the A–R
/// BLE edge alone (TCP comes up after it), and the BLE edge goes silent;
/// A hears of it only [`PEERING_TIMEOUT`](min_transport::auto_iface::PEERING_TIMEOUT)
/// later. Until then nothing raises the restore-Link of TASK-654, so B's
/// message, sent [`GAP`] after the drop, waits for the detection; with a
/// loud drop it took 44 ms (measured, 3 seeds each way).
#[test]
fn a_silent_drop_holds_the_link_until_it_is_detected() {
    let detect = min_transport::auto_iface::PEERING_TIMEOUT;
    let (back, forth) = paused().block_on(after_losing_detected(
        InterfaceKind::Ble,
        false,
        Some(detect),
        652,
        true,
    ));
    let back = back.expect("B's message reaches A once the drop is detected");
    assert!(
        back >= detect - GAP && back <= detect + RELINK_WINDOW,
        "B to A took {back:?}: expected the detection, {detect:?} after the drop"
    );
    assert!(
        forth.is_some_and(|t| t <= RELINK_WINDOW),
        "A to B took {forth:?}"
    );
}

/// TASK-652 p.3 arm, run by hand: one A–R edge drops silently and is
/// detected [`DETECT_ENV`] seconds later (default 22, the AutoInterface
/// peering timeout), against the loud drop, over `SEEDS` seeds (default 3).
#[test]
#[ignore = "measurement arm, TASK-652 p.3; prints"]
fn measure_a_silent_drop_against_a_loud_one() {
    let detect = std::env::var(DETECT_ENV)
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(
            min_transport::auto_iface::PEERING_TIMEOUT,
            Duration::from_secs,
        );
    let seeds: u64 = std::env::var("SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    // Both kinds: which of the two A–R edges the Link rides is the node's
    // choice, and only a drop of that edge can show a difference.
    // `late`: the Link is raised over BLE before TCP comes up, so the BLE
    // drop is a drop of the Link's own edge.
    for (lost, late) in [
        (InterfaceKind::Ble, true),
        (InterfaceKind::Ble, false),
        (InterfaceKind::Tcp, false),
    ] {
        for seed in 0..seeds {
            for arm in [None, Some(detect)] {
                paused().block_on(after_losing_detected(lost, false, arm, 652 + seed, late));
            }
        }
    }
}

/// The detection delay of the hand-run arm, seconds.
const DETECT_ENV: &str = "DETECT_S";

/// TASK-652 p.1 (rest): relayed announces N sends back to A, when A and N
/// share BLE and TCP (`dual`) or TCP alone. The relay leaves out the
/// address a frame came by, not the neighbour, so a dual neighbour may get
/// its own announce back over the other interface.
async fn echoes_to_a(dual: bool) -> (usize, usize) {
    use min_sim::{PktClass, PktOutcome, TraceEvent};
    let net = SimNet::new(652);
    let ifaces: Vec<_> = (0..2).map(|_| net.add_node().1).collect();
    let (tx, mut rx) = mpsc::unbounded_channel();
    net.set_trace(tx);
    if dual {
        net.connect_via(A, R, link(), InterfaceKind::Ble);
    }
    net.connect_via(A, R, link(), InterfaceKind::Tcp);
    let nodes: Vec<Node> = ifaces
        .into_iter()
        .zip([("a", false), ("n", true)])
        .map(|(iface, (name, relay))| spawn_node(name, iface, relay))
        .collect();
    tokio::time::sleep(Duration::from_secs(30)).await;
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    let (mut relayed, mut own) = (0, 0);
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            from,
            to,
            class: PktClass::Announce,
            hops,
            outcome: PktOutcome::Ok,
            ..
        } = rec.event
        {
            if from == R.0 && to == A.0 {
                match hops {
                    Some(h) if h > 0 => relayed += 1,
                    _ => own += 1,
                }
            }
        }
    }
    (relayed, own)
}

/// TASK-743 AC#1: a relay leaves out the neighbour a frame came from, not
/// only its address: A shares BLE and TCP with N, and N stops sending A's
/// announces back to A over the other interface. Before: 12 in 30 s.
///
/// One echo stays: the two addresses are tied by the first frame A sends
/// itself, heard over both, and the copy heard first is relayed before
/// the second arrives ([`FIRST_SIGHT_ECHOES`]).
#[test]
fn no_announce_echoes_to_its_neighbour_on_another_interface() {
    let (relayed, own) = paused().block_on(echoes_to_a(true));
    assert!(own > 0, "live control: N's own announces reach A");
    assert!(
        relayed <= FIRST_SIGHT_ECHOES,
        "N sent {relayed} of A's own announces back to A"
    );
}

/// TASK-743: echoes before a dual neighbour's two addresses are tied — the
/// relay of the frame that ties them.
const FIRST_SIGHT_ECHOES: usize = 1;

/// TASK-652 p.1 (rest) arm, run by hand: prints the echo count.
#[test]
#[ignore = "measurement arm, TASK-652 p.1; prints"]
fn measure_echo_over_the_second_interface() {
    for dual in [false, true] {
        let (relayed, own) = paused().block_on(echoes_to_a(dual));
        println!("TASK-652 echo dual={dual}: N to A relayed announces {relayed}, N's own {own}");
    }
}

/// TASK-743 AC#2: path answers N sends to each asker. D — A over TCP,
/// A — N over BLE and TCP; A and N relay. N learns D's path from A. Then D
/// drops off and A restarts knowing nothing; E connects to N. Both write D,
/// so both ask for its path. N's path goes through A: answering A would
/// hand A its own path back, a loop; answering E is right.
async fn path_answers_from_n() -> (usize, usize) {
    use min_sim::{PktCtx, PktOutcome, TraceEvent};
    const D: NodeId = NodeId(3);
    const E: NodeId = NodeId(4);
    let net = SimNet::new(743);
    let mut ifaces: Vec<_> = (0..5).map(|_| Some(net.add_node().1)).collect();
    net.connect_via(A, R, link(), InterfaceKind::Ble);
    net.connect_via(A, R, link(), InterfaceKind::Tcp);
    net.connect_via(D, A, link(), InterfaceKind::Tcp);
    let mut nodes: Vec<Node> = (0..5)
        .map(|id| {
            let iface = ifaces[id].take().expect("iface");
            let relay = NodeId(id as u32) == A || NodeId(id as u32) == R;
            spawn_node(&format!("n{id}"), iface, relay)
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(20)).await;
    net.disconnect_via(D, A, InterfaceKind::Tcp);
    // D's last card, held by a rate gate and let go later
    // (`ANNOUNCE-HOLD`), must be gone before A restarts and E comes:
    // otherwise they learn D's path from it and never ask.
    tokio::time::sleep(D_CARD_GONE_AFTER).await;
    let old_a = std::mem::replace(
        &mut nodes[A.0 as usize],
        spawn_node("a-again", net.reattach(A), true),
    );
    old_a.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), old_a.join).await;
    net.connect_via(E, R, link(), InterfaceKind::Tcp);
    tokio::time::sleep(Duration::from_secs(10)).await;

    let (tx, mut rx) = mpsc::unbounded_channel();
    net.set_trace(tx);
    let to_d = nodes[D.0 as usize].dest_hash;
    for asker in [A, E] {
        nodes[asker.0 as usize]
            .cmd_tx
            .send(plain_send_lxmf("to-d", to_d, b"there?".to_vec()))
            .await
            .expect("send");
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    let (mut asks, mut to_a, mut to_e) = (0, 0, 0);
    while let Ok(rec) = rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            to,
            ctx,
            outcome: PktOutcome::Ok,
            ..
        } = rec.event
        else {
            continue;
        };
        match ctx {
            Some(PktCtx::PathRequest) if to == R.0 && (from == A.0 || from == E.0) => asks += 1,
            Some(PktCtx::PathResponse) if from == R.0 && to == A.0 => to_a += 1,
            Some(PktCtx::PathResponse) if from == R.0 && to == E.0 => to_e += 1,
            _ => {}
        }
    }
    println!("TASK-743 path requests to N {asks}; answers from N: to A {to_a}, to E {to_e}");
    (to_a, to_e)
}

/// TASK-743 AC#2: how long after D drops off A restarts and E connects.
const D_CARD_GONE_AFTER: Duration = Duration::from_secs(60);

/// TASK-743 AC#2: N does not answer A's path request with the path that
/// goes through A, whichever of A's interfaces the request came by.
#[test]
fn a_path_request_is_not_answered_with_the_askers_own_path() {
    let (to_a, to_e) = paused().block_on(path_answers_from_n());
    assert!(to_e > 0, "live control: N answers E");
    assert_eq!(to_a, 0, "N handed A its own path to D");
}

/// TASK-743 security review: a node X that replays other neighbours' own
/// announces to N as its own (`hops` 0). A — N — B over TCP, X — N over
/// TCP; X runs no node, it hands N back every announce N relays to it,
/// `hops` set to 0. Returns how many announces N relayed to B and to A
/// (each one is the other's: nobody else relays) after the first 30 s.
async fn relayed_between_a_and_b(replayer: bool) -> (usize, usize) {
    use min_sim::{PktClass, PktOutcome, TraceEvent};
    use min_transport::{IncomingPacket, Transport, TransportEvent};
    const NB: NodeId = NodeId(2);
    const X: NodeId = NodeId(3);
    let net = SimNet::new(7431);
    let mut ifaces: Vec<_> = (0..4).map(|_| Some(net.add_node().1)).collect();
    net.connect_via(A, R, link(), InterfaceKind::Tcp);
    net.connect_via(NB, R, link(), InterfaceKind::Tcp);
    net.connect_via(X, R, link(), InterfaceKind::Tcp);
    let mut x_iface = ifaces[X.0 as usize].take().expect("x iface");
    let x_task = tokio::spawn(async move {
        while let Some(ev) = x_iface.recv().await {
            if let TransportEvent::Packet { from, packet } = ev {
                if let IncomingPacket::Announce(mut a) = *packet {
                    if replayer && a.hops > 0 {
                        a.hops = 0;
                        a.relayed = false;
                        let _ = x_iface.send_to(from, a.to_bytes()).await;
                    }
                }
            }
        }
    });
    let nodes: Vec<Node> = (0..3)
        .map(|id| {
            let iface = ifaces[id].take().expect("iface");
            spawn_node(&format!("n{id}"), iface, NodeId(id as u32) == R)
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    net.set_trace(tx);
    tokio::time::sleep(Duration::from_secs(30)).await;
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    x_task.abort();
    let (mut to_b, mut to_a) = (0, 0);
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            from,
            to,
            class: PktClass::Announce,
            hops: Some(h),
            outcome: PktOutcome::Ok,
            ..
        } = rec.event
        {
            if from == R.0 && h > 0 {
                if to == NB.0 {
                    to_b += 1;
                }
                if to == A.0 {
                    to_a += 1;
                }
            }
        }
    }
    println!("TASK-743 replayer={replayer}: N relayed to B {to_b}, to A {to_a}");
    (to_b, to_a)
}

/// TASK-743 security review: a node that replays A's and B's own
/// announces as its own does not stop N relaying A's announces to B and
/// B's to A. The control arm has a silent X.
#[test]
fn a_replayed_own_announce_does_not_cut_two_neighbours_apart() {
    let (ctl_b, ctl_a) = paused().block_on(relayed_between_a_and_b(false));
    let (to_b, to_a) = paused().block_on(relayed_between_a_and_b(true));
    assert!(
        ctl_b > 0 && ctl_a > 0,
        "live control: N relays between A and B"
    );
    assert!(
        to_b * 2 >= ctl_b && to_a * 2 >= ctl_a,
        "with the replayer N relayed {to_b} to B and {to_a} to A, \
         against {ctl_b} and {ctl_a} without it"
    );
}

/// TASK-743 security review (2): C, a node N hears over TCP, brings N the
/// path to D (it passes on D's first announce) and replays X's own
/// announces as its own. X restarts knowing nothing, then writes D, so it
/// asks N for D's path. Returns N's path answers to X.
async fn answers_to_x_with_a_claimer(replayer: bool) -> usize {
    use min_sim::{PktCtx, PktOutcome, TraceEvent};
    use min_transport::{IncomingPacket, Transport, TransportEvent};
    const X: NodeId = A;
    const C: NodeId = NodeId(2);
    const D: NodeId = NodeId(3);
    let net = SimNet::new(7432);
    let mut ifaces: Vec<_> = (0..4).map(|_| Some(net.add_node().1)).collect();
    net.connect_via(X, R, link(), InterfaceKind::Tcp);
    net.connect_via(C, R, link(), InterfaceKind::Tcp);
    net.connect_via(D, C, link(), InterfaceKind::Tcp);
    let mut c_iface = ifaces[C.0 as usize].take().expect("c iface");
    let mut nodes: Vec<Option<Node>> = (0..4)
        .map(|id| {
            ifaces[id]
                .take()
                .map(|iface| spawn_node(&format!("n{id}"), iface, NodeId(id as u32) == R))
        })
        .collect();
    let d_dest = nodes[D.0 as usize].as_ref().expect("d").dest_hash;
    let n_dest = nodes[R.0 as usize].as_ref().expect("n").dest_hash;
    let c_task = tokio::spawn(async move {
        let mut n_addr = None;
        let mut d_passed = false;
        while let Some(ev) = c_iface.recv().await {
            let TransportEvent::Packet { from, packet } = ev else {
                continue;
            };
            let IncomingPacket::Announce(mut a) = *packet else {
                continue;
            };
            if a.destination_hash == n_dest {
                n_addr = Some(from);
            }
            let Some(to) = n_addr else { continue };
            if a.destination_hash == d_dest && a.hops == 0 && !d_passed {
                d_passed = true;
                a.hops = 1;
                a.relayed = true;
                let _ = c_iface.send_to(to, a.to_bytes()).await;
            } else if replayer && from == to && a.hops > 0 && a.destination_hash != d_dest {
                a.hops = 0;
                a.relayed = false;
                let _ = c_iface.send_to(to, a.to_bytes()).await;
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(20)).await;
    let old_x = nodes[X.0 as usize].take().expect("x");
    old_x.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), old_x.join).await;
    nodes[X.0 as usize] = Some(spawn_node("x-again", net.reattach(X), false));
    tokio::time::sleep(Duration::from_secs(10)).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    net.set_trace(tx);
    nodes[X.0 as usize]
        .as_ref()
        .expect("x")
        .cmd_tx
        .send(plain_send_lxmf("to-d", d_dest, b"there?".to_vec()))
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_secs(5)).await;
    for node in nodes.into_iter().flatten() {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    c_task.abort();
    let (mut asks, mut answers) = (0, 0);
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            from,
            to,
            ctx,
            outcome: PktOutcome::Ok,
            ..
        } = rec.event
        {
            match ctx {
                Some(PktCtx::PathRequest) if from == X.0 && to == R.0 => asks += 1,
                Some(PktCtx::PathResponse) if from == R.0 && to == X.0 => answers += 1,
                _ => {}
            }
        }
    }
    println!("TASK-743 claimer replayer={replayer}: X asked {asks}, N answered X {answers}");
    answers
}

/// TASK-743 security review (2): a node that claims X's identity does not
/// make N refuse X the path that runs through that node.
#[test]
fn a_claim_of_a_neighbours_identity_does_not_cost_it_path_answers() {
    let control = paused().block_on(answers_to_x_with_a_claimer(false));
    let attacked = paused().block_on(answers_to_x_with_a_claimer(true));
    assert!(control > 0, "live control: N answers X");
    assert!(
        attacked >= control,
        "N answered X {attacked} times with the claimer, {control} without"
    );
}

/// TASK-914: two phones side by side with both radios; the one their Link
/// rides goes silent, and a message is sent before anyone has noticed. Its
/// early retry (TASK-889) goes into the silent radio too. The other radio is
/// there all along, so the message goes over it once the loss is known, not
/// at a later retry (33 s on the phones, 2026-12-28).
#[test]
fn a_message_sent_into_a_silent_radio_goes_over_the_other_once_the_loss_is_known() {
    /// From the drop to the ends hearing of it, as on the phones.
    const DETECT: Duration = Duration::from_secs(13);
    /// From the send to the ends hearing of the drop.
    const KNOWN_AFTER: Duration = Duration::from_secs(5);
    /// A new Link and the send.
    const RESENT_WITHIN: Duration = Duration::from_secs(2);
    /// Far enough apart for each ACK to be timed on its own.
    const CALM: Duration = Duration::from_secs(40);

    for (from, to) in [(0, 1), (1, 0)] {
        let took = paused().block_on(async {
            let net = SimNet::new(1);
            let ifaces = [net.add_node().1, net.add_node().1];
            net.connect_via(A, R, link(), InterfaceKind::Ble);
            net.connect_via(A, R, link(), InterfaceKind::Tcp);
            let mut nodes: Vec<Node> = ifaces
                .into_iter()
                .zip(["a", "b"])
                .map(|(iface, name)| spawn_node(name, iface, false))
                .collect();
            let dest = [nodes[0].dest_hash, nodes[1].dest_hash];
            // Both ends learn how soon the other answers.
            for (n, (from, to)) in [(0, 1), (1, 0), (0, 1), (1, 0)].into_iter().enumerate() {
                tokio::time::sleep(CALM).await;
                let id = format!("before-{n}");
                nodes[from]
                    .cmd_tx
                    .send(plain_send_lxmf(&id, dest[to], b"hello".to_vec()))
                    .await
                    .expect("send");
                let came = received_within(&mut nodes[to], SETUP_WINDOW).await;
                assert!(came.is_some(), "scene: {id} must arrive");
            }
            tokio::time::sleep(CALM).await;
            net.disconnect_via_detected_after(A, R, InterfaceKind::Tcp, DETECT);
            tokio::time::sleep(DETECT - KNOWN_AFTER).await;
            nodes[from]
                .cmd_tx
                .send(plain_send_lxmf("late", dest[to], b"still there?".to_vec()))
                .await
                .expect("send");
            let took = received_within(&mut nodes[to], WATCH_WINDOW).await;
            for node in nodes {
                node.cancel.cancel();
                let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
            }
            took
        });
        assert!(
            took.is_some_and(|t| t > KNOWN_AFTER && t <= KNOWN_AFTER + RESENT_WITHIN),
            "{from} to {to}: took {took:?}, the loss was known {KNOWN_AFTER:?} after the send"
        );
    }
}
