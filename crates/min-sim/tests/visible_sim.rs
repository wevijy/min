// SPDX-License-Identifier: Apache-2.0
//! TASK-657: «Быть видимым» on the air.
//!
//! Scenes over lossless Bluetooth edges attached by hand
//! (`SimNet::connect_via`), as `nearby_contacts_sim`: nobody announces
//! itself or answers on its permanent address, as in the app.
//!
//! - `a_temporary_address_goes_silent_after_its_window` (AC#2): a raw
//!   neighbour of A (no node behind it, `SimNet::add_node`) asks A's
//!   temporary address for a path and for a Link while the window is open,
//!   and again after it: answers before, none after.
//! - `relays_do_not_pass_the_beacon`: A — R — C, R relays; R hears the
//!   beacon, C does not.
//! - `the_beacon_carries_no_name_and_no_permanent_address`: the bytes of the
//!   beacon on the wire: its length, and neither A's permanent address,
//!   its identity key nor its name in it.
//! - `a_visible_link_carries_nothing_of_the_permanent_identity`,
//!   `the_visible_links_go_with_the_window`,
//!   `repeated_beacons_from_one_neighbour_make_one_event`,
//!   `packets_to_the_visible_address_are_not_relayed`: the security review
//!   of step 1 (items 1–3), each test at its item.
//! - `explore_beacon_bytes_per_window`: what the window costs on the air per
//!   neighbour, arm window on / off (`--run-ignored only`).

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_packet::PathRequest;
use min_sim::{
    spawn_scenario, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario, SimRun, SpawnArgs,
    Topology, Workload,
};
use min_transport::{IncomingPacket, InterfaceKind, Transport, TransportEvent};

const A: NodeId = NodeId(0);
const R: NodeId = NodeId(1);
const C: NodeId = NodeId(2);

/// When the scene's neighbours come, after the nodes started.
const MEET_AT: Duration = Duration::from_secs(5);
/// Virtual time watched after an action.
const WATCH: Duration = Duration::from_secs(20);
/// The window the scenes open, in minutes.
const WINDOW_MIN: u32 = 1;

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

/// A Bluetooth edge without loss.
fn radio() -> LinkModel {
    LinkModel {
        latency_ms: 30,
        bandwidth_bps: 700_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn scene(nodes: u32) -> Scenario {
    Scenario {
        seed: 657,
        nodes,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: radio(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// Pump the run's events for `span`; the visible window A opened, if one.
async fn pump(run: &mut SimRun, span: Duration, seen: &mut Vec<(NodeId, NodeEvent)>) {
    let _ = tokio::time::timeout(span, async {
        while let Some((node, _, ev)) = run.next_event().await {
            seen.push((node, ev));
        }
    })
    .await;
}

fn window_of(seen: &[(NodeId, NodeEvent)]) -> Option<([u8; ADDRESS_LEN], String)> {
    seen.iter().find_map(|(node, ev)| match ev {
        NodeEvent::VisibleWindow { dest, code, .. } if *node == A => Some((*dest, code.clone())),
        _ => None,
    })
}

/// What a raw neighbour heard back: path answers for `dest`, and Link
/// proofs for `link_id`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Doors {
    path_answers: usize,
    link_proofs: usize,
}

/// The raw neighbour asks `dest` for a path and for a Link, and listens
/// for `WATCH`.
async fn knock(
    probe: &mut min_sim::SimInterface,
    a: min_transport::TransportAddr,
    dest: [u8; ADDRESS_LEN],
    key: [u8; 64],
) -> Doors {
    let tag: [u8; 16] = rand::random();
    probe
        .send_to(a, PathRequest::new(dest, tag).to_bytes())
        .await
        .expect("path request sent");
    let built = min_node::pq_link::build_pq_link_request(dest, key, None);
    let link_id = min_packet::compute_link_id(&built.lr);
    probe
        .send_to(a, built.lr.to_bytes())
        .await
        .expect("link request sent");
    let mut doors = Doors::default();
    let _ = tokio::time::timeout(WATCH, async {
        while let Some(ev) = probe.recv().await {
            let TransportEvent::Packet { packet, .. } = ev else {
                continue;
            };
            match *packet {
                IncomingPacket::Announce(p) if p.destination_hash == dest => {
                    doors.path_answers += 1
                }
                IncomingPacket::LinkProof(p) if p.link_id == link_id => doors.link_proofs += 1,
                _ => {}
            }
        }
    })
    .await;
    doors
}

/// TASK-657 AC#2: while A is visible its temporary address answers a
/// neighbour's path request and Link request; after the window, neither.
#[tokio::test(start_paused = true)]
async fn a_temporary_address_goes_silent_after_its_window() {
    let scenario = scene(1);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
    })
    .expect("spawn");
    let mut seen = Vec::new();
    pump(&mut run, MEET_AT, &mut seen).await;
    let (probe_id, mut probe) = run.net.add_node();
    run.net
        .connect_via(A, probe_id, radio(), InterfaceKind::Ble);
    // The raw neighbour learns A's transport address from A's hello.
    let a_addr = loop {
        match probe.recv().await.expect("the probe hears A") {
            TransportEvent::Packet { from, .. } => break from,
            _ => continue,
        }
    };
    run.nodes[A.0 as usize]
        .cmd_tx
        .send(NodeCommand::BeVisible {
            minutes: WINDOW_MIN,
        })
        .await
        .expect("BeVisible accepted");
    pump(&mut run, Duration::from_secs(1), &mut seen).await;
    let (dest, _) = window_of(&seen).expect("A opened its window");
    let key = beacon_key(&mut probe).await;
    let open = knock(&mut probe, a_addr, dest, key).await;
    let past = Duration::from_secs(u64::from(WINDOW_MIN) * 60);
    pump(&mut run, past, &mut seen).await;
    assert!(
        seen.iter()
            .any(|(n, e)| *n == A && matches!(e, NodeEvent::VisibleWindowEnded)),
        "the window did not end"
    );
    let closed = knock(&mut probe, a_addr, dest, key).await;
    run.shutdown().await;
    assert_eq!(
        open,
        Doors {
            path_answers: 1,
            link_proofs: 1
        },
        "the open window must answer, or the scene tests nothing"
    );
    assert_eq!(
        closed,
        Doors::default(),
        "the temporary address answered after its window"
    );
}

/// The temporary key from the next beacon the raw neighbour hears.
async fn beacon_key(probe: &mut min_sim::SimInterface) -> [u8; 64] {
    tokio::time::timeout(WATCH, async {
        loop {
            let Some(TransportEvent::Packet { packet, .. }) = probe.recv().await else {
                continue;
            };
            if let IncomingPacket::Data(d) = *packet {
                if d.context == min_packet::CONTEXT_NEARBY
                    && d.encrypted_token.first() == Some(&0x03)
                {
                    return d.encrypted_token[1..65].try_into().expect("key length");
                }
            }
        }
    })
    .await
    .expect("a beacon within the watch")
}

/// Spawn `nodes` hidden nodes, let them start, and return the run.
async fn started(nodes: u32) -> (SimRun, Vec<(NodeId, NodeEvent)>) {
    started_with(nodes, &hidden).await
}

/// [`started`] with the nodes' config from `config_fn`.
async fn started_with(
    nodes: u32,
    config_fn: &dyn Fn(NodeId) -> Config,
) -> (SimRun, Vec<(NodeId, NodeEvent)>) {
    let scenario = scene(nodes);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn,
    })
    .expect("spawn");
    let mut seen = Vec::new();
    pump(&mut run, MEET_AT, &mut seen).await;
    (run, seen)
}

async fn be_visible(run: &SimRun) {
    run.nodes[A.0 as usize]
        .cmd_tx
        .send(NodeCommand::BeVisible {
            minutes: WINDOW_MIN,
        })
        .await
        .expect("BeVisible accepted");
}

/// Who was told a neighbour is visible, and under which code.
fn visible_at(seen: &[(NodeId, NodeEvent)]) -> Vec<(NodeId, String)> {
    seen.iter()
        .filter_map(|(node, ev)| match ev {
            NodeEvent::VisibleNearby { code, .. } => Some((*node, code.clone())),
            _ => None,
        })
        .collect()
}

/// TASK-657: the beacon goes to direct neighbours only. A — R — C over
/// Bluetooth, R a relay: R is told A is visible, C is not, though C hears
/// R's own nearby exchange (control: C and R did connect).
#[tokio::test(start_paused = true)]
async fn relays_do_not_pass_the_beacon() {
    let (mut run, mut seen) = started(3).await;
    run.net.connect_via(A, R, radio(), InterfaceKind::Ble);
    run.net.connect_via(R, C, radio(), InterfaceKind::Ble);
    pump(&mut run, Duration::from_secs(2), &mut seen).await;
    be_visible(&run).await;
    pump(&mut run, WATCH, &mut seen).await;
    let (_, code) = window_of(&seen).expect("A opened its window");
    let c_connected = seen
        .iter()
        .filter(|(n, e)| *n == C && matches!(e, NodeEvent::PeerConnected { .. }))
        .count();
    run.shutdown().await;
    assert_eq!(
        c_connected, 1,
        "C must be R's neighbour, or the scene tests nothing"
    );
    assert_eq!(
        visible_at(&seen),
        vec![(R, code)],
        "only the direct neighbour hears the beacon"
    );
}

/// The beacons on the wire: data packets of the nearby context whose
/// payload starts with the beacon's kind.
fn beacons(run: &SimRun) -> Vec<Vec<u8>> {
    run.net
        .tapped_wire()
        .into_iter()
        .filter(|(ctx, wire)| {
            *ctx == PktCtx::Nearby
                && min_packet::DataPacket::from_bytes(wire)
                    .is_ok_and(|d| d.encrypted_token.first() == Some(&0x03))
        })
        .map(|(_, wire)| wire)
        .collect()
}

/// TASK-657: the beacon carries the temporary key and the minutes left,
/// and nothing of the person: not A's permanent address, not its identity
/// key, not its name. Its length is the header and 66 bytes.
#[tokio::test(start_paused = true)]
async fn the_beacon_carries_no_name_and_no_permanent_address() {
    let (mut run, mut seen) = started(2).await;
    run.net.tap_wire();
    run.net.connect_via(A, R, radio(), InterfaceKind::Ble);
    pump(&mut run, Duration::from_secs(2), &mut seen).await;
    be_visible(&run).await;
    pump(&mut run, WATCH, &mut seen).await;
    let wires = beacons(&run);
    let a = &run.nodes[A.0 as usize];
    let permanent = a.dest_hash;
    let key = a.identity().public_bytes();
    let name = b"sim-0";
    run.shutdown().await;
    assert_eq!(
        wires.len(),
        1,
        "one beacon to the one neighbour: {}",
        wires.len()
    );
    let wire = &wires[0];
    assert_eq!(wire.len(), 27 + 66, "header and beacon");
    let holds = |needle: &[u8]| wire.windows(needle.len()).any(|w| w == needle);
    assert!(!holds(&permanent), "the beacon names A's permanent address");
    assert!(!holds(&key[..32]), "the beacon carries A's identity key");
    assert!(!holds(&key[32..]), "the beacon carries A's signing key");
    assert!(!holds(name), "the beacon carries A's name");
}

/// TASK-657: what a window costs on the air, per neighbour: the nearby
/// bytes A's five Bluetooth neighbours exchange with the window on and off.
#[tokio::test(start_paused = true)]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
async fn explore_beacon_bytes_per_window() {
    const NEIGHBOURS: u32 = 5;
    for on in [false, true] {
        let (mut run, mut seen) = started(NEIGHBOURS + 1).await;
        run.net.tap_wire();
        for n in 1..=NEIGHBOURS {
            run.net
                .connect_via(A, NodeId(n), radio(), InterfaceKind::Ble);
        }
        pump(&mut run, Duration::from_secs(2), &mut seen).await;
        if on {
            be_visible(&run).await;
        }
        pump(
            &mut run,
            Duration::from_secs(u64::from(WINDOW_MIN) * 60 + 5),
            &mut seen,
        )
        .await;
        let wire = run.net.tapped_wire();
        let nearby: usize = wire
            .iter()
            .filter(|(c, _)| *c == PktCtx::Nearby)
            .map(|(_, w)| w.len())
            .sum();
        let beacon_bytes: usize = beacons(&run).iter().map(Vec::len).sum();
        run.shutdown().await;
        println!(
            "WINDOW {on}: nearby {nearby} B, beacons {} = {beacon_bytes} B, per neighbour {} B",
            beacons_count(&wire),
            beacon_bytes / NEIGHBOURS as usize
        );
    }
}

fn beacons_count(wire: &[(PktCtx, Vec<u8>)]) -> usize {
    wire.iter()
        .filter(|(ctx, w)| {
            *ctx == PktCtx::Nearby
                && min_packet::DataPacket::from_bytes(w)
                    .is_ok_and(|d| d.encrypted_token.first() == Some(&0x03))
        })
        .count()
}

/// The raw neighbour's own Link to A's temporary address `dest` under
/// `key`: the request, A's proof, the round trip. The Link's id and key.
async fn visible_link(
    probe: &mut min_sim::SimInterface,
    a: min_transport::TransportAddr,
    dest: [u8; ADDRESS_LEN],
    key: [u8; 64],
) -> ([u8; 16], [u8; 64]) {
    let built = min_node::link::initiator::build_direct_link_request(dest, key);
    probe
        .send_to(a, built.lr.to_bytes())
        .await
        .expect("link request sent");
    let lp = tokio::time::timeout(WATCH, async {
        loop {
            let Some(TransportEvent::Packet { packet, .. }) = probe.recv().await else {
                continue;
            };
            if let IncomingPacket::LinkProof(lp) = *packet {
                if lp.link_id == built.pending.expected_link_id {
                    return lp;
                }
            }
        }
    })
    .await
    .expect("A proves the Link to its temporary address");
    let link_key = min_node::link::initiator::complete_initiated_link(&built.pending, &lp)
        .expect("the proof is signed by the temporary key");
    let link_id = lp.link_id;
    let rtt = min_node::link::state::build_lrrtt_packet(link_id, &link_key, 0.06);
    probe
        .send_to(a, rtt.to_bytes())
        .await
        .expect("round trip sent");
    (link_id, link_key)
}

/// What came back on one Link: keepalive echoes, `LINKCLOSE`s and anything
/// else.
#[derive(Debug, Default, PartialEq, Eq)]
struct OnLink {
    echoes: usize,
    closes: usize,
    other: Vec<u8>,
}

/// Listen on `probe` for `span`, counting the packets of `link_id`.
async fn on_link(probe: &mut min_sim::SimInterface, link_id: [u8; 16], span: Duration) -> OnLink {
    let mut seen = OnLink::default();
    let _ = tokio::time::timeout(span, async {
        while let Some(ev) = probe.recv().await {
            let TransportEvent::Packet { packet, .. } = ev else {
                continue;
            };
            let IncomingPacket::Data(d) = *packet else {
                continue;
            };
            if d.target.as_link() != Some(&link_id) {
                continue;
            }
            match d.context {
                min_packet::CONTEXT_KEEPALIVE => seen.echoes += 1,
                min_packet::CONTEXT_LINKCLOSE => seen.closes += 1,
                other => seen.other.push(other),
            }
        }
    })
    .await;
    seen
}

/// A keepalive probe on the Link.
async fn ping(
    probe: &mut min_sim::SimInterface,
    a: min_transport::TransportAddr,
    link_id: [u8; 16],
    link_key: &[u8; 64],
) {
    let pkt = min_node::link::state::build_keepalive_packet(link_id, link_key);
    probe.send_to(a, pkt.to_bytes()).await.expect("ping sent");
}

/// A hidden node that relays.
fn hidden_relay(n: NodeId) -> Config {
    let mut c = hidden(n);
    c.transport.mode = min_node::config::TransportMode::On;
    c
}

/// A visible A and a raw neighbour with its beacon key: the run, the
/// events, the neighbour, A's transport address, the window's address and
/// key.
async fn visible_with_probe() -> (
    SimRun,
    Vec<(NodeId, NodeEvent)>,
    min_sim::SimInterface,
    min_transport::TransportAddr,
    [u8; ADDRESS_LEN],
    [u8; 64],
) {
    visible_with_probe_as(&hidden).await
}

/// [`visible_with_probe`] with A's config from `config_fn`.
async fn visible_with_probe_as(
    config_fn: &dyn Fn(NodeId) -> Config,
) -> (
    SimRun,
    Vec<(NodeId, NodeEvent)>,
    min_sim::SimInterface,
    min_transport::TransportAddr,
    [u8; ADDRESS_LEN],
    [u8; 64],
) {
    let (mut run, mut seen) = started_with(1, config_fn).await;
    let (probe_id, mut probe) = run.net.add_node();
    run.net
        .connect_via(A, probe_id, radio(), InterfaceKind::Ble);
    let a_addr = loop {
        match probe.recv().await.expect("the probe hears A") {
            TransportEvent::Packet { from, .. } => break from,
            _ => continue,
        }
    };
    be_visible(&run).await;
    pump(&mut run, Duration::from_secs(1), &mut seen).await;
    let (dest, _) = window_of(&seen).expect("A opened its window");
    let key = beacon_key(&mut probe).await;
    (run, seen, probe, a_addr, dest, key)
}

/// TASK-657 security review 1: a Link to the temporary address carries the
/// window's own traffic only. Over it the neighbour asks for the bundle of
/// A's permanent address and identifies itself; A answers neither (no
/// Resource, no `LinkIdentified`), while the Link itself is alive (control:
/// the keepalive is echoed).
#[tokio::test(start_paused = true)]
async fn a_visible_link_carries_nothing_of_the_permanent_identity() {
    let (mut run, mut seen, mut probe, a_addr, dest, key) = visible_with_probe().await;
    let permanent = run.nodes[A.0 as usize].dest_hash;
    let (link_id, link_key) = visible_link(&mut probe, a_addr, dest, key).await;
    ping(&mut probe, a_addr, link_id, &link_key).await;
    let challenge = min_node::pq_bundle_session::new_pull_challenge();
    let ask = min_node::pq_bundle_session::seal_split_request(
        &permanent,
        min_ratchet::pq_bundle::PqBundleWant::Verify,
        &challenge,
        &link_id,
        min_node::link::state::LinkRole::Initiator,
        &link_key,
    );
    let ask = min_packet::DataPacket::new_for_link(link_id, ask, min_packet::CONTEXT_PQ_BUNDLE_REQ);
    probe
        .send_to(a_addr, ask.to_bytes())
        .await
        .expect("ask sent");
    let me = min_identity::PrivateIdentity::generate();
    let identify = min_node::link::state::build_identify_packet(link_id, &link_key, &me);
    probe
        .send_to(a_addr, identify.to_bytes())
        .await
        .expect("identify sent");
    let heard = on_link(&mut probe, link_id, WATCH).await;
    pump(&mut run, Duration::from_secs(1), &mut seen).await;
    let identified = seen
        .iter()
        .filter(|(n, e)| *n == A && matches!(e, NodeEvent::LinkIdentified { .. }))
        .count();
    run.shutdown().await;
    assert_eq!(
        heard.echoes, 1,
        "the Link must be alive, or the scene tests nothing"
    );
    assert_eq!(
        heard.other,
        Vec::<u8>::new(),
        "A answered on the temporary Link beyond its keepalive"
    );
    assert_eq!(identified, 0, "A took an identity over the temporary Link");
}

/// How a window ends in a scene.
#[derive(Clone, Copy, Debug)]
enum End {
    /// The person turns it off.
    Stop,
    /// Its time runs out.
    Time,
}

/// TASK-657 security review 1: when the window ends, every Link to its
/// address goes with it — A closes it (`LINKCLOSE`) and no longer echoes on
/// it — whether the person turned the window off or its time ran out.
#[tokio::test(start_paused = true)]
async fn the_visible_links_go_with_the_window() {
    for end in [End::Stop, End::Time] {
        let (mut run, mut seen, mut probe, a_addr, dest, key) = visible_with_probe().await;
        let (link_id, link_key) = visible_link(&mut probe, a_addr, dest, key).await;
        ping(&mut probe, a_addr, link_id, &link_key).await;
        let open = on_link(&mut probe, link_id, Duration::from_secs(2)).await;
        match end {
            End::Stop => run.nodes[A.0 as usize]
                .cmd_tx
                .send(NodeCommand::StopVisible)
                .await
                .expect("StopVisible accepted"),
            End::Time => tokio::time::sleep(Duration::from_secs(u64::from(WINDOW_MIN) * 60)).await,
        }
        let closing = on_link(&mut probe, link_id, WATCH).await;
        ping(&mut probe, a_addr, link_id, &link_key).await;
        let after = on_link(&mut probe, link_id, WATCH).await;
        pump(&mut run, Duration::from_secs(1), &mut seen).await;
        run.shutdown().await;
        assert_eq!(open.echoes, 1, "{end:?}: the Link must be alive first");
        assert!(
            seen.iter()
                .any(|(n, e)| *n == A && matches!(e, NodeEvent::VisibleWindowEnded)),
            "{end:?}: the window did not end"
        );
        assert!(closing.closes >= 1, "{end:?}: A did not close the Link");
        assert_eq!(after.echoes, 0, "{end:?}: the Link outlived the window");
    }
}

/// A raw beacon: kind, `key`, minutes left.
fn beacon_of(key: [u8; 64]) -> Vec<u8> {
    let mut payload = vec![0x03];
    payload.extend_from_slice(&key);
    payload.push(5);
    min_packet::DataPacket::new([0x15; ADDRESS_LEN], payload, min_packet::CONTEXT_NEARBY).to_bytes()
}

/// TASK-657 security review 2: a neighbour repeating its beacon is one
/// visible neighbour on A's screen, not one event per beacon.
#[tokio::test(start_paused = true)]
async fn repeated_beacons_from_one_neighbour_make_one_event() {
    const REPEATS: usize = 10;
    let (mut run, mut seen) = started(1).await;
    let (probe_id, mut probe) = run.net.add_node();
    run.net
        .connect_via(A, probe_id, radio(), InterfaceKind::Ble);
    let a_addr = loop {
        match probe.recv().await.expect("the probe hears A") {
            TransportEvent::Packet { from, .. } => break from,
            _ => continue,
        }
    };
    let key = min_identity::PrivateIdentity::generate().public_bytes();
    for _ in 0..REPEATS {
        probe
            .send_to(a_addr, beacon_of(key))
            .await
            .expect("beacon sent");
    }
    pump(&mut run, WATCH, &mut seen).await;
    run.shutdown().await;
    let told = visible_at(&seen).iter().filter(|(n, _)| *n == A).count();
    assert_eq!(told, 1, "{REPEATS} copies of one beacon made {told} events");
}

/// TASK-657 security review 3: a packet to A's temporary address ends at A
/// — a path request, a Link request and a single packet are not passed on
/// to A's other neighbour Q, A a relay. Control: a path request for a
/// stranger's address is passed on, so A does relay. The packets go
/// [`APART`] from each other, under the relay's burst gate.
#[tokio::test(start_paused = true)]
async fn packets_to_the_visible_address_are_not_relayed() {
    const APART: Duration = Duration::from_secs(5);
    let (run, _seen, probe, a_addr, dest, key) = visible_with_probe_as(&hidden_relay).await;
    let (q_id, mut q) = run.net.add_node();
    run.net.connect_via(A, q_id, radio(), InterfaceKind::Ble);
    tokio::time::sleep(APART).await;
    let stranger: [u8; ADDRESS_LEN] = rand::random();
    let lr = min_node::link::initiator::build_direct_link_request(dest, key).lr;
    let wires = [
        PathRequest::new(stranger, rand::random()).to_bytes(),
        PathRequest::new(dest, rand::random()).to_bytes(),
        lr.to_bytes(),
        min_packet::DataPacket::new(dest, vec![0u8; 64], min_packet::CONTEXT_NONE).to_bytes(),
    ];
    for wire in wires {
        probe.send_to(a_addr, wire).await.expect("packet sent");
        tokio::time::sleep(APART).await;
    }
    let mut to_dest = 0usize;
    let mut to_stranger = 0usize;
    let _ = tokio::time::timeout(WATCH, async {
        while let Some(ev) = q.recv().await {
            let TransportEvent::Packet { packet, .. } = ev else {
                continue;
            };
            let named = match &*packet {
                IncomingPacket::PathRequest(pr) => Some(pr.target_hash),
                IncomingPacket::LinkRequest(lr) => Some(lr.destination_hash),
                IncomingPacket::Data(d) => d.target.as_single().copied(),
                _ => None,
            };
            if named == Some(dest) {
                to_dest += 1;
            } else if named == Some(stranger) {
                to_stranger += 1;
            }
        }
    })
    .await;
    run.shutdown().await;
    assert!(
        to_stranger >= 1,
        "A must relay a stranger's path request, or the scene tests nothing"
    );
    assert_eq!(
        to_dest, 0,
        "A passed on a packet to its own temporary address"
    );
}
