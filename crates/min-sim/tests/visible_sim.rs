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
    let scenario = scene(nodes);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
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
