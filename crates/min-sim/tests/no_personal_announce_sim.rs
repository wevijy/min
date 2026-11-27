// SPDX-License-Identifier: Apache-2.0
//! TASK-592 acceptance: a person's node puts nothing personal on the air
//! unasked, and a text queued for an absent contact still leaves when the
//! contact returns.
//!
//! The scene: A — R — B in a line, R a relay, A and B contacts made through
//! a card (`known_peers`, a pair secret on both ends). The library default
//! is the app's: no personal announce, no answer on the permanent address.
//!
//! The instrument is the air (`SimNet::tap_wire`): every announce, and every
//! path response — the form an announce takes when it answers a request —
//! is checked for a permanent address of the scene's three nodes. The control
//! is the same scene in the world before cards (`min_sim::met_by_announce`),
//! where the instrument has to see them.

// The printed delay is the evidence of execution of the redrive scene.
#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::{Config, TransportMode};
use min_node::NodeEvent;
use min_sim::trace::PktCtx;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const R: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// B joins R as a new neighbour here: the moment a node used to hand a
/// neighbour its card.
const B_MEETS_R_MS: u64 = 20_000;
/// The texts, one each way, after B is in reach.
const A_WRITES_MS: u64 = 40_000;
const B_WRITES_MS: u64 = 100_000;
/// How long the first scene is watched: past both texts and several
/// self-announce intervals of the control arm.
const SCENE: Duration = Duration::from_secs(240);

/// The second scene: B leaves before A writes and comes back later.
const B_LEAVES_MS: u64 = 5_000;
const A_QUEUES_MS: u64 = 15_000;
const B_RETURNS_MS: u64 = 120_000;
/// How long the queued text may take after B is back: several rounds of
/// path request, Link and post-quantum upgrade over two hops.
const REDRIVE_WINDOW: Duration = Duration::from_secs(90);

/// Which world the nodes run in.
#[derive(Clone, Copy, PartialEq, Debug)]
enum World {
    /// The app's: the library default.
    App,
    /// The control: personal announce on, answers on the permanent address.
    BeforeCards,
}

fn config(world: World, id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 10;
    c.outbox.tick_interval_secs = 1;
    if id == R {
        c.transport.mode = TransportMode::On;
    }
    if world == World::BeforeCards {
        min_sim::met_by_announce(&mut c);
    }
    c
}

fn cards() -> Vec<KnownPeer> {
    vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }]
}

fn send(at_ms: u64, who: NodeId, to: NodeId) -> ScheduledEvent {
    ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    }
}

fn scenario(topology: Topology, schedule: Vec<ScheduledEvent>) -> Scenario {
    Scenario {
        seed: 3,
        nodes: 3,
        topology,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: cards(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// What the air carried that names a node by its permanent address.
#[derive(Debug, Default)]
struct Air {
    /// Announces of any kind on the air.
    announces: usize,
    /// Announces and path responses that carry a permanent address.
    personal: usize,
}

fn read_air(frames: &[(PktCtx, Vec<u8>)], addresses: &[[u8; ADDRESS_LEN]]) -> Air {
    let names = |bytes: &[u8]| {
        addresses
            .iter()
            .any(|a| bytes.windows(ADDRESS_LEN).any(|w| w == a))
    };
    let mut air = Air::default();
    for (ctx, bytes) in frames {
        match ctx {
            PktCtx::Announce => {
                air.announces += 1;
                air.personal += usize::from(names(bytes));
            }
            PktCtx::PathResponse => air.personal += usize::from(names(bytes)),
            _ => {}
        }
    }
    air
}

/// The first scene: B meets R after the start, then A and B write to each
/// other. Returns the air and the texts that arrived.
async fn meeting_scene(world: World) -> (Air, usize) {
    let scenario = scenario(
        Topology::Graph {
            edges: vec![(A, R)],
        },
        vec![
            ScheduledEvent {
                at_ms: B_MEETS_R_MS,
                action: ScheduledAction::LinkUp {
                    a: R,
                    b: B,
                    link: LinkModel::preset_tcp_lan(),
                },
            },
            send(A_WRITES_MS, A, B),
            send(B_WRITES_MS, B, A),
        ],
    );
    let config_fn = |id: NodeId| config(world, id);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run.net.tap_wire();
    let addresses: Vec<_> = run.nodes.iter().map(|n| n.dest_hash).collect();
    let mut arrived = 0;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if matches!(ev, NodeEvent::LxmfReceived { .. }) && (node == A || node == B) {
                arrived += 1;
            }
        }
    };
    let _ = tokio::time::timeout(SCENE, watch).await;
    let frames = run.net.tapped_wire();
    run.shutdown().await;
    (read_air(&frames, &addresses), arrived)
}

/// AC#1: over a scene with a new neighbour and a text each way, a person's
/// node sends no announce of its address and no card to the neighbour, and
/// nothing on the air answers with a permanent address. The texts still
/// arrive. The control arm is the same scene before cards: there the
/// instrument counts the announces.
#[tokio::test(start_paused = true)]
async fn person_node_sends_no_personal_announce() {
    let (control, control_arrived) = meeting_scene(World::BeforeCards).await;
    assert!(
        control.announces > 0 && control.personal > 0,
        "the instrument is blind: {control:?}"
    );
    assert_eq!(control_arrived, 2, "control: the texts arrive");

    let (air, arrived) = meeting_scene(World::App).await;
    assert_eq!(air.announces, 0, "an announce on the air: {air:?}");
    assert_eq!(air.personal, 0, "a permanent address answered: {air:?}");
    assert_eq!(arrived, 2, "both texts arrive without the announce");
}

/// AC#2: A writes while B is away; when B comes back the queued text leaves
/// and arrives, and no announce is on the air for the whole run. The arrival
/// after B's return is the proof the text waited in the outbox.
#[tokio::test(start_paused = true)]
async fn outbox_redrives_without_announce() {
    let scenario = scenario(
        Topology::Line,
        vec![
            ScheduledEvent {
                at_ms: B_LEAVES_MS,
                action: ScheduledAction::NodeOffline { id: B },
            },
            send(A_QUEUES_MS, A, B),
            ScheduledEvent {
                at_ms: B_RETURNS_MS,
                action: ScheduledAction::NodeOnline { id: B },
            },
        ],
    );
    let config_fn = |id: NodeId| config(World::App, id);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run.net.tap_wire();
    let addresses: Vec<_> = run.nodes.iter().map(|n| n.dest_hash).collect();
    let mut arrived_at_ms = None;
    let watch = async {
        while let Some((node, at_ms, ev)) = run.next_event().await {
            if node == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                arrived_at_ms = Some(at_ms);
                break;
            }
        }
    };
    let deadline = Duration::from_millis(B_RETURNS_MS) + REDRIVE_WINDOW;
    let _ = tokio::time::timeout(deadline, watch).await;
    let frames = run.net.tapped_wire();
    run.shutdown().await;
    let air = read_air(&frames, &addresses);

    let at = arrived_at_ms.expect("the queued text never arrived");
    assert!(at >= B_RETURNS_MS, "arrived at {at} ms, before B was back");
    assert_eq!(air.announces, 0, "an announce on the air: {air:?}");
    assert_eq!(air.personal, 0, "a permanent address answered: {air:?}");
    println!(
        "the queued text arrived {} ms after B came back",
        at - B_RETURNS_MS
    );
}
