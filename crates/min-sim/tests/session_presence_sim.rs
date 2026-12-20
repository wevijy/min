// SPDX-License-Identifier: Apache-2.0
//! TASK-574: the app shows a contact "on a live Link" from the node's word
//! alone — `SecureSessionEstablished` when a session binds to a Link,
//! `SecureSessionDetached` when that Link dies. A detach that never comes
//! would leave the contact shown online for good.
//!
//! Scene: two nodes that know each other on a LAN edge. A's text brings up
//! the Link and the session; then the edge is cut.

use std::time::Duration;

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// A's text, virtual ms.
const SEND_AT_MS: u64 = 10_000;

/// When the edge is cut, virtual ms.
const CUT_AT_MS: u64 = 60_000;

/// Virtual time the scene may take: the Link's keepalive notices the cut.
const STAGE: Duration = Duration::from_secs(3_600);

/// When A was told of the session with B: bound, then detached.
#[derive(Debug, Default)]
struct Told {
    up: Vec<u64>,
    down: Vec<u64>,
}

async fn told(cut: bool) -> Told {
    let mut schedule = vec![ScheduledEvent {
        at_ms: SEND_AT_MS,
        action: ScheduledAction::Send {
            who: A,
            to: B,
            payload_bytes: 64,
        },
    }];
    if cut {
        schedule.push(ScheduledEvent {
            at_ms: CUT_AT_MS,
            action: ScheduledAction::LinkDown { a: A, b: B },
        });
    }
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config = |_id: NodeId| Config::default();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let b = run.nodes[B.0 as usize].dest_hash;
    let mut told = Told::default();
    let watch = async {
        while let Some((node, t, ev)) = run.next_event().await {
            if node != A {
                continue;
            }
            match ev {
                NodeEvent::SecureSessionEstablished { dest_hash, .. } if dest_hash == b => {
                    told.up.push(t)
                }
                NodeEvent::SecureSessionDetached { dest_hash } if dest_hash == b => {
                    told.down.push(t);
                    break;
                }
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    run.shutdown().await;
    told
}

/// A cut Link under an established session is told as detached, after the
/// session was told as bound; with the edge kept, nothing is told detached
/// before the Link's rendezvous period ends (TASK-600).
#[tokio::test(start_paused = true)]
async fn a_dead_link_under_a_session_is_told() {
    let cut = told(true).await;
    assert!(!cut.up.is_empty(), "the session never came up: {cut:?}");
    assert_eq!(cut.down.len(), 1, "the detach: {cut:?}");
    assert!(cut.down[0] > CUT_AT_MS, "detached before the cut: {cut:?}");
    assert!(
        cut.up.iter().all(|&up| up < cut.down[0]),
        "bound again after the detach: {cut:?}"
    );

    // TASK-600: a pair's Link closes at the end of its rendezvous period,
    // and that is told as a detach too. Before it a live Link is not.
    // TASK-849: an idle pair Link closes `SPEAK_AHEAD_SECS` before the
    // boundary, so that is where its period ends for this check.
    let period_ms = min_node::rendezvous::RENDEZVOUS_PERIOD_SECS * 1000;
    let period_end =
        (min_sim::SIM_WALL_EPOCH_MS / period_ms + 1) * period_ms - min_sim::SIM_WALL_EPOCH_MS;
    let link_end = period_end - min_node::rendezvous::SPEAK_AHEAD_SECS * 1000;
    assert!(link_end > CUT_AT_MS, "scene: the period outlives the cut");
    let kept = told(false).await;
    assert!(!kept.up.is_empty(), "the session never came up: {kept:?}");
    assert!(
        kept.down.iter().all(|&down| down >= link_end),
        "a live Link told as dead before its period ended at {link_end}: {kept:?}"
    );
}
