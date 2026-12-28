// SPDX-License-Identifier: Apache-2.0
//! TASK-907: a contact that restarted right after a session came up.
//!
//! B's Min is gone and back within the window in which A takes a
//! restore-Link of B's for one that crossed its own (TASK-753). A keeps its
//! own Link when that one is the lower, but the restarted B does not know it:
//! B's text on the new Link was refused as one for an unknown Link, and A's
//! went into the dead one. On the stand A's text waited 30.6 s.
//!
//! Which `link_id` is the lower is drawn anew in every run, so the scene is
//! run [`RUNS`] times: about half of them meet the case.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent, SpawnArgs, Topology,
    Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const SECRET: [u8; 32] = [0x5A; 32];
/// A's first text: the session comes up for it.
const FIRST_AT_MS: u64 = 5_000;
const RESTART_AT_MS: u64 = 10_000;
/// B writes, and so raises its restore-Link, then A does: both well inside
/// the crossing window (30 s).
const B_WRITES_AT_MS: u64 = 12_000;
const A_WRITES_AT_MS: u64 = 14_000;
/// The longest either text may take.
const SOON: Duration = Duration::from_secs(5);
const END_MS: u64 = 90_000;
/// All of them missing the case by chance: one in 4096.
const RUNS: u64 = 12;

/// How long B's text and A's second one took, `None` when not at all.
async fn run_scene(seed: u64) -> [Option<Duration>; 2] {
    let send = |at_ms, who, to| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let scenario = Scenario {
        seed,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            send(FIRST_AT_MS, A, B),
            ScheduledEvent {
                at_ms: RESTART_AT_MS,
                action: ScheduledAction::NodeRestart {
                    id: B,
                    forget_pairs: false,
                    forget_prekeys: false,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
            },
            send(B_WRITES_AT_MS, B, A),
            send(A_WRITES_AT_MS, A, B),
        ],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |_: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        c
    };
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn pair");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    for (who, peer_hash) in [(A, address(B)), (B, address(A))] {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("SetRendezvousSecret accepted");
    }
    let mut first = false;
    let mut took = [None, None];
    while run.net.now_ms() < END_MS && took.iter().any(Option::is_none) {
        let next = tokio::time::timeout(Duration::from_millis(500), run.next_event()).await;
        let Ok(Some((node, at_ms, NodeEvent::LxmfReceived { .. }))) = next else {
            continue;
        };
        if node == B && at_ms < RESTART_AT_MS {
            first = true;
        } else if node == A {
            took[0].get_or_insert(Duration::from_millis(at_ms.saturating_sub(B_WRITES_AT_MS)));
        } else if at_ms >= A_WRITES_AT_MS {
            took[1].get_or_insert(Duration::from_millis(at_ms - A_WRITES_AT_MS));
        }
    }
    run.shutdown().await;
    assert!(
        first,
        "seed {seed}: the first text is in before the restart"
    );
    took
}

#[tokio::test(start_paused = true)]
async fn texts_after_a_quick_restart_do_not_wait_on_the_old_link() {
    let mut slow = Vec::new();
    for seed in 1..=RUNS {
        let took = run_scene(seed).await;
        println!(
            "TASK-907 seed {seed}: B's text {:?}, A's {:?}",
            took[0], took[1]
        );
        if took.iter().any(|t| t.is_none_or(|t| t > SOON)) {
            slow.push((seed, took));
        }
    }
    assert!(slow.is_empty(), "{} of {RUNS} slow: {slow:?}", slow.len());
}
