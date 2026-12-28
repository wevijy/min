// SPDX-License-Identifier: Apache-2.0
//! TASK-828: a storage node that restarted no longer knows the Link its client
//! raised. The client's next mail request must not wait for that Link to age.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::{NodeEvent, PropagationSyncStatus};
use min_sim::{load_scenario_str, NodeId, ScheduledAction, ScheduledEvent};

const SCENARIO: &str = include_str!("../scenarios/propagation_offline.toml");
const NODE: NodeId = NodeId(1);
const CLIENT: NodeId = NodeId(2);
const RESTART_MS: u64 = 20_000;
const AWAY_MS: u64 = 30_000;
const SEND_MS: u64 = 40_000;
const BACK_MS: u64 = 60_000;
const WINDOW_MS: u64 = 1_800_000;

/// When the letter came, the syncs that failed, and the client's upgrades.
async fn letter_after(restart: bool, latency_ms: u64) -> (Option<u64>, Vec<u64>, u64, u64) {
    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.workload = min_sim::Workload::None;
    loaded.scenario.duration_ms = WINDOW_MS;
    loaded.scenario.default_link.latency_ms = latency_ms;
    loaded.scenario.schedule = vec![
        ScheduledEvent {
            at_ms: AWAY_MS,
            action: ScheduledAction::NodeOffline { id: CLIENT },
        },
        ScheduledEvent {
            at_ms: SEND_MS,
            action: ScheduledAction::Send {
                who: NodeId(0),
                to: CLIENT,
                payload_bytes: 64,
            },
        },
        ScheduledEvent {
            at_ms: BACK_MS,
            action: ScheduledAction::NodeOnline { id: CLIENT },
        },
    ];
    if restart {
        loaded.scenario.schedule.insert(
            0,
            ScheduledEvent {
                at_ms: RESTART_MS,
                action: ScheduledAction::NodeRestart {
                    id: NODE,
                    forget_pairs: false,
                    forget_prekeys: false,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
            },
        );
    }
    let loaded = &loaded;
    let config = |id: NodeId| min_sim::runner::node_config(loaded, id);
    let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
        scenario: &loaded.scenario,
        config_fn: &config,
    })
    .expect("scene spawn");
    let (mut got, mut failed) = (None, Vec::new());
    while run.net.now_ms() < WINDOW_MS && got.is_none() {
        let next = tokio::time::timeout(Duration::from_millis(500), run.next_event()).await;
        match next {
            Ok(Some((CLIENT, at, NodeEvent::LxmfReceived { .. }))) => got = Some(at),
            Ok(Some((
                CLIENT,
                at,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                },
            ))) => {
                println!("  {at} ms: {reason}");
                failed.push(at);
            }
            _ => {}
        }
    }
    let m = run.nodes[CLIENT.0 as usize].metrics.snapshot();
    let _ = run.shutdown().await;
    (got, failed, m.link_pq_upgrade_started, m.client_link_reused)
}

/// Before the cure: 1055 s and 1065 s, after six syncs that each waited on the
/// Link the node had forgotten. Now the first of them is the last.
#[tokio::test(start_paused = true)]
async fn mail_comes_soon_after_the_node_restarted() {
    for latency_ms in [10, 400] {
        let out = letter_after(true, latency_ms).await;
        println!("TASK-828 restart, latency {latency_ms} ms: {out:?}");
        let (got, failed, upgrades, _) = out;
        let got = got.expect("the letter comes");
        assert!(
            (BACK_MS..BACK_MS + 30_000).contains(&got),
            "latency {latency_ms} ms: the letter came at {got} ms"
        );
        assert_eq!((failed.len(), upgrades), (1, 2), "latency {latency_ms} ms");
    }
}

/// A node that answers late, here over a round trip of 6 s, keeps its Link.
#[tokio::test(start_paused = true)]
async fn a_slow_node_costs_no_second_link() {
    let out = letter_after(false, 3_000).await;
    println!("TASK-828 slow node: {out:?}");
    let (got, failed, upgrades, _) = out;
    assert!(got.is_some(), "the letter comes");
    assert_eq!((failed.len(), upgrades), (0, 1));
}
