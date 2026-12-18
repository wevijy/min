// SPDX-License-Identifier: Apache-2.0
//! TASK-827: a client pushes its own PQ bundle (7.3 KB) onto its storage
//! node once per prekey, not once per app start, and never onto a node that
//! refuses it. Client 0 alone on node 1 of the propagation scene; the
//! client's `bundle_own_pushed` counts the pushes, its sync events count the
//! syncs the pushes could have ridden, so a zero is read against them.

use min_sim::{load_scenario_str, NodeId, ScheduledAction, ScheduledEvent};

const SCENARIO: &str = include_str!("../scenarios/propagation_offline.toml");

/// What client 0 did in the window.
#[derive(Debug, Default)]
struct Seen {
    /// Syncs the node answered yes (`Offered`).
    answered: usize,
    /// Syncs the node refused or that failed.
    failed: usize,
    /// Pushes of the client's own bundle.
    pushed: u64,
}

/// Run client 0 alone on node 1 for `window_ms` with `schedule`, node 1
/// refusing every sync when `refuses`.
fn run(window_ms: u64, refuses: bool, schedule: Vec<ScheduledEvent>) -> Seen {
    use min_node::{NodeEvent, PropagationSyncStatus as Sync};
    use std::time::Duration;

    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.schedule = schedule;
    loaded.scenario.duration_ms = window_ms;
    loaded
        .scenario
        .propagation
        .as_mut()
        .expect("scene with a node")
        .nodes[0]
        .clients
        .retain(|id| *id == NodeId(0));
    let loaded = &loaded;
    let config_fn = |id: NodeId| {
        let mut config = min_sim::runner::node_config(loaded, id);
        if refuses && id == NodeId(1) {
            config.propagation.admission = min_node::config::PropagationAdmission::AllowList;
            config.propagation.allowed_uploaders.clear();
        }
        config
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene spawn");
        let mut seen = Seen::default();
        let window = tokio::time::sleep(Duration::from_millis(window_ms));
        tokio::pin!(window);
        loop {
            tokio::select! {
                _ = &mut window => break,
                ev = run.next_event() => {
                    let Some((node, _, event)) = ev else { break };
                    if node != NodeId(0) {
                        continue;
                    }
                    if let NodeEvent::PropagationSyncState { status } = event {
                        match status {
                            Sync::Offered { .. } => seen.answered += 1,
                            Sync::Failed { .. } => seen.failed += 1,
                            _ => {}
                        }
                    }
                }
            }
        }
        seen.pushed = run.nodes[0].metrics.snapshot().bundle_own_pushed;
        let _ = run.shutdown().await;
        seen
    })
}

/// The client restarts between two syncs that both succeed: the node
/// proved the first push, the mark is on disk, and the second sync pushes
/// nothing (it pushed again before TASK-827).
#[test]
fn own_bundle_not_pushed_again_after_restart() {
    let restart = ScheduledEvent {
        at_ms: 60_000,
        action: ScheduledAction::NodeRestart {
            id: NodeId(0),
            forget_pairs: false,
            forget_prekeys: false,
            backup_prekeys: false,
            restore_prekeys: false,
        },
    };
    let seen = run(120_000, false, vec![restart]);
    assert!(
        seen.answered >= 2,
        "a sync before the restart and one after it: {seen:?}"
    );
    assert_eq!(seen.pushed, 1, "pushed once across the restart: {seen:?}");
}

/// A node that refuses the client is not handed its bundle: the push waits
/// for the node's yes (it went right after the list request before
/// TASK-827). The control is the same scene with the node accepting.
#[test]
fn own_bundle_not_pushed_to_a_refusing_node() {
    let refused = run(300_000, true, Vec::new());
    assert!(
        refused.failed >= 1 && refused.answered == 0,
        "the node refused every sync: {refused:?}"
    );
    assert_eq!(
        refused.pushed, 0,
        "no push onto a refusing node: {refused:?}"
    );

    let accepted = run(300_000, false, Vec::new());
    assert!(accepted.answered >= 1, "control: {accepted:?}");
    assert_eq!(accepted.pushed, 1, "control: one push: {accepted:?}");
}

/// TASK-827: A(0) and B(2) are clients of storage node 1; B syncs at start
/// and pushes its bundle; at 20 s the node restarts, on an empty store when
/// `wipe`. B's pair with 3 gives it a mailbox, so B asks the node's news,
/// where the node's epoch is told; without one B asks none and hears no
/// epoch. B's Link from before the restart answers nothing, and B syncs
/// again on a new one at about 800 s; it goes offline at 900 s, and A sends
/// B its first 1-1 at 960 s, so A asks the node for B's bundle (as
/// `pair_acceptance_sim`'s
/// `a_first_send_to_an_offline_peer_asks_the_storage_node`).
const SCENE_NODE_RESTART: &str = r#"
schema_version = 1
name = "storage_node_restarts"
seed = 1
nodes = 4
duration_ms = 1430000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[propagation]
enabled = true
node = 1
clients = [0, 2]

[[schedule]]
at_ms = 900000
action = "node_offline"
node = 2

[[schedule]]
at_ms = 960000
action = "send"
node = 0
peer = 2
payload_bytes = 64

[node_config]
self_announce_interval_secs = 5
relay = [1]
personal_announce = true
answers_permanent = true
known_peers = [[2, 3], [3, 2]]
"#;

/// What B pushed, what A got of B's bundle from the node, and the syncs
/// the node answered B, before and after its restart.
#[derive(Debug, Default)]
struct NodeRestartSeen {
    b_pushed: u64,
    a_cached_asked: u64,
    a_cached_bound: u64,
    b_answered_before: usize,
    b_answered_after: usize,
}

const NODE_RESTART_AT_MS: u64 = 20_000;

fn run_node_restart(wipe: bool) -> NodeRestartSeen {
    use min_node::{NodeEvent, PropagationSyncStatus as Sync};
    use std::time::Duration;

    let mut loaded = load_scenario_str(SCENE_NODE_RESTART).expect("scene parses");
    let action = if wipe {
        ScheduledAction::NodeRestartEmpty { id: NodeId(1) }
    } else {
        ScheduledAction::NodeRestart {
            id: NodeId(1),
            forget_pairs: false,
            forget_prekeys: false,
            backup_prekeys: false,
            restore_prekeys: false,
        }
    };
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: NODE_RESTART_AT_MS,
        action,
    });
    let window_ms = loaded.scenario.duration_ms;
    let loaded = &loaded;
    let config_fn = |id: NodeId| min_sim::runner::node_config(loaded, id);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene spawn");
            let mut seen = NodeRestartSeen::default();
            let _ = tokio::time::timeout(Duration::from_millis(window_ms), async {
                while let Some((who, at_ms, event)) = run.next_event().await {
                    if who != NodeId(2) {
                        continue;
                    }
                    if let NodeEvent::PropagationSyncState {
                        status: Sync::Offered { .. },
                    } = event
                    {
                        if at_ms < NODE_RESTART_AT_MS {
                            seen.b_answered_before += 1;
                        } else {
                            seen.b_answered_after += 1;
                        }
                    }
                }
            })
            .await;
            let a = run.nodes[0].metrics.snapshot();
            seen.a_cached_asked = a.bundle_cached_asked;
            seen.a_cached_bound = a.bundle_cached_bound;
            seen.b_pushed = run.nodes[2].metrics.snapshot().bundle_own_pushed;
            let _ = run.shutdown().await;
            seen
        })
}

/// A storage node that lost its database numbers its mail afresh under a
/// new epoch, and B, hearing it in the node's news, pushes its bundle
/// again: A's question about B is answered and binds. Before, the mark
/// stood until B's next prekey epoch, and the node had nothing to answer.
/// The control is the same restart with the store kept: no second push,
/// and A binds all the same.
#[test]
fn own_bundle_pushed_again_to_a_node_that_lost_its_store() {
    let wiped = run_node_restart(true);
    assert!(
        wiped.b_answered_before >= 1 && wiped.b_answered_after >= 1,
        "B synced before the restart and after it: {wiped:?}"
    );
    assert_eq!(wiped.b_pushed, 2, "pushed again after the wipe: {wiped:?}");
    assert!(
        wiped.a_cached_asked >= 1 && wiped.a_cached_bound >= 1,
        "A got B's bundle from the node: {wiped:?}"
    );

    let kept = run_node_restart(false);
    assert!(
        kept.b_answered_before >= 1 && kept.b_answered_after >= 1,
        "control: {kept:?}"
    );
    assert_eq!(kept.b_pushed, 1, "control: the node kept it: {kept:?}");
    assert!(kept.a_cached_bound >= 1, "control: {kept:?}");
}
