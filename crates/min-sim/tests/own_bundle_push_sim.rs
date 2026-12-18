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
