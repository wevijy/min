// SPDX-License-Identifier: Apache-2.0
//! TASK-866: a mark owed to a peer that lost the pair reaches it.
//!
//! The peer acked a pair and was killed before the pair was on disk (or lost
//! it any other way). This node holds the pair as confirmed and seals its
//! marks under it, and the peer cannot open them. A message left unproven
//! ends such a pair (§7.3), but an owed mark is not a message: nothing
//! judged the pair by it, and every rung of the ladder went under the dead
//! pair, for days.
//!
//! The scene: node 0 writes node 1, node 1 reads it, the mark comes. Node 0
//! restarts without its pairs, writes again, node 1 reads again. Nothing but
//! marks goes from node 1 to node 0 under the pair. The control restarts
//! node 0 with its pairs.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};

const WRITER: NodeId = NodeId(0);
const READER: NodeId = NodeId(1);
const TEXTS_AT_MS: [u64; 2] = [5_000, 60_000];
const RESTART_AT_MS: u64 = 45_000;
/// The verdict waits `pair_proof_wait` (30 s at most, 10 s for a neighbour) from a sign of life of the
/// writer (an announce each 10 s), and the mark then goes on the next tick.
const MARK_WITHIN_MS: u64 = 60_000;

fn config() -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = 10;
    c.outbox.tick_interval_secs = 1;
    c
}

fn scenario(seed: u64, forget_pairs: bool) -> Scenario {
    let mut schedule: Vec<ScheduledEvent> = TEXTS_AT_MS
        .iter()
        .map(|&at_ms| ScheduledEvent {
            at_ms,
            action: ScheduledAction::Send {
                who: WRITER,
                to: READER,
                payload_bytes: 64,
            },
        })
        .collect();
    schedule.insert(
        1,
        ScheduledEvent {
            at_ms: RESTART_AT_MS,
            action: ScheduledAction::NodeRestart {
                id: WRITER,
                forget_pairs,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        },
    );
    Scenario {
        seed,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel {
            latency_ms: 10,
            bandwidth_bps: 1_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: WRITER,
                peer: READER,
            },
            KnownPeer {
                who: READER,
                peer: WRITER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// Events until `pick` names one, or `until_ms` of the scene passes.
async fn wait_for<R>(
    run: &mut SimRun,
    until_ms: u64,
    mut pick: impl FnMut(NodeId, &NodeEvent) -> Option<R>,
) -> Option<(u64, R)> {
    loop {
        let left = until_ms.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            return None;
        };
        if let Some(r) = pick(node, &ev) {
            return Some((at_ms, r));
        }
    }
}

/// Ms from each read to its mark at the writer, and the reader's dead pairs.
async fn run_arm(seed: u64, forget_pairs: bool) -> (Vec<Option<u64>>, u64) {
    let scenario = scenario(seed, forget_pairs);
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut marks = Vec::new();
    for text_at in TEXTS_AT_MS {
        let (read_at, read_to_f64) = wait_for(&mut run, text_at + 30_000, |node, ev| match ev {
            NodeEvent::LxmfReceived { timestamp, .. } if node == READER => Some(*timestamp),
            _ => None,
        })
        .await
        .expect("scene: the text arrives");
        let peer_hash = run.nodes[WRITER.0 as usize].dest_hash;
        run.nodes[READER.0 as usize]
            .cmd_tx
            .send(NodeCommand::SendReadReceipt {
                peer_hash,
                read_to_f64,
            })
            .await
            .expect("reader alive");
        let until = read_at + MARK_WITHIN_MS;
        let applied = wait_for(&mut run, until.max(text_at), |node, ev| {
            matches!(ev, NodeEvent::ReadReceiptApplied { .. } if node == WRITER).then_some(())
        })
        .await;
        marks.push(applied.map(|(at, ())| at - read_at));
    }
    let report = run.shutdown().await;
    (marks, report.node_metrics[READER.0 as usize].pair_dead)
}

#[tokio::test(start_paused = true)]
async fn a_mark_reaches_a_peer_that_lost_the_pair() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for seed in 1..=3 {
        for forget_pairs in [false, true] {
            let (marks, dead) = run_arm(seed, forget_pairs).await;
            println!(
                "TASK-866 seed={seed} forget_pairs={forget_pairs} marks={marks:?} dead={dead}"
            );
            if marks.iter().any(Option::is_none) || dead != u64::from(forget_pairs) {
                wrong.push((seed, forget_pairs, marks, dead));
            }
        }
    }
    assert!(wrong.is_empty(), "arms off: {wrong:?}");
}
