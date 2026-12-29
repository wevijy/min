// SPDX-License-Identifier: Apache-2.0
//! TASK-922: a letter on the storage node sealed to a key its reader lost.
//!
//! The reader deleted the app and came back from a backup, which carries no
//! offline prekeys on purpose (a restored device must not raise retired
//! private keys). A letter written while it was away lies on the node under
//! the lost prekey: the reader collects it, cannot open it and drops it.
//! The writer's row says "on the node", and nothing sends it again.
//!
//! The scene: writer 0, reader 1, storage node 2, each hearing the others.
//! The reader writes, loses its pairs and writes again, so that the writer
//! takes its real prekey for a mark (the harness seeds epoch 0, which no
//! node ever loses). Then the reader leaves, the writer's letter goes onto
//! the node, and the reader restarts without its prekeys and returns. Then
//! one of the two writes, which is the first the other hears of it. The
//! control keeps the prekeys.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PropagationRoles, Scenario,
    ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};

const WRITER: NodeId = NodeId(0);
const READER: NodeId = NodeId(1);
const STORAGE: NodeId = NodeId(2);

const LETTER_AT_MS: u64 = 160_000;
const RESTART_AT_MS: u64 = 400_000;
const AGAIN_AT_MS: u64 = 1_000_000;
const WATCH: Duration = Duration::from_secs(40 * 60);

fn config(id: NodeId) -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = 10;
    c.outbox.tick_interval_secs = 1;
    if id == STORAGE {
        c.propagation.file_disk_reserve_bytes = 0;
    }
    c
}

fn scenario(seed: u64, loses_prekeys: bool, first: NodeId) -> Scenario {
    let other = if first == READER { WRITER } else { READER };
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    let text = |at_ms, who, to| {
        at(
            at_ms,
            ScheduledAction::Send {
                who,
                to,
                payload_bytes: 64,
            },
        )
    };
    let restart = |at_ms, forget_prekeys| {
        at(
            at_ms,
            ScheduledAction::NodeRestart {
                id: READER,
                forget_pairs: true,
                forget_prekeys,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        )
    };
    Scenario {
        seed,
        nodes: 3,
        topology: Topology::FullMesh,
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
        schedule: vec![
            text(5_000, READER, WRITER),
            restart(45_000, false),
            text(60_000, READER, WRITER),
            at(
                LETTER_AT_MS - 10_000,
                ScheduledAction::NodeOffline { id: READER },
            ),
            text(LETTER_AT_MS, WRITER, READER),
            restart(RESTART_AT_MS, loses_prekeys),
            at(
                RESTART_AT_MS + 1_000,
                ScheduledAction::NodeOnline { id: READER },
            ),
            text(RESTART_AT_MS + 60_000, first, other),
            // The session comes up once more; the letter is still unread.
            at(
                AGAIN_AT_MS,
                ScheduledAction::NodeRestart {
                    id: READER,
                    forget_pairs: false,
                    forget_prekeys: false,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
            ),
            text(AGAIN_AT_MS + 60_000, first, other),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(STORAGE, vec![WRITER, READER])),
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

#[derive(Debug)]
struct Outcome {
    /// The storage node took the letter while the reader was away.
    on_node_before_return: bool,
    /// When a text reached the reader, ms from its return.
    texts_at: Vec<u64>,
    /// The rows in the reader's inbox at the end.
    in_inbox: usize,
    /// The writer's pulls of a bundle: one took the prekey before the letter.
    pulls: u64,
}

async fn run_arm(seed: u64, loses_prekeys: bool, first: NodeId) -> Outcome {
    let scenario = scenario(seed, loses_prekeys, first);
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let peer_hash = run.nodes[READER.0 as usize].dest_hash;
    let writer = run.nodes[WRITER.0 as usize].cmd_tx.clone();
    let mut on_node_before_return = false;
    let mut texts_at = Vec::new();
    let watch = async {
        while let Some((node, at_ms, ev)) = run.next_event().await {
            match ev {
                // The writer reads what the reader wrote, and owes a mark.
                NodeEvent::LxmfReceived { timestamp, .. } if node == WRITER => {
                    writer
                        .send(NodeCommand::SendReadReceipt {
                            peer_hash,
                            read_to_f64: timestamp,
                        })
                        .await
                        .expect("writer alive");
                }
                NodeEvent::LxmfReceived { .. } if node == READER => {
                    texts_at.push(at_ms.saturating_sub(RESTART_AT_MS));
                }
                NodeEvent::SendReceipt {
                    status: SendStatus::StoredOnNode,
                    ..
                } if node == WRITER && at_ms < RESTART_AT_MS => on_node_before_return = true,
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(WATCH, watch).await;
    let store = run.open_store(READER).expect("durable").expect("open");
    let in_inbox = store.inbox_list(100).expect("inbox").len();
    drop(store);
    let report = run.shutdown().await;
    Outcome {
        on_node_before_return,
        texts_at,
        in_inbox,
        pulls: report.node_metrics[WRITER.0 as usize].pq_bundle_pull_started,
    }
}

#[tokio::test(start_paused = true)]
async fn a_letter_on_the_node_under_a_lost_key_reaches_its_reader() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    // The arms do not depend on the seed (the same to a millisecond on three).
    for seed in [1] {
        for (loses_prekeys, first) in [
            (false, READER),
            (true, READER),
            (false, WRITER),
            (true, WRITER),
        ] {
            let got = run_arm(seed, loses_prekeys, first).await;
            println!("seed={seed} loses_prekeys={loses_prekeys} first={first:?} {got:?}");
            // The letter, and the writer's own new texts where it writes.
            // Pulls: the first one, and one for the letter. The writer's last
            // text goes onto the node as well (the restarted reader does not
            // answer on the old Link), which is one more to ask about.
            let (want, pulls) = if first == WRITER { (3, 3) } else { (1, 2) };
            if !got.on_node_before_return
                || got.texts_at.len() != want
                || got.in_inbox != want
                || got.pulls > pulls
            {
                wrong.push((seed, loses_prekeys, first, got));
            }
        }
    }
    assert!(wrong.is_empty(), "arms off: {wrong:?}");
}

/// TASK-923: the writer's text goes onto the node over a Link the restarted
/// reader does not answer, and the session is raised again a moment later. The
/// row is the node's by then, so the reader has to look into its mailbox: on
/// the session's return, not at the next pull of the period (TASK-761).
#[tokio::test(start_paused = true)]
async fn a_letter_on_the_node_comes_when_the_session_is_back() {
    let got = run_arm(1, false, WRITER).await;
    println!("{got:?}");
    assert_eq!(got.in_inbox, 3, "each letter once: {got:?}");
    assert_eq!(got.texts_at.len(), 3, "each letter once: {got:?}");
    let sent = AGAIN_AT_MS + 60_000 - RESTART_AT_MS;
    let waited = got.texts_at[2] - sent;
    assert!(
        waited <= 15_000,
        "the last letter waited {waited} ms: {got:?}"
    );
}
