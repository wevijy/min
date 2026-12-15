// SPDX-License-Identifier: Apache-2.0
//! TASK-767: one seed, one timeline, on the scenes where the rest of the
//! TASK-766 class acts.
//!
//! TASK-766 made one seed give one set of numbers on `link_mtu_reroute_sim`
//! (`one_seed_gives_the_same_numbers_in_every_run`); the sources of the same
//! class that scene never met are held here, each on a scene that meets it,
//! measured by arms first (TASK-767 task file: with every cure in place a
//! scene is one timeline in 6 fresh processes x 3 runs; with one cure taken
//! back, 6 different):
//!
//! - the peer-sync tick shift — `prop_peer_sync.toml`, storage nodes that
//!   peer;
//! - the path-request retry jitter, and the order the retry tick walks the
//!   open resolves in — channel posts to addresses nobody answers;
//! - the moment the loop takes a finished stamp — `prop_peer_mesh_k3.toml`,
//!   where uploads and pushes are stamped;
//! - the order the Resource tick walks one Link's senders and receivers in —
//!   texts above the Link MDU sent faster than BLE carries them, under loss.
//!
//! The number compared is the whole packet timeline of a run (every `Pkt`
//! trace record with its virtual time, in order), not a summary: a swap of
//! two packets in one millisecond, which hands the seeded loss to another
//! packet, is a difference here before it moves any total.
//!
//! Runs are in one process, as in the TASK-766 test: a process-wide draw
//! (`rand::rng()`) or a map's random hasher differs between them as between
//! processes.

use std::time::Duration;

use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    load_scenario_str, run_once, LinkModel, LossModel, MtuPolicy, NodeId, RunOnceArgs, Scenario,
    SpawnArgs, Topology, TraceEvent, TraceLevel, TraceRecord, Workload,
};

/// Runs of one seed per test. Three, as in the TASK-766 test.
const RUNS: usize = 3;

/// Runs of the stamp scene. Its source is rarer: with the stamp taken when
/// the pool thread ends, 6 fresh processes of 3 runs each gave 4 timelines
/// in 18, and a test of 3 runs stayed green in one counterfactual of two.
const MESH_RUNS: usize = 5;

/// `(virtual ms, packet)` of every transmission record of a run, in order.
type Timeline = Vec<(u64, String)>;

fn timeline(records: &[TraceRecord]) -> Timeline {
    records
        .iter()
        .filter(|r| matches!(r.event, TraceEvent::Pkt { .. }))
        .map(|r| (r.t, format!("{:?}", r.event)))
        .collect()
}

/// Asserts all runs are one timeline; on a difference, names where the
/// first two runs part.
fn assert_one_timeline(scene: &str, runs: &[Timeline]) {
    assert!(
        runs[0].len() > 100,
        "{scene}: the scene ran — {} packets",
        runs[0].len()
    );
    for (k, run) in runs.iter().enumerate().skip(1) {
        if run != &runs[0] {
            let at = run.iter().zip(&runs[0]).position(|(a, b)| a != b);
            panic!(
                "{scene}: run {k} parts from run 0 at packet {at:?} of {} / {}: {:?} against {:?}",
                run.len(),
                runs[0].len(),
                at.map(|i| &run[i]),
                at.map(|i| &runs[0][i]),
            );
        }
    }
}

fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

fn toml_timeline(scene: &str) -> Timeline {
    let loaded = load_scenario_str(scene).expect("scene parses");
    let out = paused_runtime()
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Packets,
        }))
        .expect("run");
    timeline(&out.trace)
}

/// The peer-sync tick of two storage nodes that peer carries a random shift
/// (decision F3(c)); seeded from the scene, it gives one timeline per seed.
/// Before the seed six fresh processes gave six timelines, and the
/// envelope's delivery time moved between 57.4 and 80.0 s.
#[test]
fn the_peer_sync_tick_gives_one_timeline_per_seed() {
    let scene = include_str!("../scenarios/prop_peer_sync.toml");
    let runs: Vec<Timeline> = (0..RUNS).map(|_| toml_timeline(scene)).collect();
    assert_one_timeline("prop_peer_sync", &runs);
}

/// Three storage nodes in a mesh, each a peer of the others, with clients:
/// rounds, uploads and their stamps. A stamp's proof of work runs on the
/// blocking pool; under paused time the loop takes it a fixed virtual
/// millisecond after the hand-off, not when the pool thread ends. Taken
/// back, that alone gave 4 timelines in 18 runs here (the peer-sync tick
/// shift, unseeded, 18 in 18).
#[test]
fn storage_nodes_in_a_mesh_give_one_timeline_per_seed() {
    let scene = include_str!("../scenarios/prop_peer_mesh_k3.toml");
    let runs: Vec<Timeline> = (0..MESH_RUNS).map(|_| toml_timeline(scene)).collect();
    assert_one_timeline("prop_peer_mesh_k3", &runs);
}

/// Texts of 4 KB, one a second, over a lossy BLE edge: they outrun the
/// edge, so one Link carries several Resources each way at once, and the
/// repeats of one tick (re-advertisements, knocks, re-requests) go out
/// together. Walked in a map's order, they took the seeded loss in a random
/// order.
const RESOURCE_BURST: &str = r#"
schema_version = 1
name = "resource_burst"
seed = 9
nodes = 2
duration_ms = 120000

[topology]
kind = "direct"

[link]
preset = "ble"
loss_p = 0.15

[medium]
preset = "ble"
edge_kind = "ble"

[workload]
kind = "uniform"
warmup_ms = 30000
period_ms = 1000
payload_bytes = 4096
pairs = "fixed"
fixed = [[0, 1]]

[node_config]
self_announce_interval_secs = 5
known_peers = [[0, 1], [1, 0]]
"#;

/// The Resource tick walks one Link's senders and receivers in the order
/// they were made.
#[test]
fn the_resource_repeats_of_one_tick_go_in_one_order() {
    let runs: Vec<Timeline> = (0..RUNS).map(|_| toml_timeline(RESOURCE_BURST)).collect();
    assert_one_timeline("resource_burst", &runs);
}

/// A retry jitter wider than the 500 ms tick that drives the retries: at
/// the default (500 ms) the tick absorbs nearly every draw, and only a draw
/// of exactly 0 moves the retry.
const WIDE_RETRY_JITTER_MS: u64 = 3_000;

/// Unknown addresses the posts go to: nobody answers for them.
const NOBODY: [[u8; 24]; 2] = [[0x5a; 24], [0xa5; 24]];

/// When each post failed for want of a path, by post, in virtual ms.
fn path_retry_failures() -> Vec<(String, u64)> {
    let scenario = Scenario {
        // A seed whose two jitters fall on different retry ticks (seed 5 put
        // both on one, and a swap of the two draws would not show).
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel {
            latency_ms: 10,
            bandwidth_bps: 10_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config = |_: NodeId| {
        let mut c = Config::default();
        c.pathfinder.retry_jitter_ms = WIDE_RETRY_JITTER_MS;
        c
    };
    paused_runtime().block_on(async {
        let mut run = min_sim::spawn_scenario(SpawnArgs {
            scenario: &scenario,
            config_fn: &config,
        })
        .expect("spawn");
        tokio::time::sleep(Duration::from_secs(5)).await;
        // Two posts in one command burst: both resolves open in one tick and
        // expire in one tick, so the retry tick draws two jitters at once.
        for (i, to) in NOBODY.iter().enumerate() {
            run.nodes[0]
                .cmd_tx
                .send(NodeCommand::SendLxmf {
                    send_id: format!("post-{i}"),
                    recipient_hash: *to,
                    title: Vec::new(),
                    content: b"hello".to_vec(),
                    ttl_secs: None,
                    reply_to: None,
                    reply_quote: None,
                    image: None,
                    files: Vec::new(),
                    channel_id_hex: Some("00".repeat(16)),
                    rel_from_hex: None,
                })
                .await
                .expect("command");
        }
        let mut failed = Vec::new();
        let watch = async {
            while let Some((_, t, ev)) = run.next_event().await {
                if let NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed { .. },
                } = ev
                {
                    failed.push((send_id, t));
                    if failed.len() == NOBODY.len() {
                        break;
                    }
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(120), watch).await;
        run.shutdown().await;
        failed.sort();
        failed
    })
}

/// The retry of an unanswered path request waits grace + jitter; the jitter
/// is drawn from a generator seeded from the scene, in the order the
/// resolves were opened. Before: the unseeded draw put the retry, and so the
/// failure, of one seed at four different times in 18 runs.
#[test]
fn the_path_request_retry_gives_one_timing_per_seed() {
    let runs: Vec<_> = (0..RUNS).map(|_| path_retry_failures()).collect();
    assert_eq!(
        runs[0].len(),
        NOBODY.len(),
        "the scene: every post fails for want of a path: {runs:?}"
    );
    assert!(
        runs.iter().all(|r| *r == runs[0]),
        "(post, failed at ms) differ between runs: {runs:?}"
    );
}
