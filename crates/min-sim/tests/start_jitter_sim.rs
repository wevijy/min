// SPDX-License-Identifier: Apache-2.0
//! TASK-372/373: the scene's `start_jitter_ms` staggers the nodes' start.
//!
//! The observable is each node's first own announce: it goes at a seeded
//! moment after the node starts, so with the same seed it moves by exactly
//! the node's start offset. `0` must keep the start the harness had before
//! the field: every node at t=0.

use min_sim::trace::{PktCtx, TraceEvent, TraceRecord};
use min_sim::{
    load_scenario_str, spawn_scenario, spawn_scenario_staggered, start_offset_ms, NodeId, SpawnArgs,
};
use std::time::Duration;

const NODES: u32 = 3;
/// Past the 2 s start window of the first announce plus the widest offset.
const OBSERVE_MS: u64 = 4_000;
/// The offset window the staggered arm draws from.
const JITTER_MS: u64 = 1_000;

const SCENE: &str = r#"
schema_version = 1
name = "start_jitter"
seed = 7
nodes = 3
duration_ms = 4000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"
"#;

/// The scene with node 1 on the durable branch of the harness: a scheduled
/// restart makes its store a file and its loop `run_durable_node`. The
/// restart is due long after the observation ends and never fires.
fn durable_scene() -> String {
    format!("{SCENE}\n[[schedule]]\nat_ms = 60000\naction = \"node_restart\"\nnode = 1\n")
}

/// How a run spawns its nodes.
#[derive(Clone, Copy)]
enum Start {
    /// `spawn_scenario`, as every scene before the field.
    Plain,
    /// `spawn_scenario_staggered` with this window.
    Staggered(u64),
}

/// The moment of each node's first own announce, in sim ms.
fn first_announces(scene: &str, start: Start) -> Vec<u64> {
    let loaded = load_scenario_str(scene).expect("scene parses");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |id: NodeId| {
                let mut c = min_sim::runner::node_config(&loaded, id);
                min_sim::met_by_announce(&mut c);
                c
            };
            let args = SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            };
            let mut run = match start {
                Start::Plain => spawn_scenario(args),
                Start::Staggered(ms) => spawn_scenario_staggered(args, ms),
            }
            .expect("scene starts");
            let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(trace_tx);
            tokio::time::sleep(Duration::from_millis(OBSERVE_MS)).await;
            let _ = run.shutdown().await;

            let mut first = vec![None; NODES as usize];
            while let Ok(rec) = trace_rx.try_recv() {
                let TraceEvent::Pkt {
                    from,
                    ctx: Some(PktCtx::Announce),
                    hops: Some(0),
                    ..
                } = rec.event
                else {
                    continue;
                };
                first[from as usize].get_or_insert(rec.t);
            }
            first
                .into_iter()
                .enumerate()
                .map(|(node, t)| t.unwrap_or_else(|| panic!("node {node} never announced")))
                .collect()
        })
}

#[test]
fn the_field_reads_from_the_scene_and_defaults_to_zero() {
    assert_eq!(load_scenario_str(SCENE).unwrap().start_jitter_ms, 0);
    let staggered = SCENE.replace(
        "duration_ms = 4000",
        "duration_ms = 4000\nstart_jitter_ms = 700",
    );
    assert_eq!(load_scenario_str(&staggered).unwrap().start_jitter_ms, 700);
}

#[test]
fn offsets_stay_in_the_window_and_follow_the_seed() {
    for node in 0..64 {
        assert_eq!(
            start_offset_ms(7, 0, NodeId(node)),
            0,
            "node {node}: 0 staggers nothing"
        );
    }
    let draw = |seed| -> Vec<u64> {
        (0..64)
            .map(|node| start_offset_ms(seed, JITTER_MS, NodeId(node)))
            .collect()
    };
    let offsets = draw(7);
    assert!(offsets.iter().all(|&ms| ms < JITTER_MS), "{offsets:?}");
    assert_eq!(offsets, draw(7), "one seed, one draw");
    assert_ne!(offsets, draw(8), "another seed, another draw");
    let mut distinct = offsets.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert!(
        distinct.len() > 32,
        "64 nodes share {} offsets",
        distinct.len()
    );
}

/// Both arms of one scene: `0` keeps every first announce in place, the
/// window moves each node's by exactly its offset.
fn assert_zero_keeps_and_window_shifts(scene: &str) {
    let plain = first_announces(scene, Start::Plain);
    assert_eq!(
        first_announces(scene, Start::Staggered(0)),
        plain,
        "start_jitter_ms = 0 moved a node's first announce"
    );
    let staggered = first_announces(scene, Start::Staggered(JITTER_MS));
    let seed = load_scenario_str(scene).unwrap().scenario.seed;
    let offsets: Vec<u64> = (0..NODES)
        .map(|node| start_offset_ms(seed, JITTER_MS, NodeId(node)))
        .collect();
    assert!(
        offsets.iter().all(|&ms| ms > 0),
        "scene: every node starts late"
    );
    for node in 0..NODES as usize {
        assert_eq!(
            staggered[node],
            plain[node] + offsets[node],
            "node {node}: first announce at {plain:?} → {staggered:?}, offsets {offsets:?}"
        );
    }
}

#[test]
fn zero_keeps_the_start_and_a_window_shifts_each_node_by_its_offset() {
    assert_zero_keeps_and_window_shifts(SCENE);
}

#[test]
fn the_durable_branch_is_staggered_too() {
    let scene = durable_scene();
    assert!(
        load_scenario_str(&scene)
            .unwrap()
            .scenario
            .durable_nodes()
            .contains(&NodeId(1)),
        "scene: node 1 runs on the durable branch"
    );
    assert_zero_keeps_and_window_shifts(&scene);
}
