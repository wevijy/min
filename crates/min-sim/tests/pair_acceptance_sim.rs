// SPDX-License-Identifier: Apache-2.0
//! TASK-170 acceptance in `min-sim` (`plans/pq-pair-envelope.md` §10,
//! «Приёмка в `min-sim`»): a pair between two nodes that only meet through a
//! relay.
//!
//! Scene: A(0) — relay R(1) — B(2), `line`, R is a transport relay and not an
//! addressee. A creates a group with B and sends group messages. Every send
//! to B goes through `pair_send::seal_for_peer`: the first one carries a
//! pair, B acks it, and later sends go as one packet under the pair.
//!
//! # Scene (а), measured 2026-10-04, seeds 1–3 identical
//!
//! | arm | delivered | carried (direct) | ack at B | confirmed at A | A's single LXMF frames | opened at B |
//! |---|---|---|---|---|---|---|
//! | base | 2 | 1 | 1, single packet via R | 1 | 17, widest 471 B | 17 |
//! | B sends no ack | 2 | 4 | — | 0 | 0 | 0 |
//! | no ack, no re-ack on Link | 2 | 5 | — | 0 | 0 | 0 |
//! | no direct leg (`carry_direct` refuses) | **0** | 0 | — | 0 | 0 | 0 |
//!
//! The scene has no propagation node, so it is also scene (л) of the spec:
//! the first message rides a Resource on a direct classic Link, and without
//! that leg nothing is delivered.
//!
//! Delivery alone does not tell the ack arms apart: without the ack every send
//! rides the carrying envelope again, on a classic Link raised to B (the
//! re-ack goes only over an upgraded Link, so it does not rescue the first
//! ack here). The reading is the path: with the ack, every LXMF frame A puts
//! on the air is a single packet B opens under the pair.

// The scene prints its readings: they are the content of the measurement.
#![allow(clippy::print_stdout)]

use min_node::{MetricsSnapshot, NodeEvent};
use min_sim::trace::{PktCtx, TraceEvent, TraceRecord};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::time::Duration;

const A: u32 = 0;
const B: u32 = 2;

/// The originator's frame budget, as a literal: a name would follow the
/// constant and never turn red when the budget moves.
const ORIGINATOR_BUDGET_BYTES: u64 = 475;

/// (а): two group messages after the group formed.
const SCENE_A: &str = r#"
schema_version = 1
name = "pair_over_relay"
seed = 1
nodes = 3
duration_ms = 240000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[[schedule]]
at_ms = 30000
action = "group_create"
node = 0
members = [2]
name = "pair-scene"

[[schedule]]
at_ms = 120000
action = "group_send"
node = 0
payload_bytes = 64

[[schedule]]
at_ms = 150000
action = "group_send"
node = 0
payload_bytes = 64

[node_config]
self_announce_interval_secs = 5
relay = [1]
"#;

/// What one run of a scene showed.
struct Outcome {
    /// `GroupMessageReceived` at B.
    delivered: u32,
    /// Node metrics after the stop, indexed by node.
    metrics: Vec<MetricsSnapshot>,
    /// Lengths of the LXMF frames A put on the air itself (`hops == 0`).
    a_lxmf_frames: Vec<u64>,
}

fn run_scene(seed: u64, toml: &str) -> Outcome {
    let mut loaded = load_scenario_str(toml).expect("scene parses");
    loaded.scenario.seed = seed;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(trace_tx);

            let mut delivered = 0;
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, _, ev)) = run.next_event().await {
                    if who.0 == B && matches!(ev, NodeEvent::GroupMessageReceived { .. }) {
                        delivered += 1;
                    }
                }
            })
            .await;
            let report = run.shutdown().await;

            let mut a_lxmf_frames = Vec::new();
            while let Ok(rec) = trace_rx.try_recv() {
                if let TraceEvent::Pkt {
                    from,
                    bytes,
                    ctx: Some(PktCtx::Lxmf),
                    hops: Some(0),
                    ..
                } = rec.event
                {
                    if from == A {
                        a_lxmf_frames.push(bytes);
                    }
                }
            }
            Outcome {
                delivered,
                metrics: report.node_metrics,
                a_lxmf_frames,
            }
        })
}

/// (а) The first send to B carries the pair, B's ack crosses the relay, the
/// next sends go as one packet under the pair. Delivered 2, one pair
/// confirmed at A, and B opened single packets under it.
#[test]
fn a_pair_forms_over_a_relay_and_carries_the_next_sends() {
    for seed in 1..=3 {
        let out = run_scene(seed, SCENE_A);
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered={} carry: raised={} direct={} node={} lost={}; \
             ack at B: single={} link={}; confirmed at A={}; opened at B={}; \
             A lxmf frames={:?}",
            out.delivered,
            a.pair_carry_link_raised,
            a.pair_carry_sent_direct,
            a.pair_carry_sent_node,
            a.pair_carry_lost,
            b.pair_ack_sent_single,
            b.pair_ack_sent_link,
            a.pair_ack_confirmed,
            b.pair_envelope_opened,
            out.a_lxmf_frames,
        );
        assert_eq!(out.delivered, 2, "seed {seed}: both group messages reach B");
        assert_eq!(
            a.pair_ack_confirmed, 1,
            "seed {seed}: one pair, confirmed once"
        );
        assert!(
            a.pair_carry_sent_direct + a.pair_carry_sent_node >= 1,
            "seed {seed}: the pair travelled on a carrying leg"
        );
        assert!(
            b.pair_envelope_opened >= 1,
            "seed {seed}: B opened a single packet under the pair"
        );
        let widest = out.a_lxmf_frames.iter().copied().max().unwrap_or(0);
        assert!(
            widest <= ORIGINATOR_BUDGET_BYTES,
            "seed {seed}: A's widest LXMF frame {widest} B is over the budget"
        );
        assert!(
            !out.a_lxmf_frames.is_empty(),
            "seed {seed}: A sent LXMF frames"
        );
        assert_eq!(
            b.pair_envelope_opened,
            out.a_lxmf_frames.len() as u64,
            "seed {seed}: every single LXMF frame of A opened at B under the pair"
        );
    }
}
