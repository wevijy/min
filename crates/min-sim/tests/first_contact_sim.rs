// SPDX-License-Identifier: Apache-2.0
//! TASK-365: a first contact whose Link upgrade beats the sender's announce.
//!
//! Scene: A(0) — B(1), `line`, direct. A knows B from B's announce; B has
//! never heard A, because the network drops A's first announce to B. A sends
//! one 1-1 message at 5 s, and its next announce is not due before ~216 s
//! (240 s less the 10 % jitter), past the end of the scene. So the only proof
//! of A's identity B can hold is the one the Link upgrade's M3 gave it.
//!
//! Before the fix B threw that proof away (a stranger gets no `known_dest`
//! row) and refused the handshake: `check_identity_binding` found no key
//! for A, and the message was never accepted.

#![allow(clippy::print_stdout)]

use min_node::NodeEvent;
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::time::Duration;

const A: u32 = 0;
const B: u32 = 1;

const SCENE: &str = r#"
schema_version = 1
name = "first_contact_upgrade_before_announce"
seed = 1
nodes = 2
duration_ms = 120000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[[schedule]]
at_ms = 5000
action = "send"
node = 0
peer = 1
payload_bytes = 64
"#;

struct Outcome {
    /// When B received A's message, in sim ms.
    delivered_at: Vec<u64>,
    /// A's announces to B lost to the hook.
    announces_lost_to_b: u32,
    /// When an announce from A reached B.
    announces_reached_b_at: Vec<u64>,
}

fn run_scene(seed: u64) -> Outcome {
    let mut loaded = load_scenario_str(SCENE).expect("scene parses");
    loaded.scenario.seed = seed;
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
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            run.net
                .drop_pkts_to_with_ctx(NodeId(B), PktCtx::Announce, 1);
            let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(trace_tx);

            let mut delivered_at = Vec::new();
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, at, ev)) = run.next_event().await {
                    if who.0 != B {
                        continue;
                    }
                    if let NodeEvent::LxmfReceived {
                        content, verified, ..
                    } = ev
                    {
                        if content.starts_with(b"s-0-1-") && verified {
                            delivered_at.push(at);
                        }
                    }
                }
            })
            .await;
            let _ = run.shutdown().await;

            let mut out = Outcome {
                delivered_at,
                announces_lost_to_b: 0,
                announces_reached_b_at: Vec::new(),
            };
            while let Ok(rec) = trace_rx.try_recv() {
                let TraceEvent::Pkt {
                    from,
                    to,
                    ctx: Some(PktCtx::Announce),
                    outcome,
                    ..
                } = rec.event
                else {
                    continue;
                };
                if from != A || to != B {
                    continue;
                }
                match outcome {
                    PktOutcome::Loss => out.announces_lost_to_b += 1,
                    PktOutcome::Ok => out.announces_reached_b_at.push(rec.t),
                    _ => {}
                }
            }
            out
        })
}

/// B accepts A's first message, verified, on the identity the upgrade
/// proved, with no announce of A ever reaching B.
#[test]
fn first_message_lands_when_the_upgrade_beats_the_announce() {
    for seed in 1..=3 {
        let out = run_scene(seed);
        println!(
            "seed {seed}: delivered at {:?}; A's announces to B lost={} reached at {:?}",
            out.delivered_at, out.announces_lost_to_b, out.announces_reached_b_at
        );
        assert_eq!(
            out.announces_lost_to_b, 1,
            "seed {seed}: the hook took A's first announce to B"
        );
        assert!(
            out.announces_reached_b_at.is_empty(),
            "seed {seed}: no announce of A reached B, so the scene tests the upgrade alone"
        );
        assert_eq!(
            out.delivered_at.len(),
            1,
            "seed {seed}: B accepted A's message, verified, once"
        );
    }
}
