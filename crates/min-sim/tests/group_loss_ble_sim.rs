// SPDX-License-Identifier: Apache-2.0
//! TASK-481: where the group messages B misses on the `ble` preset end.
//!
//! Scene: `pair_proof_wait_sim`'s, cut at 390 s (both nodes up all along).
//! A (node 0) creates a group with B (node 1) at 30 s and sends a 72 B group
//! message every 10 s from 40 s to 330 s: 30 posts.
//!
//! A diagnostic run by hand, not a gate: it prints, per seed, each missing
//! post with its class, and the nonzero group and pair counters of A and B.
//!
//! ```text
//! ARM=ble|loss_only|reorder_only|wifi_adhoc SEEDS=1,2|1..20 [ALL=1] [TIMELINE=1] \
//!   cargo nextest run -p min-sim --test group_loss_ble_sim --run-ignored only --no-capture
//! ```
//!
//! Classes of a missing post, first match wins:
//! - `refused at A`: A's `SendReceipt` is `Failed` (no member to send to);
//! - `no single frame: carried or waiting`: A put no LXMF frame to B on the
//!   air in the post's first second (a carrying envelope, or a wait);
//! - `frames lost on the edge`: fewer than two of A's LXMF frames to B in the
//!   post's first second reached B (two parts and parity: two are enough);
//! - `reached B before B held the group`: the frames reached B, and B's
//!   `GroupCreated` came after the post;
//! - `other`.
//!
//! The split, measured 2026-10-26, seeds 1–20, recorded in TASK-481.

#![allow(clippy::print_stdout)]

use min_node::NodeEvent;
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::collections::BTreeMap;
use std::time::Duration;

const A: u32 = 0;
const B: u32 = 1;
const FIRST_SEND_MS: u64 = 40_000;
const LAST_SEND_MS: u64 = 330_000;
const SEND_EVERY_MS: u64 = 10_000;
const UNTIL_MS: u64 = 390_000;
/// The `TIMELINE=1` dump stops here: the joins of the failing seeds are in it.
const TIMELINE_UNTIL_MS: u64 = 140_000;

fn scene(link: &str) -> String {
    let mut toml = format!(
        r#"
schema_version = 1
name = "group_loss_ble"
seed = 1
nodes = 2
duration_ms = {UNTIL_MS}

[topology]
kind = "line"

[link]
{link}

[workload]
kind = "none"

[node_config]
self_announce_interval_secs = 5

[[schedule]]
at_ms = 30000
action = "group_create"
node = 0
members = [1]
name = "loss"
"#
    );
    let mut at = FIRST_SEND_MS;
    while at <= LAST_SEND_MS {
        toml += &format!(
            "\n[[schedule]]\nat_ms = {at}\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n"
        );
        at += SEND_EVERY_MS;
    }
    toml
}

#[derive(Default, Debug)]
struct Window {
    a_lxmf_ok: u32,
    a_lxmf_lost: u32,
    a_lxmf_reordered: u32,
    b_proof_ok: u32,
    b_proof_lost: u32,
    other_a_to_b: BTreeMap<String, u32>,
}

struct Reading {
    /// A's refusals of a post, by send time.
    refused_at_a: BTreeMap<u64, String>,
    /// A's last copy status for B, by send time.
    copy_status: BTreeMap<u64, String>,
    /// When B first held the group.
    b_joined_at: Option<u64>,
    timeline: Vec<String>,
    delivered: BTreeMap<u64, u64>,
    windows: BTreeMap<u64, Window>,
    a: serde_json::Value,
    b: serde_json::Value,
}

fn run(seed: u64, link: &str) -> Reading {
    let mut loaded = load_scenario_str(&scene(link)).expect("scene parses");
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
            let mut delivered = BTreeMap::new();
            let mut timeline = Vec::new();
            let mut refused_at_a = BTreeMap::new();
            let mut copy_status = BTreeMap::new();
            let mut b_joined_at = None;
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, at, ev)) = run.next_event().await {
                    if at < TIMELINE_UNTIL_MS {
                        let name = format!("{ev:?}");
                        let name: String = name.chars().take(160).collect();
                        if !name.starts_with("Telemetry")
                            && !name.starts_with("Announce")
                            && !name.starts_with("PathUpdated")
                        {
                            timeline.push(format!("{at:>7} ev  node{} {name}", who.0));
                        }
                    }
                    if who.0 == A {
                        match &ev {
                            NodeEvent::SendReceipt {
                                send_id,
                                status: min_node::SendStatus::Failed { reason },
                            } => {
                                if let Some(t) = send_id.strip_prefix("g-0-") {
                                    refused_at_a
                                        .insert(t.parse::<u64>().expect("t"), reason.clone());
                                }
                            }
                            NodeEvent::GroupCopyStatus {
                                msg_ts_ms, status, ..
                            } => {
                                let t = u64::try_from(*msg_ts_ms).expect("ts") % 1_000_000_000;
                                copy_status.insert(t, format!("{status:?}"));
                            }
                            _ => {}
                        }
                        continue;
                    }
                    if matches!(ev, NodeEvent::GroupCreated { .. }) && b_joined_at.is_none() {
                        b_joined_at = Some(at);
                    }
                    if let NodeEvent::GroupMessageReceived { plaintext, .. } = ev {
                        let text = String::from_utf8_lossy(&plaintext);
                        let sent = text
                            .split("g-0-")
                            .nth(1)
                            .and_then(|s| {
                                s.chars()
                                    .take_while(char::is_ascii_digit)
                                    .collect::<String>()
                                    .parse::<u64>()
                                    .ok()
                            })
                            .expect("marker in plaintext");
                        delivered.entry(sent).or_insert(at);
                    }
                }
            })
            .await;
            let report = run.shutdown().await;

            let mut windows: BTreeMap<u64, Window> = BTreeMap::new();
            while let Ok(rec) = trace_rx.try_recv() {
                let TraceEvent::Pkt {
                    from,
                    to,
                    ctx,
                    outcome,
                    delay_ms,
                    bytes,
                    ..
                } = rec.event
                else {
                    continue;
                };
                if rec.t < TIMELINE_UNTIL_MS
                    && rec.t >= 29_000
                    && !matches!(ctx, Some(PktCtx::Announce))
                {
                    timeline.push(format!(
                        "{:>7} pkt {from}->{to} {ctx:?} {outcome:?} {bytes}B +{delay_ms}ms",
                        rec.t
                    ));
                }
                if rec.t < FIRST_SEND_MS {
                    continue;
                }
                let slot = FIRST_SEND_MS + (rec.t - FIRST_SEND_MS) / SEND_EVERY_MS * SEND_EVERY_MS;
                let w = windows.entry(slot).or_default();
                match ctx {
                    Some(PktCtx::Lxmf) if from == A && to == B && rec.t < slot + 1_000 => {
                        match outcome {
                            PktOutcome::Ok => {
                                w.a_lxmf_ok += 1;
                                // base delay 30 ms + serialisation; more = reordered.
                                if delay_ms > 30 + bytes * 8 * 1000 / 700_000 + 1 {
                                    w.a_lxmf_reordered += 1;
                                }
                            }
                            _ => w.a_lxmf_lost += 1,
                        }
                    }
                    Some(PktCtx::ProofLxmf) if from == B && to == A => match outcome {
                        PktOutcome::Ok => w.b_proof_ok += 1,
                        _ => w.b_proof_lost += 1,
                    },
                    Some(c) if from == A && to == B => {
                        *w.other_a_to_b
                            .entry(format!("{c:?}:{outcome:?}"))
                            .or_default() += 1;
                    }
                    _ => {}
                }
            }
            timeline.sort();
            Reading {
                refused_at_a,
                copy_status,
                b_joined_at,
                timeline,
                delivered,
                windows,
                a: serde_json::to_value(report.node_metrics[A as usize]).expect("json"),
                b: serde_json::to_value(report.node_metrics[B as usize]).expect("json"),
            }
        })
}

fn nonzero(v: &serde_json::Value, keys: &[&str]) -> String {
    let mut out = String::new();
    if let Some(map) = v.as_object() {
        for (k, val) in map {
            if keys.iter().any(|p| k.contains(p)) && val.as_u64().is_some_and(|n| n > 0) {
                out += &format!("{k}={val} ");
            }
        }
    }
    out
}

/// The `ble` preset: 2 % loss per 180 B fragment, 2 % reorder.
const BLE: &str = "preset = \"ble\"";
/// The preset with its reorder off.
const LOSS_ONLY: &str = "preset = \"ble\"\nreorder_p = 0.0";
/// The preset with its loss off.
const REORDER_ONLY: &str = "preset = \"ble\"\np_frag = 0.0\nfrag_payload = 180";

const KEYS: &[&str] = &[
    "group", "pair", "lxmf", "ratchet", "dup", "drop", "frag", "nack", "decrypt",
];

#[test]
#[ignore = "TASK-481 diagnostic: per-message split, run by hand"]
fn per_message_split() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let link = match std::env::var("ARM").as_deref() {
        Ok("loss_only") => LOSS_ONLY,
        Ok("reorder_only") => REORDER_ONLY,
        Ok("wifi_adhoc") => "preset = \"wifi_adhoc\"",
        _ => BLE,
    };
    let seeds: Vec<u64> = std::env::var("SEEDS")
        .unwrap_or_else(|_| "1,2".into())
        .split(',')
        .flat_map(|s| match s.split_once("..") {
            Some((lo, hi)) => (lo.parse().expect("seed")..=hi.parse().expect("seed")).collect(),
            None => vec![s.parse().expect("seed")],
        })
        .collect();
    for seed in seeds {
        let r = run(seed, link);
        println!(
            "== seed {seed} link [{link}]: delivered {} of 30; B held the group from {:?} ms",
            r.delivered.len(),
            r.b_joined_at
        );
        let mut classes: BTreeMap<&str, u32> = BTreeMap::new();
        let mut at = FIRST_SEND_MS;
        while at <= LAST_SEND_MS {
            let w = r.windows.get(&at);
            let d = r.delivered.get(&at);
            let class = if d.is_some() {
                "delivered"
            } else if r.refused_at_a.contains_key(&at) {
                "refused at A"
            } else if w.is_none_or(|w| w.a_lxmf_ok + w.a_lxmf_lost == 0) {
                "no single frame: carried or waiting"
            } else if w.is_some_and(|w| w.a_lxmf_ok < 2) {
                "frames lost on the edge"
            } else if r.b_joined_at.is_none_or(|j| j > at) {
                "reached B before B held the group"
            } else {
                "other"
            };
            *classes.entry(class).or_default() += 1;
            if class != "delivered" || std::env::var("ALL").is_ok() {
                println!(
                    "  {at:>6} {class}; at A: {:?} {:?}; {:?}",
                    r.refused_at_a.get(&at),
                    r.copy_status.get(&at),
                    w
                );
            }
            at += SEND_EVERY_MS;
        }
        println!("  classes: {classes:?}");
        if std::env::var("TIMELINE").is_ok() {
            for line in &r.timeline {
                println!("  {line}");
            }
        }
        println!("  A: {}", nonzero(&r.a, KEYS));
        println!("  B: {}", nonzero(&r.b, KEYS));
    }
}
