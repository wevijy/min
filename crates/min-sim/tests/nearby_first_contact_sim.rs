// SPDX-License-Identifier: Apache-2.0
//! TASK-395: two nodes that find each other only after they started.
//!
//! The field report: two phones on one Wi-Fi network never showed each other
//! on Nearby, and the user toggled the transports on and off. Nearby lists a
//! peer once its announce arrived (`NodeEvent::AnnounceReceived`). The node's
//! first announce goes in the first 2 s after start (`SELF_ANNOUNCE_START_WINDOW`),
//! the next one 240 s ± 10 % later, and a transport sends an announce only to
//! the peers it already knows. A neighbour discovered after that first announce
//! (AutoInterface beacons every 1.6 s, a BLE connection takes longer) waits for
//! the next tick. A toggle restarts the node; the peer's interface may never
//! notice (an AutoInterface peer lives 22 s past its last beacon), so the
//! restarted side hears only itself.
//!
//! Each arm measures, per node, the time from the moment the pair could talk
//! (`link_up`, or the restart) to the first announce of the other node it
//! accepted. `print_first_contact_table` prints the whole table.

#![allow(clippy::print_stdout)]

use min_node::NodeEvent;
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::time::Duration;

/// When the pair meets in the arms that meet after the start: past the 2 s
/// window of the first announce.
const MEET_MS: u64 = 5_000;
/// When node 1 restarts in the restart arm.
const RESTART_MS: u64 = 30_000;
/// How long a scene runs: past the widest second tick (264 s).
const SCENE_MS: u64 = 300_000;
/// The named bound TASK-395 accepts: peers that meet hear each other within it.
const DISCOVERY_BOUND_MS: u64 = 5_000;

#[derive(Clone, Copy, Debug)]
enum Medium {
    TcpLan,
    Ble,
    /// TASK-741: the BLE link and medium with no fragment lost. The
    /// assertions are about how soon a card goes, not whether the air
    /// keeps it: a card is two fragments and ~4 % of cards are lost
    /// (40 seeds, field reassembler on: 4 of 80 lost; off: 3 of 80), and a
    /// lost one waits for the next periodic announce. Seeds 1–3 kept every
    /// card by luck until the reassembler drew the loss its own way.
    BleLossless,
}

#[derive(Clone, Copy, Debug)]
enum Arm {
    /// The edge exists at t = 0, before the first announce.
    MetAtStart,
    /// The edge comes up at [`MEET_MS`].
    MetAfterStart,
    /// As [`Arm::MetAfterStart`] with a 10 s announce interval.
    MetAfterStartFastTick,
    /// The edge exists at t = 0; node 1 restarts at [`RESTART_MS`] and its
    /// neighbour hears no disconnect, as AutoInterface past a quick restart.
    Restart,
}

fn scene(medium: Medium, arm: Arm, seed: u64) -> String {
    let (link, link_extra, medium_block) = match medium {
        Medium::TcpLan => ("tcp_lan", "", ""),
        Medium::Ble => ("ble", "", "[medium]\npreset = \"ble\"\n"),
        Medium::BleLossless => (
            "ble",
            "frag_payload = 180\np_frag = 0.0\n",
            "[medium]\npreset = \"ble\"\n",
        ),
    };
    let topology = match arm {
        Arm::MetAtStart | Arm::Restart => "kind = \"line\"".to_string(),
        Arm::MetAfterStart | Arm::MetAfterStartFastTick => {
            "kind = \"graph\"\nedges = []".to_string()
        }
    };
    let node_config = match arm {
        // TASK-592: the subject is the card a neighbour hears, so the scene
        // runs in the world before cards.
        Arm::MetAfterStartFastTick => {
            "[node_config]\nself_announce_interval_secs = 10\npersonal_announce = true\nanswers_permanent = true\n"
        }
        _ => "[node_config]\npersonal_announce = true\nanswers_permanent = true\n",
    };
    let schedule = match arm {
        Arm::MetAfterStart | Arm::MetAfterStartFastTick => {
            format!("[[schedule]]\nat_ms = {MEET_MS}\naction = \"link_up\"\na = 0\nb = 1\n")
        }
        Arm::Restart => {
            format!("[[schedule]]\nat_ms = {RESTART_MS}\naction = \"node_restart\"\nnode = 1\n")
        }
        Arm::MetAtStart => String::new(),
    };
    format!(
        r#"
schema_version = 1
name = "nearby_first_contact"
seed = {seed}
nodes = 2
duration_ms = {SCENE_MS}

[topology]
{topology}

[link]
preset = "{link}"
{link_extra}
{medium_block}
[workload]
kind = "none"

{node_config}
{schedule}
"#
    )
}

/// The moment the arm's clock starts: when the pair can first talk.
fn origin_ms(arm: Arm) -> u64 {
    match arm {
        Arm::MetAtStart => 0,
        Arm::MetAfterStart | Arm::MetAfterStartFastTick => MEET_MS,
        Arm::Restart => RESTART_MS,
    }
}

struct Outcome {
    /// Per node: ms from the origin to the first announce of the other
    /// node it accepted after the origin; `None` within the scene.
    heard_after: [Option<u64>; 2],
    /// Periodic announces delivered over the whole scene.
    periodic: u32,
    /// Path-response announces (the neighbour card) delivered over the whole scene.
    path_responses: u32,
    /// Bytes of both on the wire.
    announce_bytes: u64,
}

fn run_arm(medium: Medium, arm: Arm, seed: u64) -> Outcome {
    let loaded = load_scenario_str(&scene(medium, arm, seed)).expect("scene parses");
    let origin = origin_ms(arm);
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

            let mut heard_after = [None; 2];
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, at, ev)) = run.next_event().await {
                    if !matches!(ev, NodeEvent::AnnounceReceived { .. }) || at < origin {
                        continue;
                    }
                    heard_after[who.0 as usize].get_or_insert(at - origin);
                }
            })
            .await;
            let _ = run.shutdown().await;

            let (mut periodic, mut path_responses, mut announce_bytes) = (0, 0, 0);
            while let Ok(rec) = trace_rx.try_recv() {
                let TraceEvent::Pkt {
                    ctx: Some(ctx @ (PktCtx::Announce | PktCtx::PathResponse)),
                    outcome: PktOutcome::Ok,
                    bytes,
                    ..
                } = rec.event
                else {
                    continue;
                };
                match ctx {
                    PktCtx::Announce => periodic += 1,
                    _ => path_responses += 1,
                }
                announce_bytes += bytes;
            }
            Outcome {
                heard_after,
                periodic,
                path_responses,
                announce_bytes,
            }
        })
}

fn fmt_ms(t: Option<u64>) -> String {
    t.map_or_else(
        || "never".into(),
        |ms| format!("{:.2} s", ms as f64 / 1000.0),
    )
}

/// The measurement table of TASK-395: every arm on both media, 5 seeds.
#[test]
#[ignore = "measurement table, prints only; run with --ignored --nocapture"]
fn print_first_contact_table() {
    let arms = [
        (Medium::TcpLan, Arm::MetAtStart),
        (Medium::TcpLan, Arm::MetAfterStart),
        (Medium::TcpLan, Arm::MetAfterStartFastTick),
        (Medium::TcpLan, Arm::Restart),
        (Medium::Ble, Arm::MetAtStart),
        (Medium::Ble, Arm::MetAfterStart),
        (Medium::Ble, Arm::Restart),
    ];
    for (medium, arm) in arms {
        for seed in 1..=5 {
            let out = run_arm(medium, arm, seed);
            println!(
                "{medium:?} {arm:?} seed {seed}: node0 heard after {}, node1 heard after {}; \
                 in {} s: {} periodic + {} path-response announces ({} B)",
                fmt_ms(out.heard_after[0]),
                fmt_ms(out.heard_after[1]),
                SCENE_MS / 1000,
                out.periodic,
                out.path_responses,
                out.announce_bytes,
            );
        }
    }
}

fn assert_both_hear_within_bound(medium: Medium, arm: Arm) {
    for seed in 1..=3 {
        let out = run_arm(medium, arm, seed);
        for (node, heard) in out.heard_after.iter().enumerate() {
            assert!(
                heard.is_some_and(|ms| ms <= DISCOVERY_BOUND_MS),
                "{medium:?} {arm:?} seed {seed}: node {node} heard its neighbour after {} \
                 (bound {DISCOVERY_BOUND_MS} ms)",
                fmt_ms(*heard),
            );
        }
    }
}

#[test]
fn peers_that_meet_after_start_hear_each_other_at_once_over_wifi() {
    assert_both_hear_within_bound(Medium::TcpLan, Arm::MetAfterStart);
}

#[test]
fn peers_that_meet_after_start_hear_each_other_at_once_over_ble() {
    assert_both_hear_within_bound(Medium::BleLossless, Arm::MetAfterStart);
}

/// The restarted side must hear its neighbour again although the neighbour's
/// transport saw no new connection.
#[test]
fn a_restarted_node_hears_its_neighbour_at_once() {
    assert_both_hear_within_bound(Medium::TcpLan, Arm::Restart);
}

/// The cost side: a meeting adds one card each way, and the exchange stops
/// there — no answer to an answer within the scene.
#[test]
fn a_meeting_costs_one_card_each_way() {
    for medium in [Medium::TcpLan, Medium::BleLossless] {
        for seed in 1..=3 {
            let out = run_arm(medium, Arm::MetAfterStart, seed);
            assert_eq!(
                out.path_responses, 2,
                "{medium:?} seed {seed}: path-response announces over the scene"
            );
        }
    }
}

/// A relay does not carry the card on: node 2 meets relay 1 at
/// [`MEET_MS`], and node 0 behind the relay gets no path response after it.
#[test]
fn the_card_does_not_travel_past_the_neighbour() {
    let scene = format!(
        r#"
schema_version = 1
name = "nearby_card_behind_relay"
seed = 1
nodes = 3
duration_ms = 60000

[topology]
kind = "graph"
edges = [[0, 1]]

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[node_config]
relay = [1]
personal_announce = true
answers_permanent = true

[[schedule]]
at_ms = {MEET_MS}
action = "link_up"
a = 1
b = 2
"#
    );
    let loaded = load_scenario_str(&scene).expect("scene parses");
    let (to_node0, to_node2) = tokio::runtime::Builder::new_current_thread()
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
            tokio::time::sleep(Duration::from_millis(loaded.scenario.duration_ms)).await;
            let _ = run.shutdown().await;
            let (mut to_node0, mut to_node2) = (0, 0);
            while let Ok(rec) = trace_rx.try_recv() {
                if rec.t < MEET_MS {
                    continue;
                }
                if let TraceEvent::Pkt {
                    to,
                    ctx: Some(PktCtx::PathResponse),
                    ..
                } = rec.event
                {
                    match to {
                        0 => to_node0 += 1,
                        2 => to_node2 += 1,
                        _ => {}
                    }
                }
            }
            (to_node0, to_node2)
        });
    assert_eq!(
        to_node2, 1,
        "execution proof: the relay sent node 2 its card"
    );
    assert_eq!(
        to_node0, 0,
        "a path response reached node 0 behind the relay"
    );
}

/// The crowd of `capacity_gate`'s storm: 20 BLE nodes switched on together.
const CROWD: u32 = 20;

/// Per seed: (path-response frames sent, periodic announces delivered) in
/// the first 30 s of a BLE crowd switched on together.
fn crowd_cards(seed: u64) -> (u32, u32) {
    let scene = format!(
        r#"
schema_version = 1
name = "nearby_crowd_at_start"
seed = {seed}
nodes = {CROWD}
duration_ms = 30000

[topology]
kind = "full_mesh"

[link]
preset = "ble"

[medium]
preset = "ble"

[workload]
kind = "none"

[node_config]
self_announce_interval_secs = 240
personal_announce = true
answers_permanent = true
"#
    );
    let loaded = load_scenario_str(&scene).expect("scene parses");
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
            tokio::time::sleep(Duration::from_millis(loaded.scenario.duration_ms)).await;
            let _ = run.shutdown().await;
            let (mut cards, mut periodic) = (0, 0);
            while let Ok(rec) = trace_rx.try_recv() {
                match rec.event {
                    TraceEvent::Pkt {
                        ctx: Some(PktCtx::PathResponse),
                        ..
                    } => cards += 1,
                    TraceEvent::Pkt {
                        ctx: Some(PktCtx::Announce),
                        outcome: PktOutcome::Ok,
                        ..
                    } => periodic += 1,
                    _ => {}
                }
            }
            (cards, periodic)
        })
}

/// A crowd switched on together hears itself through the first broadcasts,
/// so a node sends a neighbour card only where a first broadcast was lost:
/// one hello and one answer per lost reception, at most. Sending one per
/// edge at once put 7.3 % of announce receptions in collision in
/// `capacity_gate`'s storm.
#[test]
fn a_crowd_switched_on_together_sends_cards_only_for_lost_broadcasts() {
    let edges = CROWD * (CROWD - 1);
    for seed in 1..=3 {
        let (cards, periodic) = crowd_cards(seed);
        println!(
            "seed {seed}: {cards} path-response frames, {periodic} of {edges} first receptions"
        );
        assert!(
            periodic * 10 >= edges * 9,
            "execution proof: seed {seed}, {periodic} of {edges} first receptions"
        );
        let lost = edges - periodic;
        assert!(
            cards <= 2 * lost,
            "seed {seed}: {cards} neighbour cards for {lost} lost first receptions"
        );
    }
}
