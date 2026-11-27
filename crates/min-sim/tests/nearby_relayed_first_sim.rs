// SPDX-License-Identifier: Apache-2.0
//! TASK-423: a neighbour whose first card reaches the watcher through a node
//! before its own copy does.
//!
//! The scene: node 0 is the phone that looks; node 1 is its direct neighbour;
//! node 2 is a transport node (`relay`) both of them are linked to, and
//! node 3 is reached only through it. The direct edge 0—1 is slow
//! ([`DIRECT_LATENCY_MS`]), so node 1's card relayed by node 2 arrives at
//! node 0 first and its own copy second.
//!
//! The core passes one copy of an announce and drops the rest (TASK-343,
//! `outcome.repeat`). Nearby is fed by node 0's `AnnounceReceived` with
//! `hops == 0` (the hop half of `NearbyRoster.onAnnounce`, TASK-406), so if
//! the relayed copy is the one passed, the neighbour is not listed until a
//! card of his wins the race. Numbers per run:
//! - when node 0 first heard node 1 at all, and when it first listed him;
//! - how many announces of the peer behind the relay were listed (the
//!   control: a peer only reached through the node is never nearby, TASK-406).
//!
//! As in `nearby_presence_sim`, the simulator's addresses are all
//! `TransportAddr::Tcp`, so only the hop half of the rule is measured here.

#![allow(clippy::print_stdout)]

use min_node::NodeEvent;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::time::Duration;

/// Latency of the direct edge 0—1: past the relay's widest announce delay
/// (`PATHFINDER_RW_MS`, 500 ms) plus two `tcp_lan` hops, so the relayed copy
/// always arrives first.
const DIRECT_LATENCY_MS: u64 = 2_000;
/// How long a scene runs: past the widest second announce tick (264 s).
const SCENE_MS: u64 = 300_000;
/// How much later than his own copy's arrival the neighbour may be listed.
const LISTED_BOUND_MS: u64 = DIRECT_LATENCY_MS + 1_000;

const WATCHER: u32 = 0;
const NEIGHBOUR: usize = 1;
const BEHIND_RELAY: usize = 3;

fn scene(seed: u64) -> String {
    format!(
        r#"
schema_version = 1
name = "nearby_relayed_first"
seed = {seed}
nodes = 4
duration_ms = {SCENE_MS}

[topology]
kind = "graph"
edges = [[0, 1], [0, 2], [1, 2], [2, 3]]

[link]
preset = "tcp_lan"

[[link_override]]
a = 0
b = 1
[link_override.link]
preset = "tcp_lan"
latency_ms = {DIRECT_LATENCY_MS}

[workload]
kind = "none"

[node_config]
relay = [2]
personal_announce = true
answers_permanent = true
"#
    )
}

/// The hop half of `NearbyRoster.onAnnounce`: a copy heard from the
/// announcer itself lists it.
fn listed(ev: &NodeEvent) -> bool {
    matches!(ev, NodeEvent::AnnounceReceived { hops: 0, .. })
}

#[derive(Default)]
struct Outcome {
    /// When node 0 first accepted an announce of the neighbour, any copy.
    first_heard_at: Option<u64>,
    /// When the rule first listed the neighbour; `None` = never in the scene.
    first_listed_at: Option<u64>,
    /// Announces of the neighbour node 0 passed up, relayed (`hops > 0`).
    neighbour_relayed: u32,
    /// Announces of the neighbour node 0 passed up, direct (`hops == 0`).
    neighbour_direct: u32,
    /// Announces of the peer behind the relay that node 0 passed up.
    behind_heard: u32,
    /// Of those, how many the rule listed as nearby.
    behind_listed: u32,
}

fn run(seed: u64) -> Outcome {
    let loaded = load_scenario_str(&scene(seed)).expect("scene parses");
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
            let neighbour = run.nodes[NEIGHBOUR].dest_hash;
            let behind = run.nodes[BEHIND_RELAY].dest_hash;
            let mut out = Outcome::default();
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, at, ev)) = run.next_event().await {
                    if who.0 != WATCHER {
                        continue;
                    }
                    let NodeEvent::AnnounceReceived {
                        destination_hash, ..
                    } = &ev
                    else {
                        continue;
                    };
                    if *destination_hash == behind {
                        out.behind_heard += 1;
                        out.behind_listed += u32::from(listed(&ev));
                    } else if *destination_hash == neighbour {
                        out.first_heard_at.get_or_insert(at);
                        if listed(&ev) {
                            out.neighbour_direct += 1;
                            out.first_listed_at.get_or_insert(at);
                        } else {
                            out.neighbour_relayed += 1;
                        }
                    }
                }
            })
            .await;
            let _ = run.shutdown().await;
            out
        })
}

fn fmt_ms(t: Option<u64>) -> String {
    t.map_or_else(
        || "never".into(),
        |ms| format!("{:.2} s", ms as f64 / 1000.0),
    )
}

#[test]
fn a_neighbour_whose_relayed_card_wins_is_listed_by_his_own_copy() {
    // Every seed is run and printed before any is judged: the measurement
    // reads all three, not the first that fails.
    let outs: Vec<(u64, Outcome)> = (1..=3).map(|seed| (seed, run(seed))).collect();
    for (seed, out) in &outs {
        println!(
            "seed {seed}: neighbour first heard at {}, first listed at {} \
             (passed up: {} relayed, {} direct); behind relay heard {} listed {}",
            fmt_ms(out.first_heard_at),
            fmt_ms(out.first_listed_at),
            out.neighbour_relayed,
            out.neighbour_direct,
            out.behind_heard,
            out.behind_listed,
        );
    }
    for (seed, out) in &outs {
        let heard = out.first_heard_at.unwrap_or_else(|| {
            panic!("seed {seed}: execution proof — node 0 never heard the neighbour")
        });
        assert!(
            out.neighbour_relayed >= 1,
            "seed {seed}: scene — no relayed copy of the neighbour's card won the race"
        );
        assert!(
            out.behind_heard >= 2,
            "seed {seed}: execution proof — node 0 accepted {} announces of the peer behind the relay",
            out.behind_heard
        );
        assert_eq!(
            out.behind_listed, 0,
            "seed {seed}: the peer behind the relay was listed as nearby {} times of {}",
            out.behind_listed, out.behind_heard
        );
        assert!(
            out.first_listed_at
                .is_some_and(|listed| listed - heard <= LISTED_BOUND_MS),
            "seed {seed}: the neighbour, first heard through the node at {}, was listed at {}",
            fmt_ms(Some(heard)),
            fmt_ms(out.first_listed_at),
        );
    }
}
