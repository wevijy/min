// SPDX-License-Identifier: Apache-2.0
//! TASK-406: who the Nearby list shows, and for how long.
//!
//! The scene: node 0 is the phone that looks; node 1 is its direct neighbour;
//! node 2 is a transport node (`relay`), and node 3 is reached only through
//! it — the peer "behind a TCP node". The neighbour's link goes down at
//! [`DOWN_MS`].
//!
//! Nearby is fed by node 0's events: `AnnounceReceived` puts a peer in the
//! list, and the rule below is the one the Android model applies to them.
//! Two numbers per run:
//! - how many announces of node 3 the rule lists (the peer is not nearby, so
//!   the answer must be 0 of however many arrived);
//! - how long after its link went down node 1 stays listed.
//!
//! The simulator's addresses are all `TransportAddr::Tcp` (`min_sim::net`),
//! so it cannot show the Wi-Fi / BLE half of the rule; that half is tested
//! where the interface is known (`min-ffi` conversion, Android model).

#![allow(clippy::print_stdout)]

use min_node::NodeEvent;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use min_transport::TransportAddr;
use std::time::Duration;

/// When the neighbour's link goes down.
const DOWN_MS: u64 = 60_000;
/// How long a scene runs: past the widest second announce tick (264 s), so
/// the peer behind the relay announces at least twice.
const SCENE_MS: u64 = 300_000;
/// How soon after its link went down the neighbour must leave the list.
const LEAVE_BOUND_MS: u64 = 1_000;

const WATCHER: u32 = 0;
const NEIGHBOUR: usize = 1;
const BEHIND_RELAY: usize = 3;

fn scene(seed: u64) -> String {
    format!(
        r#"
schema_version = 1
name = "nearby_presence"
seed = {seed}
nodes = 4
duration_ms = {SCENE_MS}

[topology]
kind = "graph"
edges = [[0, 1], [0, 2], [2, 3]]

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[node_config]
relay = [2]
personal_announce = true
answers_permanent = true

[[schedule]]
at_ms = {DOWN_MS}
action = "link_down"
a = 0
b = 1
"#
    )
}

/// The hop half of the Android model's rule (`NearbyRoster.onAnnounce`): a
/// copy heard from the announcer itself lists it, bound to the link it came
/// over. Before TASK-406 the rule was "every `AnnounceReceived`"
/// (`NodeViewModel.kt:666`), and this test measured 2 of 2 listed.
fn listed(ev: &NodeEvent) -> Option<TransportAddr> {
    match ev {
        NodeEvent::AnnounceReceived { hops: 0, from, .. } => Some(*from),
        _ => None,
    }
}

/// The departure half (`NearbyRoster.onDisconnected`): the link a peer was
/// listed by goes down. Before TASK-406 no event took a peer off the list
/// (`nearbyMap` was cleared only when the last transport stopped,
/// `TransportActions.kt:183`), and this test measured "never".
fn unlists(ev: &NodeEvent, link: Option<TransportAddr>) -> bool {
    matches!(ev, NodeEvent::PeerDisconnected { addr } if Some(*addr) == link)
}

struct Outcome {
    /// Announces of the peer behind the relay that node 0 accepted.
    behind_heard: u32,
    /// Of those, how many the rule listed as nearby.
    behind_listed: u32,
    /// Announces of the neighbour that the rule listed.
    neighbour_listed: u32,
    /// When node 0 saw the neighbour's link go down.
    down_seen_at: Option<u64>,
    /// When the rule took the neighbour off the list; `None` = still listed
    /// at the end of the scene.
    left_at: Option<u64>,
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
            let mut out = Outcome {
                behind_heard: 0,
                behind_listed: 0,
                neighbour_listed: 0,
                down_seen_at: None,
                left_at: None,
            };
            let mut neighbour_link = None;
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, at, ev)) = run.next_event().await {
                    if who.0 != WATCHER {
                        continue;
                    }
                    match &ev {
                        NodeEvent::AnnounceReceived {
                            destination_hash, ..
                        } if *destination_hash == behind => {
                            out.behind_heard += 1;
                            out.behind_listed += u32::from(listed(&ev).is_some());
                        }
                        NodeEvent::AnnounceReceived {
                            destination_hash, ..
                        } if *destination_hash == neighbour => {
                            if let Some(link) = listed(&ev) {
                                out.neighbour_listed += 1;
                                neighbour_link = Some(link);
                                out.left_at = None;
                            }
                        }
                        NodeEvent::PeerDisconnected { .. } => {
                            out.down_seen_at.get_or_insert(at);
                            if unlists(&ev, neighbour_link) {
                                neighbour_link = None;
                                out.left_at.get_or_insert(at);
                            }
                        }
                        _ => {}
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
fn nearby_lists_only_direct_neighbours_and_drops_one_that_left() {
    for seed in 1..=3 {
        let out = run(seed);
        println!(
            "seed {seed}: behind relay heard {} listed {}; neighbour listed {}, link down seen at {}, \
             left the list at {}",
            out.behind_heard,
            out.behind_listed,
            out.neighbour_listed,
            fmt_ms(out.down_seen_at),
            fmt_ms(out.left_at),
        );
        assert!(
            out.behind_heard >= 2,
            "seed {seed}: execution proof — node 0 accepted {} announces of the peer behind the relay",
            out.behind_heard
        );
        assert!(
            out.neighbour_listed >= 1,
            "seed {seed}: execution proof — the neighbour was never listed"
        );
        let down = out
            .down_seen_at
            .unwrap_or_else(|| panic!("seed {seed}: execution proof — node 0 saw no link go down"));
        assert_eq!(
            out.behind_listed, 0,
            "seed {seed}: the peer behind the relay was listed as nearby {} times of {}",
            out.behind_listed, out.behind_heard
        );
        assert!(
            out.left_at
                .is_some_and(|left| left - down <= LEAVE_BOUND_MS),
            "seed {seed}: the neighbour left the list at {} after its link went down at {}",
            fmt_ms(out.left_at),
            fmt_ms(Some(down)),
        );
    }
}
