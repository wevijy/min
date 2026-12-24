// SPDX-License-Identifier: Apache-2.0
//! TASK-847: how far apart may the wall clocks of two contacts be before
//! they stop finding each other? A pair's address is a function of the hour
//! (`min_crypto::rendezvous`), and a node listens on the previous, current
//! and next one. Briar's transport protocol allows a day (BTP §1.5).
//!
//! Scene: A(0) and B(1), contacts through a card, one direct Wi-Fi edge,
//! nobody announces itself or answers on its permanent address, as in the
//! app. A's clock stands at 20 minutes past an hour, so that no period ends
//! in the run; B's is off A's by the arm. One text each way, [`RUN`] to
//! arrive.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::rendezvous::RENDEZVOUS_PERIOD_SECS;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload, SIM_WALL_EPOCH_MS,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// Where in the hour A's clock stands at the start.
const INTO_THE_HOUR: Duration = Duration::from_secs(20 * 60);
/// The run, well inside the rest of the hour.
const RUN: Duration = Duration::from_secs(15 * 60);
const MINUTE_MS: i64 = 60_000;

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

/// Texts that arrived: A to B, B to A.
async fn run_scene(skew_min: i64) -> (u32, u32) {
    let period_ms = RENDEZVOUS_PERIOD_SECS * 1_000;
    let next_hour = (SIM_WALL_EPOCH_MS / period_ms + 1) * period_ms;
    let base = (next_hour - SIM_WALL_EPOCH_MS) as i64 + INTO_THE_HOUR.as_millis() as i64;
    let shift = |id, wall_shift_ms| ScheduledEvent {
        at_ms: 0,
        action: ScheduledAction::ClockShift { id, wall_shift_ms },
    };
    let text = |who, to, at_ms| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let scenario = Scenario {
        seed: 847,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_wifi_adhoc(),
        link_overrides: Vec::new(),
        schedule: vec![
            shift(A, base),
            shift(B, base + skew_min * MINUTE_MS),
            text(A, B, 60_000),
            text(B, A, 90_000),
        ],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let start = tokio::time::Instant::now();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
    })
    .expect("spawn");
    let mut got = (0, 0);
    let _ = tokio::time::timeout_at(start + RUN, async {
        while let Some((node, _, ev)) = run.next_event().await {
            if matches!(ev, NodeEvent::LxmfReceived { .. }) {
                if node == B {
                    got.0 += 1;
                } else {
                    got.1 += 1;
                }
            }
        }
    })
    .await;
    run.shutdown().await;
    got
}

/// Clocks up to an hour apart still meet.
#[tokio::test(start_paused = true)]
async fn contacts_an_hour_apart_by_their_clocks_still_meet() {
    for skew in [0, 60, -60] {
        assert_eq!(run_scene(skew).await, (1, 1), "skew {skew} min");
    }
}

/// The table for `plans/unlinkable-addresses.md` §8.
#[tokio::test(start_paused = true)]
#[ignore = "measurement"]
async fn measure_the_clock_skew_a_pair_survives() {
    for skew in [0, 30, 60, 90, 99, 100, 120, 180, 1440, -60, -79, -81, -120] {
        let got = run_scene(skew).await;
        println!(
            "TASK-847 skew {skew:>5} min: A->B {}, B->A {}",
            got.0, got.1
        );
    }
}
