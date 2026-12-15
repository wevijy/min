// SPDX-License-Identifier: Apache-2.0
//! TASK-753: both ends of a Link lose the relay it ran through at once, and
//! each raises its own restore-Link.
//!
//! Scene: `churn_ring5` (ring of five, all relays, 0 writes 2 every 2 s,
//! node 1 away 90–150 s) on BLE: both 0 and 2 hear node 1 gone after the
//! supervision timeout and raise restore-Links to each other (TASK-654).
//! Each end resumed the session on its own Link as initiator and on the
//! peer's as responder; whichever upgrade landed last won, the ends stayed
//! on different Links, and every frame after was refused for good. Measured
//! before the cure: 9 seeds of 10 delivered 0.26–0.36, nothing after the
//! relay left; after: 20 runs of 20 at 0.94–1.00.
//!
//! TASK-789: with the medium's airtime in microseconds (TASK-783) seed 2
//! drew the order the rule missed in some processes — the lower Link
//! resumed first and the higher one's upgrade landed 34 s later, past the
//! window: 51 of 120 in 3 processes of 8. Measured between the two Links
//! coming up instead: 117 of 120 in 10 processes of 10.

#![allow(clippy::print_stdout)]

use std::path::PathBuf;

use min_sim::{load_scenario_str, run_once, RunOnceArgs, TraceLevel};

/// The least delivery each seed must reach: what BLE loses on its own
/// stays under it (worst seen 0.942), the crossing (≤ 0.36) does not.
const DELIVERY_FLOOR: f64 = 0.9;

/// Seeds run. One seed escaped the crossing in 10 before the cure, so
/// three seeds all passing by chance is about one in a thousand.
const SEEDS: [u64; 3] = [1, 2, 3];

#[tokio::test(start_paused = true)]
async fn crossed_restore_links_keep_one_session() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios/churn_ring5.toml");
    let text = std::fs::read_to_string(path)
        .expect("scene file")
        .replace("preset = \"tcp_lan\"", "preset = \"ble\"")
        + "\n[medium]\npreset = \"ble\"\nedge_kind = \"ble\"\n";
    let mut loaded = load_scenario_str(&text).expect("scene parses");
    let mut low = Vec::new();
    for seed in SEEDS {
        loaded.scenario.seed = seed;
        let out = run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        })
        .await
        .expect("scene runs");
        let e2e = out.summary.e2e.expect("workload set");
        let ratio = e2e.delivered as f64 / e2e.sent as f64;
        println!(
            "TASK-753 seed {seed}: {} of {} delivered",
            e2e.delivered, e2e.sent
        );
        if ratio < DELIVERY_FLOOR {
            low.push((seed, ratio));
        }
    }
    assert!(
        low.is_empty(),
        "seeds under {DELIVERY_FLOOR} of {}: {low:?}",
        SEEDS.len()
    );
}
