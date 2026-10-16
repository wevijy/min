// SPDX-License-Identifier: Apache-2.0
//! TASK-363: the group report of a run (`summary.group`) counts what the
//! members really decrypt.
//!
//! The scene is `group_air_cost.toml` on a lossless link, where the group
//! converges whole (`group_scene.rs`): owner 0 invites 1, 2, 3 and posts
//! three times, so the report must say 9 of 9. The counterfactual takes one
//! member off the air before the posts, and the report must lose exactly its
//! three.

use min_sim::{load_scenario_str, run_once, GroupReport, RunOnce, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/group_air_cost.toml");

/// The scene on `tcp_lan` without `[medium]`, as `group_scene.rs` builds it.
fn lan_variant() -> String {
    SCENARIO
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
}

fn run(scenario_toml: &str) -> RunOnce {
    let loaded = load_scenario_str(scenario_toml).expect("scenario parses");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        }))
        .expect("run")
}

fn group_of(out: &RunOnce) -> GroupReport {
    out.summary
        .group
        .clone()
        .expect("the scene posts to a group")
}

#[test]
fn the_report_counts_every_member_of_every_post() {
    let out = run(&lan_variant());
    let group = group_of(&out);
    assert_eq!((group.posts, group.skipped), (3, 0), "{group:?}");
    assert_eq!((group.expected, group.delivered), (9, 9), "{group:?}");
    assert_eq!(group.latency.expect("deliveries").count, 9);
    assert!(out.summary.transport.tx_bytes > 0, "the air carried bytes");
}

/// Counterfactual: member 3 is off the air from second 80, before the first
/// post at 90, so three of the nine pairs cannot arrive.
#[test]
fn a_member_off_the_air_is_counted_undelivered() {
    let scene = format!(
        "{}\n[[schedule]]\nat_ms = 80000\naction = \"node_offline\"\nnode = 3\n",
        lan_variant()
    );
    let group = group_of(&run(&scene));
    assert_eq!((group.expected, group.delivered), (9, 6), "{group:?}");
}
