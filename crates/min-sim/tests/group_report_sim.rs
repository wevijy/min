// SPDX-License-Identifier: Apache-2.0
//! TASK-363: the group report of a run (`summary.group`) counts what the
//! members really decrypt.
//!
//! The scene is `group_air_cost.toml` on a lossless link, where the group
//! converges whole (`group_scene.rs`): owner 0 invites 1, 2, 3 and posts
//! three times, so the report must say 9 of 9. The counterfactual takes one
//! member off the air before the posts, and the report must lose exactly its
//! three.

#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;

use min_sim::trace::{PktCtx, PktOutcome, TraceEvent};
use min_sim::{load_scenario_str, run_once, GroupReport, RunOnce, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/group_air_cost.toml");

/// The scene on `tcp_lan` without `[medium]`, as `group_scene.rs` builds it.
fn lan_variant() -> String {
    SCENARIO
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
        // TASK-742: and the BLE addresses that came with the medium.
        .replace("edge_kind = \"ble\"", "")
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

/// TASK-362: what the group costs on the air, by phase and context. Bytes of
/// every reception from the invite at 40 s on, announces and path responses
/// excluded; a broadcast counts once per neighbour that heard it. The lan
/// variant converges whole and plays the same on every run.
///
/// Measured 2026-10-16 on `a7413bc6`: creation (40..90 s) 251 648 B, three
/// posts (90 s on) 13 437 B, no `ProofPacket` in either. Before TASK-351 every
/// delivery was answered by a packet proof beside the LXMF one; with that
/// proof put back the phases cost 258 205 B and 14 184 B.
///
/// Re-measure: `cargo nextest run -p min-sim --no-capture -E
/// 'test(a_group_stays_within_its_air_budget)'` prints both phases by context.
const GROUP_CREATE_BYTES_CEILING: u64 = 255_000;
/// See [`GROUP_CREATE_BYTES_CEILING`].
const GROUP_POSTS_BYTES_CEILING: u64 = 14_000;
/// When the scene invites, and when it starts to post (`group_air_cost.toml`).
const INVITE_AT_MS: u64 = 40_000;
const FIRST_POST_AT_MS: u64 = 90_000;

#[test]
fn a_group_stays_within_its_air_budget() {
    let loaded = load_scenario_str(&lan_variant()).expect("scenario parses");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Packets,
        }))
        .expect("run");
    let (mut create, mut posts) = (BTreeMap::new(), BTreeMap::new());
    for rec in &out.trace {
        let TraceEvent::Pkt {
            bytes,
            outcome,
            ctx,
            ..
        } = rec.event
        else {
            continue;
        };
        if rec.t < INVITE_AT_MS
            || matches!(outcome, PktOutcome::Loss)
            || matches!(ctx, Some(PktCtx::Announce | PktCtx::PathResponse))
        {
            continue;
        }
        let phase = if rec.t < FIRST_POST_AT_MS {
            &mut create
        } else {
            &mut posts
        };
        *phase.entry(ctx).or_insert(0u64) += bytes;
    }
    let (create_total, posts_total): (u64, u64) = (create.values().sum(), posts.values().sum());
    println!("group creation: {create_total} B {create:?}");
    println!("group posts: {posts_total} B {posts:?}");
    assert_eq!(
        group_of(&out).delivered,
        9,
        "every post reached every member"
    );
    for (phase, by_ctx) in [("creation", &create), ("posts", &posts)] {
        assert!(
            !by_ctx.contains_key(&Some(PktCtx::ProofPacket)),
            "{phase}: a packet proof beside the LXMF one (TASK-351): {by_ctx:?}"
        );
    }
    assert!(
        create_total <= GROUP_CREATE_BYTES_CEILING,
        "group creation: {create_total} B, ceiling {GROUP_CREATE_BYTES_CEILING} B: {create:?}"
    );
    assert!(
        posts_total <= GROUP_POSTS_BYTES_CEILING,
        "three posts: {posts_total} B, ceiling {GROUP_POSTS_BYTES_CEILING} B: {posts:?}"
    );
}
