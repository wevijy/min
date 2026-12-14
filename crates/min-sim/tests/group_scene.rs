// SPDX-License-Identifier: Apache-2.0
//! `SIM-GROUP-SCENE`: a group in the simulator: whether it exists at all, and what it costs.
//!
//! **What it was.** Before 2026-08-23 the simulator could not handle groups as a class, and in the
//! reports
//! this looked like zero for `kp_req` / `kp_resp` / `Welcome`, that is,
//! indistinguishable from "no problem". The cause turned out to be elsewhere than where it was
//! sought:
//! the commands in the node were always there (`CreateGroup`, `SendGroupMessage`), what was missing
//! was
//! exactly two schedule actions. They were added (`group_create`,
//! `group_send`), the scene is `scenarios/group_air_cost.toml`.
//!
//! **The instrument is events, not packet classes.** Group traffic travels entirely
//! as LXMF, it has no separate class, so "did the mechanism run" is asked of
//! `NodeEvent`: `GroupCreated` is emitted both by the creator and by
//! **a node that joined via Welcome** (`node.rs:666,804`), so its count is
//! "how many nodes really have the group".
//!
//! # Measurement 2026-08-23, two arms of 5 seeds each
//!
//! Four in a full mesh: owner 0 invites 1/2/3 at second 40, three
//! messages at seconds 90/120/150. Expected under full success: `created = 4`
//! (owner + three), `messages = 9` (three messages × three).
//!
//! | arm | `created` | joined | `messages` of 9 |
//! |---|---|---|---|
//! | `tcp_lan`, no `[medium]` | **4 / 4 / 4 / 4 / 4** | 3 of 3 always | **9 / 9 / 9 / 9 / 9** |
//! | `ble` + `[medium] ble`    | 3 / 4 / 3 / 4 / 3 | 2-3 of 3 | 3 / 6 / 3 / 6 / 4 |
//!
//! **What this proves.** The group mechanism is sound: on a lossless link it
//! gives 100% on all five seeds. What loses is the medium: on the BLE-class link
//! **a third to two thirds** of group messages arrive, and not every
//! invitee joins. This is the input number for the decision on
//! `GROUP-META-SIZE-CLASS-VISIBLE`: there the cost of the alternative (Resource-over-Link,
//! "14× packets") was computed by calculation on a scene that did not exist.
//!
//! **Finding visible to the user (`GROUP-ADD-MEANS-QUEUED-NOT-JOINED`).**
//! `members_added = 3` on **every** seed of both arms, including those where
//! really only one joined. The event is emitted right after the owner
//! adds a member to ITS OWN tree and enqueues the Welcome for retries
//! (`node.rs:1100-1131`), so it means "enqueued", not
//! "a person in the group". In the interface this reads as "members: 4".

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::time::Duration;

const SCENARIO: &str = include_str!("../scenarios/group_air_cost.toml");

/// What the scene showed about the group.
#[derive(Default, Debug)]
struct GroupOutcome {
    /// Nodes on which the group really appeared (creator + those who joined).
    created: u32,
    /// How many times the owner said "member added": see the header.
    members_added: u32,
    invite_failed: u32,
    messages_received: u32,
    /// (node, virtual receipt time): to see WHO did not receive.
    received_by: Vec<(u32, u64)>,
    /// (node, epoch) of applied Commits.
    commits: Vec<(u32, u64)>,
}

/// A scene on a fast link without a shared medium: the link and `[medium]` are exactly two
/// changed items, everything else the same.
fn lan_variant() -> String {
    SCENARIO
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
        // TASK-742: and the BLE addresses that came with the medium.
        .replace("edge_kind = \"ble\"", "")
}

fn run_scene_on(seed: u64, scenario_toml: &str) -> GroupOutcome {
    let mut loaded = load_scenario_str(scenario_toml).expect("scenario parses");
    loaded.scenario.seed = seed;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let config_fn = |_id: NodeId| {
            let mut c = Config::default();
            min_sim::met_by_announce(&mut c);
            c.announce.self_interval_secs = 5;
            c
        };
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene starts");

        let mut out = GroupOutcome::default();
        let deadline = Duration::from_millis(loaded.scenario.duration_ms);
        let _ = tokio::time::timeout(deadline, async {
            while let Some((who, at, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::GroupCreated { .. } => out.created += 1,
                    NodeEvent::GroupMemberAdded { .. } => out.members_added += 1,
                    NodeEvent::GroupMemberInviteFailed { .. } => out.invite_failed += 1,
                    NodeEvent::GroupCommitApplied { new_epoch, .. } => {
                        out.commits.push((who.0, new_epoch));
                    }
                    NodeEvent::GroupMessageReceived { .. } => {
                        out.messages_received += 1;
                        out.received_by.push((who.0, at));
                    }
                    _ => {}
                }
            }
        })
        .await;
        out
    })
}

/// Mechanism gate: on a lossless link the group must converge entirely.
///
/// The numbers here are not "typical" but an **invariant**: there is nothing to lose on `tcp_lan`.
/// If this test goes red, the group path itself is broken (kp exchange, Welcome,
/// Commit or fan-out), and the search must be there, not in the medium.
#[test]
fn on_a_lossless_link_the_whole_group_converges() {
    let lan = lan_variant();
    // Two seeds, not five: the scene is expensive (four nodes with MLS acquaintance on
    // 180 virtual seconds), and cargo runs test binaries in parallel: so
    // every extra run here burdens the rig for neighbouring gates
    // that are load-dependent by measurement (`QUEUE_DROPS_CEILING`).
    // The invariant "on a lossless link it converges entirely" needs no sampling:
    // there is nothing to lose there, and a single counterexample already refutes it.
    for seed in 1..=2 {
        let out = run_scene_on(seed, &lan);
        assert_eq!(
            out.created, 4,
            "seed {seed}: group did not appear on all four — {out:?}"
        );
        assert_eq!(
            out.members_added, 3,
            "seed {seed}: owner did not queue three Welcomes — {out:?}"
        );
        assert_eq!(out.invite_failed, 0, "seed {seed}: {out:?}");
        assert_eq!(
            out.messages_received, 9,
            "seed {seed}: did not deliver 9 of 9 group messages — {out:?}"
        );
    }
}

/// How many times the scene on BLE is entitled to show at least one joining.
///
/// `SIM-BLE-GROUP-SCENE-FAILS-UNDER-LOAD`: "not one invitee joined"
/// on a sound mechanism is not rare, but the outcome of one run at a frequency
/// of about 5%, and it does NOT depend on machine load. Measurement 2026-09-13, seed 1,
/// the prior single assertion: 14 red out of 280 runs without load, and
/// 1 of 88 under 4-8-fold oversubscription of two cores.
///
/// The mechanism is a lottery of the air, not a clock. Welcome travels as a slice of 19-23
/// packets, each lost per-fragment (`p_frag = 0.02`), and from the logs of 80
/// runs, joining ended 116 of 295 Welcomes that left
/// the transmitter whole. The transmitter queue (32 frames) cuts the tail of the burst,
/// when the same packet goes to all members at once, and only one retry tick fits
/// before the end of the scene (second 120). Counterfactuals on one binary: without
/// air loss (`loss_p = 0`): 0 red of 120; without the queue cut
/// (`queue_depth = 4096`): 3 of 60, i.e. the cut shifts `created` down, but
/// does not make it red; without both: 0 of 60, and `created = 4` in 57 runs.
///
/// The `HashMap` order and `OsRng` of each run are their own (`SIM-DET-RNG`); if the
/// runs are independent, three empty in a row on a sound mechanism are
/// about 0.05³ ≈ 1.3·10⁻⁴, while a broken Welcome path goes red at any number of
/// attempts. The probe stops at the first joining: in ~95% of cases the test
/// costs as before, one run.
const BLE_JOIN_ATTEMPTS: usize = 3;

/// The scene on BLE is **a measurement, not a gate**: the numbers wander across seeds and
/// runs (`SIM-DET-RNG`), so only what the mechanisms do at all is asserted:
/// the mechanisms are executed at all. The quantities are in the file header.
#[test]
fn on_ble_the_group_mechanisms_execute_at_all() {
    let mut outcomes = Vec::with_capacity(BLE_JOIN_ATTEMPTS);
    for _ in 0..BLE_JOIN_ATTEMPTS {
        let out = run_scene_on(1, SCENARIO);
        // `GROUP-MEMBERS-ADDED-ASSERT-IS-INVARIANT`: this is NOT a measure of invitation
        // success,
        // and the former wording ("the owner undercounted"
        // invitees") read exactly that way, i.e. promised to tell the arms apart,
        // which it does not distinguish. Measurement: `members_added = 3` on EVERY seed
        // of both arms, including those where really one joined. The cause is named in
        // the header (`GROUP-ADD-MEANS-QUEUED-NOT-JOINED`): the event is emitted when
        // the owner added the member to its tree and enqueued the Welcome for
        // retries.
        //
        // The assertion is kept exactly as a tripwire of this semantics: if
        // the event one day starts to mean "a person in the group", on BLE it
        // will fall below three, and the red test must read as "the event's"
        // value changed", not "the network started losing". An invariant, so
        // it is checked in EVERY attempt, not only in the last one.
        assert_eq!(
            out.members_added, 3,
            "the GroupMemberAdded count has drifted from the invariant «how many Welcomes \
             were queued». If the event now means an actual \
             join — this is a semantic change and must be carried through the file header \
             and through the UI («members: N»), not silently: {out:?}"
        );
        let joined = out.created >= 2;
        outcomes.push(out);
        if joined {
            return;
        }
    }
    panic!(
        "group did not appear on anyone except the owner, in none of the \
         {BLE_JOIN_ATTEMPTS} attempts (on a working mechanism ≈ 1.3·10⁻⁴, see \
         `BLE_JOIN_ATTEMPTS`): {outcomes:?}"
    );
}
