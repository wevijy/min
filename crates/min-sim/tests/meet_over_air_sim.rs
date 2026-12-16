// SPDX-License-Identifier: Apache-2.0
//! `SIM-MEET-OVER-AIR`: **acquaintance over the air, then the addressee went offline** —
//! and its counterfactuals.
//!
//! What was missing. `propagation_offline` (`PKT-F9b`) measures the offline leg, but
//! there the acquaintance is PRE-ESTABLISHED through `known_peers`, so there are no pulls in it
//! at all (`pq_pull_bound = 0`). So the split of the PQ bundle into parts A/B
//! (`SIM-FIND-13-S4`) was never executed on the offline leg, and the claim
//! "the split did not break offline delivery" rested on a single 2-node test.
//!
//! Here the pre-key arrives **as part B over the air**, and the envelope is brewed
//! precisely with it: `known_peers` is empty in the scene, and after
//! `ANNOUNCE-A5` no other source of the pre-key exists (it no longer travels in the card).
//! TASK-802: the two exchange cards first (`exchange_cards`), which gives the pair only
//! its meeting secret: without one a pair's mail is not filed on the node at all.
//!
//! The mechanics without which the scene would not come together. The offline envelope is brewed
//! in exactly one place — when `SECURE_SEND_ESTABLISH_TTL` expires for a record of
//! `pending_secure_send`, and only if the addressee is **not** `is_established`. So
//! the acquaintance MUST pass WITHOUT raising an MLS session, otherwise the message would go
//! into a live session and the offline leg would not be needed. This is what
//! `NodeCommand::RequestPqBundle` does: `resume_send_after_bundle` raises the session
//! only for a waiting send, and there is none at the moment of acquaintance.
//!
//! Measurement (5 seeds, `run_scenario --set seed=N`, 2026-08-01):
//!
//! | arm                              | delivery | p50    | `pq_pull_bound` A/B |
//! |-----------------------------------|----------|--------|---------------------|
//! | main                             | **1.000**| 60.0 s | 2 / 2               |
//! | `propagation = None`              | **0.000**| —      | 2 / 2               |
//! | without `meet_over_air`          | **0.000**| —      | 0 / 0               |
//!
//! The counterfactuals fail **for different reasons**, and that is what makes them separate arms:
//! in the first the acquaintance took place and the pre-key is there, but there is nowhere
//! for the envelope to wait; in the second the node is in place, but there is no pre-key —
//! the sender has
//! `pull_started = 3` with `pull_timeout_handshake = 3`, i.e. the lazy pull on send
//! HONESTLY tried and failed: the peer had already left. This is exactly what the
//! product formulation claims — one must become acquainted while the counterpart is online.

use min_sim::{load_scenario_str, run_once, LoadedScenario, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/meet_then_offline.toml");

/// Outcome of the run in terms of this scene: delivery + the bundle bindings of the sides.
struct Outcome {
    sent: u64,
    delivered: u64,
    ratio: f64,
    /// `pq_bundle_pull_bound` of the sending node (0) and of the addressee (2).
    bound_a: u64,
    bound_b: u64,
}

/// Run the scene with a point edit of an already loaded scenario (the counterfactuals
/// touch arrays — `--set` only handles scalars).
fn run_scene(mutate: impl FnOnce(&mut LoadedScenario)) -> Outcome {
    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    mutate(&mut loaded);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        }))
        .expect("run");
    let e2e = out.summary.e2e.expect("workload set ⇒ e2e report present");
    let m = &out.summary.node_metrics;
    Outcome {
        sent: e2e.sent,
        delivered: e2e.delivered,
        ratio: e2e.delivery_ratio,
        bound_a: m[0].pq_bundle_pull_bound,
        bound_b: m[2].pq_bundle_pull_bound,
    }
}

/// Main arm: the sides got acquainted over the air, parted for good, and the addressee
/// is absent at the moment of sending — and the message arrives anyway, because it waited
/// on the node in an envelope sealed with the pre-key pulled over the air.
#[test]
fn air_met_peer_gone_offline_is_still_served_by_propagation_node() {
    let o = run_scene(|_| {});
    assert_eq!(o.sent, 1, "the scene is built for exactly one send");
    assert_eq!(
        o.ratio, 1.0,
        "offline leg after acquaintance over the air did not work: delivered {}/{}. \
         Chain in logs (RUST_LOG=min_node=info): pull of parts A and B → \
         P3-C.2 secure timeout → PQ offline envelope → P2-A ingest on node → \
         the addressee's mailbox pull on its return → P3-D envelope opening",
        o.delivered, o.sent
    );
    // Two bindings per side = part A (address verified) + part B (pre-key).
    // One would mean part B did not arrive, and then the delivery above went
    // by some other path — the scene would measure not what it claims.
    assert_eq!(
        (o.bound_a, o.bound_b),
        (2, 2),
        "both bundle parts expected on both sides, got A={} B={}",
        o.bound_a,
        o.bound_b
    );
}

/// The pre-key in the scene can come ONLY from the air. A gate against a silent "repair"
/// of the scene by seeding the address book: with `known_peers` it would pass even
/// without the acquaintance, i.e. it would stop differing from `propagation_offline`.
#[test]
fn scene_seeds_no_acquaintance_at_all() {
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    assert!(
        loaded.scenario.known_peers.is_empty(),
        "known_peers must be empty: otherwise the pre-key comes from disk, not over \
         the air, and the scene duplicates propagation_offline"
    );
}

/// Counterfactual 1: the same acquaintance, the pre-key in place — only the node is absent.
/// It isolates the offline leg: there is something to build the envelope from, but nowhere to wait.
#[test]
fn same_scene_without_propagation_node_delivers_nothing() {
    let o = run_scene(|loaded| loaded.scenario.propagation = None);
    assert_eq!(o.sent, 1);
    assert_eq!(
        o.ratio, 0.0,
        "counterfactual delivered {}/{}: so the scene measures not propagation but some \
         other path (did the direct edge come back? did the middle node become a relay?)",
        o.delivered, o.sent
    );
    // The acquaintance MUST take place here — otherwise the arm would differ from
    // the main scene by two things at once, and the conclusion "it is the node" would be unfounded.
    assert_eq!(
        (o.bound_a, o.bound_b),
        (2, 2),
        "the arm must differ from the main one by exactly the node, and the acquaintance in it \
         also broke: A={} B={}",
        o.bound_a,
        o.bound_b
    );
}

/// Counterfactual 2, the main one for this scene: the node is in place, but there was no
/// acquaintance over the air. No pre-key ⇒ the envelope cannot be built (fail-closed PQ).
///
/// The arm's own value: the lazy pull on send HONESTLY tries and cannot — the peer has
/// already left.
/// So the scene shows not "we forgot to pull", but "pulling is too late", and this is exactly
/// the product claim: one must become acquainted while the counterpart is online.
#[test]
fn without_meeting_over_air_the_envelope_cannot_be_sealed() {
    let o = run_scene(|loaded| {
        loaded
            .scenario
            .schedule
            .retain(|ev| !matches!(ev.action, min_sim::ScheduledAction::MeetOverAir { .. }))
    });
    assert_eq!(o.sent, 1);
    assert_eq!(
        o.ratio, 0.0,
        "without acquaintance over the air there is no addressee pre-key ⇒ the envelope cannot be built; \
         delivery {}/{} means the scene gets the key from somewhere else",
        o.delivered, o.sent
    );
    assert_eq!(
        (o.bound_a, o.bound_b),
        (0, 0),
        "in this arm there must be no bindings at all, got A={} B={}",
        o.bound_a,
        o.bound_b
    );
}
