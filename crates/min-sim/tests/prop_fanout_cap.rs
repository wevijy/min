// SPDX-License-Identifier: Apache-2.0
//! `PROP-DELIVERY-FANOUT-UNCAPPED`: how many Links the propagation node
//! holds IN FLIGHT AT THE SAME TIME, when the recipient returns to a queue of N
//! envelopes.
//!
//! The scene is `prop_fanout_concurrency.toml` (added by the `PKT-F9b` rollers and
//! `5d7de04`): A(0) sender, C(1) propagation node, B(2) recipient, the line
//! 0-1-2, C is **not** a relay ⇒ there is no transport path A<->B at any moment, and
//! the only bridge between them is the propagation leg. N envelopes from A to
//! B reach C AT ONE MOMENT (t=5 s) while B is offline; B returns at second 90,
//! and C hands out the whole queue at once.
//!
//! TASK-802: the push serves only mail filed under B's own address, and our
//! client files none (TASK-617 point 6: a pair's mail lies under its
//! mailbox, and B collects it by a pull over one Link). An older client or
//! another implementation still files such mail, and C still pushes it, so
//! the scene files it on C as one would
//! (`min_node::propagation::file_under_permanent_address`, signed by A,
//! sealed to B), in place of A's sends; B is not C's client here, so nothing
//! but the push reaches it.
//!
//! The instrument is `node_metrics[1].prop_delivery_links_inflight_max`: the peak number of
//! deliveries whose Link has not yet been upgraded (`ClientLeg::Deliver`; before
//! `LINK-PQ-DELIVERY-LEGS` — the `pending_delivery_links` map, Link sent,
//! `LinkProof` not yet received), read INSIDE the dispatch loop. The sum does not answer the
//! question of the line: it does not distinguish N sequential Links from N simultaneous ones.
//!
//! The number of sends is edited in the loaded scene, not in the TOML: `--sweep` can
//! sweep a scalar, while here the sweep runs over the LENGTH of the schedule array.

// // Measurement arms print a table: that table is their output. The same trick as in
// `clock_hazard.rs`.
#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_sim::{load_scenario_str, LoadedScenario, NodeId, ScheduledAction, ScheduledEvent};

const SCENARIO: &str = include_str!("../scenarios/prop_fanout_concurrency.toml");

/// The moment of the one-shot batch of sends, the same as in the TOML.
const SEND_AT_MS: u64 = 5_000;
const PAYLOAD_BYTES: usize = 128;
const A: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
const B: NodeId = NodeId(2);
/// A send after the recipient's first announce once it is back (240 s, the
/// production cadence the arms below run at): its envelope reaches C after
/// the delivery pass.
const LATE_SEND_AT_MS: u64 = 245_000;

// The diagnostic fields below are read only through `Debug`, in assertion
// messages, which dead-code analysis does not count as a read.
#[derive(Debug)]
#[allow(dead_code)]
struct Measured {
    /// Peak of simultaneous delivery `LinkRequest`s on node C(1), phase 1:
    /// exactly the quantity the backlog line is about.
    links_max: u64,
    /// Peak of envelopes that C(1) carries at once, both phases. This is the one that
    /// is held by the cap.
    inflight_max: u64,
    /// The deepest remainder held back by the cap in a single pass.
    deferred: u64,
    /// TASK-189: most envelopes one pass found queued and not in flight.
    eligible: u64,
    /// How many LXMF actually reached B(2).
    delivered: u64,
    /// Execution proof of the cadence lever: how many announces node
    /// C(1) heard. Without it, "deferred is the same on all cadences" is indistinguishable from
    /// "the lever is not connected".
    announce_rx: u64,
    /// How many Resources node C(1) started: the cost of the drain.
    resource_tx_started: u64,
    /// `PROP-FANOUT-CAP-FLAKE`: how many envelopes were filed on C(1), so
    /// the assertion text says whether all of them reached C. TASK-802: the
    /// upload flood from A(0) this field once diagnosed is gone (the
    /// envelopes are filed), and so are its upgrade counters.
    filed: u64,
}

/// Run the scene with exactly `n` simultaneous sends A->B.
///
/// `cap` is the node's `propagation.max_concurrent_deliveries`; `0` = the counterfactual
/// arm "no cap" (behaviour before the line).
fn run_with_sends(n: usize, seed: u64, duration_ms: u64, cap: usize) -> Measured {
    run_full(n, seed, duration_ms, cap, None)
}

/// The same, plus the self-announce interval: the queue remainder is picked up by the NEXT
/// announce of the recipient, so the drain pace depends on its cadence, and this is
/// a dependency to measure, not to assume.
fn run_full(
    n: usize,
    seed: u64,
    duration_ms: u64,
    cap: usize,
    announce_secs: Option<u64>,
) -> Measured {
    run_sends_at(&vec![SEND_AT_MS; n], seed, duration_ms, cap, announce_secs)
}

/// The same, but each A->B envelope filed on C at its own moment `sends_at_ms`.
fn run_sends_at(
    sends_at_ms: &[u64],
    seed: u64,
    duration_ms: u64,
    cap: usize,
    announce_secs: Option<u64>,
) -> Measured {
    let mut loaded: LoadedScenario = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.seed = seed;
    loaded.scenario.duration_ms = duration_ms;
    loaded.prop_max_concurrent_deliveries = Some(cap);
    if let Some(secs) = announce_secs {
        loaded.announce_interval_secs = Some(secs);
    }
    // TASK-802: the envelopes are filed below, not sent; B collects nothing
    // by a pull, so only the push can reach it.
    loaded
        .scenario
        .schedule
        .retain(|ev| !matches!(ev.action, ScheduledAction::Send { .. }));
    loaded
        .scenario
        .propagation
        .as_mut()
        .expect("scene with a node")
        .nodes[0]
        .clients
        .retain(|id| *id == A);
    // C's store is a file, so the fixture files on it beside the node; the
    // lock is past the window and never comes.
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: duration_ms + 1,
        action: ScheduledAction::NodeLock { id: C },
    });
    loaded.scenario.schedule.sort_by_key(|ev| ev.at_ms);
    loaded.scenario.validate().expect("scene is valid");
    let mut sends_at_ms = sends_at_ms.to_vec();
    sends_at_ms.sort_unstable();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let (m, filed) = runtime.block_on(async {
        let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
        let run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("spawn");
        let start = tokio::time::Instant::now();
        let mut filed = 0u64;
        for (n, at_ms) in sends_at_ms.iter().enumerate() {
            tokio::time::sleep_until(start + Duration::from_millis(*at_ms)).await;
            let store = run.open_store(C).expect("durable").expect("open");
            min_node::propagation::file_under_permanent_address(
                &store,
                run.nodes[A.0 as usize].identity(),
                run.nodes[B.0 as usize].identity(),
                &[b'x'; PAYLOAD_BYTES],
                n as f64 + 1.0,
                (min_sim::SIM_WALL_EPOCH_MS + run.net.now_ms()) as i64,
            )
            .expect("filed on C");
            filed += 1;
        }
        tokio::time::sleep_until(start + Duration::from_millis(duration_ms)).await;
        (run.shutdown().await.node_metrics, filed)
    });
    Measured {
        links_max: m[1].prop_delivery_links_inflight_max,
        inflight_max: m[1].prop_delivery_inflight_max,
        deferred: m[1].prop_delivery_deferred_max,
        eligible: m[1].prop_delivery_pass_eligible_max,
        delivered: m[2].rx,
        announce_rx: m[1].announce_rx,
        resource_tx_started: m[1].resource_tx_started,
        filed,
    }
}

/// Sweep over N in TWO arms: `cap=0` (counterfactual "no cap") and `cap=4`
/// (the node default). Ignored by default: this is a measurement, not a gate.
#[test]
#[ignore = "measurement: cargo test -p min-sim --test prop_fanout_cap -- --ignored --nocapture"]
fn measure_fanout_sweep() {
    println!("cap\tN\tseed\tlinks_max\tinflight_max\tdeferred\tdelivered");
    for cap in [0usize, 4] {
        for n in [1usize, 2, 4, 8, 16, 32, 50] {
            for seed in [1u64, 2, 3] {
                let r = run_with_sends(n, seed, 960_000, cap);
                println!(
                    "{cap}\t{n}\t{seed}\t{}\t{}\t{}\t{}",
                    r.links_max, r.inflight_max, r.deferred, r.delivered
                );
            }
        }
    }
}

/// Sensitivity of the cap to the recipient's announce cadence.
///
/// The queue remainder is picked up by the next announce, so a rare announce
/// stretches the drain. The question of the measurement: does the stretch turn into a LOSS in
/// the scene window? Both arms (`cap=0` / `cap=4`) on the same cadence, otherwise
/// two different scenes would be compared.
#[test]
#[ignore = "measurement: cargo test -p min-sim --test prop_fanout_cap -- --ignored --nocapture"]
fn measure_cap_vs_announce_cadence() {
    println!("announce_s\tcap\tN\tseed\tinflight_max\tdeferred\tdelivered\tannounce_rx\tres_tx");
    for announce_secs in [2u64, 60, 240] {
        for cap in [0usize, 4] {
            for seed in [1u64, 2, 3] {
                let r = run_full(50, seed, 960_000, cap, Some(announce_secs));
                println!(
                    "{announce_secs}\t{cap}\t50\t{seed}\t{}\t{}\t{}\t{}\t{}",
                    r.inflight_max, r.deferred, r.delivered, r.announce_rx, r.resource_tx_started
                );
            }
        }
    }
}

/// `PROP-DELIVERY-FANOUT-UNCAPPED`: the arm BEFORE the treatment, and also the scene guard.
///
/// It goes first not for symmetry: without it "capped gives 4" would also pass on a
/// scene where nothing was delivered at all. Here the cap is lifted
/// (`cap = 0`), and the same scene must show exactly the collapse the line is about:
/// every envelope the pass caught gets its own `LinkRequest`, all
/// at once.
///
/// `PROP-FANOUT-CAP-FLAKE` (TASK-189): the fan is checked against what the
/// pass found, not against the number of sends. The 50 uploads from A ride
/// PQ upgrades with retries (about 95 started for 51 ok), and the order of
/// same-instant events follows the blocking pool, so under machine load one
/// upload now and then needs a retry past the recipient's announce at 240 s
/// and rides the next pass: 49 then 1, both correct. Measured 2026-10-04:
/// 72 of 72 runs with every upload before 240 s read 50, the one run with an
/// upload at 260 s read 49; `a_late_upload_rides_the_next_pass` is that run
/// made deterministic. TASK-802: the envelopes are filed on C now, not
/// uploaded, so that race is gone and the check stays as it was.
#[test]
fn uncapped_arm_fans_out_one_link_per_envelope() {
    const N: usize = 50;
    let r = run_full(N, 1, 960_000, 0, Some(240));
    assert_eq!(
        r.links_max, r.eligible,
        "a lifted ceiling must give a Link for EACH captured envelope at once\n{r:?}"
    );
    assert!(
        r.eligible > min_node::config::DEFAULT_MAX_CONCURRENT_DELIVERIES as u64,
        "scene stopped expressing a fan wider than the ceiling, and the gate below is empty\n{r:?}"
    );
    assert_eq!(r.deferred, 0, "no ceiling — nothing to hold back\n{r:?}");
    assert_eq!(
        r.delivered, N as u64,
        "without the ceiling the scene delivers everything\n{r:?}"
    );
}

/// `PROP-FANOUT-CAP-FLAKE` (TASK-189): a send that reaches C after the
/// delivery pass rides the next pass — the shape of the flake, made
/// deterministic. Each pass fans out a Link for each envelope it found, the
/// late one is not among them, and all 50 arrive.
///
/// TASK-395: B's card now reaches C when B comes back at 90 s rather than
/// with B's announce at 240 s, so the widest pass found 40, not 49 (seed 1;
/// 49 on `c91f6645`): the rest of A's uploads were still on their way.
/// TASK-802: the 49 are filed at 5 s and the late one at 245 s.
#[test]
fn a_late_upload_rides_the_next_pass() {
    const N: usize = 50;
    let mut sends = vec![SEND_AT_MS; N - 1];
    sends.push(LATE_SEND_AT_MS);
    let r = run_sends_at(&sends, 1, 960_000, 0, Some(240));
    assert_eq!(r.links_max, r.eligible, "{r:?}");
    assert!(
        r.eligible < N as u64,
        "the late upload rode the first pass\n{r:?}"
    );
    assert_eq!(r.delivered, N as u64, "{r:?}");
}

/// Acceptance of the cap: a PAIR of numbers, and the second half is the main one here.
///
/// The announce cadence is taken **production** (240 s,
/// `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`), not the scene's (2 s), because
/// it was on exactly this cadence that the cap once already turned into a regression: while the
/// queue remainder
/// waited for the recipient's NEXT announce, delivery fell to **12 of 50** against
/// 50 of 50 without the cap. Topping up the remainder with the `path_retry_tick` removed this.
/// Remove the top-up and it is `delivered`, not `inflight_max`, that turns red.
#[test]
fn cap_holds_fanout_without_losing_delivery() {
    const N: usize = 50;
    const CAP: usize = 4;
    let r = run_full(N, 1, 960_000, CAP, Some(240));
    assert!(
        r.inflight_max <= CAP as u64,
        "ceiling did not hold: led {} envelopes at cap={CAP}",
        r.inflight_max
    );
    // Execution proof: without it "<= 4" would also be green when the cap
    // never fired, i.e. the test would guard an empty set.
    assert!(
        r.deferred > 0,
        "ceiling never fired ⇒ the first assertion means nothing"
    );
    assert_eq!(
        r.delivered, N as u64,
        "a ceiling that dropped delivery is a failed fix, not a success"
    );
}
