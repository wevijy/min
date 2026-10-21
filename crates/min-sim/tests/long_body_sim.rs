// SPDX-License-Identifier: Apache-2.0
//! `SIM-LONG-BODY-SCENE`: a long 1-1 body travels over the air as a secure Resource.
//!
//! What was missing. `PKT-F12-mtu-policy` moved the body above
//! `SECURE_BODY_LXMF_MAX` from an honest refusal to a Resource over the same
//! secure Link. Correctness was proven by two 2-node e2e tests, and the cost on
//! the air: nothing. The measurement `SIM-COVERAGE-MATRIX` showed that all 27 scenes
//! have `payload_bytes` = 64 or 128, i.e. **not one reached the 440 threshold**.
//!
//! Measurements of the scene (BLE, `p_frag` = 0.02, single send, 5 seeds, medians)
//! — before and after `PKT-F20`:
//!
//! | body | air bytes before | after | ×body before | ×body after | starts before | after |
//! |------|---------------|-------|----------|-------------|------------|-------|
//! | 32 KB | 122 374 | 78 108 | ×3.7 | ×2.4 | 3 | 2 |
//! | 64 KB | 218 352 | 152 117 | ×3.3 | ×2.3 | — | 2 |
//! | 128 KB | **805 390** | **324 170** | ×6.1 | ×2.5 | **9** | 2 |
//!
//! Spreads at 128 KB: [658828..994246] against [185696..335065]: **do not
//! overlap**, i.e. this is proof, not a direction.
//!
//! **A dense cadence gives a false ceiling.** At the default `period_ms` = 15 s
//! delivery falls not because of the body limit but because of queue overflow: one
//! transfer does not finish before the next send. With a single send all sizes up to
//! 128 KB arrive with ratio = 1.000. These two questions must be kept apart, otherwise
//! questions, otherwise "the long body does not work" would be said about the
//! load, not about the size.
//!
//! **Recalculation 2026-08-07: the channel became twice as fast, and the scene had to be
//! tightened.**
//! The recorded numbers (32 KB → 0.750, 64 KB → 0.417) no longer reproduce:
//! the whole curve shifted by exactly one step in size:
//!
//! | body | delivery BEFORE (2026-07) | delivery AFTER (3 runs) |
//! |------|----------------------|----------------------------|
//! | 32 KB | 0.750 (9/12) | **1.000 (12/12): no overload** |
//! | 48 KB | — | 0.833..0.917 (10..11/12): borderline |
//! | 64 KB | 0.417 (5/12) | **0.667..0.750 (8..9/12)** |
//! | 96 KB | — | 0.417..0.500 (5..6/12) |
//!
//! The cause is not one commit but the sum of the day's edits; a frequency measurement
//! of the fall in `dense_cadence` (5 runs per point): base `abbd553` **0/10**, already at
//! `0e83b1c` (adaptive RTT returned to the retry path, retry interval
//! 6.05 → 1.0 s) **3/5**, then a plateau of 2..3/5, and at `52314c6` (`A5-PULL`,
//! first contact no longer waits for the poll tick) **5/5**: deterministic.
//! Therefore the dense arm was moved to **64 KB**: the same margin the scene
//! had at 32 KB before the edits (9/12), and not an
//! If the margin disappears again, the safeguard in `dense_cadence_…` will say so, and the correct
//! answer is again
//! "tighten the scene", not "loosen the threshold".
//!
//! **Recalculation 2026-09-01: the same thing for the second time: the safeguard spoke up.**
//! The dense arm at 64 KB started delivering everything; the answer is again "tighten the scene".
//! The instrument was redone: **one run = one process**. The scene at a fixed
//! seed is NOT deterministic in delivery (`SIM-DET-RNG`: `OsRng` in the crypto path
//! plus the `HashMap` order), so a sweep of nine points inside one process is
//! a spoiled instrument: its points are not independent, and my first measurement gave
//! 0.750 at 128 KB where an independent one gives 0.848.
//!
//! | body | delivery 2026-08-07 | delivery 2026-09-01 |
//! |------|---------------------|---------------------|
//! | 64 KB | 0.667..0.750 | **1.000 exactly in 20 of 20: no overload** |
//! | 128 KB | — | **0.750..0.917, mean 0.848; 12/12 never in 40** |
//! | 160 KB | — | 0.750..0.833, mean 0.763 (N=20, 12/12: 0) |
//! | 192 KB | — | 0.583..0.750, mean 0.675 (N=20, 12/12: 0) |
//!
//! The dense arm was moved to **128 KB**, and the choice here is **not by margin but by
//! construction**. The margin would call for 160 KB: its mean 0.763 is exactly the
//! same level to which the scene was tightened last time. But 160 KB is LARGER than
//! the single body, and then size again becomes a legitimate explanation for the
//! difference, but the test exists exactly to rule it out. The constraint,
//! follows from this, and which was not written down before: **a dense body must not
//! must not exceed the single one**. Among sizes ≤ 128 KB, the only overloaded one is
//! overloaded: 128 KB itself, and the contrast becomes stronger than before:
//! the body is now **the same**, only the cadence differs.
//! The cost is named honestly: the observed maximum is 11/12, i.e. a margin of one
//! message, and at 0 of 40 the upper bound of the frequency of "12/12" ≈ 7% (95%).
//! The next tightening follows the same rule and the same order: first
//! raise the SINGLE body (together with its thresholds `bytes_on_wire` and `p50_ms`,
//! which were taken at 128 KB), and only then the dense one.
//! **What exactly sped up the channel that night is NOT measured here.** Last time the
//! cause was named "the sum of the day's edits"; I did not repeat this as a conclusion.
//! But the alarming half of the disjunction from the safeguard itself ("either the channel
//! became faster, or the scene stopped being overloaded") was cheap to close,
//! it is closed by an instrument, not by reasoning: the loss model is **alive**. Measurement on
//! this same scene, 3+3 runs: the share of lost frames **4.53..4.65%** at 64 KB
//! and **5.05..5.25%** at 128 KB, against the calculated ≈5.9% on a Resource part from
//! the scene header, and not a single zero. At the same time `resource_tx_started` = **12
//! for 12 sends** at both sizes, i.e. there are no transfer restarts at all.
//! So delivery grew because the channel stopped losing work, not because it
//! stopped losing frames.
//!
//! **2026-10-21, TASK-437: the contrast is gone, and no body brings it back.**
//! The receiver now asks again for a lost part as soon as the round's last part
//! is in, instead of waiting for the part timeout. A single 128 KB body went from
//! p50 36 133 ms to 21 330 ms (3 and 5 runs, every run alike). The dense arm
//! at 128 KB went from 8..9/12 (3 runs, fix switched off) to 11..12/12 (12/12 in
//! 11 of 20 runs; 11/12 is the floor in 30 runs). The guard said so in its own
//! words ("either the channel got faster…").
//!
//! Recalibration by the rule above, one run per process, cadence 15 s, the same
//! body in both arms, pre-registered: single 20 of 20 whole AND dense below
//! 12/12 in 20 of 20.
//!
//! | body | single (N=20) | dense (N=20) |
//! |------|---------------|--------------|
//! | 192 KB | 1/1, ×1.40 air (N=5) | 12/12 in 9 of 20 |
//! | 256 KB | 1/1 in 20, ×1.35 air | 12/12 in 3 of 20; 9..11 otherwise |
//! | 320 KB | **0/1 in 20** (×1.32 air) | — |
//!
//! No size passes: the dense arm stays overloaded only where the single body no
//! longer arrives inside the run window (why 320 KB does not arrive is not
//! examined here). A denser cadence does not help either: 10 s gave 18/18 in 10
//! of 20, 5 s lost only the last sends of the run. So the premise "at the 15 s
//! cadence a large body does not get through" is refuted by TASK-437, and the
//! dense test now guards the new known instead: the dense arm delivers no worse
//! than its measured floor, less one message (see the test).
//!
//! The scene is not deterministic between processes at a fixed seed: the
//! `SIM-DET-RNG` note above (`OsRng` in the crypto path and the `HashMap`
//! order) is the likely source; not re-examined (UNCONFIRMED).

use min_node::sender::SECURE_BODY_LXMF_MAX;
use min_sim::{load_scenario_str, run_once, LoadedScenario, PktCtx, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/long_body.toml");

struct Outcome {
    sent: u64,
    delivered: u64,
    ratio: f64,
    tx: std::collections::BTreeMap<PktCtx, u64>,
    /// Sum of `pq_bundle_pull_started` over the nodes: the scene must keep it at zero.
    bundle_pulls: u64,
    /// `PKT-F20`: how many TIMES the body went out as a new Resource.
    tx_started: u64,
    /// Bytes on the wire: the cost of delivering this body.
    bytes_on_wire: u64,
    /// `PKT-F6c`: median e2e latency, **virtual** ms of the scene. It does not depend on the
    /// build profile (paused clock), so it is usable as a threshold.
    p50_ms: u64,
}

fn run_scene_with(mutate: impl FnOnce(&mut LoadedScenario)) -> Outcome {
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
    Outcome {
        sent: e2e.sent,
        delivered: e2e.delivered,
        ratio: e2e.delivery_ratio,
        tx: out.summary.transport.tx_by_ctx.clone(),
        bundle_pulls: out
            .summary
            .node_metrics
            .iter()
            .map(|m| m.pq_bundle_pull_started)
            .sum(),
        tx_started: out
            .summary
            .node_metrics
            .iter()
            .map(|m| m.resource_tx_started)
            .sum(),
        bytes_on_wire: out.summary.transport.bytes_on_wire,
        p50_ms: e2e.latency.as_ref().map(|l| l.p50_ms).unwrap_or(u64::MAX),
    }
}

fn count(o: &Outcome, ctx: PktCtx) -> u64 {
    o.tx.get(&ctx).copied().unwrap_or(0)
}

/// A gate on the setup itself: the scene's body must be ABOVE the threshold, otherwise it
/// silently stops checking the Resource path and turns into one more scene
/// about a short message. It is checked against the real `min-node` constant, not
/// a number: if the threshold is raised, the test will say so, rather than lie.
#[test]
fn scene_body_is_over_the_single_packet_gate() {
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    let payload = match loaded.scenario.workload {
        min_sim::Workload::Uniform { payload_bytes, .. } => payload_bytes,
        other => panic!("the scene is built for a uniform workload, not {other:?}"),
    };
    assert!(
        payload > SECURE_BODY_LXMF_MAX,
        "payload_bytes = {payload} does not exceed SECURE_BODY_LXMF_MAX = {SECURE_BODY_LXMF_MAX}: \
         the body goes as one packet, and the scene stops exercising the secure Resource"
    );
}

/// The second setup gate: the PQ bundle pull travels as the same Resource, and its
/// parts would land in the same counters as the body's parts. Then "secure-Resource
/// runs" would become unverifiable: it is unclear whose parts these are.
#[test]
fn scene_has_no_bundle_pull_to_pollute_resource_counters() {
    let o = run_scene_with(|_| {});
    assert_eq!(
        o.bundle_pulls, 0,
        "a bundle pull happened in the scene ({} times) — so known_peers stopped \
         seeding, and the Resource counters no longer refer to the body",
        o.bundle_pulls
    );
}

/// The main claim: a long body really travels as a Resource OVER THE AIR,
/// not as a single packet and not as a refusal. Before this scene the path was covered only
/// by 2-node e2e tests without a medium model.
#[test]
fn long_body_travels_by_secure_resource_over_the_air() {
    let o = run_scene_with(|_| {});
    assert_eq!(o.ratio, 1.0, "delivered {}/{}", o.delivered, o.sent);
    let (adv, part, prf) = (
        count(&o, PktCtx::ResourceAdv),
        count(&o, PktCtx::ResourcePart),
        count(&o, PktCtx::ResourceProof),
    );
    assert!(
        adv > 0 && part > 0 && prf > 0,
        "secure Resource did not run: ADV={adv} part={part} PRF={prf}. \
         The body went by some other path (single-packet? refusal?)"
    );
    // One transfer per message: otherwise the counters speak of restarts,
    // not of the body. The upper bound is generous: ADV retransmit is legitimate.
    assert!(
        adv >= o.sent,
        "ADV ({adv}) is less than the number of sends ({}) — some messages did not go \
         as a Resource",
        o.sent
    );
}

/// A large body: 32 KB as a single send. Here `resource_hmu` (0x04) is
/// executed for the first time: the hash map is exhausted only on such a transfer,
/// and in all 27 earlier scenes this cell was empty.
#[test]
fn single_large_body_arrives_and_exercises_hashmap_update() {
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = 32 * 1024;
            // Longer than the run window ⇒ exactly one send. Without this the scene measures
            // queue overflow, not the body size (see the header).
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(o.sent, 1, "expected exactly one send, got {}", o.sent);
    assert_eq!(
        o.ratio, 1.0,
        "32 KB single-send did not arrive: {}/{}",
        o.delivered, o.sent
    );
    assert!(
        count(&o, PktCtx::ResourceHmu) > 0,
        "HMU did not run even at 32 KB — either the hash map stopped \
         running out, or the transfer went by another path. tx = {:?}",
        o.tx
    );
}

/// `PKT-F20`: one send, one transfer, not nine.
///
/// Until the gate existed, the delivery tick (every 10 s) re-encrypted the body and
/// started a **new** Resource over the one in flight, without cancelling the previous. At 128
/// KB,
/// which travel ~87 s, this gave nine parallel copies of one body:
/// `res_tx_started` = 9, `resource_adv` = 11, parts on the air ×4.4 the body.
///
/// The threshold 3 (not 1) is deliberate. The gate holds only the MOVING transfer;
/// a transfer stuck at zero must be overtaken by a retry, and one or two such overtakes in a
/// scene with
/// losses are legitimate. Nine is no longer an overtake but a storm.
#[test]
fn one_send_is_one_transfer_not_a_storm_of_restarts() {
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = 128 * 1024;
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(
        o.sent, 1,
        "the scene must send exactly once, was {}",
        o.sent
    );
    assert!(
        o.tx_started <= 3,
        "the body re-sent {} times for ONE send — the delivery-tick gate \
         stopped holding the ongoing transfer. ADV on air: {:?}",
        o.tx_started,
        count(&o, PktCtx::ResourceAdv)
    );
}

/// `PKT-F6c`: **fast part retry is a lever, not an ornament.**
///
/// The history that makes exactly this guard necessary. The adaptive part timeout
/// (`part_rtx_timeout_for_rtt` = `max(2·RTT, MIN_PART_RTX_TIMEOUT)`) was once
/// written and was NOT executed: LRRTT was sent only from the PQ-Link branch, which
/// has no production entry, so the link's RTT was always unknown and
/// Resource everywhere took the conservative 6 s. The mechanism returned to the path
/// (`PKT-F6b`/`0e83b1c`), and what must be guarded is exactly reachability: it can be removed
/// again silently, and it would show only as latency.
///
/// **Measurement, 5 seeds × 3 arms, 128 KB single send** (median
/// [min..max]): HEAD · clamp raised to 6.0 · adaptive path off:
///
/// | arm | p50, ms | delivery |
/// |------|---------|----------|
/// | HEAD | **26 191** [24 126..46 072] | 1.000 on all five |
/// | clamp 6.0 | 151 121 [0..175 438] | **0.000 on one seed** |
/// | adaptive off | 158 129 [0..188 094] | **0.000 on one seed** |
///
/// The two slow arms matched, and this is not a discovery but arithmetic: while
/// `2·RTT < 6 s`, `max(2·RTT, 6.0)` IS `PART_RTX_TIMEOUT`, i.e. on
/// these scenes "the clamp value" and "reachability of the adaptive path" are ONE
/// lever, not two. They could be told apart only at RTT > 3 s.
///
/// The 90 s threshold was taken between the arms (twice the worst HEAD seed's 46 s and
/// half the slow 151 s), not from the desired value.
#[test]
fn dense_body_needs_fast_part_rtx() {
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = 128 * 1024;
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(o.delivered, 1, "the body must arrive whole");
    assert!(
        o.p50_ms <= 90_000,
        "128 KB took {} ms (threshold 90 000). Measurement of three arms: with fast retry \
         24..46 s, without it 151..188 s and one non-delivery out of five seeds. \
         Check whether LRRTT dropped out of the classic establish — then the RTT \
         of the link is unknown again and the Resource takes a conservative 6 s \
         (`part_rtx_timeout_for_rtt(None)`).",
        o.p50_ms
    );
}

/// `PKT-F20`: the cost in bytes, not in counters.
///
/// Measurement before the edit (5 seeds, medians): 32 KB → 122 KB, 64 KB → 218 KB,
/// 128 KB → **805 KB** with a body of 131 072 B, i.e. ×6.1. After: 324 KB,
/// intervals [658828..994246] and [185696..335065] **do not overlap**.
///
/// The ceiling in the test is taken from the MEASUREMENT (×4 against the measured ×2.5), not
/// from the desired
/// ×1.1: the remainder is explained by session setup, the scene's announces and
/// legitimate retransmits at `p_frag` = 0.02. The test guards against a return of the storm,
/// and does not pretend that there is no overhead any more.
#[test]
fn a_long_body_costs_single_digit_multiples_of_itself_not_sevenfold() {
    const BODY: u64 = 128 * 1024;
    let o = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform {
            payload_bytes,
            period_ms,
            ..
        } = &mut loaded.scenario.workload
        {
            *payload_bytes = BODY as usize;
            *period_ms = loaded.scenario.duration_ms + 20_000;
        }
    });
    assert_eq!(o.ratio, 1.0, "delivered {}/{}", o.delivered, o.sent);
    assert!(
        o.bytes_on_wire < BODY * 4,
        "body {BODY} B cost {} B of air (×{:.1}) — the cost returned to the level \
         before PKT-F20. Transfer starts: {}",
        o.bytes_on_wire,
        o.bytes_on_wire as f64 / BODY as f64,
        o.tx_started
    );
}

/// TASK-437: messages more than the floor this arm reaches since the early
/// re-request, less one message of margin. Measured 2026-10-21, 30 runs of one
/// process each: 11/12 or 12/12, never lower. Before TASK-437: 8..9/12.
const DENSE_DELIVERED_FLOOR: u64 = 10;

/// The dense arm: the same 128 KB body as the single send above, but every
/// 15 s (the scene's default cadence).
///
/// Until TASK-437 this test pinned the opposite: at this cadence the large body
/// did NOT all arrive (8..9/12 and earlier 0.750..0.917), which kept "it is the
/// load, not the size" apart from "the long body does not work". The early
/// re-request made the channel fast enough that the scene stopped being
/// overloaded, and no body size brings the contrast back with the single arm
/// still arriving (the table in the module header). The guard now holds the new
/// known: a dense run of large bodies gets through, and a return to the old
/// floor — the channel losing work again, as it did before TASK-437 — turns it
/// red.
#[test]
fn a_dense_cadence_of_large_bodies_gets_through() {
    let dense = run_scene_with(|loaded| {
        if let min_sim::Workload::Uniform { payload_bytes, .. } = &mut loaded.scenario.workload {
            // Exactly as much as the single arm above sends.
            *payload_bytes = 128 * 1024;
        }
    });
    assert!(
        dense.sent >= 12,
        "proof of execution: the scene sent {} messages, the floor is set for 12",
        dense.sent
    );
    assert!(
        dense.delivered >= DENSE_DELIVERED_FLOOR,
        "dense cadence delivered {}/{}, floor {DENSE_DELIVERED_FLOOR}: the channel \
         loses work again (before TASK-437 this arm gave 8..9/12; since, 11..12/12)",
        dense.delivered,
        dense.sent
    );
}
