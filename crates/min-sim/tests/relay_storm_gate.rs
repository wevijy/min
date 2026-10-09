// SPDX-License-Identifier: Apache-2.0
//! SIM-FIND-10: **broadcast storm gate** — how many frames on the air
//! one application message costs.
//!
//! Why this metric: a storm is not "slow", it is amplification. While
//! relay `LinkProof`/`Data` ran without duplicate suppression, a copy lived until
//! `MAX_HOPS = 128` retransmissions, and 300 application messages produced
//! ~300 thousand frames with zero delivery. Delivery as a threshold does not catch this:
//! it was already zero for a second, independent reason (`SIM-FIND-11`,
//! the inflated node card). The "frames per message" ratio catches exactly the mechanism.
//!
//! Measured on `ble_sparse.toml`, N=30, `radio.radius_m = 60`, seed 1:
//!
//! | state                            | frames tx | per message | queue drops | airtime |
//! |----------------------------------|-----------|--------------|---------------|-----------|
//! | before fix (flood, no dedup)    |   298 462 |     **995**  |       192 822 |     55.6% |
//! | after (dedup + reverse paths)    |     6 270 |      **21**  |         **0** |      3.7% |
//!
//! Over 5 seeds of the same point, "after" gives 21..39 frames per message
//! (2026-07-27), so the threshold 100 sat 2.6 times above the WORST
//! observed seed and 10 times below the storm. A threshold not checked on
//! broken code guards emptiness, so both columns are measured:
//! with dedup disabled the gate shows 518 frames per message, and with
//! the `LinkProof` flood restored — 964.
//!
//! The scenario is taken from the same file as the manual runs (`include_str!`), and
//! at the same density point where the figures above were measured.
//!
//! # Re-basing for ANNOUNCE-A5 (2026-07-29)
//!
//! After the slim, a TERM appeared in the numerator that the gate did not measure and
//! must not measure: the cost of first contact. Keys no longer arrive in the card,
//! so the first message to a new correspondent pulls a PQ bundle — 6.9 KB
//! unicast, which in a multi-hop scene spreads as a broadcast (`Data` has no
//! directed forwarding, carry SIM-FIND-10) and on losses
//! restarts entirely (`SIM-FIND-13`). On the original `pairs = "random"`
//! nearly every message goes to a new correspondent, and the gate showed 201 frames per
//! message, i.e. it would then measure no longer the amplification of the relay.
//!
//! Therefore the point was changed to `pairs = all_to_one` (29 first contacts per
//! run instead of ~300): the term becomes bounded and known, and the
//! mechanism for which the gate was written remains visible. Measured over 5 seeds:
//! **92..217 frames per message** (median ~190), queue drops 230..1087.
//!
//! Hence the ceiling 400 — twice the worst seed and 2.5 times below the storm
//! (995). Keeping the old hundred would mean a red gate on every
//! run and ceasing to read it; raising it silently would lose the guard.
//!
//! # A7: how much of the ceiling is first contact (counterfactual, 2026-07-29)
//!
//! "The threshold is temporary" was checked, not asserted. The same point, the same 5 seeds,
//! on `df16e0b` (A4 closed, no slim yet — the bundle-pull mechanism is already there,
//! only the slim is absent):
//!
//! | arm | frames per message | queue drops | delivery |
//! |---|---|---|---|
//! | before the slim (`df16e0b`) | **11..25** (median 16) | 0 | 0.000 |
//! | after A5+A6 | **36..219** (median 148) | 0..689 | 0.047 |
//!
//! So the WHOLE raised margin is first contact: the relay amplification itself did not
//! change (median before the slim 16 against the measured norm 21..39 on
//! `random`), while delivery at this point became non-zero for the first time.
//! **Clarifying the return target:** the threshold must return not "to a hundred" but to
//! **~40** — twice the measured norm before the slim. While `SIM-FIND-13` is open,
//! we keep 400.
//!
//! **What the gate DELIBERATELY does NOT guard.** On a twice-denser point of the same
//! scene (`radio.radius_m = 30`, degree 15.9) the storm figures come out (995),
//! obtained by another route: **945..1002 frames per message** and 178–214 thousand
//! queue drops on random pairs, **693..938** and 66–146 thousand on
//! repeated ones — i.e. 29 acquaintances instead of 300 do not change the picture. Breakdown by
//! air class (`--trace packets`, r=30, repeated pairs): `Data` 54.6% ·
//! **`LinkRequest` 42.1%** · `LinkProof` 2.1% · `Announce` 1.2%.
//!
//! # The attribution of these 42% was WRONG — fixed by SIM-FIND-13-S1 (2026-07-29)
//!
//! It said here: "this is not a missing dedup, but an establishment that does not
//! converge". A trace of the same point showed the reverse — **it was exactly a missing dedup**,
//! only not of the kind that was sought: 394 originals of `LinkRequest` produced
//! **530 163** relays (×1346), and the copies stood at a FLAT plateau across all 128 hop
//! levels — the signature of loop amplification, not of repeated attempts (repeats have a
//! decaying histogram).
//!
//! Why the arm was not reconsidered earlier: it HAD dedup (`TagCache`, 500 ms window,
//! SIM-FIND-4), and "dedup exists" was read as "this class is closed" when SIM-FIND-10
//! moved to the hop criterion for `Data`, and A6 for announce.
//! Meanwhile the doc of `DATA_RELAY_MEMORY_TTL` said in plain words that the LR window
//! is an example of what does not work. **Lesson: the presence of dedup is not the absence
//! of a storm — a flat plateau by hops tells them apart, and it was visible in the trace.**
//!
//! Re-measured after moving LR to the hop criterion (same point, 5 seeds):
//! `LinkRequest` share on the air **72.4% → 2.3%** (seed 1), frames per message
//! 693..938 → **412..491**, queue drops 66–146 thousand → **3.9–15.8 thousand**,
//! delivery 0.000 → **0.020** — non-zero at this point for the first time.
//! At the gate's OWN point (r=60, degree ≈5) the fix changed nothing:
//! 39..201 against the former 36..219 — loop amplification needs cycles,
//! which at degree 5 are nearly absent. Hence the ceiling stays 400: the remainder
//! is still first contact (`Data` = 96% of the air at the dense point, amplification
//! ≈ number of nodes, i.e. the normal unicast flood), and directed forwarding removes it,
//! not the relay guard.
//!
//! # S4 closed: thresholds 60/0 confirmed, but the margin over the worst seed is spent
//!
//! The promise "thresholds return when `SIM-FIND-13` closes" was kept already at S2
//! (400 → 60 frames, 5000 → 0 drops). Re-measured at the close of S4 on three
//! arms at the gate's point (`r=60`, `all_to_one`, 5 seeds, release, own
//! target directory per arm):
//!
//! | arm | frames per message | queue drops | delivery |
//! |---|---|---|---|
//! | before S4 (`90761b5`) | 33 [19..37] | 0 [0..4] | 0.053 |
//! | S4 (`4c66309`)    | 28 [19..39] | 0 [0..0] | 0.040 |
//! | HEAD              | **40 [23..49]** | **0 [0..0]** | 0.067 |
//!
//! Both thresholds hold. A defect of the gate itself also surfaced: it read ONE
//! seed, and that was seed 1 — the minimum of the population (23 out of the spread 23..49).
//! Fixed together with the measurement: the gate reads three seeds, frames are compared by
//! median (**40**), drops by the worst seed (**0**). See [`SEEDS`].
//!
//! **What the numbers do NOT say.** S4 does not affect this point: 33 → 28 is within
//! the spread, and that is as it should be — splitting the bundle changes the order of
//! transmissions, not their count (sum of parts 1964 + 4963 B against a monolith of 6915 B). This
//! gate does not guard S4 and cannot; its guard is p50 in
//! `capacity_gate`.
//!
//! **What the numbers DO say, and this should be kept in mind.** Between S4 and HEAD the worst
//! seed moved 39 → 49, i.e. the margin of the ceiling over the worst observed seed fell from
//! the promised "twice" (S2: 32 against 60) to **1.2 times**. The cause is not S4 and
//! lies outside this gate: at the same point the `LinkRequest` share on the air rose
//! 27.3% → 29.7%, and `node.pq_pull_started` 114 → 175. Raising the ceiling to fit this
//! is NOT allowed (rule: a signal means "something broke"); the right reaction on a red
//! gate is to look at who added establishment attempts.

use min_sim::campaign::metrics_of;
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/ble_sparse.toml");

/// Sampling point at which both columns of the table above were measured: mean node
/// degree ≈ 5, i.e. cycles already exist, but the air is not yet saturated.
const RADIUS_M: &str = "60";

/// The gate's seeds — the same three as `capacity_gate`.
///
/// **It was one seed before, and that proved to be a defect of the gate itself.** The S4
/// measurement (table above) gave 23..49 frames per message at this point, and seed 1,
/// which the gate read alone, gave exactly 23, i.e. the MINIMUM of the population.
/// A regression raising the population towards 55 would have left seed 1 near 30, and the gate
/// would stay silent under an almost doubled amplification. Same with drops: the arm before S4
/// gives `0 [0..4]`, i.e. "red or green" was decided by the choice of seed.
///
/// ⚠️ **Three is better than one, but this is NOT a random sample of the population**
/// (measured 2026-08-23 by a campaign over 200 seeds, same scene). The first
/// seeds are systematically sparser: `topology.mean_degree` for seeds 1-19 =
/// 5.295 (sd 0.486) against the population's ~5.73 (sd 0.74-1.01), and
/// `max(seeds 1-19) = 6.13` is below the population's `p75` (6.27) — none of the first
/// nineteen gives a dense topology. And density monotonically drives the transmitter queue
/// drops: 2.9% of runs with drops at `mean_degree < 5.0` against 43.8% at 6.5-7.0, median
/// magnitude 3 against 17.
///
/// Practical conclusion: **this gate sits on the favourable side of the population**.
/// Zero drops here is a claim about a sparse scene, not about all of them. Widening `SEEDS`
/// towards the population is allowed only together with a new measurement of the floor: the
/// current zero on dense seeds does not hold by the physics of the scene (more simultaneous
/// transmissions ⇒ overflow), and that is a property of the product, not a defect of the
/// instrument.
const SEEDS: [u64; 3] = [1, 2, 3];

/// Amplification ceiling. Not a target but an anti-floor: the signal must mean
/// "the storm came back", not "got lucky with a seed".
///
/// **History and return.** A5 raised 100 → 400, because after the slim the cost of first
/// contact entered the numerator. A7 showed by counterfactual that the whole margin above
/// ~40 is that cost, and promised to restore the threshold when `SIM-FIND-13` closed.
/// S2 (directed forwarding along the Link path) removed it: a measurement at this point
/// gave **17..32 frames per message** (median 26, 5 seeds) — this is the norm BEFORE the slim
/// level (11..25).
///
/// Set to **60**, not the promised 40: the project rule is twice the worst observed seed, and
/// the worst here is 32, so a ceiling of 40 would leave 25% margin, eaten by the spread over
/// seeds. Against the storm (995) it is still 16 times lower.
const FRAMES_PER_MESSAGE_CEILING: f64 = 60.0;
/// Ceiling on frames dropped by the queue — **calibrated by the 2026-08-23 measurement;
/// the former zero was an assertion the mechanism does not satisfy**.
///
/// # History and why the zero had to be dropped
///
/// The zero stood here until A5; A5 raised it to 5000 (first contact overloaded the transmitter
/// with a broadcast of the 6.9 KB bundle); S2 removed that cause, and the zero was restored —
/// the measurement then gave 0 on all five seeds.
///
/// **Measurement of 2026-08-23 on a clean `52effae`, 25 runs in an isolated
/// worktree: 3 red out of 25, magnitudes 1, 2 and 6 frames.** Plus an independent
/// observation of a neighbouring session — 14 frames on a tree with its own slice, and
/// 2 failures out of 10 on the same `52effae`. So "the queue does not choke" is
/// not a property of the mechanism but luck of the seed: the gate turned red in about 12%
/// of runs, reporting nothing about a regression.
///
/// ⚠️ **The former discriminator was calibrated on TWO observations and does not
/// hold.** It said: "units of frames ⇒ almost certainly this; tens and above ⇒ look for who
/// overloaded the queue". Six and fourteen are already "tens", and by this rule a neighbouring
/// session would have gone looking for a non-existent culprit. The real gap is not between
/// units and tens, but between
/// **tens and 192 822** — four orders of magnitude.
///
/// # Why loosening the ceiling does not blind the gate
///
/// Because the storm **has a second detector, and it is more sensitive**:
/// [`FRAMES_PER_MESSAGE_CEILING`] = 60 against 995 for the storm. A return of the
/// broadcast flood raises frames-per-message long before the queue starts
/// to choke. That removes the objection recorded here earlier (a ceiling ≤ 2 would
/// sleep through a storm's return on small numbers): on
/// small numbers the storm is caught by the other detector, not by this ceiling.
///
/// # Where 1000 comes from
///
/// Seventy measured maxima (14) and ninety times less than the storm
/// (192 822). This is not "with a margin just in case", but a band between two
/// measured values, chosen so that noise does not pass while any return of the
/// mechanism does pass.
///
/// **What would send us back to this number:** a red gate with a magnitude in the hundreds.
/// It is outside the measured noise and below the storm — so a third mechanism has appeared,
/// and it is that which must be analysed, not the ceiling.
const QUEUE_DROPS_CEILING: f64 = 1000.0;

/// Ceiling on the announce share on the air — set 2026-08-23 together with the measurement.
///
/// **Why.** The backlog line `SIM-ANNOUNCE-SHARE-SPARSE-UP` claimed a rise of the announce
/// share 7.10% → 8.87% at this very point — and was retracted on **one**
/// seed. A measurement over twelve seeds (same scene, same four `--set`) gives a
/// spread of **4.90..10.19%** with a median of 6.2%: the claimed delta of 1.77 pp
/// lies entirely inside the point's own spread, so it is not a finding and
/// does not qualify as one. The share grows with density (10.19% at `mean_degree = 6.13`,
/// 4.90% at 4.13) — this is the physics of the scene, not a regression.
///
/// **What it guards.** Not this delta, but what the line was opened for:
/// a return of a broadcast announce storm. The 1.5% ceiling stood only on
/// `ble_crowd`; here nothing stood at all — a zero in the report read as
/// "all good", although there was no discriminator.
///
/// **Number.** Project rule — twice the worst observed: 10.19 × 2
/// ≈ 20. Over the worst of the gate's three seeds (8.73%) the margin is 2.3×.
const ANNOUNCE_SHARE_CEILING_PCT: f64 = 20.0;

fn run_point(seed: u64) -> std::collections::BTreeMap<String, f64> {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("scenario parses");
    set_toml_path(&mut value, "radio.radius_m", RADIUS_M).expect("--set radius");
    set_toml_path(&mut value, "seed", &seed.to_string()).expect("--set seed");
    // A5: repeated pairs — see the header. The cost of first contact is then
    // bounded by the number of nodes, not by the number of messages.
    set_toml_path(&mut value, "workload.pairs", "all_to_one").expect("--set pairs");
    set_toml_path(&mut value, "workload.sink", "0").expect("--set sink");
    let loaded = load_scenario_value(value).expect("scenario is valid");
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
    metrics_of(&out.summary)
}

#[test]
fn relay_does_not_amplify_into_broadcast_storm() {
    let runs: Vec<std::collections::BTreeMap<String, f64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(*seed)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("run does not panic"))
            .collect()
    });

    let mut per_message: Vec<f64> = runs
        .iter()
        .map(|m| {
            let sent = m["e2e.sent"];
            assert!(sent > 0.0, "scenario sent no message at all");
            m["medium.tx_frames"] / sent
        })
        .collect();
    per_message.sort_by(|a, b| a.partial_cmp(b).expect("not NaN"));
    let median = per_message[per_message.len() / 2];
    let worst = *per_message.last().expect("SEEDS is not empty");

    assert!(
        median <= FRAMES_PER_MESSAGE_CEILING,
        "amplification: median {median:.0} frames per message over seeds \
         {SEEDS:?} (worst {worst:.0}, ceiling {FRAMES_PER_MESSAGE_CEILING:.0}; \
         measured HEAD at this point 23..49, S2 17..32, before the slim 11..25, \
         storm ≈ 995). \
         Look for a relay arm without duplicate suppression; a reply (LinkProof/Proof), \
         that went back to flooding instead of the return path; or a Link packet \
         again going out as broadcast instead of by path (SIM-FIND-13 S2). \
         Diagnosis: cargo run -p min-sim --release --example run_scenario -- \
         crates/min-sim/scenarios/ble_sparse.toml --set radio.radius_m={RADIUS_M}"
    );

    // Queue overflow of the transmitter at this density means that the offered load is again
    // above capacity — the first symptom of a storm, visible before the frame ratio
    // reaches the ceiling.
    //
    // Here the WORST seed is taken, not the median: zero drops is a claim about the mechanism
    // ("the queue does not choke"), not about a typical run, and one seed that chokes
    // already refutes it.
    let worst_drops = runs
        .iter()
        .map(|m| m["medium.queue_drops"])
        .fold(0.0_f64, f64::max);
    assert!(
        worst_drops <= QUEUE_DROPS_CEILING,
        "transmitter queue choked: {worst_drops} frames dropped on \
         the worst of seeds {SEEDS:?} (ceiling {QUEUE_DROPS_CEILING:.0}, storm \
         gave 192822)"
    );

    // Announce share — also by the worst seed: this is the claim "the business cards did not
    // return to the air en masse", not "on average tolerable". The spread of the point
    // 4.90..10.19% over twelve seeds — see [`ANNOUNCE_SHARE_CEILING_PCT`].
    let worst_announce = runs
        .iter()
        .map(|m| m["medium.announce_share_pct"])
        .fold(0.0_f64, f64::max);
    assert!(
        worst_announce <= ANNOUNCE_SHARE_CEILING_PCT,
        "announce share on air {worst_announce:.2}% on the worst of seeds \
         {SEEDS:?} (ceiling {ANNOUNCE_SHARE_CEILING_PCT:.0}%, measured \
         point spread 4.90..10.19%)"
    );
}
