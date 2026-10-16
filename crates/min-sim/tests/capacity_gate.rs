// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P2 S6: **capacity gate**: the "crowd → delivery" curve must stay above the threshold.
//!
//! Why a test and not a report: before it, a capacity drop was spotted by eye on a
//! one-off run, i.e. at best weeks later, at worst in the field. Here a protocol change
//! that drops a small crowd fails `cargo
//! test`.
//!
//! **Thresholds are a FLOOR, not a target.** They sit well below the observed median:
//! a signal must mean "we broke it", not "lucky with the seed".
//!
//! # Re-baselining ANNOUNCE-A7 (5 seeds, release, 2026-07-29)
//!
//! The curve was re-measured after A5 (business card 7008 → 187 B) and A6 (dedup of
//! announce relaying), and not as "before/after from memory" but as a **counterfactual**:
//! arm was run on `df16e0b` (A4 closed, no slim yet) with the same scenario,
//! the same seeds and the same medium model (the diff of `medium.rs` between the arms
//! comments only). The bundle-pull mechanism in the counterfactual is ALREADY present
//! brought by A4), so the difference between the arms is exactly the slim.
//!
//! Delivery, median of 5 seeds, `before slim → after`:
//!
//! | N | acquaintances (`all_to_one`) | strangers (`random`) |
//! |---|---|---|
//! | 5 | 0.500 → **0.997** | 0.993 → 0.993 |
//! | 10 | 0.223 → **0.997** | 0.917 → 0.843 |
//! | 15 | 0.210 → **0.780** | 0.797 → **0.487** |
//! | 20 | 0.150 → **0.570** | 0.693 → **0.257** |
//! | 40 | 0.047 → **0.217** | 0.487 → **0.100** |
//! | 80 | 0.047 → 0.037 | 0.290 → **0.057** |
//!
//! **The slim neither improved nor worsened capacity: it moved the cost.** Where
//! conversation partners repeat, the network grew 2–4.5 times and the knee moved from "already
//! at five" to 10–15 people. Where each message goes to a new person, it dropped by as
//! person, it dropped by as many times: keys no longer arrive in
//! the business card at someone else's expense, and first contact costs a PQ-bundle pull (6.9 KB
//! as unicast versus 128 B of payload, `SIM-FIND-13`).
//!
//! Hence three gate points: `random` at N=15 guards the cost of acquaintance,
//! `all_to_one` at N=15 guards the steady-state capacity, N=5 guards "connectivity
//! works at all" (labels clarified below, §S4: by the time the last slice of
//! `SIM-FIND-13` closed, the regimes had swapped roles). Merging them into one number would mean
//! hiding one
//! behind another: before A7
//! exactly that happened: "the steady-state regime was improved by the slim" was deduced from a
//! comparison of `all_to_one` AFTER with `random` BEFORE, i.e. different scenes. The conclusion
//! survived, but was confirmed only now, when both arms are identical.
//!
//! Air occupancy at these points: N=5 — 2.7%, N=15 `random` — 13.3%,
//! N=15 `all_to_one` — 4.7%. Share of announce in the air: **0.25–0.62%** versus
//! 22–26% (strangers) and 9–11% (acquaintances) before the slim.
//!
//! # SIM-FIND-13 S2 did NOT shift this curve: checked with both arms
//!
//! Directed forwarding along the Link path (S2) radically cured multi-hop
//! scenes (`ble_sparse` r=30: occupancy 113% → 18%, delivery 0.02 → 0.26), but
//! ⚠️ — about "113%" see `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: both figures of this pair
//! were taken as a SUM of air times heard by a node, i.e. with double counting of overlaps, and the
//! of overlaps, and the value was then not bounded by one. With
//! 2026-09-01 occupancy is a union of intervals, so the pair
//! "113% → 18%" must not be quoted as percentages: only its SIGN is quoted
//! (a sixfold drop), which does not depend on the counting method. The gate itself
//! below sits on `full_mesh`, where overlaps are almost absent and both metrics
//! coincided (`ble_crowd` N=5: 0.02414 against 0.02487), and its thresholds the fix
//! did not move:
//! here it changed nothing: 5 seeds, `random` 0.987/0.833/0.410/0.323/
//! 0.113/0.053 against A7 0.993/0.843/0.487/0.257/0.100/0.057; `all_to_one`
//! 0.993/0.927/0.820/0.620/0.190/0.047 against 0.997/0.997/0.780/0.570/0.217/
//! 0.037. All deltas are within the spread across seeds.
//!
//! **The cause is structural, not "the fix was weak":** `ble_crowd` is full_mesh, i.e.
//! ONE broadcast domain where everyone hears everyone directly. There is nothing to route there:
//! the path to the addressee is always one hop. S2 removes unnecessary relaying by transit nodes,
//! and in this scene there are no transit nodes. So the crowd ceiling (10–15 acquaintances /
//! 5–10 strangers) is driven not by routes but by contention for the air and by the cost of first
//! contact. Do not infer from "S2 helped scene X" that it will help here too.
//!
//!
//! # SIM-FIND-13 S4: the split REMAINS, but both of its signs have flipped
//!
//! The split into two regimes was introduced as temporary: "while `SIM-FIND-13`
//! is open, first contact is dearer, later we will collapse it". The word "temporary" was removed
//! by a measurement, not by a deadline (the status of the `SIM-FIND-13` record itself is
//! tracked internally, here only the numbers). Counterfactual arm: a worktree at `90761b5`
//! (the S4 codec already exists, the WIRING does not yet: first contact pulls the 6915 B monolith),
//! after: `4c66309`; between the arms there is nothing except S4. Plus a third arm:
//! HEAD, to separate S4 from wave D. 5 seeds, release, medians:
//!
//! | N=15, `ble_crowd` | before S4 (`90761b5`) | S4 (`4c66309`) | HEAD |
//! |------------------------|---|---|---|
//! | `random`, delivery | 0.907 [0.867..0.953] | 0.960 [0.930..0.970] | **0.983** [0.957..0.993] |
//! | `random`, p50          | **1295** [288..1787] | 63 [63..77] | **50** [47..57] |
//! | `all_to_one`, delivery | 0.847 [0.713..0.993] | 0.853 [0.643..0.997] | **0.847**
//! [0.707..1.000] |
//!
//! **First refutation: the first-contact regime is no longer expensive: it is now CHEAPER
//! than the steady state** (0.983 against 0.847). A7's premise "strangers pay the pull,
//! acquaintances do not" ended at this point: the cost of acquaintance
//! went into the third digit, while `all_to_one` runs into ITS OWN limit: all 14 senders
//! address node 0, and the bottleneck there is the radio of one receiver, not the capacity
//! of the crowd. The point labels were therefore rewritten: `random` = load spread over the
//! crowd, `all_to_one` = concentration on one sink.
//!
//! **Collapsing them is still not allowed, for the same reason as in A7:** one number would
//! hide one bottleneck behind another. Only WHICH bottleneck, at which point, has changed.
//!
//!
//! **Second refutation: a delivery floor cannot guard S4.** The difference between the arms in
//! delivery (0.907 → 0.983) is smaller than the own spread of `random` in the old regime, and any
//! floor that is green on HEAD stays green on the counterfactual. The mechanism shows not in
//! delivery but in p50: 1295 ms against 50 ms, the separation is complete
//! (worst HEAD 57 ms against best counterfactual 288 ms).
//! Hence [`MID_CROWD_FIRST_CONTACT_P50_CEILING_MS`]: it is the guard of S4.
//!
//! Re-baseline (the second arm is the same call on the counterfactual tree from
//! "Re-baselining ANNOUNCE-A7" above: A4 closed, no slim yet):
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 \
//!     --sweep nodes=5,10,15,20,40,80
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 \
//!     --sweep nodes=5,10,15,20,40,80 \
//!     --set workload.pairs=all_to_one --set workload.sink=0
//! ```
//!
//! The test uses THE SAME scenario file as the manual runs
//! (`include_str!`): a gate that measures its own copy of the conditions guards
//! not what people actually run.

use std::collections::BTreeMap;

use min_sim::campaign::{metrics_of, Aggregate};
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/ble_crowd.toml");

/// Gate seeds. Three is a compromise: a single run is noisy by units of
/// percent (`SIM-DET-RNG`), five doubles the test time for the sake of a third digit.
const SEEDS: [u64; 3] = [1, 2, 3];

/// Small crowd: connectivity must work almost always.
const SMALL_CROWD: u32 = 5;
const SMALL_CROWD_DELIVERY_FLOOR: f64 = 0.90;
/// Medium crowd.
const MID_CROWD: u32 = 15;
/// Floor for the "every message to a new conversation partner" mode (`pairs = random`):
/// load is spread over the crowd, and it includes the cost of first contact.
///
/// **Returned from 0.35 to 0.85 when the word "temporary" was removed (S4).** 0.35
/// was set against the A7 measurement of 0.487 [0.403..0.540] and was promised as temporary:
/// it caught a collapse of the regime while the regime itself was down. The HEAD measurement is
/// **0.983
/// [0.957..0.993]** (5 seeds), so under the old floor a regression by 2.8 times would silently
/// pass.
/// regression by 2.8 times. A threshold that does not fire on a return to A7 guards
/// an empty set.
///
/// **Why the margin here is narrower than for [`MID_CROWD_STEADY_FLOOR`]** (0.85 with a
/// worst seed of 0.957 against 0.65 with a worst of 0.707): the margin is calibrated against
/// the point's OWN spread, and it differs by an order of magnitude between these two points:
/// 3.6 pp for `random` against 29 pp for `all_to_one`. A single rule "so many
/// percent off the worst" would give a dead threshold here and a red gate there
/// from node placement.
const MID_CROWD_FIRST_CONTACT_FLOOR: f64 = 0.85;
/// Ceiling of the median delay in the same regime: the guard PRECISELY of the S4 split of the
/// PQ bundle into parts A/B.
///
/// Why a separate metric and not a delivery floor: see the header. The split
/// reduces the BLOCKING part of acquaintance (1964 B instead of 6915 B), not the
/// total bytes: part B still travels, just in the background. On a crowd where the air is
/// not saturated this shows as the delay of the first message and is almost invisible as
/// delivery.
///
/// Measurement: HEAD 50 ms [47..57] (5 seeds; a repeat with `--jobs 1` gave 50 [46..55]),
/// counterfactual `90761b5` — 1295 ms [288..1787]. The 150 ms ceiling lies 2.6 times
/// above the worst HEAD seed and twice below the BEST seed of the counterfactual, i.e.
/// the gate turns red on a return of the monolith and does not turn red on the spread. Verified
/// with both arms: on `90761b5` this assert fails (`p50 1787 ms [289..2289]`),
/// on HEAD it passes.
///
/// **What it does not catch by itself.** The percentile is computed over DELIVERED
/// messages, so a regression that does not delay the first message but kills it by
/// [`min_node::pq_bundle_session::PQ_BUNDLE_PULL_TTL`] is not visible in p50. This hole is closed
/// not by it but by [`MID_CROWD_FIRST_CONTACT_FLOOR`]: while
/// delivery must be ≥ 0.85, "dying instead of waiting" can
/// hide no more than 15% of messages. The pair of thresholds works only
/// together: removing one while keeping the other is not allowed.
///
/// **The ceiling was raised 150 → 15000 ms and then returned.** Step 3
/// `LINK-PQ-DELIVERY-LEGS` upgraded the chat
/// Link to BUNDLE, and R pulled bundle I again although M3 had already proven its identity:
/// p50 across seeds 555 / 5295 / 6038 ms (release, `run_campaign`),
/// air 97–102 s. The fix preserves the M3-proven identity of a peer known from the
/// business card: `ToVerify` pulls 97 → 0 (seed 1), p50 56 / 68 / 60 ms, air
/// 73–77 s (release, 3 seeds). The counterfactual `90761b5` is a fixed commit,
/// its 1787 ms do not depend on HEAD, so 150 ms again separates a return of the
/// monolith from the spread.
const MID_CROWD_FIRST_CONTACT_P50_CEILING_MS: f64 = 150.0;
/// Floor of the "everyone writes to one" regime (`pairs = all_to_one`): first contact
/// is amortised, but the whole load converges on one receiver's radio.
/// A7 measurement 0.780 [0.697..0.997]; the same point BEFORE the slim (counterfactual `df16e0b`) —
/// **0.210**; the HEAD measurement after S4 — 0.847 [0.707..1.000], i.e. the point stands
/// still, and its spread across seeds is almost a third of the scale.
///
/// The floor is left at 0.65 deliberately: it already lies at 0.92 of the WORST
/// observed seed, and raising it with such a spread would mean
/// getting a red gate from node placement, not from a regression.
const MID_CROWD_STEADY_FLOOR: f64 = 0.65;
/// Ceiling of the air share taken by announce on a small crowd. It catches exactly the regression
/// for which `SIM-FIND-7` was started: an inflated business card eats capacity
/// before it is visible in delivery.
///
/// A7 lowered it from 5% to 1.5% by arithmetic, not "just in case". Measurement
/// 0.37% [0.33..0.39]. A 187 B business card is 2 BLE fragments; returning ONE
/// ML-KEM pre-key (1568 B) alone gives 10 fragments, i.e. five times more
/// air ⇒ ≈1.9%. Under a 5% ceiling such a return would pass silently: and this is the
/// most likely kind of regression: not "put everything back", but "put
/// back one small thing so as not to pull the bundle".
const ANNOUNCE_AIRTIME_CEILING_PCT: f64 = 1.5;
/// `SIM-BUNDLE-SIZE-IS-THE-REMAINDER`: ceiling of the air share taken by Resource parts
/// in the first-contact regime.
///
/// **What this line asserted and why it needs a guard.** After the slim of the
/// business card (A5/A7) and the split of the bundle into parts A/B (S4), the main
/// item of radio spend in a dense scene became not the service broadcast but the material
/// of acquaintance itself: the bundle parts travel as a Resource, and this is
/// `PQ_BUNDLE_PART_A_WIRE_LEN + PQ_BUNDLE_PART_B_WIRE_LEN` = 1964 + 5003 B
/// per each new conversation partner. Hence the conclusion of the line: **the remainder is NOT
/// reduced by the A/B split**: the split moves the cost in time (part B
/// travels in the background, see [`MID_CROWD_FIRST_CONTACT_P50_CEILING_MS`]), but does not
/// reduce the bytes. Only a smaller bundle can reduce them.
///
/// Until this ceiling, the conclusion lived as a one-off measurement in the backlog: the share of
/// Resource parts
/// per campaign is derived (`airctx.resource_part_pct`, `campaign.rs`), but
/// nobody read it, and a return of the monolith would pass here silently: it is not
/// visible by delivery (see §S4 in the header), and by `p50` it is visible only while part B
/// blocks the send.
///
/// **Measurements.** This point (`ble_crowd`, N = [`MID_CROWD`], `pairs = random`,
/// seeds [`SEEDS`], debug, tree of 2026-09-01): median **46.3%**
/// [45.3..46.7]. The backlog entry on the previous tree: 58.3% with 75.5% before
/// the split.
///
/// **Ceiling raised 60% → 70%, the decision 2026-09-15
/// (`RELAY-DOES-NOT-CHECK-MTU`).** The PQ handshake moved from fragmentation to a
/// Resource over the raised Link (design R): the cost of the ML-KEM key (1568 B)
/// is no longer spread over frames but travels as separate Resource parts, legitimately
/// raising the air share at acquaintance: **66.5% [66.3..66.7]**
/// (`random`, same tree, `d15a08af`) and **41.6% [40.99..41.85]**
/// (`all_to_one`/`Pairs::Repeating`, same run). Both figures are above the old
/// ceiling of 60%: this is not a regression but the measured cost of an already approved design.
///
/// The ceiling was not raised "to fit the fact": a measurement on a lengthened scene window (same
/// `MID_CROWD`, `all_to_one`, `duration_ms` instead of the standard 300000)
/// showed self-amortisation: **40.2% (5 min) → 19.8% (15 min) → 10.8%
/// (30 min) → 4.6% (1 hour)** with the crowd unchanged. The growth is the cost of a one-off
/// burst of first acquaintances in a short gate window, not a permanent tax on the
/// air; 70% lies with a margin above both values measured on the standard
/// 5-minute window (66.7 and 41.85 upper bounds), and is still
/// below the "monolith" regime.
///
/// **Ceiling raised 70% → 75% (`LINK-PQ-DELIVERY-LEGS`
/// step 3).** M1 and M3 of the chat Link upgrade
/// carry ML-KEM-1024 and travel as a Resource, i.e. into the same share: **71.8%
/// [71.7..72.1]** (`random`, 3 seeds, debug, tree of step 3 on top of
/// `a4b5414d`). Spread 0.4 pp, margin to the ceiling 3 pp, i.e. five times
/// the spread: the ceiling turns red on an extra Resource stage in acquaintance and does not
/// turn red on node placement. Part of this cost is the repeated bundle pull, which
/// `CHAT-UPGRADE-REPULLS-THE-BUNDLE` will remove; after
/// it the ceiling should be re-measured downward.
const BUNDLE_PARTS_AIRTIME_CEILING_PCT: f64 = 75.0;

/// How sender→receiver pairs are chosen: with random ones almost every message is
/// first contact (the bundle cost), with `all_to_one` conversation partners
/// repeat (steady state).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pairs {
    Random,
    Repeating,
}

/// Runs one point in its own paused runtime.
fn run_point(nodes: u32, seed: u64, pairs: Pairs) -> BTreeMap<String, f64> {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("scenario parses");
    set_toml_path(&mut value, "nodes", &nodes.to_string()).expect("--set nodes");
    set_toml_path(&mut value, "seed", &seed.to_string()).expect("--set seed");
    if pairs == Pairs::Repeating {
        set_toml_path(&mut value, "workload.pairs", "all_to_one").expect("--set pairs");
        set_toml_path(&mut value, "workload.sink", "0").expect("--set sink");
    }
    run_value(value)
}

/// Runs one scenario value in its own paused runtime.
fn run_value(value: toml::Value) -> BTreeMap<String, f64> {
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

/// All seeds of the point: in parallel (runs are independent: each its own runtime, its own
/// nodes, its own store).
fn point_stats(nodes: u32, pairs: Pairs) -> BTreeMap<String, Aggregate> {
    seed_stats(|seed| run_point(nodes, seed, pairs))
}

/// Medians over [`SEEDS`] of whatever `run` measures for one seed.
fn seed_stats(run: impl Fn(u64) -> BTreeMap<String, f64> + Sync) -> BTreeMap<String, Aggregate> {
    let run = &run;
    let runs: Vec<BTreeMap<String, f64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run(*seed)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("run does not panic"))
            .collect()
    });
    let mut keys: Vec<String> = runs.iter().flat_map(|m| m.keys().cloned()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter_map(|k| {
            let samples: Vec<f64> = runs.iter().filter_map(|m| m.get(&k)).copied().collect();
            Aggregate::from_samples(&samples).map(|a| (k, a))
        })
        .collect()
}

#[test]
fn ble_crowd_capacity_stays_above_floor() {
    let small = point_stats(SMALL_CROWD, Pairs::Random);
    let mid = point_stats(MID_CROWD, Pairs::Random);
    let mid_steady = point_stats(MID_CROWD, Pairs::Repeating);

    let delivery_small = small["e2e.delivery_ratio"];
    let delivery_mid = mid["e2e.delivery_ratio"];
    let delivery_steady = mid_steady["e2e.delivery_ratio"];

    assert!(
        delivery_small.median >= SMALL_CROWD_DELIVERY_FLOOR,
        "crowd {SMALL_CROWD}: delivery {:.3} [{:.3}..{:.3}] < floor {SMALL_CROWD_DELIVERY_FLOOR}. \
         This is not seed noise — delivery is broken in the small group. \
         Diagnosis: cargo run -p min-sim --release --example run_campaign -- \
         crates/min-sim/scenarios/ble_crowd.toml --seeds 5 --sweep nodes=5,15",
        delivery_small.median,
        delivery_small.min,
        delivery_small.max
    );
    assert!(
        delivery_mid.median >= MID_CROWD_FIRST_CONTACT_FLOOR,
        "crowd {MID_CROWD}, random pairs (every message is a first contact): \
         delivery {:.3} [{:.3}..{:.3}] < floor {MID_CROWD_FIRST_CONTACT_FLOOR}. \
         Look at the first-contact cost — the PQ-bundle pull (SIM-FIND-13)",
        delivery_mid.median,
        delivery_mid.min,
        delivery_mid.max
    );

    // S4 guard: the blocking part of acquaintance. Separate from delivery, because
    // the monolith's return shows up in the delay of the first message and does NOT show up in
    // delivery (see the header: both arms are measured).
    //
    // `e2e.p50_ms` is the FIRST OPTIONAL key this gate relies on: `metrics_of` puts it only when
    // the
    // gate: `metrics_of` sets it only when the run had at least one delivery.
    // Therefore both presence and COMPLETENESS of the sample are checked explicitly:
    // an aggregate built from two seeds out of three takes the median as the minimum
    // (`nearest_rank` at n=2) and silently turns the guard into "the best of the
    // survivors".
    let p50_mid = *mid.get("e2e.p50_ms").unwrap_or_else(|| {
        panic!(
            "crowd {MID_CROWD}, random pairs: no seed gave a single \
             delivery — there is nothing to measure latency on. This is not a latency regression but a \
             delivery collapse: look at the floor {MID_CROWD_FIRST_CONTACT_FLOOR}"
        )
    });
    assert_eq!(
        p50_mid.n as usize,
        SEEDS.len(),
        "crowd {MID_CROWD}, random pairs: p50 collected over {} seeds of {} — \
         some runs delivered nothing, and the median is computed over the survivors. \
         Fix the delivery collapse, not the latency threshold",
        p50_mid.n,
        SEEDS.len()
    );
    assert!(
        p50_mid.median <= MID_CROWD_FIRST_CONTACT_P50_CEILING_MS,
        "crowd {MID_CROWD}, random pairs: p50 {:.0} ms [{:.0}..{:.0}] > ceiling \
         {MID_CROWD_FIRST_CONTACT_P50_CEILING_MS:.0} ms. The median first message \
         sits out half the upgrade or handshake deadline: look at timeouts \
         `secure_failed` in the trace and airtime busy. Fallback suspect — \
         return of the WHOLE PQ bundle (`PqBundleWant`, SIM-FIND-13 S4)",
        p50_mid.median,
        p50_mid.min,
        p50_mid.max
    );
    assert!(
        delivery_steady.median >= MID_CROWD_STEADY_FLOOR,
        "crowd {MID_CROWD}, repeat pairs (steady state): \
         delivery {:.3} [{:.3}..{:.3}] < floor {MID_CROWD_STEADY_FLOOR}. \
         This is no longer the cost of acquaintance, but capacity",
        delivery_steady.median,
        delivery_steady.min,
        delivery_steady.max
    );

    // `SIM-BUNDLE-SIZE-IS-THE-REMAINDER`: the main item of radio spend of
    // acquaintance. The key is OPTIONAL (`airctx.*` appears only for the
    // mechanism the scene actually executed), therefore both presence and
    // completeness of the sample are checked explicitly: a missing key would mean the
    // bundle pull did not happen in the scene at all, and the ceiling would be guarding an empty
    // set.
    let bundle_share = *mid.get("airctx.resource_part_pct").unwrap_or_else(|| {
        panic!(
            "crowd {MID_CROWD}, random pairs: Resource parts did not go to air \
             on any seed. This is not «became cheap», but «there is no acquaintance mechanism \
             in the scene» — look at the floor {MID_CROWD_FIRST_CONTACT_FLOOR}"
        )
    });
    assert_eq!(
        bundle_share.n as usize,
        SEEDS.len(),
        "crowd {MID_CROWD}: Resource-part share collected over {} seeds of {} — \
         some runs did not pull the bundle at all, and the median is computed over the survivors",
        bundle_share.n,
        SEEDS.len()
    );
    assert!(
        bundle_share.median <= BUNDLE_PARTS_AIRTIME_CEILING_PCT,
        "crowd {MID_CROWD}, random pairs: Resource parts eat {:.1}% of the air \
         [{:.1}..{:.1}] at ceiling {BUNDLE_PARTS_AIRTIME_CEILING_PCT}%. The acquaintance \
         again sends the bundle WHOLE over the blocking path: check `PqBundleWant` \
         and `PullIntent` (SIM-FIND-13 S4). A/B split does not \
         shrink this remainder — only a smaller bundle does",
        bundle_share.median,
        bundle_share.min,
        bundle_share.max
    );

    let announce_share = small["medium.announce_share_pct"];
    assert!(
        announce_share.median <= ANNOUNCE_AIRTIME_CEILING_PCT,
        "announce eats {:.1}% of the small crowd's air (ceiling \
         {ANNOUNCE_AIRTIME_CEILING_PCT}%) — the card has bloated",
        announce_share.median
    );

    // A small crowd must not hit the transmitter: a queue overflow
    // with five participants would mean that the broken thing is not the capacity but the model or
    // the
    // sending pace.
    assert_eq!(
        small["medium.queue_drops"].max, 0.0,
        "transmitter queue overflowed with {SMALL_CROWD} members"
    );

    // Sanity check of the model: crowd growth must raise air occupancy. If this
    // stopped holding, the medium's hook-up is broken, and all the thresholds above
    // would be checking an empty set.
    assert!(
        mid["medium.busy_mean"].median > small["medium.busy_mean"].median,
        "airtime busy does not grow with the crowd: {:.3} at {MID_CROWD} versus \
         {:.3} at {SMALL_CROWD}",
        mid["medium.busy_mean"].median,
        small["medium.busy_mean"].median
    );
}

/// TASK-362: the announce storm of a BLE crowd switched on together, on the
/// production interval. Before TASK-360 every node kept the instant it started
/// with for good, and each round collided; TASK-369 spread the first round
/// over [`min_node`]'s two-second start window.
const STORM: &str = include_str!("../scenarios/announce_storm.toml");
/// The crowd that collided: 20 nodes in one broadcast domain.
const STORM_NODES: u32 = 20;
/// Ceiling of `medium.collision_rate`, median of [`SEEDS`], in the storm above.
///
/// Measured 2026-10-16 on `a7413bc6`: 0.0 [0.0..0.0]. Counterfactual arms on
/// the same tree, this test: the first announce at once (TASK-369 out) 8.2 %
/// [7.8..15.8], and with the per-tick shift out as well (TASK-360) 25.0 %
/// [22.5..37.5]. Two percent lies under the best seed of either arm.
///
/// Re-measure: `cargo run -p min-sim --release --example run_campaign --
/// crates/min-sim/scenarios/announce_storm.toml --seeds 3 --sweep nodes=20
/// --set link.preset=ble --set medium.preset=ble --set
/// node_config.self_announce_interval_secs=240 --set duration_ms=600000`.
const STORM_COLLISION_CEILING: f64 = 0.02;

fn storm_run(seed: u64) -> BTreeMap<String, f64> {
    let mut value: toml::Value = toml::from_str(STORM).expect("scenario parses");
    for (path, set) in [
        ("seed", seed.to_string()),
        ("nodes", STORM_NODES.to_string()),
        ("link.preset", "ble".into()),
        ("medium.preset", "ble".into()),
        ("node_config.self_announce_interval_secs", "240".into()),
        ("duration_ms", "600000".into()),
    ] {
        set_toml_path(&mut value, path, &set).expect("--set");
    }
    run_value(value)
}

#[test]
fn a_crowd_switched_on_together_does_not_collide_on_its_announces() {
    let storm = seed_stats(storm_run);
    let rate = storm["medium.collision_rate"];
    assert!(
        rate.median <= STORM_COLLISION_CEILING,
        "{STORM_NODES} nodes on BLE: {:.1}% of announce receptions collide \
         [{:.1}..{:.1}], ceiling {:.0}%. The crowd announces in step again: \
         look at the self-announce shift and its start window (TASK-360/369)",
        rate.median * 100.0,
        rate.min * 100.0,
        rate.max * 100.0,
        STORM_COLLISION_CEILING * 100.0
    );
    // Without receptions there is nothing to collide: a silent crowd would pass.
    let heard = storm["node.announce_rx"];
    assert!(
        heard.min > 0.0,
        "a seed heard no announce at all: {:.0} [{:.0}..{:.0}]",
        heard.median,
        heard.min,
        heard.max
    );
}
