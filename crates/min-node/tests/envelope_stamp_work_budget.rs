#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY` — the red-green pair for the
//! fix, not for the finding.
//!
//! The finding is measured by the neighboring file (`envelope_stamp_cost_asymmetry.rs`):
//! the cost of ONE check against the positive control. Here something else is measured,
//! and precisely what the fix addresses: **how many workblocks a stream of garbage buys**.
//! The cost of one check is not changed by the fix and cannot be: the verifier must
//! compute the work before it learns whether the sender paid.
//!
//! Execution reference: the arm asserts not "did not crash" but that the path was traversed —
//! each envelope **reached a verdict** (`InvalidStamp` = workblock computed,
//! `Throttled` = the bucket refused BEFORE the workblock), and the two counters' sum equals the
//! number of envelopes submitted. Zero in either of them reads as "not visible"
//! only together with this sum.
//!
//! The scene is fixed: the clock stands still (`NOW_MS` does not grow), so the bucket
//! refills during the run, and the green arm's number is deterministic.

use min_crypto::propagation::{
    ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::config::PropagationConfig;
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, PropagationGate, UploadReject,
    STAMP_WORK_BURST_SECS, STAMP_WORK_CHECKS_PER_SEC,
};
use min_store::Store;
use std::time::Instant;

/// The moment of the scene. The same for all fills: the clock stands still ⇒ the bucket
/// refills by exactly zero, and what passed, passed from the initial burst.
const NOW_MS: i64 = 1_700_000_000_000;

/// How many envelopes the stream submits. Noticeably more than the bucket capacity, otherwise
/// the green arm would not differ from the red one by construction.
const FLOOD: usize = 160;

/// The minimal envelope that passes header parsing and carries not
/// a single meaningful byte: prefix, `ver=4`, then garbage. 58 + 32 = 90 B.
/// `seed` makes the envelopes distinct, so that dedup by `SHA-256(envelope)` does not close
/// the stream instead of the bucket and substitute itself for the discriminator.
fn garbage_envelope(seed: u16) -> Vec<u8> {
    let mut v = vec![0x5A; PROPAGATION_ENVELOPE_HEADER_LEN + ENVELOPE_STAMP_LEN];
    v[0] = PROPAGATION_ENVELOPE_PREFIX;
    v[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    v[2] = seed as u8;
    v[3] = (seed >> 8) as u8;
    v
}

/// The gate with the production anti-spam default: `enforce_stamps = true`, admission `Open`.
/// Exactly the policy under which the line's measurement was taken.
fn enforcing_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig::default())
}

/// A garbage stream from an anonymous source buys no more than one burst of work.
///
/// **BEFORE the fix** (`171852f`): 160 envelopes — 160 workblocks computed,
/// zero bucket refusals, because there was no bucket.
/// **AFTER**: exactly `burst` workblocks, the rest rejected before the work.
#[test]
fn a_flood_of_garbage_buys_only_one_burst_of_work() {
    let store = Store::open_in_memory().expect("in-memory store");
    let gate = enforcing_gate();

    let mut paid_workblock = 0usize;
    let mut refused_before_work = 0usize;
    let mut other = 0usize;

    let started = Instant::now();
    for seed in 0..FLOOD as u16 {
        let envelope = garbage_envelope(seed);
        match ingest_propagation_envelope(
            &store,
            &envelope,
            NOW_MS,
            gate.anonymous(),
            &mut gate.stamp_work(),
        ) {
            IngestOutcome::Rejected(UploadReject::InvalidStamp) => paid_workblock += 1,
            IngestOutcome::Rejected(UploadReject::Throttled) => refused_before_work += 1,
            _ => other += 1,
        }
    }
    let elapsed = started.elapsed();

    // Execution reference: each envelope traversed the path, there are no
    // extraneous outcomes, and the counters do not both stay silent.
    assert_eq!(
        paid_workblock + refused_before_work + other,
        FLOOD,
        "the arm executed {FLOOD} floods"
    );
    assert_eq!(other, 0, "there must be no stray outcomes in this scene");

    // The bucket capacity is derived from the same constant as the production rate, not
    // repeated as a number: a test following the constant does not turn red on a change of value,
    // but here what is guarded is NOT the value, but that the stream is
    // limited by the burst, not by the length of the stream.
    let burst = STAMP_WORK_CHECKS_PER_SEC * STAMP_WORK_BURST_SECS;
    println!(
        "MEASURE flood={FLOOD} workblocks={paid_workblock} \
         refused_before_work={refused_before_work} elapsed={elapsed:?}"
    );
    assert!(
        (paid_workblock as f64) <= burst,
        "the junk flood bought {paid_workblock} workblocks out of {FLOOD} — \
         the bucket is either absent or wider than the burst ({burst})"
    );
    assert!(
        refused_before_work > 0,
        "no envelope was rejected BEFORE the work — the bucket did not fire"
    );
}

/// Counterfactual on the same scene: with the bucket removed the stream buys **everything**.
///
/// Without this arm, "160 → 62" cannot be told apart from "the scene is simply short":
/// it substitutes exactly one lever and reads both outcomes.
#[test]
fn with_the_budget_removed_the_same_flood_buys_every_workblock() {
    let store = Store::open_in_memory().expect("in-memory store");
    let gate = enforcing_gate();
    let mut unlimited = min_node::propagation::StampWorkBudget::unlimited();

    let mut paid_workblock = 0usize;
    for seed in 0..FLOOD as u16 {
        let envelope = garbage_envelope(seed);
        if let IngestOutcome::Rejected(UploadReject::InvalidStamp) =
            ingest_propagation_envelope(&store, &envelope, NOW_MS, gate.anonymous(), &mut unlimited)
        {
            paid_workblock += 1;
        }
    }
    assert_eq!(
        paid_workblock, FLOOD,
        "control: with the bucket removed, every envelope is paid for"
    );
}

/// The rate is live, not only the burst: the clock runs — the bucket refills.
///
/// Read together with the previous arm: there the clock stands still and after the burst
/// nothing passes; here a second passes between fills, and exactly
/// what accumulated during it passes.
#[test]
fn the_bucket_refills_with_the_clock() {
    let store = Store::open_in_memory().expect("in-memory store");
    let gate = enforcing_gate();

    // Burn the initial burst.
    let burst = (STAMP_WORK_CHECKS_PER_SEC * STAMP_WORK_BURST_SECS).ceil() as u16 + 1;
    for seed in 0..burst {
        let _ = ingest_propagation_envelope(
            &store,
            &garbage_envelope(seed),
            NOW_MS,
            gate.anonymous(),
            &mut gate.stamp_work(),
        );
    }
    let drained = ingest_propagation_envelope(
        &store,
        &garbage_envelope(u16::MAX),
        NOW_MS,
        gate.anonymous(),
        &mut gate.stamp_work(),
    );
    assert_eq!(
        drained,
        IngestOutcome::Rejected(UploadReject::Throttled),
        "the burst is spent — the next flood is rejected before the work"
    );

    // A second later — the rate has returned the right to compute.
    let after_a_second = ingest_propagation_envelope(
        &store,
        &garbage_envelope(u16::MAX - 1),
        NOW_MS + 1_000,
        gate.anonymous(),
        &mut gate.stamp_work(),
    );
    assert_eq!(
        after_a_second,
        IngestOutcome::Rejected(UploadReject::InvalidStamp),
        "{STAMP_WORK_CHECKS_PER_SEC} checks accumulated in a second — \
         the flood reaches the workblock again"
    );
}
