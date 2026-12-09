// SPDX-License-Identifier: Apache-2.0
//! `PROP-TRANSFER-LIMITS-UNPORTED` — the cumulative half: to prove through the
//! **production** path of the node that the global budget limits not only the
//! SIMULTANEOUS occupancy, but also the CUMULATIVE flow of repeated completed
//! transfers.
//!
//! The surviving hole in the line: `incoming_declared_bytes()` sums only live
//! receivers, so a completed transfer releases the budget — and with repeated
//! syncs a peer can pull N × cap in a row, which none of the three ceilings
//! sees. The fix (step 4 of the slice) is the same `GlobalRxBudget` as a token bucket:
//! admission SPENDS rate tokens, assembly does not return them.
//!
//! # Pre-registration (both outcomes named BEFORE the run)
//!
//! The scene's lever is `refill_bps` (a counterfactual against the product), the occupancy
//! `cap` in both arms equals the size of ONE transfer, so occupancy never
//! limits (each transfer completes and releases it) — exactly the cumulative
//! mechanism is isolated.
//!
//! · **counterfactual `refill_bps = 0`** (rate removed): all N completed transfers
//!   pass — this is the demonstration of today's hole;
//! · **product `refill_bps > 0`**: exactly the burst passes (= `cap` = one
//!   transfer), the next is refused by the GLOBAL budget while occupancy is FREE,
//!   and after the bucket is refilled over time, reception resumes.
//!
//! If the product let through as many as the counterfactual, the bucket is not
//! consumed on completed transfers, and the fix is imaginary.

// Printing to stdout — the purpose of the file (measurement bench).
#![allow(clippy::print_stdout)]

use min_node::events::LinkRole;
use min_node::resource_budget::GlobalRxBudget;
use min_node::resource_session::{OutPacket, ResourceLinkContext};
use std::collections::VecDeque;

const DK: [u8; 64] = [0x7Au8; 64];
const LINK_ID: [u8; 16] = [0x5Cu8; 16];

/// An incompressible body of fixed size ⇒ a multi-part Resource, whose
/// declared size (`adv.t`) does not collapse under zstd.
fn body() -> Vec<u8> {
    let mut v = vec![0u8; 8192];
    let mut s: u32 = 0x1234_5678;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

/// Run one transfer A→B up to assembly; B goes through the GLOBAL budget.
/// `Some(peak_level)` — B assembled it (the occupancy peak per transfer);
/// `None` — B refused the ADV by the global budget (`refused_global`).
fn pump_one(
    a: &mut ResourceLinkContext,
    b: &mut ResourceLinkContext,
    budget: &mut GlobalRxBudget,
    now: f64,
    nonce: u8,
) -> Option<usize> {
    let data = body();
    // Different randoms per transfer ⇒ different resource_hash ⇒ a new receiver.
    let adv = a
        .start_send_tracked(
            &data,
            &[nonce, 1, 2, 3],
            &[nonce, 9, 8, 7],
            format!("snd-{nonce}"),
            nonce as i64,
        )
        .expect("start_send_tracked")
        .expect("not queued (serialize_outgoing off)");

    let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut peak = 0usize;
    for _ in 0..2_000_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.on_link_packet_budgeted(ctx, &p, now, budget);
            if r.refused_global > 0 {
                return None;
            }
            peak = peak.max(budget.level());
            if r.completed_lxmf.as_deref() == Some(data.as_slice()) {
                return Some(peak);
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.on_link_packet(ctx, &p, now);
            to_b.extend(r.sends);
        } else {
            break;
        }
    }
    panic!("the transfer neither converged nor was refused — the scene is broken");
}

fn fresh_pair() -> (ResourceLinkContext, ResourceLinkContext) {
    (
        ResourceLinkContext::new(DK, LINK_ID, LinkRole::Initiator, min_packet::RNS_MTU),
        ResourceLinkContext::new(DK, LINK_ID, LinkRole::Responder, min_packet::RNS_MTU),
    )
}

#[test]
fn a_rate_bucket_stops_repeated_completed_transfers_that_the_occupancy_cap_lets_through() {
    // --- Probe: read the declared size of one transfer through the production path. ---
    let declared = {
        let (mut a, mut b) = fresh_pair();
        let mut probe = GlobalRxBudget::unlimited();
        pump_one(&mut a, &mut b, &mut probe, 0.0, 0).expect("probe: the transfer passed")
    };
    assert!(
        declared >= 8192,
        "declared {declared} B — the 8 KiB body did not compress"
    );

    // Occupancy ceiling = exactly one transfer: occupancy NEVER limits
    // (each one completes), only the rate limits.
    let cap = declared;
    const N: u8 = 4;

    // --- Counterfactual: rate removed ⇒ all N completed transfers pass. ---
    let counterfactual_completed = {
        let (mut a, mut b) = fresh_pair();
        let mut budget = GlobalRxBudget::with_refill(cap, 0);
        let mut done = 0u8;
        for i in 0..N {
            if pump_one(&mut a, &mut b, &mut budget, 0.0, i).is_some() {
                done += 1;
            }
        }
        done
    };
    assert_eq!(
        counterfactual_completed, N,
        "without a stake all {N} transfers pass — today's hole"
    );

    // --- Product: refill_bps > 0. Burst = cap = one transfer. ---
    // Rate: `declared` bytes per second ⇒ exactly one transfer refills in 1 s.
    let refill_bps = declared as u64;
    let (mut a, mut b) = fresh_pair();
    let mut budget = GlobalRxBudget::with_refill(cap, refill_bps);

    // Burst phase at now=0 (no refill): exactly 1 passes, the rest are refused.
    let mut burst_completed = 0u8;
    let mut refused = 0u8;
    for i in 0..N {
        match pump_one(&mut a, &mut b, &mut budget, 0.0, i) {
            Some(peak) => {
                assert!(
                    peak <= cap,
                    "occupancy {peak} per transfer did not exceed the cap {cap}"
                );
                burst_completed += 1;
            }
            None => refused += 1,
        }
    }
    assert_eq!(burst_completed, 1, "burst = cap = one transfer");
    assert_eq!(refused, N - 1, "the rest were refused by the global budget");

    // Resume phase: occupancy is free (0), but admission stands without tokens;
    // after 1 s the bucket refills by one transfer — admission resumes.
    assert_eq!(budget.level(), 0, "after the assemblies occupancy is free");
    assert_eq!(
        pump_one(&mut a, &mut b, &mut budget, 0.0, 200),
        None,
        "still a refusal without time — so it was not occupancy that blocked"
    );
    let resumed = pump_one(&mut a, &mut b, &mut budget, 1.0, 201);
    assert!(
        resumed.is_some(),
        "after 1 s the bucket refilled by one transfer — reception resumed"
    );

    println!(
        "declared={declared} cap={cap} refill_bps={refill_bps} \
         counterfactual={counterfactual_completed}/{N} product_burst={burst_completed} \
         refused={refused} resumed_after_refill=yes"
    );
}
