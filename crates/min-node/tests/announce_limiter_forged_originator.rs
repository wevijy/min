#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR` — red arm.
//!
//! The record says: "the premise is broken, not the conclusion". The rationale for the residual
//! is written in the limiter itself (`announce_rate.rs:129-134`): "the cost for us is
//! bounded by the external per-neighbor cap". The key of this axis is
//! `TransportAddr::Udp { addr, scope_id }`, and on `auto_iface` the attacker chooses it.
//! So the external cap bounds nothing: change the address and you open
//! a new bucket.
//!
//! The arm shows that **a hostile input reaches its effect**, rather than that
//! "there is no check in the code": what is counted is not the presence of a branch
//! but the outcome for the victim's HONEST announce.
//!
//! # Fix applied 2026-09-01: the arm became an acceptance test
//!
//! `allow` was split into admission (pre-verify) and
//! `IncomingPerSourceLimiter::charge_originator` (after `verify()`). The charge
//! call sits in `node.rs` inside `if let Some(outcome) =`
//! `handle_incoming_announce`. The arm turned red exactly where arm C
//! had promised, and its two numbers were swapped **by measurement**, not by expectation:
//!
//! | claim | BEFORE the fix | AFTER |
//! |---|---|---|
//! | forgeries admitted by admission | 10 (= the victim's whole budget) | 30 (= all) |
//! | the victim's honest announce | DROPPED | admitted |
//!
//! The meaning of the arm did not flip to its opposite, though: it still asks
//! "does the victim's honest announce survive admission", and the answer to this
//! question must be "yes". That forgeries now pass admission is not a loosening:
//! `verify()` drops them, whereas before the fix the VICTIM's budget dropped them,
//! which is what the attack was using.
//!
//! The other half, "the author cap is not removed but works on the verified announce",
//! lives in the unit arms of `announce_rate.rs`
//! (`the_author_cap_still_bites_for_verified_announces`,
//! `a_forged_flood_does_not_populate_the_author_map`): it cannot be checked here,
//! because `verify()` is not part of this scene.

use min_identity::ADDRESS_LEN;
use min_node::announce_rate::{
    IncomingPerSourceLimiter, PER_ORIGINATOR_ANNOUNCE_CAPACITY, PER_SOURCE_ANNOUNCE_WINDOW,
};
use min_transport::TransportAddr;
use std::net::Ipv6Addr;
use std::time::Instant;

/// The number of forgeries the attacker submits. More than the author's budget (10), but
/// deliberately less than the per-neighbor cap (128), so that one cannot say
/// "it simply hit the neighbor's ceiling".
const FORGERIES: u32 = PER_ORIGINATOR_ANNOUNCE_CAPACITY * 3;

/// Source address number `i`. On `auto_iface` the attacker chooses it: changing the
/// low bits of the IPv6 address gives a new bucket of the neighbor.
fn attacker_source(i: u32) -> TransportAddr {
    TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, (i >> 16) as u16, (i & 0xffff) as u16),
        scope_id: 1,
    }
}

fn victim() -> [u8; ADDRESS_LEN] {
    [0x7Eu8; ADDRESS_LEN]
}

/// Positive control of the instrument: without the flood, the victim's honest announce
/// passes. Without it, "not passed" would read as "the limiter drops everything".
#[test]
fn without_a_flood_the_victims_own_announce_is_admitted() {
    let mut limiter = IncomingPerSourceLimiter::new();
    let now = Instant::now();
    let honest_neighbour = TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdead, 0xbeef),
        scope_id: 1,
    };
    assert!(
        limiter.allow(honest_neighbour, victim(), now),
        "control: on an empty limiter the victim's card must pass"
    );
}

/// Acceptance: forgeries carrying the victim's address, submitted from CHANGING sources,
/// no longer burn its per-originator budget.
///
/// Reference for the execution: the arm asserts that the forgeries WERE ADMITTED
/// by admission (otherwise it would check the filter on the external axis, not the author
/// budget), and counts exactly how many.
#[test]
fn a_flood_from_rotating_sources_does_not_burn_the_victims_originator_budget() {
    let mut limiter = IncomingPerSourceLimiter::new();
    let now = Instant::now();

    let mut admitted = 0u32;
    for i in 0..FORGERIES {
        // Each forgery comes from ITS OWN source: the external axis never fires,
        // its bucket is new every time.
        if limiter.allow(attacker_source(i), victim(), now) {
            admitted += 1;
        }
    }
    println!(
        "MEASURE подделок подано={FORGERIES} принято лимитером={admitted} \
         при бюджете автора {PER_ORIGINATOR_ANNOUNCE_CAPACITY} и \
         per-neighbor 128"
    );
    assert_eq!(
        admitted, FORGERIES,
        "all forgeries must pass ADMISSION: verify rejects them, not someone else's \
         budget. Accepted {PER_ORIGINATOR_ANNOUNCE_CAPACITY} => the originator axis \
         is charged again by the claimed address, and the entry is open again"
    );

    // Effect: the genuine victim announce, arriving from an honest neighbor.
    let honest_neighbour = TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdead, 0xbeef),
        scope_id: 1,
    };
    let genuine = limiter.allow(honest_neighbour, victim(), now);
    println!(
        "MEASURE честная визитка жертвы после потока: {} \
         (окно {} с)",
        if genuine {
            "принята"
        } else {
            "ДРОПНУТА"
        },
        PER_SOURCE_ANNOUNCE_WINDOW.as_secs()
    );
    assert!(
        genuine,
        "the victim's card was DROPPED: its budget is spent again by forgeries, \
         and {} came back from silence",
        PER_SOURCE_ANNOUNCE_WINDOW.as_secs()
    );
}

/// The second half of the premise: the cost for the ATTACKER, which is why the record
/// says "the external cap does not bound it".
///
/// If the source were fixed, the per-neighbor cap = 128 would cut the flood at the
/// forgery number 128. With a changing source, none is cut: the arm submits
/// twice as many and counts the refusals PER NEIGHBOR AXIS separately.
///
/// ⚠️ **The prediction of arm C that these numbers would fall together with the fix
/// did not come true, and this was verified by a run, not by reasoning:** 128/300 stand
/// both before and after. The authors here are DIFFERENT, one announce each, so
/// the author axis is not touched by this scene at all: it measures only the external axis, and
/// the fix did not touch the external axis. The arm stayed green in both arms and
/// therefore is usable as a control: a red neighbor arm cannot be blamed on
/// "the limiter broken as a whole".
#[test]
fn rotating_the_source_never_hits_the_per_neighbour_cap() {
    let now = Instant::now();

    // Arm A: fixed source, different authors: the external axis is live.
    let mut fixed = IncomingPerSourceLimiter::new();
    let one_source = attacker_source(0);
    let mut admitted_fixed = 0u32;
    for i in 0..300u32 {
        let mut author = [0u8; ADDRESS_LEN];
        author[..4].copy_from_slice(&i.to_be_bytes());
        if fixed.allow(one_source, author, now) {
            admitted_fixed += 1;
        }
    }

    // Arm B: the same flood, but the source changes on every announce.
    let mut rotating = IncomingPerSourceLimiter::new();
    let mut admitted_rotating = 0u32;
    for i in 0..300u32 {
        let mut author = [0u8; ADDRESS_LEN];
        author[..4].copy_from_slice(&i.to_be_bytes());
        if rotating.allow(attacker_source(i), author, now) {
            admitted_rotating += 1;
        }
    }

    println!(
        "MEASURE 300 визиток: источник фиксирован ⇒ принято {admitted_fixed}; \
         источник меняется ⇒ принято {admitted_rotating}"
    );
    assert_eq!(
        admitted_fixed, 128,
        "control: with a fixed source the per-neighbor cap is alive"
    );
    assert_eq!(
        admitted_rotating, 300,
        "and this is the price of the bypass: changing the source removes the external axis entirely"
    );
}
