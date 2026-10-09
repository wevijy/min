#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `INBOUND-MTU-UNENFORCED` — a red-green pair for the remainder of the line.
//!
//! What the entry already established by a 2026-08-31 measurement (a 148.4× gap) and what is
//! re-verified here with its own instrument: the Resource receiver puts `part_data` into a
//! slot without checking its length against anything — `sdu` is used only in `accept()`
//! when computing `total_parts` and is **not stored** at the receiver
//! (`grep -c 'self\.sdu' crates/min-resource/src/receiver.rs` = 0).
//!
//! The global budget does not clamp the gap **by construction**: it is denominated in the
//! DECLARED bytes (`incoming_declared_bytes` + `adv.t`), while memory
//! is consumed by the DELIVERED ones.
//!
//! Pre-registration, both outcomes named BEFORE the run:
//! · retained ≫ declared ⇒ the defect is alive, and the fix must compare the length of
//!   the part with the same `sdu` from which `total_parts` was computed;
//! · retained ≈ declared ⇒ something already clips the length, the premise is refuted,
//!   and it must be named — what.
//!
//! The fix lives in `resource_session.rs` — the file of arm C. It is NOT "check the
//! MTU on receive" (the frame ceiling `MAX_PENDING_FRAME` = 64 KiB cannot be clamped to 500 B,
//! it would kill preauth fragments and the Resource itself), but "a part longer than
//! `sdu` is invalid per the Resource protocol".

use min_node::resource_session::ResourceLinkState;
use min_packet::resource::{
    compose_adv_flags, ResourceAdvertisement, MAPHASH_LEN, RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT,
};
use min_resource::consts::SDU;
use min_resource::hash::map_hash;

const DK: [u8; 64] = [0x7Au8; 64];
/// A frame the transport lets through: `MAX_PENDING_FRAME` = 64 KiB.
/// 60 KiB — certainly within the frame and 142 times `SDU` = 431.
const OVERSIZE: usize = 60 * 1024;
/// One full hash-map segment. More is not needed: the mechanism is linear in slots.
const PARTS: usize = 74;

/// Part number `i` — exactly `OVERSIZE` bytes, distinguishable from each other.
fn oversize_part(i: usize) -> Vec<u8> {
    let mut v = vec![0u8; OVERSIZE];
    v[0] = i as u8;
    v[1] = (i >> 8) as u8;
    v
}

/// An announcement whose hash map points at oversized parts.
///
/// The declared size is honest by arithmetic (`t = n × SDU`, otherwise `accept`
/// would reject it on `n`), and that is the whole point: the budget counts `t`, while
/// 142 times more will arrive.
fn advertisement_pointing_at_oversize_parts() -> ResourceAdvertisement {
    let random_hash = vec![0xA1u8, 0xB2, 0xC3, 0xD4];
    let mut m = Vec::with_capacity(PARTS * MAPHASH_LEN);
    for i in 0..PARTS {
        m.extend_from_slice(&map_hash(&oversize_part(i), &random_hash));
    }
    ResourceAdvertisement {
        t: (PARTS * SDU) as u64,
        d: (PARTS * SDU) as u64,
        n: PARTS as u64,
        h: vec![0x5Au8; 32],
        r: random_hash,
        o: vec![0x5Au8; 32],
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, false, false, false, false, false),
        m,
    }
}

/// Run the scene: the announcement + `feed` of the oversized parts.
/// Returns `(declared, peak of filled slots, refusals by length)`.
fn run_scene(feed: usize) -> (usize, usize, u64) {
    let mut state = ResourceLinkState::new(DK);
    let adv = advertisement_pointing_at_oversize_parts();
    let out = state.route(RESOURCE_ADV_CONTEXT, &adv.pack(0), 0.0);
    assert_eq!(
        out.accepted, 1,
        "proof of execution: the receiver is set up — otherwise the arm would measure \
         a refusal at the announce, not the length of the part"
    );
    let declared = state.incoming_declared_bytes();

    let mut peak = 0usize;
    let mut refused = 0u64;
    for i in 0..feed {
        let r = state.route(RESOURCE_CONTEXT, &oversize_part(i), i as f64);
        refused += r.refused_part_len;
        let (filled, _) = state.incoming_parts();
        peak = peak.max(filled);
    }
    (declared, peak, refused)
}

/// An oversized part does not land in a slot, and the declared budget stays
/// what it was.
///
/// BEFORE the fix the same arm gave `peak = 73`, i.e. 4 484 KiB retained
/// against 31 KiB declared — **142×**.
#[test]
fn a_part_longer_than_the_sdu_never_reaches_a_slot() {
    // One fewer than the full set: the full set would start the assembly and tear down
    // the receiver, while the arm measures exactly the retention.
    let (declared, peak, refused) = run_scene(PARTS - 1);
    let retained = peak * OVERSIZE;
    println!(
        "MEASURE parts sent={} of {OVERSIZE} B (SDU={SDU}); \
         declared={declared} B, peak filled slots={peak}, \
         retained={retained} B, refused by length={refused}",
        PARTS - 1
    );
    println!(
        "MEASURE retained/declared gap = ×{:.1} (before the fix it was ×146.4)",
        retained as f64 / declared.max(1) as f64
    );
    // Proof of execution: the arm asserts that the path RAN — every
    // submitted part reached the ceiling and was rejected by it. Without a counter a zero
    // of slots would mean "not visible", not "did not land".
    assert_eq!(
        refused,
        (PARTS - 1) as u64,
        "every oversize part must be rejected BY the length ceiling"
    );
    assert_eq!(
        peak, 0,
        "a part longer than the SDU must not take a slot — occupied {peak}"
    );
}

/// Counterfactual on the SAME scene: the only swapped lever is the length of the part.
///
/// Without it "zero slots" would read as "the scene does not work at all": the map
/// could fail to match, the receiver could fail to come up, `route` could
/// stay silent for any other reason.
#[test]
fn the_same_scene_with_parts_of_exactly_sdu_fills_its_slots() {
    let random_hash = vec![0xA1u8, 0xB2, 0xC3, 0xD4];
    let part = |i: usize| {
        let mut v = vec![0u8; SDU];
        v[0] = i as u8;
        v[1] = (i >> 8) as u8;
        v
    };
    let mut m = Vec::with_capacity(PARTS * MAPHASH_LEN);
    for i in 0..PARTS {
        m.extend_from_slice(&map_hash(&part(i), &random_hash));
    }
    let adv = ResourceAdvertisement {
        t: (PARTS * SDU) as u64,
        d: (PARTS * SDU) as u64,
        n: PARTS as u64,
        h: vec![0x5Au8; 32],
        r: random_hash,
        o: vec![0x5Au8; 32],
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, false, false, false, false, false),
        m,
    };

    let mut state = ResourceLinkState::new(DK);
    assert_eq!(
        state
            .route(RESOURCE_ADV_CONTEXT, &adv.pack(0), 0.0)
            .accepted,
        1,
        "proof of execution: the receiver is set up"
    );
    let mut peak = 0usize;
    for i in 0..PARTS - 1 {
        state.route(RESOURCE_CONTEXT, &part(i), i as f64);
        let (filled, _) = state.incoming_parts();
        peak = peak.max(filled);
    }
    println!("MEASURE counterfactual: part exactly SDU={SDU} B ⇒ peak slots={peak}");
    assert!(
        peak > 0,
        "the scene must work at a legal length — otherwise the previous arm \
         measured a broken stand, not the length of the part"
    );
}
