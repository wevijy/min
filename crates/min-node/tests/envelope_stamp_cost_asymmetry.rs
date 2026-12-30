#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY` — instruments for the record.
//!
//! The record was presented with a measurement, but that measurement named a **boundary**:
//! it measured a transcription of `stamp_workblock`, linked against the real rlibs, not the
//! production call itself. Here the instrument runs the production code (`min_node::stamp::
//! `validate_envelope_stamp`) and, alongside it, a positive control: "a cheap header parse",
//! against which the doc compares it.
//!
//! The second arm resolves the `UNCONFIRMED` mark: "looks like the domination of three
//! allocations per round; an allocation-free variant would shrink the constant".
//! The discriminator is an A/B of two transcriptions on one scene.
//!
//! # Measured: 3 runs × N=200, release, worktree of 2026-09-01
//!
//! - `validate_envelope_stamp` on 90 bytes of garbage, p50 = **3.021 / 3.031 /
//!   3.019 ms** — the production code, not a transcription. The record's measurement (2.78 ms)
//!   is confirmed at its own boundary.
//! - Positive control `parse_envelope_outer`, p50 = **50 ns in all
//!   three runs**, fixed ⇒ the 3 ms is a property of the workblock, not of the machine.
//!   Ratio **×60 400**, **≈33 600 ns per attacker byte**.
//! - The `UNCONFIRMED` mark of the record is **refuted**: the allocation-free workblock
//!   gives **6.0 / 6.0 / 6.2 %**, not an order of magnitude. The constant is bound by
//!   SHA-256 compression (≈27 thousand per workblock), not by the three allocations per
//!   round — so there is nothing to gain by rewriting the byte-exact port for 6 %, and the tree
//!   kept the former variant. The asymmetry is even less cured by this.
//!
//! Both timing arms are `#[ignore]`: they measure, they do not guard, and are meaningful
//! only in `--release`.
//! ```text
//! cargo test -p min-node --release --test envelope_stamp_cost_asymmetry \
//!     -- --ignored --nocapture
//! ```

use min_crypto::hkdf_kdf;
use min_crypto::propagation::{
    parse_envelope_outer, ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN,
    PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_identity::full_hash;
use min_node::stamp::{stamp_workblock, umsgpack_packb_uint, validate_envelope_stamp, PN_ROUNDS};
use std::time::{Duration, Instant};

/// HKDF chunk per round — a copy of `stamp.rs::WB_CHUNK` (private there).
const WB_CHUNK: usize = 256;
/// The production stamp cost (`config.rs::DEFAULT_STAMP_COST`) is taken as a
/// number, because what is measured is the price of the REFUSAL, which does not depend on the cost.
const STAMP_COST: u32 = 10;
/// How many repeats per measurement arm.
const SAMPLES: usize = 200;

/// The minimal envelope that passes parsing and carries not a single
/// meaningful byte: prefix, `ver=4`, then garbage. 58 + 32 = 90 B.
fn garbage_envelope() -> Vec<u8> {
    let mut v = vec![0x5A; PROPAGATION_ENVELOPE_HEADER_LEN + ENVELOPE_STAMP_LEN];
    v[0] = PROPAGATION_ENVELOPE_PREFIX;
    v[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    v
}

fn median(mut xs: Vec<Duration>) -> Duration {
    xs.sort_unstable();
    xs[xs.len() / 2]
}

// ------------------------------------------------- reachability (guard)

/// Execution reference for the line: 90 bytes of garbage DO reach PoW.
///
/// What is asserted is not "did not crash" but that the path was traversed: the parse accepted
/// the envelope; the stamp material (the body folded into 32 bytes); a workblock of exactly
/// 256 000 B over it, and the verdict of `validate_envelope_stamp` — `false`, i.e. the whole
/// work was computed BEFORE it became known that the sender had not paid.
#[test]
fn ninety_bytes_of_garbage_reach_the_workblock() {
    let envelope = garbage_envelope();
    assert_eq!(envelope.len(), 90, "minimal stamped envelope = 90 B");

    let outer = parse_envelope_outer(&envelope).expect("junk passes header parsing");
    assert!(
        outer.stamp.is_some(),
        "ver=4 => the trailing 32 bytes are the stamp"
    );
    let material = full_hash(outer.stamp_material);
    assert_eq!(
        stamp_workblock(&material).len(),
        PN_ROUNDS as usize * WB_CHUNK,
        "workblock executed in full: 1000 rounds x 256 B"
    );
    assert!(
        !validate_envelope_stamp(&envelope, STAMP_COST),
        "junk is not paid for — but the verdict comes AFTER the workblock"
    );
}

// ------------------------------------------------- A/B of allocations (guard)

/// Transcription of today's production variant: three allocations per round
/// (`salt_in`, `umsgpack_packb_uint`, `derive` → `Vec`).
fn workblock_allocating(material: &[u8]) -> Vec<u8> {
    let mut wb = Vec::with_capacity(PN_ROUNDS as usize * WB_CHUNK);
    for n in 0..PN_ROUNDS {
        let mut salt_in = Vec::with_capacity(material.len() + 4);
        salt_in.extend_from_slice(material);
        salt_in.extend_from_slice(&umsgpack_packb_uint(n));
        let salt = full_hash(&salt_in);
        wb.extend_from_slice(&hkdf_kdf::derive(material, Some(&salt), &[], WB_CHUNK));
    }
    wb
}

/// The same workblock without allocations in the loop: the salt buffer is reused,
/// the chunk length is known at compile time (`derive_array`).
fn workblock_alloc_free(material: &[u8]) -> Vec<u8> {
    let mut wb = vec![0u8; PN_ROUNDS as usize * WB_CHUNK];
    let mut salt_in = Vec::with_capacity(material.len() + 5);
    for n in 0..PN_ROUNDS {
        salt_in.clear();
        salt_in.extend_from_slice(material);
        // umsgpack for 0..=999: fixint / uint8 / uint16 — without a Vec.
        if n <= 0x7f {
            salt_in.push(n as u8);
        } else if n <= 0xff {
            salt_in.extend_from_slice(&[0xcc, n as u8]);
        } else {
            salt_in.extend_from_slice(&[0xcd, (n >> 8) as u8, n as u8]);
        }
        let salt = full_hash(&salt_in);
        let chunk = hkdf_kdf::derive_array::<WB_CHUNK>(material, Some(&salt), &[]);
        let at = n as usize * WB_CHUNK;
        wb[at..at + WB_CHUNK].copy_from_slice(&chunk[..]);
    }
    wb
}

/// Both transcriptions must match the production function **byte for byte**: otherwise the A/B
/// would compare different computations, not different writings of them. A corpus, not one
/// material — the `umsgpack` boundary runs through 0x7f/0xff within one run,
/// but the material changes the salt of each round.
#[test]
fn both_transcriptions_are_byte_identical_to_production() {
    let materials = [[0u8; 32], [0xFFu8; 32], full_hash(b"min"), full_hash(&[])];
    for (i, m) in materials.iter().enumerate() {
        let prod = stamp_workblock(m);
        assert_eq!(prod.len(), PN_ROUNDS as usize * WB_CHUNK);
        assert_eq!(
            workblock_allocating(m),
            prod,
            "material {i}: transcription A"
        );
        assert_eq!(
            workblock_alloc_free(m),
            prod,
            "material {i}: transcription B"
        );
    }
}

// ------------------------------------------------- measurements (`#[ignore]`)

/// The price of refusal against the positive control — by production code, not by a transcription.
#[test]
#[ignore = "measurement, --release only"]
fn cost_of_rejecting_garbage_vs_parsing_it() {
    let envelope = garbage_envelope();

    // Warm-up: the first call pays for the allocator's pages.
    let _ = validate_envelope_stamp(&envelope, STAMP_COST);

    let mut check = Vec::with_capacity(SAMPLES);
    let mut parse = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        let verdict = validate_envelope_stamp(&envelope, STAMP_COST);
        check.push(t.elapsed());
        assert!(!verdict, "the arm executed a rejection, not a pass");

        let t = Instant::now();
        let outer = parse_envelope_outer(&envelope);
        parse.push(t.elapsed());
        assert!(outer.is_ok(), "the arm executed the parse");
    }
    let (c, p) = (median(check), median(parse));
    println!(
        "MEASURE samples={SAMPLES} cost={STAMP_COST} envelope={} B",
        envelope.len()
    );
    println!("MEASURE validate_envelope_stamp p50 = {c:?}");
    println!("MEASURE parse_envelope_outer     p50 = {p:?}");
    println!(
        "MEASURE ratio = ×{:.0}; ns per attacker byte = {:.0}",
        c.as_secs_f64() / p.as_secs_f64(),
        c.as_nanos() as f64 / envelope.len() as f64
    );
}

/// The `UNCONFIRMED` mark of the record: are these allocations? One scene, two variants in a row.
///
/// BOTH outcomes are read, and the threshold is named before the run: a gain clearly more than a
/// quarter would mean that rewriting is worth it; less means the constant is not in the
/// allocations. Measured: 6.0–6.2 % ⇒ the second, and the arm's name matches this.
#[test]
#[ignore = "measurement, --release only"]
fn allocations_are_not_the_constant() {
    let material = full_hash(b"scene");
    let _ = workblock_allocating(&material);
    let _ = workblock_alloc_free(&material);

    let mut alloc = Vec::with_capacity(SAMPLES);
    let mut free = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        let a = workblock_allocating(&material);
        alloc.push(t.elapsed());
        let t = Instant::now();
        let b = workblock_alloc_free(&material);
        free.push(t.elapsed());
        assert_eq!(a.len(), b.len(), "both arms executed the full workblock");
    }
    let (a, b) = (median(alloc), median(free));
    println!("MEASURE workblock allocating  p50 = {a:?}");
    println!("MEASURE workblock alloc-free  p50 = {b:?}");
    println!(
        "MEASURE gain = {:.1}%",
        100.0 * (1.0 - b.as_secs_f64() / a.as_secs_f64())
    );
}
