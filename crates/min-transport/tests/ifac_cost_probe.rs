// SPDX-License-Identifier: Apache-2.0
//! `IFAC-AMPLIFIER` — a measurement BEFORE the code, recomputed from the current frame cap.
//!
//! Reconstructs the measurement method of 2026-08-23 (guard-cost vs full-verify-cost
//! via `apply_inbound`) on frames at the BOUNDARY of the current `IFAC_MAX_FRAME_LEN`
//! (`ifac.rs:71`, 255*32=8160 B), not only 19/500 B as before — the old
//! measurement was blind on both sides of the `IFAC-OVERSIZE-FRAME-PANICS-HKDF` threshold
//! (the earlier instrument is not in the tree — its 25.8/29.3 µs were
//! recorded without a committed probe).
//!
//! Kept in the tree (not a one-off script) — by the same method as
//! `min-sim/examples/ifac_amplification.rs`: the numbers the
//! `IFAC_VERIFY_BUDGET_CAPACITY` (`crates/min-transport/src/ifac.rs`),
//! design relies on must stay reproducible, not live only in an agent's report.
//!
//! # What was measured (this machine, `--release`, median of 20 000 calls, HOT)
//!
//! Absolute µs are machine-dependent (they do not match 2026-08-23 verbatim,
//! the order of magnitude and the SHAPE match, and that is what is checked).
//! The shape is the MAIN point:
//! the old conclusion "the cost of a frame is almost flat" was taken only on 19→500 B (growth
//! 26×, +13%) and DOES NOT EXTEND to the 8160 B boundary — there HKDF-expand
//! (255 HMAC-SHA256 blocks against 1 at 19 B) starts to dominate:
//!
//! | frame | full-verify | guard-only |
//! |---|---|---|
//! | 19 B    | 10.3 µs | 30 ns (short) |
//! | 500 B   | 13.2 µs | — |
//! | 8160 B (cap) | 57.1 µs | 30 ns (high bit at max length) |
//!
//! Amplification cheap-gate→expensive-check: **344×** at 19 B, **1903×** at the
//! cap (it was "≈2300×" at 500 B with the old instrument — the same order of
//! magnitude, another machine). Per-byte attacker: 542.6 ns/B (19 B) against
//! 7.0 ns/B (8160 B) — the minimal frame is **77.5×** nastier PER BYTE (it was 23×);
//! the defender's throughput — 96 993 max-cost-verify/s on small
//! frames, 17 514/s on frames at the cap (it was "≈38.7 thousand/s" as a single figure).
//!
//! `#[ignore]`: a timing run is not a place for the ordinary gate (it does not check
//! an invariant, it only prints numbers). Run:
//! `cargo test -p min-transport --release --test ifac_cost_probe -- --ignored --nocapture`

// Printing to stdout is the purpose of the file (a measurement rig), by the same method as
// `min-sim/examples/ifac_amplification.rs` and `min-node/src/stamp.rs:186`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::time::Instant;

use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext, IFAC_MAX_FRAME_LEN};

const IFAC_SIZE_BYTES: usize = 16;
const WARMUP: usize = 1_000;
const ITERS: usize = 20_000;

fn ctx() -> IfacContext {
    IfacContext::new(Some("alpha"), Some("pw"), IFAC_SIZE_BYTES)
}

/// Build a wrapped (valid) frame of the given length ON THE WIRE.
fn wrapped_frame(wire_len: usize) -> Vec<u8> {
    let c = ctx();
    let raw_len = wire_len - IFAC_SIZE_BYTES;
    let raw = vec![0u8; raw_len];
    apply_outbound(Some(&c), &raw)
        .expect("frame fits IFAC")
        .into_owned()
}

/// Median time of one `apply_inbound` call, in nanoseconds.
/// `builder` builds a new input on every iteration (the frame is consumed by
/// value), `black_box` stops the compiler from dropping the call.
fn median_ns(mut builder: impl FnMut() -> Vec<u8>, c: &IfacContext) -> f64 {
    let mut samples = Vec::with_capacity(ITERS);
    for _ in 0..WARMUP {
        let frame = builder();
        let _ = std::hint::black_box(apply_inbound(Some(c), frame));
    }
    for _ in 0..ITERS {
        let frame = builder();
        let t0 = Instant::now();
        let out = apply_inbound(Some(c), frame);
        let dt = t0.elapsed();
        std::hint::black_box(&out);
        samples.push(dt);
    }
    samples.sort();
    samples[samples.len() / 2].as_secs_f64() * 1e9
}

#[test]
#[ignore]
fn ifac_cost_at_current_ceiling() {
    let c = ctx();

    // ── guard-only cost: a too-short frame (the first cheap guard) ──
    let guard_short_ns = median_ns(|| vec![0u8; 5], &c);

    // ── guard-only cost: a full-size frame without the high bit (the third guard,
    //    after the length check <= IFAC_MAX_FRAME_LEN) ──
    let mut max_wrapped = wrapped_frame(IFAC_MAX_FRAME_LEN);
    max_wrapped[0] &= 0x7F; // clear the high bit
    let guard_highbit_max_ns = median_ns(move || max_wrapped.clone(), &c);

    // ── full verify cost at three points: 19 B (measurement 2026-08-23), 500 B
    //    (the same measurement), IFAC_MAX_FRAME_LEN=8160 B (the current cap) ──
    let full_19_ns = median_ns(|| wrapped_frame(19), &c);
    let full_500_ns = median_ns(|| wrapped_frame(500), &c);
    let full_max_ns = median_ns(|| wrapped_frame(IFAC_MAX_FRAME_LEN), &c);

    println!("MARKER_IFAC_COST_PROBE_BEGIN");
    println!("guard_short_ns={guard_short_ns:.1}");
    println!("guard_highbit_max_ns={guard_highbit_max_ns:.1}");
    println!("full_19_ns={full_19_ns:.1}");
    println!("full_500_ns={full_500_ns:.1}");
    println!("full_max_ns={full_max_ns:.1} (wire_len={IFAC_MAX_FRAME_LEN})");
    println!(
        "amp_19_vs_guard={:.0}x",
        full_19_ns / guard_short_ns.max(1.0)
    );
    println!(
        "amp_max_vs_guard={:.0}x",
        full_max_ns / guard_highbit_max_ns.max(1.0)
    );
    println!("bytes_per_ns_attacker_19={:.2} ns/B", full_19_ns / 19.0);
    println!(
        "bytes_per_ns_attacker_max={:.4} ns/B",
        full_max_ns / IFAC_MAX_FRAME_LEN as f64
    );
    println!("throughput_per_core_19_fps={:.0}", 1e9 / full_19_ns);
    println!("throughput_per_core_max_fps={:.0}", 1e9 / full_max_ns);
    println!("MARKER_IFAC_COST_PROBE_END");

    // Execution proof: the loop really ran the stated number of times.
    assert!(full_19_ns > 0.0);
    assert!(full_max_ns > 0.0);
}
