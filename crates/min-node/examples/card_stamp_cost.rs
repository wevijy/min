// SPDX-License-Identifier: Apache-2.0
//! TASK-164 slice D: what the channel card stamp costs on the device that
//! pays it.
//!
//! The time of one stamp is geometric, so a single run per cost (the desktop
//! figures in `docs/rns-diff/lxmf-router.md`) scatters by the order of its own
//! mean. This probe measures what does not scatter: the candidate rate. The
//! generator counts candidates from zero, so the first eight bytes of a stamp
//! are the attempts it took minus one. The expected time of a cost `c` is then
//! one workblock plus `2^c / rate`; a few direct runs at `control_cost` check
//! that prediction.
//!
//! Built for the phone with cargo-ndk, pushed with `adb push`, run with
//! `adb shell`:
//!
//! ```text
//! card_stamp_cost [rate_cost=12] [samples=16] [control_cost=13] [control_samples=3]
//! ```

// A measurement probe: its output is the report.
#![allow(clippy::print_stdout)]

use std::time::{Duration, Instant};

use min_identity::ADDRESS_LEN;
use min_node::channel_card::{card_stamp_valid, generate_card_stamp};

/// The costs the expected time is printed for: the ceiling of the node
/// (`MAX_ACCEPTED_STAMP_COST`) and below.
const REPORTED_COSTS: std::ops::RangeInclusive<u32> = 8..=16;

fn arg(args: &[String], index: usize, default: u32) -> u32 {
    args.get(index)
        .and_then(|a| a.parse().ok())
        .unwrap_or(default)
}

/// A distinct channel address per sample, so no two samples share a workblock.
fn channel(sample: u32) -> [u8; ADDRESS_LEN] {
    let mut address = [0xC5u8; ADDRESS_LEN];
    address[..4].copy_from_slice(&sample.to_be_bytes());
    address
}

/// One stamp: the attempts it took and the time it took.
fn stamp_once(address: &[u8; ADDRESS_LEN], cost: u32) -> (u64, Duration) {
    let started = Instant::now();
    let stamp = generate_card_stamp(address, cost);
    let elapsed = started.elapsed();
    assert!(
        card_stamp_valid(address, &stamp, cost),
        "stamp does not pay its cost"
    );
    let counter = u64::from_be_bytes(stamp[..8].try_into().expect("eight bytes"));
    (counter + 1, elapsed)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rate_cost = arg(&args, 1, 12);
    let samples = arg(&args, 2, 16);
    let control_cost = arg(&args, 3, 13);
    let control_samples = arg(&args, 4, 3);

    // The workblock alone: cost 0 accepts the first candidate.
    let workblock_started = Instant::now();
    let workblock_runs = 8u32;
    for sample in 0..workblock_runs {
        let _ = generate_card_stamp(&channel(1_000_000 + sample), 0);
    }
    let workblock = workblock_started.elapsed() / workblock_runs;

    let mut attempts = 0u64;
    let mut hashing = Duration::ZERO;
    for sample in 0..samples {
        let (tries, elapsed) = stamp_once(&channel(sample), rate_cost);
        attempts += tries;
        hashing += elapsed.saturating_sub(workblock);
    }
    let rate = attempts as f64 / hashing.as_secs_f64();

    println!("workblock_ms={:.1}", workblock.as_secs_f64() * 1000.0);
    println!(
        "rate_cost={rate_cost} samples={samples} attempts={attempts} candidates_per_s={rate:.0}"
    );
    for cost in REPORTED_COSTS {
        let expected = workblock.as_secs_f64() + (1u64 << cost) as f64 / rate;
        println!("expected cost={cost} s={expected:.2}");
    }
    for sample in 0..control_samples {
        let (tries, elapsed) = stamp_once(&channel(2_000_000 + sample), control_cost);
        println!(
            "control cost={control_cost} attempts={tries} s={:.2}",
            elapsed.as_secs_f64()
        );
    }
}
