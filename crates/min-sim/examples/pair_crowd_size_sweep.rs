// SPDX-License-Identifier: Apache-2.0
//! `SIM-PAIR-VS-CROWD-CONTENTION`: crowd-SIZE sweep on top of
//! `pair_delivery_under_crowd.toml` / `pair_delivery_under_crowd_probe.rs`.
//!
//! The first point (2026-09-15, `pair_delivery_under_crowd_probe.rs`, fixed
//! crowd_size=12/n=14/6 meets) found `pair.delivery_ratio` ~0.99-1.00 and
//! `medium.busy_mean` <1% in both `contended` and `pair_only` arms — too
//! light a scene to test "does a crowded BLE air break an established pair's
//! delivery" at its limit. This example grows the crowd instead of the pair:
//! `nodes = 2 + crowd_size`, crowd nodes `2..2+crowd_size` pair up
//! consecutively `(2,3)(4,5)...` and each pair does exactly one
//! `meet_over_air`, spread evenly across `[FIRST_MEET_MS, LAST_MEET_MS]` —
//! the same window the base TOML already uses for its own 6 meets (the
//! generator reproduces that file's exact schedule at `crowd_size=12`, so
//! that point is the same measurement, not merely a similar one).
//!
//! Two arms only (not three): `contended` (scene as generated) vs
//! `pair_only` (schedule cleared — crowd nodes present, silent except their
//! own `self_announce_interval_secs`). `crowd_only` is out of scope here —
//! the first point already answers "does the pair's chatter hurt crowd
//! handshakes" at n=14; this sweep answers the other direction, at scale.
//!
//! Pre-registration (predictions written BEFORE running this):
//! `prereg_pair_crowd_size_sweep_2026-09-15.txt`, sha256
//! `0505c26ab56ba6a30cc647ce5605de5b2dfb7bb20e4897b4c0709b80ce384853`.
//!
//! Welch's 95% CI is computed in-process (t-table + linear interpolation on
//! the Welch-Satterthwaite df) rather than shelled out to scipy: an earlier
//! `uv run --with scipy` attempt during this task ate ~4 GB of an
//! already-critical `/home` disk budget and was reverted.
//!
//! Run: `cargo run -p min-sim --release --example pair_crowd_size_sweep`
#![allow(clippy::print_stdout)]

use min_sim::campaign::Aggregate;
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/pair_delivery_under_crowd.toml");
const SEEDS: &[u64] = &[1, 2, 3, 4, 5];
/// Crowd sizes to sweep (bystanders, excluding the pair). Must be even —
/// bystanders pair up consecutively for `meet_over_air`. 12 reproduces the
/// base TOML's own fixed schedule exactly (sanity check on the generator);
/// 24/48/96 double each step.
const CROWD_SIZES: &[usize] = &[12, 24, 48, 96];
/// Schedule window, matching `pair_delivery_under_crowd.toml`'s own comment:
/// first meet at 15s, last meet at 250s (50s tail before `duration_ms`
/// 300_000, more than `PQ_BUNDLE_PULL_TTL` 30s, so the last pull can either
/// bind or honestly time out before metrics are taken).
const FIRST_MEET_MS: u64 = 15_000;
const LAST_MEET_MS: u64 = 250_000;

#[derive(Clone, Copy)]
enum Arm {
    Contended,
    PairOnly,
}

/// Build the crowd's `[[schedule]]` array for `crowd_size` bystanders. At
/// `crowd_size=12` this yields exactly the base TOML's six entries
/// (15000/62000/109000/156000/203000/250000, pairs (2,3)..(12,13)):
/// `step = (250_000-15_000)/(6-1) = 47_000`, matching the file's own
/// hand-written `at_ms` sequence and pairing to the millisecond — checked by
/// hand against `pair_delivery_under_crowd.toml`, not by a golden test (the
/// generated `[[schedule]]` unconditionally replaces the parsed one before
/// the scenario loads, so the base file's own six entries are never read for
/// `crowd_size=12`; they only serve as the value this formula was chosen to
/// match).
fn build_schedule(crowd_size: usize) -> toml::Value {
    assert!(
        crowd_size.is_multiple_of(2) && crowd_size > 0,
        "crowd_size must be a positive even number (consecutive meet_over_air pairs)"
    );
    let meets = crowd_size / 2;
    let step = if meets > 1 {
        (LAST_MEET_MS - FIRST_MEET_MS) / (meets as u64 - 1)
    } else {
        0
    };
    let entries = (0..meets)
        .map(|i| {
            let at_ms = FIRST_MEET_MS + step * i as u64;
            let node = 2 + 2 * i as u32;
            let peer = node + 1;
            let mut table = toml::Table::new();
            table.insert("at_ms".to_string(), toml::Value::Integer(at_ms as i64));
            table.insert(
                "action".to_string(),
                toml::Value::String("meet_over_air".to_string()),
            );
            table.insert("node".to_string(), toml::Value::Integer(node as i64));
            table.insert("peer".to_string(), toml::Value::Integer(peer as i64));
            toml::Value::Table(table)
        })
        .collect();
    toml::Value::Array(entries)
}

fn build_scenario(crowd_size: usize, arm: Arm, seed: u64) -> toml::Value {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("scenario parses");
    set_toml_path(&mut value, "seed", &seed.to_string()).expect("--set seed");
    set_toml_path(&mut value, "nodes", &(2 + crowd_size).to_string()).expect("--set nodes");
    let schedule = match arm {
        Arm::Contended => build_schedule(crowd_size),
        Arm::PairOnly => toml::Value::Array(Vec::new()),
    };
    value
        .as_table_mut()
        .expect("root is a table")
        .insert("schedule".to_string(), schedule);
    value
}

struct Point {
    pair_delivery_ratio: f64,
    medium_busy_mean: f64,
    /// `pq_bundle_pull_bound` summed over the crowd, divided by the expected
    /// 2-binds-per-meet total. Diagnostic only (confirms the crowd's own
    /// handshakes scale as intended) — `None` for `pair_only`, which
    /// schedules no meets.
    crowd_bound_ratio: Option<f64>,
}

fn run_point(crowd_size: usize, arm: Arm, seed: u64) -> Point {
    let value = build_scenario(crowd_size, arm, seed);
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
        .expect("run completes");
    let summary = out.summary;

    let pair_delivery_ratio = summary
        .e2e
        .as_ref()
        .map(|e2e| e2e.delivery_ratio)
        .unwrap_or(0.0);
    let medium_busy_mean = summary
        .medium
        .as_ref()
        .map(|m| m.busy_fraction_mean)
        .unwrap_or(0.0);
    let crowd_bound_ratio = match arm {
        Arm::Contended => {
            let meets = (crowd_size / 2) as f64;
            let expected_binds = 2.0 * meets;
            let bound: f64 = summary.node_metrics[2..2 + crowd_size]
                .iter()
                .map(|m| m.pq_bundle_pull_bound as f64)
                .sum();
            Some(bound / expected_binds)
        }
        Arm::PairOnly => None,
    };

    Point {
        pair_delivery_ratio,
        medium_busy_mean,
        crowd_bound_ratio,
    }
}

struct ArmSamples {
    pair_delivery_ratio: Vec<f64>,
    medium_busy_mean: Vec<f64>,
    crowd_bound_ratio: Vec<f64>,
}

fn run_arm(crowd_size: usize, arm: Arm) -> ArmSamples {
    let points: Vec<Point> = std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(crowd_size, arm, *seed)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("run does not panic"))
            .collect()
    });
    ArmSamples {
        pair_delivery_ratio: points.iter().map(|p| p.pair_delivery_ratio).collect(),
        medium_busy_mean: points.iter().map(|p| p.medium_busy_mean).collect(),
        crowd_bound_ratio: points.iter().filter_map(|p| p.crowd_bound_ratio).collect(),
    }
}

/// Two-sided 95% Student's-t critical value by degrees of freedom: table for
/// df 1..120, linear interpolation between rows, flat-lines to the
/// standard-normal 1.960 beyond df=120. Good enough for the small-n Welch CIs
/// this sweep needs (n=5..20 per arm ⇒ df roughly 4..38); not a general
/// stats routine.
fn t_crit_975(df: f64) -> f64 {
    const TABLE: &[(f64, f64)] = &[
        (1.0, 12.706),
        (2.0, 4.303),
        (3.0, 3.182),
        (4.0, 2.776),
        (5.0, 2.571),
        (6.0, 2.447),
        (7.0, 2.365),
        (8.0, 2.306),
        (9.0, 2.262),
        (10.0, 2.228),
        (12.0, 2.179),
        (15.0, 2.131),
        (20.0, 2.086),
        (30.0, 2.042),
        (60.0, 2.000),
        (120.0, 1.980),
        (1.0e9, 1.960),
    ];
    let df = df.max(1.0);
    for w in TABLE.windows(2) {
        let (df_lo, t_lo) = w[0];
        let (df_hi, t_hi) = w[1];
        if df <= df_hi {
            let frac = (df - df_lo) / (df_hi - df_lo);
            return t_lo + frac * (t_hi - t_lo);
        }
    }
    1.960
}

struct Welch {
    diff: f64,
    lo: f64,
    hi: f64,
}

/// Welch's t 95% CI for the difference of means `mean(a) - mean(b)`, unequal
/// variances assumed. `None` when either sample has fewer than 2 points (SD
/// undefined).
fn welch_ci95(a: &[f64], b: &[f64]) -> Option<Welch> {
    if a.len() < 2 || b.len() < 2 {
        return None;
    }
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let var = |xs: &[f64], m: f64| {
        xs.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (xs.len() as f64 - 1.0)
    };
    let (mean_a, mean_b) = (mean(a), mean(b));
    let (var_a, var_b) = (var(a, mean_a), var(b, mean_b));
    let (n_a, n_b) = (a.len() as f64, b.len() as f64);
    let diff = mean_a - mean_b;
    let se2 = var_a / n_a + var_b / n_b;
    if se2 <= 0.0 {
        return Some(Welch {
            diff,
            lo: diff,
            hi: diff,
        });
    }
    let se = se2.sqrt();
    let df =
        se2.powi(2) / ((var_a / n_a).powi(2) / (n_a - 1.0) + (var_b / n_b).powi(2) / (n_b - 1.0));
    let t = t_crit_975(df);
    Some(Welch {
        diff,
        lo: diff - t * se,
        hi: diff + t * se,
    })
}

fn fmt_agg(samples: &[f64]) -> String {
    match Aggregate::from_samples(samples) {
        Some(a) => format!(
            "median={:.4} min={:.4} max={:.4} n={}",
            a.median, a.min, a.max, a.n
        ),
        None => "n/a (no sample)".to_string(),
    }
}

fn fmt_welch(w: Option<Welch>) -> String {
    match w {
        Some(w) => format!("Δ={:+.4} [{:+.4}; {:+.4}]", w.diff, w.lo, w.hi),
        None => "n/a (n<2)".to_string(),
    }
}

fn main() {
    for &crowd_size in CROWD_SIZES {
        println!(
            "=== crowd_size={crowd_size} (nodes={}, meets={}) ===",
            2 + crowd_size,
            crowd_size / 2
        );
        let contended = run_arm(crowd_size, Arm::Contended);
        let pair_only = run_arm(crowd_size, Arm::PairOnly);

        println!(
            "  contended.pair.delivery_ratio   {}",
            fmt_agg(&contended.pair_delivery_ratio)
        );
        println!(
            "  pair_only.pair.delivery_ratio   {}",
            fmt_agg(&pair_only.pair_delivery_ratio)
        );
        println!(
            "  Δ pair.delivery_ratio (contended - pair_only)  {}",
            fmt_welch(welch_ci95(
                &contended.pair_delivery_ratio,
                &pair_only.pair_delivery_ratio
            ))
        );
        println!(
            "  contended.medium.busy_mean      {}",
            fmt_agg(&contended.medium_busy_mean)
        );
        println!(
            "  pair_only.medium.busy_mean      {}",
            fmt_agg(&pair_only.medium_busy_mean)
        );
        println!(
            "  Δ medium.busy_mean (contended - pair_only)     {}",
            fmt_welch(welch_ci95(
                &contended.medium_busy_mean,
                &pair_only.medium_busy_mean
            ))
        );
        println!(
            "  contended.crowd.bound_ratio     {}",
            fmt_agg(&contended.crowd_bound_ratio)
        );
        println!();
    }
}
