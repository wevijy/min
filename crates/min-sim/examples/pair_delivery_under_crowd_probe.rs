// SPDX-License-Identifier: Apache-2.0
//! `SIM-PAIR-VS-CROWD-CONTENTION`: three counterfactual arms on ONE scene
//! (`pair_delivery_under_crowd.toml`) — an established pair (0,1) sends LXMF to each
//! other the whole run over the shared BLE air, while the crowd (2..13) bootstraps via
//! `meet_over_air`.
//!
//! - `contended`  — the pair sends AND the crowd gets acquainted (the scene as it is);
//! - `pair_only`  — `schedule` stripped, the crowd does not get acquainted: the baseline for
//!   the question "does the crowd break the pair's delivery?";
//! - `crowd_only` — `workload.kind=none`, the pair does not send: the baseline for the question
//!   "does the pair's chatter break the crowd's handshake delivery?".
//!
//! `pair_only`/`crowd_only` each switch off EXACTLY one mechanism on the same
//! scene — the same device as `capacity_gate.rs`/`ble_crowd.toml` A7.
//!
//! Metrics are read directly from `SummaryJson`, without a custom `tracing::Subscriber`:
//! the pair's delivery is the ready-made `e2e.delivery_ratio` of the harness (workload =
//! `pairs=fixed=[[0,1],[1,0]]`, so e2e counts ONLY the pair); the crowd's handshake delivery is
//! the sum of `node_metrics[2..14].pq_bundle_pull_bound` against the expected
//! number of binds.
//!
//! **One `RequestPqBundle` = two binds, not one** — verified with `PQ_DEBUG=1`
//! per-node breakdown on 2026-09-15: a successful acquaintance gives on the `who` side
//! `started=1, bound=2` (part A — the bundle, part B — the static ML-KEM
//! pre-key, both pulled by one `RequestPqBundle` and incrementing one and the
//! same counter), on the `peer` side — `req_rx=2, served=2`. Hence
//! `CROWD_EXPECTED_BINDS = 2 * CROWD_MEETS`, not `CROWD_MEETS` — a costly
//! error here would be "handshake delivery" above 100%.
//!
//! Run: `cargo run -p min-sim --release --example pair_delivery_under_crowd_probe`
#![allow(clippy::print_stdout)]

use min_sim::campaign::Aggregate;
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/pair_delivery_under_crowd.toml");
const SEEDS: &[u64] = &[1, 2, 3, 4, 5];
/// `node_metrics` indices of the crowd (the pair is 0,1). Must match `nodes` minus the
/// pair in the TOML — a mismatch here would silently read foreign nodes as the crowd.
const CROWD_RANGE: std::ops::Range<usize> = 2..14;
/// Number of `[[schedule]] action = "meet_over_air"` entries in the TOML — counted
/// by eye at the last edit of the scenario, not by an instrument grep (the only
/// number in this file that the code does not self-check).
const CROWD_MEETS: f64 = 6.0;
/// Expected number of `pq_bundle_pull_bound` at full success of all acquaintances:
/// 2 per meeting (part A + part B, see the file's doc block). NOT `CROWD_MEETS`.
const CROWD_EXPECTED_BINDS: f64 = 2.0 * CROWD_MEETS;

#[derive(Clone, Copy)]
enum Arm {
    Contended,
    PairOnly,
    CrowdOnly,
}

impl Arm {
    fn label(self) -> &'static str {
        match self {
            Arm::Contended => "contended",
            Arm::PairOnly => "pair_only",
            Arm::CrowdOnly => "crowd_only",
        }
    }

    fn wants_pair_delivery(self) -> bool {
        !matches!(self, Arm::CrowdOnly)
    }

    fn wants_crowd_handshakes(self) -> bool {
        !matches!(self, Arm::PairOnly)
    }
}

struct Point {
    pair_sent: f64,
    pair_delivery_ratio: f64,
    pair_p50_ms: Option<u64>,
    crowd_bound_ratio: f64,
    medium_busy_mean: f64,
}

fn run_point(seed: u64, arm: Arm) -> Point {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("сценарий парсится");
    set_toml_path(&mut value, "seed", &seed.to_string()).expect("--set seed");
    match arm {
        Arm::Contended => {}
        Arm::PairOnly => {
            value
                .as_table_mut()
                .expect("root — таблица")
                .insert("schedule".to_string(), toml::Value::Array(Vec::new()));
        }
        Arm::CrowdOnly => {
            set_toml_path(&mut value, "workload.kind", "none").expect("--set workload.kind");
        }
    }
    let loaded = load_scenario_value(value).expect("сценарий валиден");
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
        .expect("прогон завершается");
    let summary = out.summary;

    let (pair_sent, pair_delivery_ratio, pair_p50_ms) = match &summary.e2e {
        Some(e2e) => (
            e2e.sent as f64,
            e2e.delivery_ratio,
            e2e.latency.map(|l| l.p50_ms),
        ),
        None => (0.0, 0.0, None),
    };
    let crowd_bound: f64 = summary.node_metrics[CROWD_RANGE]
        .iter()
        .map(|m| m.pq_bundle_pull_bound as f64)
        .sum();
    let medium_busy_mean = summary
        .medium
        .as_ref()
        .map(|m| m.busy_fraction_mean)
        .unwrap_or(0.0);

    Point {
        pair_sent,
        pair_delivery_ratio,
        pair_p50_ms,
        crowd_bound_ratio: crowd_bound / CROWD_EXPECTED_BINDS,
        medium_busy_mean,
    }
}

struct ArmStats {
    label: &'static str,
    pair_sent: Option<Aggregate>,
    pair_delivery_ratio: Option<Aggregate>,
    pair_p50_ms: Option<Aggregate>,
    crowd_bound_ratio: Option<Aggregate>,
    medium_busy_mean: Option<Aggregate>,
}

fn arm_stats(arm: Arm) -> ArmStats {
    let points: Vec<Point> = std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(*seed, arm)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("прогон не паникует"))
            .collect()
    });

    let agg = |samples: Vec<f64>| Aggregate::from_samples(&samples);

    let pair_sent = agg(points.iter().map(|p| p.pair_sent).collect());
    let pair_delivery_ratio = if arm.wants_pair_delivery() {
        agg(points.iter().map(|p| p.pair_delivery_ratio).collect())
    } else {
        None
    };
    let pair_p50_ms = if arm.wants_pair_delivery() {
        agg(points
            .iter()
            .filter_map(|p| p.pair_p50_ms)
            .map(|v| v as f64)
            .collect())
    } else {
        None
    };
    let crowd_bound_ratio = if arm.wants_crowd_handshakes() {
        agg(points.iter().map(|p| p.crowd_bound_ratio).collect())
    } else {
        None
    };
    let medium_busy_mean = agg(points.iter().map(|p| p.medium_busy_mean).collect());

    ArmStats {
        label: arm.label(),
        pair_sent,
        pair_delivery_ratio,
        pair_p50_ms,
        crowd_bound_ratio,
        medium_busy_mean,
    }
}

fn fmt_agg(agg: Option<Aggregate>) -> String {
    match agg {
        Some(a) => format!(
            "median={:.4} min={:.4} max={:.4} n={}",
            a.median, a.min, a.max, a.n
        ),
        None => "н/д (метрика не в этой руке)".to_string(),
    }
}

fn main() {
    for arm in [Arm::PairOnly, Arm::Contended, Arm::CrowdOnly] {
        let s = arm_stats(arm);
        println!("=== {} ===", s.label);
        println!("  pair.sent              {}", fmt_agg(s.pair_sent));
        println!(
            "  pair.delivery_ratio    {}",
            fmt_agg(s.pair_delivery_ratio)
        );
        println!("  pair.p50_ms            {}", fmt_agg(s.pair_p50_ms));
        println!("  crowd.bound_ratio      {}", fmt_agg(s.crowd_bound_ratio));
        println!("  medium.busy_mean       {}", fmt_agg(s.medium_busy_mean));
    }
}
