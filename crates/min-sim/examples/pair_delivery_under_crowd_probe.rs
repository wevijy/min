// SPDX-License-Identifier: Apache-2.0
//! `SIM-PAIR-VS-CROWD-CONTENTION`: три контрфактные руки на ОДНОМ сценарии
//! (`pair_delivery_under_crowd.toml`) — established-пара (0,1) шлёт LXMF друг
//! другу весь прогон на общем BLE-эфире, пока толпа (2..13) бутстрапится
//! `meet_over_air`.
//!
//! - `contended`  — пара шлёт И толпа знакомится (сама сцена как есть);
//! - `pair_only`  — `schedule` вычищен, толпа не знакомится: базис для
//!   вопроса «доставку пары ломает толпа?»;
//! - `crowd_only` — `workload.kind=none`, пара не шлёт: базис для вопроса
//!   «болтовня пары роняет доставку хэндшейков толпы?».
//!
//! `pair_only`/`crowd_only` каждая выключают РОВНО один механизм на той же
//! сцене — тот же приём, что у `capacity_gate.rs`/`ble_crowd.toml` A7.
//!
//! Метрики читаются напрямую из `SummaryJson`, без своего `tracing::Subscriber`:
//! доставка пары — готовый `e2e.delivery_ratio` харнеса (workload =
//! `pairs=fixed=[[0,1],[1,0]]`, поэтому e2e считает ТОЛЬКО пару); доставка
//! хэндшейков толпы — сумма `node_metrics[2..14].pq_bundle_pull_bound` против
//! ожидаемого числа bind'ов.
//!
//! **Один `RequestPqBundle` = два bind'а, не один** — проверено `PQ_DEBUG=1`
//! per-node breakdown 2026-09-15: успешное знакомство даёт на стороне `who`
//! `started=1, bound=2` (часть А — бандл, часть Б — статический ML-KEM
//! пре-ключ, обе тянутся одним `RequestPqBundle` и инкрементируют один и тот
//! же счётчик), на стороне `peer` — `req_rx=2, served=2`. Отсюда
//! `CROWD_EXPECTED_BINDS = 2 * CROWD_MEETS`, а не `CROWD_MEETS` — денежная
//! ошибка здесь была бы «доставка хэндшейков» >100%.
//!
//! Запуск: `cargo run -p min-sim --release --example pair_delivery_under_crowd_probe`
#![allow(clippy::print_stdout)]

use min_sim::campaign::Aggregate;
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/pair_delivery_under_crowd.toml");
const SEEDS: &[u64] = &[1, 2, 3, 4, 5];
/// `node_metrics` индексы толпы (пара — 0,1). Должно совпадать с `nodes` минус
/// пара в TOML — расхождение здесь читало бы чужие узлы как толпу молча.
const CROWD_RANGE: std::ops::Range<usize> = 2..14;
/// Число `[[schedule]] action = "meet_over_air"` записей в TOML — считано
/// глазами при последней правке сценария, не приборным грепом (единственное
/// число в этом файле, не самопроверяющееся кодом).
const CROWD_MEETS: f64 = 6.0;
/// Ожидаемое число `pq_bundle_pull_bound` при полном успехе всех знакомств:
/// 2 на встречу (часть А + часть Б, см. докблок файла). НЕ `CROWD_MEETS`.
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
