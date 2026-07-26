//! SIM-2 P2 S6: **гейт ёмкости** — кривая «толпа → доставка» под порогом.
//!
//! Зачем тест, а не отчёт: до него падение ёмкости обнаруживалось глазами на
//! разовом прогоне, то есть в лучшем случае через недели, в худшем — на
//! площади. Здесь изменение протокола, роняющее мелкую толпу, валит `cargo
//! test`.
//!
//! **Пороги — ПОЛ, а не цель.** Они заметно ниже наблюдаемой медианы:
//! сигнал должен означать «сломали», а не «повезло с seed'ом». База
//! (`ble_crowd.toml`, 5 seed'ов, 2026-07-26, P2 S1-кампания):
//!
//! | N  | доставка (медиана [min..max]) | занятость | коллизии | announce эфир |
//! |----|-------------------------------|-----------|----------|---------------|
//! | 5  | 0.990 [0.957..1.000]          | 2.1%      | 0.6%     | 24.0%         |
//! | 15 | 0.773 [0.740..0.837]          | 7.5%      | 15.0%    | 26.0%         |
//!
//! Пере-базировать (после осознанного изменения протокола — например слима
//! announce, который пороги обязан улучшить, а не ухудшить):
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 --sweep nodes=5,15
//! ```
//!
//! Тест использует ТОТ ЖЕ файл сценария, что и ручные прогоны
//! (`include_str!`): гейт, меряющий свою собственную копию условий, охраняет
//! не то, что люди запускают.

use std::collections::BTreeMap;

use min_sim::campaign::{metrics_of, Aggregate};
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/ble_crowd.toml");

/// Seed'ы гейта. Три — компромисс: одиночный прогон шумит на единицы
/// процентов (`SIM-DET-RNG`), пять удваивают время теста ради третьего знака.
const SEEDS: [u64; 3] = [1, 2, 3];

/// Мелкая толпа: связь обязана работать почти всегда.
const SMALL_CROWD: u32 = 5;
const SMALL_CROWD_DELIVERY_FLOOR: f64 = 0.90;
/// Средняя толпа: деградация ожидаема (колено кривой между 10 и 20), но
/// половина сообщений обязана доходить.
const MID_CROWD: u32 = 15;
const MID_CROWD_DELIVERY_FLOOR: f64 = 0.60;
/// Потолок доли эфира под announce на мелкой толпе. Ловит ровно тот регресс,
/// ради которого затевался `SIM-FIND-7`: раздутая визитка съедает ёмкость
/// ещё до того, как это видно по доставке.
const ANNOUNCE_AIRTIME_CEILING_PCT: f64 = 40.0;

/// Прогон одной точки в собственном paused-рантайме.
fn run_point(nodes: u32, seed: u64) -> BTreeMap<String, f64> {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("сценарий парсится");
    set_toml_path(&mut value, "nodes", &nodes.to_string()).expect("--set nodes");
    set_toml_path(&mut value, "seed", &seed.to_string()).expect("--set seed");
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
        .expect("прогон");
    metrics_of(&out.summary)
}

/// Все seed'ы точки — параллельно (прогоны независимы: свой рантайм, свои
/// узлы, свой store).
fn point_stats(nodes: u32) -> BTreeMap<String, Aggregate> {
    let runs: Vec<BTreeMap<String, f64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(nodes, *seed)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("прогон не паникует"))
            .collect()
    });
    let mut keys: Vec<String> = runs.iter().flat_map(|m| m.keys().cloned()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter_map(|k| {
            let samples: Vec<f64> = runs.iter().filter_map(|m| m.get(&k)).copied().collect();
            Aggregate::from_samples(&samples).map(|a| (k, a))
        })
        .collect()
}

#[test]
fn ble_crowd_capacity_stays_above_floor() {
    let small = point_stats(SMALL_CROWD);
    let mid = point_stats(MID_CROWD);

    let delivery_small = small["e2e.delivery_ratio"];
    let delivery_mid = mid["e2e.delivery_ratio"];

    assert!(
        delivery_small.median >= SMALL_CROWD_DELIVERY_FLOOR,
        "толпа {SMALL_CROWD}: доставка {:.3} [{:.3}..{:.3}] < пола {SMALL_CROWD_DELIVERY_FLOOR}. \
         Это не шум seed'а — сломана доставка в мелкой группе. \
         Разбор: cargo run -p min-sim --release --example run_campaign -- \
         crates/min-sim/scenarios/ble_crowd.toml --seeds 5 --sweep nodes=5,15",
        delivery_small.median,
        delivery_small.min,
        delivery_small.max
    );
    assert!(
        delivery_mid.median >= MID_CROWD_DELIVERY_FLOOR,
        "толпа {MID_CROWD}: доставка {:.3} [{:.3}..{:.3}] < пола {MID_CROWD_DELIVERY_FLOOR}",
        delivery_mid.median,
        delivery_mid.min,
        delivery_mid.max
    );

    let announce_share = small["medium.announce_share_pct"];
    assert!(
        announce_share.median <= ANNOUNCE_AIRTIME_CEILING_PCT,
        "announce съедает {:.1}% эфира мелкой толпы (потолок \
         {ANNOUNCE_AIRTIME_CEILING_PCT}%) — визитка раздулась",
        announce_share.median
    );

    // Мелкая толпа не должна упираться в передатчик: переполнение очереди
    // при пяти участниках означало бы, что сломана не ёмкость, а модель или
    // темп отправки.
    assert_eq!(
        small["medium.queue_drops"].max, 0.0,
        "очередь передатчика переполнилась при {SMALL_CROWD} участниках"
    );

    // Санити модели: рост толпы обязан поднимать занятость эфира. Если это
    // перестало выполняться — сломана врезка среды, и все пороги выше
    // проверяют пустоту.
    assert!(
        mid["medium.busy_mean"].median > small["medium.busy_mean"].median,
        "занятость эфира не растёт с толпой: {:.3} при {MID_CROWD} против \
         {:.3} при {SMALL_CROWD}",
        mid["medium.busy_mean"].median,
        small["medium.busy_mean"].median
    );
}
