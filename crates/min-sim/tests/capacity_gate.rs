//! SIM-2 P2 S6: **гейт ёмкости** — кривая «толпа → доставка» под порогом.
//!
//! Зачем тест, а не отчёт: до него падение ёмкости обнаруживалось глазами на
//! разовом прогоне, то есть в лучшем случае через недели, в худшем — на
//! площади. Здесь изменение протокола, роняющее мелкую толпу, валит `cargo
//! test`.
//!
//! **Пороги — ПОЛ, а не цель.** Они заметно ниже наблюдаемой медианы:
//! сигнал должен означать «сломали», а не «повезло с seed'ом».
//!
//! # Пере-базирование ANNOUNCE-A5 (5 seed'ов, 2026-07-29)
//!
//! | точка | доставка (медиана [min..max]) | занятость | announce эфир |
//! |---|---|---|---|
//! | N=5, случайные пары | 0.993 [0.990..0.997] | 2.9% | **0.4%** |
//! | N=15, случайные пары | 0.460 [0.417..0.507] | 13.7% | **0.2%** |
//! | N=15, повторные пары | 0.817 [0.710..0.963] | 4.4% | **0.6%** |
//!
//! До слима (2026-07-26): N=5 — 0.990, занятость 2.1%, announce **24%**;
//! N=15 — 0.773, занятость 7.5%, announce **26%**.
//!
//! **Что показало пере-базирование — и почему точек стало три.** Слим убрал
//! визитку из эфира начисто (26% → 0.2%), но на `pairs = "random"` доставка
//! при N=15 упала 0.773 → 0.460. Причина не в слиме: со случайными парами
//! ПОЧТИ КАЖДОЕ сообщение — первый контакт с новым собеседником, а первый
//! контакт после A5 стоит подтяжки PQ-бандла (6.9 КБ юникастом против 128 Б
//! полезной нагрузки). Раньше он был бесплатен — ключи приезжали в толстой
//! визитке за чужой счёт, оптом и всем сразу.
//!
//! Контрфакт (`--set workload.pairs=all_to_one`, те же 5 seed'ов, N=15):
//! доставка **0.817** при занятости 4.4% — ВЫШЕ доизменной базы 0.773 при
//! вдвое меньшей занятости. То есть установившийся режим слим улучшил, а
//! просела ровно цена первого контакта.
//!
//! Поэтому гейт мерит оба режима раздельно: `random` — стоимость первого
//! контакта (её снижают A6/дайджест-синхронизация и направленная пересылка,
//! см. `SIM-FIND-13`), `all_to_one` — установившуюся ёмкость. Слить их в одно
//! число значило бы прятать одно за другим.
//!
//! Пере-базировать:
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 --sweep nodes=5,15
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 --sweep nodes=15 \
//!     --set workload.pairs=all_to_one --set workload.sink=0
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
/// Средняя толпа.
const MID_CROWD: u32 = 15;
/// Пол для режима «каждое сообщение — новый собеседник» (`pairs = random`):
/// сюда входит цена первого контакта, то есть подтяжка PQ-бандла. Замер
/// 0.460 [0.417..0.507]; пол ловит обвал этого режима, а не удерживает его
/// на месте — поднимать его должны A6 и направленная пересылка
/// (`SIM-FIND-13`), а не подкрутка порога.
const MID_CROWD_FIRST_CONTACT_FLOOR: f64 = 0.35;
/// Пол установившегося режима (`pairs = all_to_one`, собеседники повторяются):
/// первый контакт амортизирован, и это то, что мерит слово «ёмкость». Замер
/// 0.817 [0.710..0.963], до слима — 0.773.
const MID_CROWD_STEADY_FLOOR: f64 = 0.65;
/// Потолок доли эфира под announce на мелкой толпе. Ловит ровно тот регресс,
/// ради которого затевался `SIM-FIND-7`: раздутая визитка съедает ёмкость
/// ещё до того, как это видно по доставке. A5: замер 0.4% против прежних 24%,
/// поэтому потолок опущен с 40% — при 40% возврат PQ-материала на провод
/// прошёл бы незамеченным.
const ANNOUNCE_AIRTIME_CEILING_PCT: f64 = 5.0;

/// Как выбираются пары отправитель→получатель: со случайными почти каждое
/// сообщение — первый контакт (цена бандла), с `all_to_one` собеседники
/// повторяются (установившийся режим).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pairs {
    Random,
    Repeating,
}

/// Прогон одной точки в собственном paused-рантайме.
fn run_point(nodes: u32, seed: u64, pairs: Pairs) -> BTreeMap<String, f64> {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("сценарий парсится");
    set_toml_path(&mut value, "nodes", &nodes.to_string()).expect("--set nodes");
    set_toml_path(&mut value, "seed", &seed.to_string()).expect("--set seed");
    if pairs == Pairs::Repeating {
        set_toml_path(&mut value, "workload.pairs", "all_to_one").expect("--set pairs");
        set_toml_path(&mut value, "workload.sink", "0").expect("--set sink");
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
        .expect("прогон");
    metrics_of(&out.summary)
}

/// Все seed'ы точки — параллельно (прогоны независимы: свой рантайм, свои
/// узлы, свой store).
fn point_stats(nodes: u32, pairs: Pairs) -> BTreeMap<String, Aggregate> {
    let runs: Vec<BTreeMap<String, f64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(nodes, *seed, pairs)))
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
    let small = point_stats(SMALL_CROWD, Pairs::Random);
    let mid = point_stats(MID_CROWD, Pairs::Random);
    let mid_steady = point_stats(MID_CROWD, Pairs::Repeating);

    let delivery_small = small["e2e.delivery_ratio"];
    let delivery_mid = mid["e2e.delivery_ratio"];
    let delivery_steady = mid_steady["e2e.delivery_ratio"];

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
        delivery_mid.median >= MID_CROWD_FIRST_CONTACT_FLOOR,
        "толпа {MID_CROWD}, случайные пары (каждое сообщение — первый контакт): \
         доставка {:.3} [{:.3}..{:.3}] < пола {MID_CROWD_FIRST_CONTACT_FLOOR}. \
         Смотреть цену первого контакта — подтяжку PQ-бандла (SIM-FIND-13)",
        delivery_mid.median,
        delivery_mid.min,
        delivery_mid.max
    );
    assert!(
        delivery_steady.median >= MID_CROWD_STEADY_FLOOR,
        "толпа {MID_CROWD}, повторные пары (установившийся режим): \
         доставка {:.3} [{:.3}..{:.3}] < пола {MID_CROWD_STEADY_FLOOR}. \
         Это уже не цена знакомства, а ёмкость",
        delivery_steady.median,
        delivery_steady.min,
        delivery_steady.max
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
