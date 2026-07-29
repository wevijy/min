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
//! # Пере-базирование ANNOUNCE-A7 (5 seed'ов, release, 2026-07-29)
//!
//! Кривая снята заново после A5 (визитка 7008 → 187 Б) и A6 (дедуп
//! announce-релея) — и не «до/после по памяти», а **контрфактом**: вторая
//! рука прогнана на `df16e0b` (A4 закрыт, слима ещё нет) тем же сценарием, на
//! тех же seed'ах и на той же модели среды (диф `medium.rs` между руками —
//! только комментарии). Механизм подтяжки бандла в контрфакте УЖЕ есть (его
//! принёс A4), поэтому разница между руками — ровно слим.
//!
//! Доставка, медиана 5 seed'ов, `до слима → после`:
//!
//! | N | знакомые (`all_to_one`) | незнакомцы (`random`) |
//! |---|---|---|
//! | 5 | 0.500 → **0.997** | 0.993 → 0.993 |
//! | 10 | 0.223 → **0.997** | 0.917 → 0.843 |
//! | 15 | 0.210 → **0.780** | 0.797 → **0.487** |
//! | 20 | 0.150 → **0.570** | 0.693 → **0.257** |
//! | 40 | 0.047 → **0.217** | 0.487 → **0.100** |
//! | 80 | 0.047 → 0.037 | 0.290 → **0.057** |
//!
//! **Слим не улучшил и не ухудшил ёмкость — он перенёс цену.** Там, где
//! собеседники повторяются, сеть выросла в 2–4.5 раза и колено уехало с «уже
//! при пяти» на 10–15 человек. Там, где каждое сообщение адресовано новому
//! человеку, она во столько же раз просела: ключи больше не приезжают в
//! визитке за чужой счёт, и первый контакт стоит подтяжки PQ-бандла (6.9 КБ
//! юникастом против 128 Б полезной нагрузки, `SIM-FIND-13`).
//!
//! Отсюда три точки гейта: `random` при N=15 сторожит цену знакомства,
//! `all_to_one` при N=15 — установившуюся ёмкость, N=5 — «связь вообще
//! работает». Слить их в одно число значило бы прятать одно за другим: до A7
//! ровно так и вышло — «установившийся режим слим улучшил» было выведено из
//! сравнения `all_to_one` ПОСЛЕ с `random` ДО, то есть разных сцен. Вывод
//! уцелел, но подтвердился только теперь, когда обе руки одинаковые.
//!
//! Занятость эфира на этих точках: N=5 — 2.7%, N=15 `random` — 13.3%,
//! N=15 `all_to_one` — 4.7%. Доля announce в эфире: **0.25–0.62%** против
//! 22–26% (незнакомцы) и 9–11% (знакомые) до слима.
//!
//! # SIM-FIND-13 S2 эту кривую НЕ сдвинул — проверено обеими руками
//!
//! Направленная пересылка по пути Link'а (S2) радикально вылечила многохоповые
//! сцены (`ble_sparse` r=30: занятость 113% → 18%, доставка 0.02 → 0.26), а
//! здесь не изменила ничего: 5 seed'ов, `random` 0.987/0.833/0.410/0.323/
//! 0.113/0.053 против A7 0.993/0.843/0.487/0.257/0.100/0.057; `all_to_one`
//! 0.993/0.927/0.820/0.620/0.190/0.047 против 0.997/0.997/0.780/0.570/0.217/
//! 0.037. Все дельты внутри разброса по seed'ам.
//!
//! **Причина структурная, а не «правка слабая»:** `ble_crowd` — full_mesh, то
//! есть ОДИН широковещательный домен, где каждый слышит каждого напрямую.
//! Маршрутизировать там нечего: путь до адресата всегда в один хоп. S2
//! убирает лишние ретрансляции транзитных узлов, а в этой сцене транзитных
//! узлов нет. Значит потолок толпы (10–15 знакомых / 5–10 незнакомцев)
//! двигают не маршруты, а конкуренция за эфир и цена первого контакта.
//! Не выводить из «S2 помог сцене X» ожидание, что он поможет и здесь.
//!
//! Пере-базировать (вторая рука — тот же вызов из worktree на `df16e0b`):
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 \
//!     --sweep nodes=5,10,15,20,40,80
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml --seeds 5 \
//!     --sweep nodes=5,10,15,20,40,80 \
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
/// сюда входит цена первого контакта, то есть подтяжка PQ-бандла. Замер A7
/// 0.487 [0.403..0.540] (A5 давал 0.460); пол ловит обвал этого режима, а не
/// удерживает его на месте — поднимать его должны резюм подтяжки и
/// направленная пересылка (`SIM-FIND-13`), а не подкрутка порога.
const MID_CROWD_FIRST_CONTACT_FLOOR: f64 = 0.35;
/// Пол установившегося режима (`pairs = all_to_one`, собеседники повторяются):
/// первый контакт амортизирован, и это то, что мерит слово «ёмкость». Замер
/// A7 0.780 [0.697..0.997]; та же точка ДО слима (контрфакт `df16e0b`) —
/// **0.210**.
const MID_CROWD_STEADY_FLOOR: f64 = 0.65;
/// Потолок доли эфира под announce на мелкой толпе. Ловит ровно тот регресс,
/// ради которого затевался `SIM-FIND-7`: раздутая визитка съедает ёмкость
/// ещё до того, как это видно по доставке.
///
/// A7 опустил его с 5% до 1.5% по арифметике, а не «на всякий случай». Замер
/// 0.37% [0.33..0.39]. Визитка 187 Б — это 2 BLE-фрагмента; возврат ОДНОГО
/// лишь ML-KEM-пре-ключа (1568 Б) даёт 10 фрагментов, то есть впятеро больше
/// эфира ⇒ ≈1.9%. Под потолком 5% такой возврат прошёл бы молча — а это
/// самый вероятный вид регресса: не «положим обратно всё», а «положим
/// обратно одну мелочь, чтобы не тянуть бандл».
const ANNOUNCE_AIRTIME_CEILING_PCT: f64 = 1.5;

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
