//! SIM-FIND-10: **гейт широковещательного шторма** — сколько кадров в эфире
//! стоит одно сообщение приложения.
//!
//! Зачем именно эта метрика: шторм — это не «медленно», а амплификация. Пока
//! relay `LinkProof`/`Data` шёл без подавления дублей, копия жила до
//! `MAX_HOPS = 128` ретрансляций, и 300 сообщений приложения порождали
//! ~300 тыс. кадров при нулевой доставке. Доставка как порог такое не ловит:
//! она уже была нулевой по второй, независимой причине (`SIM-FIND-11`,
//! раздутая визитка). Отношение «кадров на сообщение» ловит именно механизм.
//!
//! Замер на `ble_sparse.toml`, N=30, `radio.radius_m = 60`, seed 1:
//!
//! | состояние                        | кадров tx | на сообщение | очередь-дропы | занятость |
//! |----------------------------------|-----------|--------------|---------------|-----------|
//! | до фикса (флуд без dedup)        |   298 462 |     **995**  |       192 822 |     55.6% |
//! | после (dedup + обратные пути)    |     6 270 |      **21**  |         **0** |      3.7% |
//!
//! По 5 seed'ам той же точки «после» даёт 21..39 кадров на сообщение
//! (2026-07-27), то есть порог 100 лежит в 2.6 раза выше ХУДШЕГО
//! наблюдаемого seed'а и в 10 раз ниже шторма. Порог, не проверенный на
//! сломанном коде, охраняет пустоту, поэтому обе колонки — измеренные:
//! с отключённым dedup гейт показывает 518 кадров на сообщение, с
//! возвращённым флудом `LinkProof` — 964.
//!
//! Сценарий берётся тем же файлом, что и ручные прогоны (`include_str!`), и
//! на той же точке плотности, на которой сняты числа выше.

use min_sim::campaign::metrics_of;
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/ble_sparse.toml");

/// Точка плотности, на которой сняты обе колонки таблицы выше: средняя
/// степень узла ≈ 5, то есть уже есть циклы, но эфир ещё не забит.
const RADIUS_M: &str = "60";

/// Потолок амплификации. Не цель, а пол-наоборот: сигнал должен означать
/// «вернулся шторм», а не «повезло с seed'ом».
const FRAMES_PER_MESSAGE_CEILING: f64 = 100.0;

fn run_point(seed: u64) -> std::collections::BTreeMap<String, f64> {
    let mut value: toml::Value = toml::from_str(SCENARIO).expect("сценарий парсится");
    set_toml_path(&mut value, "radio.radius_m", RADIUS_M).expect("--set radius");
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

#[test]
fn relay_does_not_amplify_into_broadcast_storm() {
    let m = run_point(1);

    let sent = m["e2e.sent"];
    let tx_frames = m["medium.tx_frames"];
    assert!(sent > 0.0, "сценарий не отправил ни одного сообщения");

    let per_message = tx_frames / sent;
    assert!(
        per_message <= FRAMES_PER_MESSAGE_CEILING,
        "амплификация: {per_message:.0} кадров на сообщение (потолок \
         {FRAMES_PER_MESSAGE_CEILING:.0}, измеренная норма 21..39, шторм ≈ 995). \
         Ищи relay-арм без подавления дублей либо ответ (LinkProof/Proof), \
         вернувшийся к флуду вместо обратного пути. \
         Разбор: cargo run -p min-sim --release --example run_scenario -- \
         crates/min-sim/scenarios/ble_sparse.toml --set radio.radius_m={RADIUS_M}"
    );

    // Переполнение очереди передатчика при такой плотности означает, что
    // предложенная нагрузка снова выше ёмкости — первый симптом шторма,
    // видимый раньше, чем отношение кадров упрётся в потолок.
    assert_eq!(
        m["medium.queue_drops"], 0.0,
        "очередь передатчика переполнилась: {} кадров отброшено",
        m["medium.queue_drops"]
    );
}
