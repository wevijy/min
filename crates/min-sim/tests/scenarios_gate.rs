// SPDX-License-Identifier: Apache-2.0
//! Гейт на набор сцен целиком: свойства, которые обязаны держаться у КАЖДОГО
//! файла в `scenarios/`, а не у того, на который посмотрели.
//!
//! Заведён 2026-08-02 (`SIM-RADIO-WITHOUT-MEDIUM`). Повод конкретный: четыре
//! радио-сцены из пяти прогонялись **без секции `[medium]`**, то есть на
//! канале с бесконечным эфиром — ни airtime, ни CSMA, ни коллизий, ни очереди
//! передатчика. Среди них `announce_storm_lora`, чей собственный вопрос
//! сформулирован как «offered utilization радиоканала vs N» (ответить на него
//! без модели среды нельзя физически), и `ble_secure_1_1`, на которой снята
//! headline-цифра `SIM-FIND-13-S4`.
//!
//! Механизм предупреждения при этом РАБОТАЛ: `run_scenario` печатал «радио-
//! пресет без секции [medium] — цифры ёмкости недостоверны» на каждом таком
//! прогоне. Но печатал в stderr, а замеры снимались со stdout, и предупреждение
//! не прочли ни разу за весь трек. Отсюда правило: свойство набора сторожит
//! тест, а не сообщение.

use std::fs;
use std::path::PathBuf;

use min_sim::load_scenario_str;

/// Все `scenarios/*.toml` вместе с содержимым.
fn all_scenarios() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios");
    let mut out: Vec<(String, String)> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("не читается {}: {e}", dir.display()))
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .map(|p| {
            let name = p
                .file_stem()
                .expect("есть имя")
                .to_string_lossy()
                .into_owned();
            (name, fs::read_to_string(&p).expect("сцена читается"))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !out.is_empty(),
        "каталог сцен пуст — тест ничего не сторожит"
    );
    out
}

/// Радио-сцена без `[medium]` меряет ёмкость канала, которого не существует.
#[test]
fn every_radio_scenario_declares_a_medium() {
    let offenders: Vec<String> = all_scenarios()
        .into_iter()
        .filter_map(|(name, text)| {
            let loaded = load_scenario_str(&text)
                .unwrap_or_else(|e| panic!("сцена {name} не парсится: {e}"));
            (loaded.is_radio_scene() && loaded.scenario.medium.is_none()).then_some(name)
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "радио-пресет без секции [medium] — эфир в модели бесконечен, и любые \
         цифры занятости/коллизий/очереди из этих сцен недостоверны: {offenders:?}. \
         Либо добавьте [medium] (preset = ble|wifi_adhoc|lora), либо смените \
         пресет линка на проводной, если сцена и правда не про радио."
    );
}

/// Обратная сторона того же гейта: сам предикат обязан кого-то отбирать.
/// Если `is_radio` однажды станет всегда-false, тест выше пройдёт на пустом
/// множестве и превратится в украшение — ровно тот отказ, из-за которого
/// предупреждение в stderr никого не спасло.
#[test]
fn the_radio_predicate_actually_selects_something() {
    let (radio, wired): (Vec<_>, Vec<_>) = all_scenarios()
        .into_iter()
        .map(|(name, text)| {
            let loaded = load_scenario_str(&text).expect("сцена парсится");
            (name, loaded.is_radio_scene())
        })
        .partition(|(_, radio)| *radio);
    assert!(
        !radio.is_empty(),
        "ни одна сцена не признана радийной — предикат is_radio сломан, \
         и гейт выше проверяет пустоту"
    );
    assert!(
        !wired.is_empty(),
        "радийными признаны ВСЕ сцены — предикат is_radio потерял различающую \
         силу (проводные tcp_lan/tcp_wan обязаны в него не попадать)"
    );
}

/// Геометрическая сцена БЕЗ `[radio.link]` — дыра, которую набор не
/// показывает (`SIM-SCENARIOS-GATE-BLIND-TO-MISSING-RADIO-LINK`).
///
/// При `topology.kind = "positions"` `default_link` перезаписывается на
/// `radio.link`, а та `#[serde(default)]`: без секции она разрешается в
/// [`min_sim::LinkModel::ideal`] — `bandwidth_bps = u64::MAX`,
/// `mtu_policy = Drop`. Предикат `Fragment || bandwidth_bps <= 1_000_000`
/// на ней ложен ⇒ сцена освобождалась от требования `[medium]`, а
/// предупреждение раннера (под тем же предикатом) молчало.
///
/// Прибор находки: пробная сцена получила все рёбра с `bandwidth_bps` и
/// `mtu` = `u64::MAX` и `latency_ms = 0`, `medium` в `summary.json`
/// отсутствовал, предупреждения не было — при том, что дистанционные потери
/// применились (p = 0.053 / 0.183). То есть сцена **по числам выглядела
/// настоящим радио** и выдавала цифры ёмкости (доставка 0.450, p95 8250 мс)
/// на канале с бесконечной полосой.
///
/// Сцена живёт в тесте, а не в `scenarios/`, потому что в дерево такую сцену
/// класть незачем: её единственная работа — краснеть, если предикат снова
/// перестанет её видеть. Второй тест гейта её тоже не ловит — он проверяет
/// непустоту частей разбиения по ИМЕЮЩЕМУСЯ набору.
#[test]
fn a_geometric_scene_without_radio_link_is_still_a_radio_scene() {
    const GEOMETRIC_WITHOUT_LINK: &str = r#"
schema_version = 1
name = "geo_without_radio_link"
seed = 1
nodes = 6
duration_ms = 1000

[topology]
kind = "positions"

[radio]
max_range_m = 30.0
layout = "uniform_disc"
radius_m = 20.0
"#;
    let loaded = load_scenario_str(GEOMETRIC_WITHOUT_LINK).expect("сцена парсится");

    // Справка об исполнении: путь, порождающий дыру, действительно пройден —
    // `[radio.link]` отсутствует, и default_link стал идеальным каналом.
    assert!(
        loaded.positions.is_some(),
        "сцена обязана быть геометрической, иначе тест сторожит не тот путь"
    );
    assert!(
        !loaded.scenario.default_link.is_radio(),
        "предикат по линку обязан быть ЛОЖЕН — в этом и дыра; если он стал \
         истинным, `[radio.link]` перестал быть `serde(default)`, и находку \
         надо перечитать"
    );
    assert_eq!(loaded.scenario.medium, None, "у сцены нет [medium]");

    assert!(
        loaded.is_radio_scene(),
        "сцена объявила [radio], то есть меряет радио: без [medium] эфир в \
         модели бесконечен, и цифры ёмкости недостоверны — гейт обязан её \
         видеть"
    );

    // Различающая сила второй половины предиката: проводная сцена без
    // `[radio]` радийной не становится.
    const WIRED: &str = r#"
schema_version = 1
name = "wired"
seed = 1
nodes = 2
duration_ms = 1000

[topology]
kind = "line"

[link]
preset = "tcp_lan"
"#;
    let wired = load_scenario_str(WIRED).expect("сцена парсится");
    assert!(!wired.is_radio_scene(), "tcp_lan радийным быть не может");
}
