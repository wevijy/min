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
            let radio = loaded.scenario.default_link.is_radio();
            (radio && loaded.scenario.medium.is_none()).then_some(name)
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
            (name, loaded.scenario.default_link.is_radio())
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
