// SPDX-License-Identifier: Apache-2.0
//! `SIM-MEET-OVER-AIR`: **знакомство по эфиру, потом адресат ушёл в офлайн** —
//! и её контрфакты.
//!
//! Чего не хватало. `propagation_offline` (`PKT-F9b`) меряет офлайн-плечо, но
//! знакомство там ПРЕДУСТАНОВЛЕНО через `known_peers`, поэтому подтяжек в ней
//! нет вовсе (`pq_pull_bound = 0`). Значит деление PQ-бандла на части А/Б
//! (`SIM-FIND-13-S4`) офлайн-плечом не исполнялось ни разу, и утверждение
//! «деление офлайн-путь не сломало» держалось на одном 2-узловом тесте.
//!
//! Здесь пре-ключ приезжает **частью Б по воздуху**, а конверт заваривается
//! именно им: `known_peers` в сцене пуст, другого источника пре-ключа после
//! `ANNOUNCE-A5` не существует (в визитке он не ездит).
//!
//! Механика, без которой сцена не собралась бы. Офлайн-конверт заваривается
//! ровно в одном месте — при истечении `SECURE_SEND_ESTABLISH_TTL` у записи
//! `pending_secure_send`, и только если адресат **не** `is_established`. Значит
//! знакомство обязано пройти БЕЗ поднятия MLS-сессии, иначе сообщение уйдёт
//! в живую сессию и офлайн-плечо не понадобится. Это и делает
//! `NodeCommand::RequestPqBundle`: `resume_send_after_bundle` поднимает сессию
//! только под ждущую отправку, а её в момент знакомства нет.
//!
//! Замер (5 seed'ов, `run_scenario --set seed=N`, 2026-08-01):
//!
//! | рука                              | доставка | p50    | `pq_pull_bound` A/B |
//! |-----------------------------------|----------|--------|---------------------|
//! | основная                          | **1.000**| 60.0 с | 2 / 2               |
//! | `propagation = None`              | **0.000**| —      | 2 / 2               |
//! | без `meet_over_air`               | **0.000**| —      | 0 / 0               |
//!
//! Контрфакты падают **по разным причинам**, и это делает их отдельными руками:
//! в первом знакомство состоялось и пре-ключ есть, но переждать конверту негде;
//! во втором нода на месте, а пре-ключа нет — у отправителя `pull_started = 3`
//! при `pull_timeout_handshake = 3`, то есть ленивая подтяжка по отправке
//! ЧЕСТНО пыталась и не смогла: пир уже ушёл. Именно это и утверждает
//! продуктовая формулировка — знакомиться надо, пока собеседник в сети.

use min_sim::{load_scenario_str, run_once, LoadedScenario, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/meet_then_offline.toml");

/// Итог прогона в терминах этой сцены: доставка + привязки бандла у сторон.
struct Outcome {
    sent: u64,
    delivered: u64,
    ratio: f64,
    /// `pq_bundle_pull_bound` узла-отправителя (0) и адресата (2).
    bound_a: u64,
    bound_b: u64,
}

/// Прогнать сцену с точечной правкой уже загруженного сценария (контрфакты
/// трогают массивы — `--set` умеет только скаляры).
fn run_scene(mutate: impl FnOnce(&mut LoadedScenario)) -> Outcome {
    let mut loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    mutate(&mut loaded);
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
    let e2e = out.summary.e2e.expect("workload задан ⇒ e2e-отчёт есть");
    let m = &out.summary.node_metrics;
    Outcome {
        sent: e2e.sent,
        delivered: e2e.delivered,
        ratio: e2e.delivery_ratio,
        bound_a: m[0].pq_bundle_pull_bound,
        bound_b: m[2].pq_bundle_pull_bound,
    }
}

/// Основная рука: стороны познакомились по эфиру, разошлись навсегда, адресата
/// в момент отправки нет — и сообщение всё равно доходит, потому что переждало
/// на ноде в конверте, запечатанном подтянутым по воздуху пре-ключом.
#[test]
fn air_met_peer_gone_offline_is_still_served_by_propagation_node() {
    let o = run_scene(|_| {});
    assert_eq!(o.sent, 1, "сцена рассчитана ровно на одну отправку");
    assert_eq!(
        o.ratio, 1.0,
        "офлайн-плечо после знакомства по эфиру не сработало: доставлено {}/{}. \
         Цепочка в логах (RUST_LOG=min_node=info): подтяжка частей А и Б → \
         P3-C.2 secure timeout → PQ offline envelope → P2-A ingest на ноде → \
         P2-A.2 доставка по announce адресата → P3-D открытие конверта",
        o.delivered, o.sent
    );
    // Две привязки на сторону = часть А (адрес проверен) + часть Б (пре-ключ).
    // Одна означала бы, что часть Б не доехала, и тогда доставка выше прошла бы
    // по какому-то другому пути — сцена мерила бы не то, что заявлено.
    assert_eq!(
        (o.bound_a, o.bound_b),
        (2, 2),
        "ожидались обе части бандла у обеих сторон, получено A={} B={}",
        o.bound_a,
        o.bound_b
    );
}

/// Пре-ключ в сцене может взяться ТОЛЬКО из эфира. Гейт против тихой «починки»
/// сцены засевом адресной книги: с `known_peers` она проходила бы и без
/// знакомства, то есть перестала бы отличаться от `propagation_offline`.
#[test]
fn scene_seeds_no_acquaintance_at_all() {
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    assert!(
        loaded.scenario.known_peers.is_empty(),
        "known_peers должен быть пуст: иначе пре-ключ приходит с диска, а не по \
         эфиру, и сцена дублирует propagation_offline"
    );
}

/// Контрфакт 1: знакомство то же, пре-ключ на месте — нет только ноды.
/// Изолирует офлайн-плечо: конверт собрать есть из чего, а переждать негде.
#[test]
fn same_scene_without_propagation_node_delivers_nothing() {
    let o = run_scene(|loaded| loaded.scenario.propagation = None);
    assert_eq!(o.sent, 1);
    assert_eq!(
        o.ratio, 0.0,
        "контрфакт доставил {}/{}: значит сцена меряет не propagation, а какой-то \
         другой путь (прямое ребро воскресло? средний узел стал relay?)",
        o.delivered, o.sent
    );
    // Знакомство при этом ДОЛЖНО состояться — иначе рука отличалась бы от
    // сцены двумя вещами сразу, и вывод «дело в ноде» был бы не обоснован.
    assert_eq!(
        (o.bound_a, o.bound_b),
        (2, 2),
        "рука обязана отличаться от основной ровно нодой, а знакомство в ней \
         тоже сломалось: A={} B={}",
        o.bound_a,
        o.bound_b
    );
}

/// Контрфакт 2, главный для этой сцены: нода на месте, а знакомства по эфиру
/// не было. Пре-ключа нет ⇒ конверт не собрать (fail-closed PQ).
///
/// Отдельная ценность руки: ленивая подтяжка по отправке при этом ЧЕСТНО
/// пытается и не может — пир уже ушёл. То есть сцена показывает не «мы забыли
/// подтянуть», а «подтягивать поздно», и это ровно продуктовое утверждение:
/// знакомиться надо, пока собеседник в сети.
#[test]
fn without_meeting_over_air_the_envelope_cannot_be_sealed() {
    let o = run_scene(|loaded| {
        loaded
            .scenario
            .schedule
            .retain(|ev| !matches!(ev.action, min_sim::ScheduledAction::MeetOverAir { .. }))
    });
    assert_eq!(o.sent, 1);
    assert_eq!(
        o.ratio, 0.0,
        "без знакомства по эфиру пре-ключа адресата нет ⇒ конверт не собрать; \
         доставка {}/{} означает, что сцена достаёт ключ откуда-то ещё",
        o.delivered, o.sent
    );
    assert_eq!(
        (o.bound_a, o.bound_b),
        (0, 0),
        "в этой руке привязок быть не должно вовсе, получено A={} B={}",
        o.bound_a,
        o.bound_b
    );
}
