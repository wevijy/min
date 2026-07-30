//! PKT-F9b: **сцена офлайн-плеча propagation** — и её контрфакты.
//!
//! Что было до неё: `harness.rs` ставил всем узлам `my_propagation_dest = None`,
//! ни один сценарий не задавал `propagation.node_dest_hex`. Значит вся ветка
//! офлайн-фолбэка (заливка на ноду, хранение, доставка с ноды, delete-on-proof)
//! в симуляторе не исполнялась ни разу — её отказы не мерились ничем.
//!
//! Сцена (`scenarios/propagation_offline.toml`): A(0) → C(1, propagation-нода)
//! → B(2, адресат). Транспортного пути A↔B нет НИКОГДА (C не relay), адресат
//! отсутствует в момент отправки и возвращается через 55 с. Отправка ровно
//! одна: на плотной сцене соседнее сообщение поднимает сессию само, и
//! офлайн-плечо не понадобилось бы.
//!
//! Замер (5 seed'ов, `run_campaign`, 2026-07-30):
//!
//! | рука                                   | доставка              | p50    |
//! |----------------------------------------|-----------------------|--------|
//! | нода настроена (основная)              | **1.000** [1.0..1.0]  | 57.0 с |
//! | `propagation.enabled = false`          | **0.000** [0.0..0.0]  | —      |
//!
//! Логи прогона показывают именно тот путь, о котором находка: `P3-C.2: secure
//! timeout → PQ offline envelope → propagation upload` → `P2-A: propagation
//! envelope via Resource ingested (opaque)` → `propagation delivery: recipient
//! online` → `P3-D: PQ offline envelope (ver=3) opened → LXMF` → `delivery
//! proven → propagation entry deleted`.
//!
//! Ниже, кроме основной руки и главного контрфакта, ещё два: они отделяют
//! «нода в сцене есть» от «клиент про неё знает» и показывают, что предыдущее
//! знакомство сторон — не декорация сцены, а предусловие механизма.

use min_sim::{
    load_scenario_str, run_once, LoadedScenario, NodeId, RunOnceArgs, TraceLevel, WorkloadReport,
};

const SCENARIO: &str = include_str!("../scenarios/propagation_offline.toml");

/// Прогнать сцену с точечной правкой уже загруженного сценария (контрфакты
/// трогают массивы — `--set` умеет только скаляры).
fn run_scene(mutate: impl FnOnce(&mut LoadedScenario)) -> WorkloadReport {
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
    out.summary.e2e.expect("workload задан ⇒ e2e-отчёт есть")
}

/// Основная рука: адресата в момент отправки нет, прямого пути к нему нет
/// вовсе — и сообщение всё равно доходит, потому что переждало на ноде.
#[test]
fn offline_recipient_is_served_by_propagation_node() {
    let e2e = run_scene(|_| {});
    assert_eq!(e2e.sent, 1, "сцена рассчитана ровно на одну отправку");
    assert_eq!(
        e2e.delivery_ratio, 1.0,
        "офлайн-плечо не сработало: доставлено {}/{}. Смотри цепочку в логах \
         (RUST_LOG=min_node=info): upload на ноду (P3-C.2/P2-A) → доставка по \
         announce адресата (P2-A.2) → открытие ver=3 (P3-D)",
        e2e.delivered, e2e.sent
    );
}

/// Главный контрфакт: та же сцена, тот же seed, те же знакомства — нет только
/// propagation-роли. Без него сцена не измеряла бы ничего: первая версия любой
/// такой сцены проходит и без правки.
#[test]
fn same_scene_without_propagation_node_delivers_nothing() {
    let e2e = run_scene(|loaded| loaded.scenario.propagation = None);
    assert_eq!(e2e.sent, 1);
    assert_eq!(
        e2e.delivery_ratio, 0.0,
        "контрфакт доставил {}/{}: значит сцена меряет не propagation, а какой-то \
         другой путь (например, транспортный relay через средний узел)",
        e2e.delivered, e2e.sent
    );
}

/// Нода в сцене есть, но отправитель про неё не знает (`clients` пуст) —
/// заливать некуда. Отделяет присутствие ноды от настроенного клиента:
/// `propagation.node_dest_hex` — половина механизма, и её отказ виден отдельно.
#[test]
fn propagation_node_without_configured_client_delivers_nothing() {
    let e2e = run_scene(|loaded| {
        loaded
            .scenario
            .propagation
            .as_mut()
            .expect("сцена с нодой")
            .clients
            .clear();
    });
    assert_eq!(e2e.sent, 1);
    assert_eq!(
        e2e.delivery_ratio, 0.0,
        "без `propagation.node_dest_hex` у отправителя доставка невозможна, \
         а получилось {}/{}",
        e2e.delivered, e2e.sent
    );
}

/// Знакомство сторон — предусловие, а не декорация. После ANNOUNCE-A5 статический
/// ML-KEM пре-ключ в визитке не ездит: его источник — PQ-бандл, а он тянется
/// Link'ом у ПРИСУТСТВУЮЩЕГО пира. Значит у отсутствующего адресата взять пре-ключ
/// неоткуда, и офлайн-конверт (ver=3) собрать не из чего.
#[test]
fn without_prior_acquaintance_offline_envelope_cannot_be_sealed() {
    let e2e = run_scene(|loaded| loaded.scenario.known_peers.clear());
    assert_eq!(e2e.sent, 1);
    assert_eq!(
        e2e.delivery_ratio, 0.0,
        "без прежнего контакта пре-ключа адресата нет ⇒ конверт не собрать; \
         доставка {}/{} означает, что сцена достаёт ключ откуда-то ещё",
        e2e.delivered, e2e.sent
    );
}

/// Роли сцены доезжают до узлов: propagation-dest есть ровно у ноды.
/// Гейт против тихого регресса проводки — без него `my_propagation_dest = None`
/// вернулось бы незамеченным, а сцена молча стала бы мерить пустоту.
#[test]
fn propagation_dest_is_wired_only_into_the_node() {
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    let roles = loaded.scenario.propagation.clone().expect("сцена с нодой");
    assert_eq!(roles.node, NodeId(1));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async move {
        let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
        let run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("спавн сцены");
        for handle in &run.nodes {
            assert_eq!(
                handle.propagation_dest_hash.is_some(),
                handle.id == roles.node,
                "propagation-dest у узла {:?} не соответствует роли",
                handle.id
            );
        }
        run.shutdown().await;
    });
}
