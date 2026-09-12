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

/// `SYNC-IDENTIFY-RETRY`: точечная потеря LINKIDENTIFY на ОДНОЙ попытке синка
/// лечится идемпотентной переотправкой, а не провалом всего синка.
///
/// # Почему не через `e2e.delivery_ratio` / `run.run()`
///
/// Первая версия этого теста гоняла сцену целиком (`run.run()`, 120 с) и
/// мерила `e2e.delivery_ratio` — и ловила ложноположительный «доставлено» уже
/// ДО какого-либо лечения (`identify_tx=30`, `delivery_ratio=1.0` на seed 1).
/// Причина двойная:
/// 1. `delivery_ratio` в этой сцене меряет доставку A→B через **P2-A.2**
///    (propagation-нода САМА инициирует delivery-Link к адресату, когда
///    слышит его announce) — механизм, не имеющий отношения к
///    LINKIDENTIFY/`SyncStatus`. `PKT-F10d G1` (pull-синк, где и живёт
///    LINKIDENTIFY) в этой сцене — ПОБОЧНАЯ активность узла A: A настроен
///    клиентом ноды C (`[propagation] clients=[0]`) и тянет СВОЮ (пустую)
///    почту с неё, что с доставкой A→B никак не пересекается.
/// 2. Auto-триггер синка на announce (`PROPAGATION-SYNC-UNREACHABLE-FROM-APP`,
///    `54167bf8`) перезапускает синк на КАЖДОЕ announce ноды C
///    (`self_announce_interval_secs=2`, сцена 120 с ⇒ ~30 попыток) — 30-я
///    подряд попытка успевает проскочить, потерю первой identify маскируя.
///
/// Изоляция (без правки production-кода, только сцена теста): в коде нет
/// отдельного тумблера auto-триггера (он безусловен при настроенном
/// `node_dest_hex`) — поэтому «ровно один триггер» получается тем, что тест
/// НЕ гоняет `run.run()`/полные 120 с, а событийно останавливается на ПЕРВОМ
/// терминальном исходе `PropagationSyncState` узла A. Второй announce C
/// просто не успевает случиться, пока тест не досмотрел первый — тот же
/// эффект, что и «выключить авто-триггер», без придумывания несуществующего
/// конфига.
///
/// # Пред-регистрированные исходы (изолированная сцена)
///
/// - ДО лечения: `Failed{reason}` (текст про LINKIDENTIFY/повторите синк,
///   `propagation_sync.rs::SyncStatus::NoIdentity::reason`), ровно ОДНА
///   передача LINKIDENTIFY.
/// - ПОСЛЕ лечения: `Offered{available: 0, wanted: 0}` (у A на ноде почты
///   нет — он node-client, а не адресат `PKT-F9b`), ровно ДВЕ передачи
///   LINKIDENTIFY (потерянная хуком + идемпотентная переотправка).
#[test]
fn lost_link_identify_is_recovered_by_idempotent_resend() {
    const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];
    for seed in SEEDS {
        let mut loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
        loaded.scenario.seed = seed;
        let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("paused runtime");
        let (status, identify_tx) = runtime.block_on(async {
            let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("спавн сцены");
            run.net
                .drop_first_pkt_with_ctx(min_sim::PktCtx::LinkIdentify);
            // Событийно ждём ПЕРВЫЙ терминальный исход синка узла A (id=0) —
            // `Linking`/`Requested` пропускаем как промежуточные фазы одной и
            // той же (единственной) попытки.
            let status = loop {
                match run
                    .next_event()
                    .await
                    .expect("узел A закрыл events до исхода синка")
                {
                    (NodeId(0), _t, min_node::NodeEvent::PropagationSyncState { status }) => {
                        match status {
                            min_node::PropagationSyncStatus::Linking
                            | min_node::PropagationSyncStatus::Requested => continue,
                            terminal => break terminal,
                        }
                    }
                    _ => continue,
                }
            };
            let report = run.shutdown().await;
            let identify_tx = report
                .transport
                .tx_by_ctx
                .get(&min_sim::PktCtx::LinkIdentify)
                .copied()
                .unwrap_or(0);
            (status, identify_tx)
        });
        match &status {
            min_node::PropagationSyncStatus::Offered { available, wanted } => {
                assert_eq!(
                    (*available, *wanted),
                    (0, 0),
                    "seed {seed}: A не клиент почты на этой ноде — на странице не должно \
                     быть записей, получено available={available} wanted={wanted}"
                );
            }
            other => panic!("seed {seed}: синк не долечен — терминальный исход {other:?}"),
        }
        assert_eq!(
            identify_tx, 2,
            "seed {seed}: лечение обязано быть идемпотентной переотправкой (2 передачи \
             LINKIDENTIFY: потерянная + retry), а не переигровкой синка с начала — передано {identify_tx}"
        );
    }
}
