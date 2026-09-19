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
            .nodes[0]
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
    assert_eq!(roles.nodes.len(), 1);
    assert_eq!(roles.nodes[0].node, NodeId(1));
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
                handle.id == roles.nodes[0].node,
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
///    Past tense since `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: the trigger now
///    fires once per path appearance (tests at the end of this file).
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

/// What client A (node 0) did about its mailbox during one observation window.
#[derive(Debug, Default)]
struct SyncTally {
    /// `PropagationSyncState::Linking` events — one per sync start.
    linking: usize,
    /// `Offered { wanted: 0 }` events — syncs that ran to their end.
    completed: usize,
    /// `Failed` events.
    failed: usize,
    /// `NoNode` reasons, in arrival order.
    no_node: Vec<String>,
    /// Announces of C's propagation destination accepted by A: proof that the
    /// trigger event kept arriving through the window.
    node_announces: usize,
    /// LINKIDENTIFY transmissions over the whole run (second instrument).
    identify_tx: u64,
    /// PathRequest transmissions over the whole run. In this scene only A
    /// sends one: C is not a relay, and no other node has a propagation node
    /// configured, so this counts A's start-of-session path requests.
    path_request_tx: u64,
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: run the propagation scene for
/// `window_ms` of virtual time and tally client A's mailbox syncs.
///
/// No workload is driven (`run.run()` is not called), so the only link A raises
/// is its own sync to C. `probe_at_ms` sends one manual `SyncPropagation` to A
/// at that moment: with no path to the node it answers `NoNode`, which is how
/// a test observes that the path was really gone instead of assuming it.
fn tally_client_syncs(
    loaded: &LoadedScenario,
    tweak_config: impl Fn(NodeId, &mut min_node::config::Config),
    window_ms: u64,
    probe_at_ms: Option<u64>,
) -> SyncTally {
    use min_node::{NodeEvent, PropagationSyncStatus as Sync};
    use std::time::Duration;

    let config_fn = |id: NodeId| {
        let mut config = min_sim::runner::node_config(loaded, id);
        tweak_config(id, &mut config);
        config
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("спавн сцены");
        let node_dest = run.nodes[1]
            .propagation_dest_hash
            .expect("C (node 1) is the propagation node");
        let client_cmd = run.nodes[0].cmd_tx.clone();
        let mut tally = SyncTally::default();
        let window = tokio::time::sleep(Duration::from_millis(window_ms));
        tokio::pin!(window);
        let probe = tokio::time::sleep(Duration::from_millis(probe_at_ms.unwrap_or(window_ms)));
        tokio::pin!(probe);
        let mut probe_pending = probe_at_ms.is_some();
        loop {
            tokio::select! {
                _ = &mut window => break,
                _ = &mut probe, if probe_pending => {
                    probe_pending = false;
                    client_cmd
                        .send(min_node::NodeCommand::SyncPropagation)
                        .await
                        .expect("A command channel");
                }
                ev = run.next_event() => {
                    let Some((node, _t, event)) = ev else { break };
                    if node != NodeId(0) {
                        continue;
                    }
                    match event {
                        NodeEvent::PropagationSyncState { status } => match status {
                            Sync::Linking => tally.linking += 1,
                            Sync::Offered { wanted: 0, .. } => tally.completed += 1,
                            Sync::Failed { .. } => tally.failed += 1,
                            Sync::NoNode { reason } => tally.no_node.push(reason),
                            Sync::Requested | Sync::Offered { .. } => {}
                        },
                        NodeEvent::AnnounceReceived { destination_hash, .. }
                            if destination_hash == node_dest =>
                        {
                            tally.node_announces += 1
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(!probe_pending, "probe was scheduled inside the window");
        let report = run.shutdown().await;
        tally.identify_tx = report
            .transport
            .tx_by_ctx
            .get(&min_sim::PktCtx::LinkIdentify)
            .copied()
            .unwrap_or(0);
        tally.path_request_tx = report
            .transport
            .tx_by_ctx
            .get(&min_sim::PktCtx::PathRequest)
            .copied()
            .unwrap_or(0);
        tally
    })
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: a live announce stream from the
/// node is not a sync schedule. Policy (`PKT-F10d-G1-AUTOSYNC`, decided
/// 2026-09-03): sync at start and when a path to the node appears, no
/// periodic sync — a steady tick hands the node a readable presence schedule.
///
/// Pre-registered outcomes (seed 1, 120 s window, C announces every 2 s):
/// - before the fix: one sync per accepted announce of C's propagation
///   destination (`linking == node_announces`);
/// - after: exactly one sync, completed, while A keeps hearing C's announces.
#[test]
fn autosync_runs_once_while_the_node_keeps_announcing() {
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    let tally = tally_client_syncs(&loaded, |_, _| {}, loaded.scenario.duration_ms, None);
    assert!(
        tally.node_announces >= 10,
        "the trigger event must keep arriving for the count to mean anything: {tally:?}"
    );
    assert_eq!(
        (tally.linking, tally.completed, tally.failed),
        (1, 1, 0),
        "a sync per node announce is a periodic sync: {tally:?}"
    );
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`, second leg of the policy: the path
/// to the node is lost (C goes offline, A's path-table GC evicts the entry)
/// and later reappears with C's announce ⇒ exactly one more sync.
///
/// A's path TTL is shortened to `PATH_TTL_SECS` so the eviction happens on the
/// first GC tick (`PATH_GC_INTERVAL_SECS`); the manual probe right after that
/// tick must answer `NoNode`, which proves the path was actually gone.
///
/// Pre-registered outcomes (seed 1, 120 s):
/// - before the fix: many syncs, one per announce on both sides of the outage;
/// - after: exactly two syncs (start + path reappearance), both completed, and
///   exactly one `NoNode` from the probe.
///
/// `PKT-F10d-G1-AUTOSYNC`: C's return connects A to it a second time, and that
/// reconnect must not repeat A's start-of-session path request to the node.
#[test]
fn autosync_runs_again_only_after_the_path_to_the_node_was_lost() {
    use min_node::config::PATH_GC_INTERVAL_SECS;
    use min_sim::{ScheduledAction, ScheduledEvent};

    const PATH_TTL_SECS: u64 = 20;
    const NODE_OFFLINE_MS: u64 = 10_000;
    let gc_tick_ms = PATH_GC_INTERVAL_SECS * 1000;
    assert!(
        NODE_OFFLINE_MS + PATH_TTL_SECS * 1000 < gc_tick_ms,
        "the path must already be stale on the first GC tick"
    );
    let probe_ms = gc_tick_ms + 5_000;
    let node_online_ms = gc_tick_ms + 10_000;

    let mut loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: NODE_OFFLINE_MS,
        action: ScheduledAction::NodeOffline { id: NodeId(1) },
    });
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: node_online_ms,
        action: ScheduledAction::NodeOnline { id: NodeId(1) },
    });
    let tally = tally_client_syncs(
        &loaded,
        |id, config| {
            if id == NodeId(0) {
                config.path.ttl_secs = PATH_TTL_SECS;
            }
        },
        loaded.scenario.duration_ms,
        Some(probe_ms),
    );
    assert_eq!(
        tally.no_node.len(),
        1,
        "the probe must find no path to the node: {tally:?}"
    );
    assert!(
        tally.no_node[0].contains("путь"),
        "NoNode for a reason other than a missing path: {tally:?}"
    );
    assert_eq!(
        (tally.linking, tally.completed, tally.failed),
        (2, 2, 0),
        "expected one sync at start and one when the path reappeared: {tally:?}"
    );
    assert_eq!(
        tally.path_request_tx, 1,
        "one path request to the node per start, not one per reconnect: {tally:?}"
    );
}
