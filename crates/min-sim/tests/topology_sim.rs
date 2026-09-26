// SPDX-License-Identifier: Apache-2.0
//! SIM-1 S2 — multi-node топологии поверх harness'а: relay-доставка через
//! цепочку, звезда all-to-one, разрыв/восстановление ребра.
//!
//! `#[tokio::test(start_paused = true)]` без multi_thread — см. crate-docs
//! min-sim. До S1b (Clock-инъекция в node.rs) часть внутренних дедлайнов
//! min-node живёт на реальных часах ⇒ при параллельном прогоне возможен
//! flake (изолированно тесты стабильны) — известная граница, снимается S1b.

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, LinkModel, LossModel, MtuPolicy, NodeId, PairSelection, RateScaling, Scenario,
    SpawnArgs, Topology, TraceEvent, TraceRecord, Workload,
};

/// Быстрый announce (1s) — та же ускоренная конвергенция, что в
/// `loopback_sim.rs` / `group_5node_scale.rs`.
fn fast_announce() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Быстрый announce + relay (`TransportMode::On`) — для транзитных узлов.
fn fast_announce_relay() -> Config {
    let mut c = fast_announce();
    c.transport.mode = TransportMode::On;
    c
}

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// Line-3, B = relay: announce узла C доходит до A транзитом через B
/// (2 хопа). Чистый транспорт+relay уровень — не зависит от семантики
/// 1-1 тела (PQ-BODY). Это пререквизит любой 2-hop доставки.
#[tokio::test(start_paused = true)]
async fn announce_relays_across_line3() {
    let scenario = Scenario {
        seed: 3,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 30_000,
        workload: Workload::None,
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(1) {
            fast_announce_relay()
        } else {
            fast_announce()
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    let c_dest = run.nodes[2].dest_hash;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == c_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("announce C должен дойти до A через relay B за 20s");

    run.shutdown().await;
}

/// Line-3 `A—B—C`, B = relay: workload шлёт A→C, доставка возможна только
/// транзитом через B (прямого ребра нет). Идеальные линки ⇒ ratio == 1.0.
#[tokio::test(start_paused = true)]
async fn line3_relay_delivers_end_to_end() {
    let scenario = Scenario {
        seed: 11,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 20_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 2_000,
            payload_bytes: 64,
            pairs: PairSelection::Fixed(vec![(NodeId(0), NodeId(2))]),
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(1) {
            fast_announce_relay()
        } else {
            fast_announce()
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    run.run().await.expect("workload run");
    let report = run.shutdown().await;

    let e2e = report.e2e.expect("Uniform workload даёт e2e-отчёт");
    assert!(
        e2e.sent >= 5,
        "за 20s/2s должно уйти >=5 отправок, got {}",
        e2e.sent
    );
    assert_eq!(
        e2e.delivered, e2e.sent,
        "идеальные линки ⇒ полная доставка A→C через relay B (ratio={})",
        e2e.delivery_ratio
    );
    let latency = e2e.latency.expect("есть сэмплы латентности");
    assert!(
        latency.p50_ms >= 20,
        "2 хопа по 10ms ⇒ p50 >= 20ms, got {}",
        latency.p50_ms
    );
}

/// PKT-F15, line-3 `A—B—C`: путь к МОЛЧАЩЕМУ адресату отдаёт транзитный узел
/// из своей таблицы.
///
/// **Почему сцена именно такая.** До F15 на чужой path-request узел отвечал
/// «not own — relay-only», то есть путь мог отдать только сам адресат. Пока
/// адресат в эфире, разницы не видно — он и отвечает (в замерах на живых
/// сценах наш отложенный ответ каждый раз отменялся его собственной визиткой:
/// 24 плана, 0 отправок на `ble_sparse` r=30). Разница появляется ровно тогда,
/// когда адресат молчит.
///
/// **Контрфакт встроен в конструкцию, а не в прогон:** C отключён от сети, а
/// A только что забыл о нём всё (`ForgetContact` чистит и path-table, и
/// `known_destinations`). Значит визитка C, пришедшая к A после этого, может
/// иметь ровно один источник — таблица B. Другого пути в коде нет.
#[tokio::test(start_paused = true)]
async fn path_request_answered_from_relay_table_when_destination_is_silent() {
    use min_sim::{ScheduledAction, ScheduledEvent};
    let scenario = Scenario {
        seed: 17,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: 10_000,
            action: ScheduledAction::NodeOffline { id: NodeId(2) },
        }],
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 60_000,
        workload: Workload::None,
    };
    // C объявляется РЕЖЕ соседей. Причина не косметическая: SEC-10 держит
    // per-source кап 10 визиток одного автора в минуту, и при секундном
    // интервале C сам исчерпывает его за фазу 1 — тогда ответ B честно
    // гасится лимитером у A, и сцена проверяет не то, что задумано. В
    // продукте интервал 240 с, и этот кап недостижим.
    let config_fn = |id: NodeId| match id {
        NodeId(1) => fast_announce_relay(),
        NodeId(2) => {
            let mut c = Config::default();
            c.announce.self_interval_secs = 4;
            c
        }
        _ => fast_announce(),
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    let c_dest = run.nodes[2].dest_hash;

    // Фаза 1: сеть сошлась — визитка C дошла до A транзитом через B, значит и
    // B её сохранил.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("события живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == c_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("фаза 1: визитка C должна дойти до A через B");

    // Фаза 2: C уходит из сети (расписание, 10 s), а A забывает о нём всё.
    tokio::time::sleep(Duration::from_millis(11_000)).await;
    run.nodes[0]
        .cmd_tx
        .send(min_node::NodeCommand::ForgetContact { peer_hash: c_dest })
        .await
        .expect("ForgetContact принят");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // ОСУШАЕМ очередь событий. За фазу 2 в ней накопились визитки C, пришедшие
    // ПОКА он был в сети. Без этого фаза 3 «находит» ответ, которого не было:
    // проверено контрфактом — тест проходил и на коде БЕЗ F15, потому что
    // читал старое событие.
    while (tokio::time::timeout(Duration::from_millis(1), run.next_event()).await).is_ok() {}

    // Фаза 3: A шлёт в C ⇒ path MISS ⇒ PathRequest. Ответить может только B.
    run.nodes[0]
        .cmd_tx
        .send(min_sim::plain_send_lxmf("f15", c_dest, b"ping".to_vec()))
        .await
        .expect("SendLxmf принят");

    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("события живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == c_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("F15: путь к молчащему C обязан прийти из таблицы B");

    run.shutdown().await;
}

/// Star-4 (hub=0, relay): hub + листья 2/3 шлют sink'у-листу 1 — путь
/// 2→1 и 3→1 идёт транзитом через hub. Идеальные линки ⇒ ratio == 1.0.
#[tokio::test(start_paused = true)]
async fn star4_all_to_one_via_hub() {
    let scenario = Scenario {
        seed: 23,
        nodes: 4,
        topology: Topology::Star { hub: NodeId(0) },
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 18_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 2_000,
            payload_bytes: 48,
            pairs: PairSelection::AllToOne { sink: NodeId(1) },
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(0) {
            fast_announce_relay()
        } else {
            fast_announce()
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn star-4");

    run.run().await.expect("workload run");
    let report = run.shutdown().await;

    let e2e = report.e2e.expect("Uniform workload даёт e2e-отчёт");
    assert!(e2e.sent >= 5, "sent={}", e2e.sent);
    assert_eq!(
        e2e.delivered, e2e.sent,
        "идеальные линки ⇒ полная доставка all-to-one (ratio={})",
        e2e.delivery_ratio
    );
}

/// `SimNet::disconnect`: после разрыва единственного ребра поток announce
/// прекращается, после повторного `connect` — возобновляется.
///
/// Тест сознательно живёт на announce-уровне (транспортный примитив), а не
/// на 1-1 LXMF-доставке: семантика 1-1 тела прямо сейчас переводится на
/// secure-default (PQ-BODY-1 P1, fail-closed) — app-слой здесь проверяют
/// workload-тесты выше.
#[tokio::test(start_paused = true)]
async fn disconnect_stops_delivery_reconnect_resumes() {
    let scenario = Scenario {
        seed: 5,
        nodes: 2,
        topology: Topology::Direct,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        duration_ms: 60_000,
        workload: Workload::None,
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
    };
    let config_fn = |_: NodeId| fast_announce();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn direct-2");

    // Дождаться взаимной announce-конвергенции (обе стороны видят пира).
    let b_dest = run.nodes[1].dest_hash;
    let a_dest = run.nodes[0].dest_hash;
    let mut a_sees_b = false;
    let mut b_sees_a = false;
    tokio::time::timeout(Duration::from_secs(15), async {
        while !(a_sees_b && b_sees_a) {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if let NodeEvent::AnnounceReceived {
                destination_hash, ..
            } = ev
            {
                if node == NodeId(0) && destination_hash == b_dest {
                    a_sees_b = true;
                }
                if node == NodeId(1) && destination_hash == a_dest {
                    b_sees_a = true;
                }
            }
        }
    })
    .await
    .expect("announce-конвергенция direct-2");

    // Разрыв: пакеты «в полёте» долетают (по контракту disconnect) —
    // даём им 2s осесть и сбрасываем очередь событий.
    run.net.disconnect(NodeId(0), NodeId(1));
    tokio::time::sleep(Duration::from_secs(2)).await;
    while tokio::time::timeout(Duration::from_millis(1), run.next_event())
        .await
        .is_ok()
    {}

    // Announce тикает каждую 1s — отсутствие приёма за 10s = канал мёртв.
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        got.is_err(),
        "после disconnect announce от B не должен доходить до A"
    );

    // Восстановление ребра: поток announce возобновляется.
    run.net.connect(NodeId(0), NodeId(1), wired_link());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("после reconnect announce от B снова доходит до A");

    run.shutdown().await;
}

/// Schedule-исполнитель (S3): NodeOffline рвёт рёбра узла по расписанию,
/// NodeOnline восстанавливает — критерий на announce-потоке (транспортный
/// уровень, независим от PQ-BODY-семантики 1-1).
///
/// Тайминги сжаты (offline@6s/online@18s): SEC-10 announce-rate-limiter
/// живёт на std-часах (wall) — под paused-временем длинная фаза-1 выжигает
/// wall-бюджет источника и глушит фазу-3 (S1b-класс; после Clock-инъекции
/// можно вернуть длинные окна).
#[tokio::test(start_paused = true)]
async fn schedule_offline_online_cycles_announce_flow() {
    use min_sim::{ScheduledAction, ScheduledEvent};
    let scenario = Scenario {
        seed: 13,
        nodes: 2,
        topology: Topology::Direct,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: 6_000,
                action: ScheduledAction::NodeOffline { id: NodeId(1) },
            },
            ScheduledEvent {
                at_ms: 18_000,
                action: ScheduledAction::NodeOnline { id: NodeId(1) },
            },
        ],
        duration_ms: 60_000,
        workload: Workload::None,
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
    };
    let config_fn = |_: NodeId| fast_announce();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn direct-2 со schedule");

    let b_dest = run.nodes[1].dest_hash;

    // Фаза 1 (до 20s): announce B доходит до A.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("фаза 1: announce B→A до offline");

    // Фаза 2 (offline с 6s по 18s): ждём до 8s виртуального времени
    // (offline уже сработал), сбрасываем очередь и 6s не видим announce.
    tokio::time::sleep(Duration::from_secs(8)).await;
    while tokio::time::timeout(Duration::from_millis(1), run.next_event())
        .await
        .is_ok()
    {}
    let during_offline = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        during_offline.is_err(),
        "фаза 2: в offline-окне announce B не должен доходить"
    );

    // Фаза 3 (после 40s NodeOnline): поток возобновляется.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events живы");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("фаза 3: после NodeOnline announce B→A возобновился");

    run.shutdown().await;
}

/// Длительность окна отправок determinism-сцены, мс.
const DET_DURATION_MS: u64 = 20_000;
/// Период отправок determinism-сцены, мс.
const DET_PERIOD_MS: u64 = 1_000;
/// Разброс `transport.bytes_on_wire` между двумя loss-free прогонами, который
/// прибор признаёт нормой. Замер 2026-08-31 (девять прогонов, seed 7) даёт
/// 0.99%; порог взят с пятикратным запасом — он сторожит ПОТЕРЮ СРАВНИМОСТИ
/// прогонов, а не дрожание. Равенством его заменить нельзя: полный
/// byte-детерминизм закрыт `SIM-DET-RNG` (OsRng в крипто-пути — red-line, и
/// порядок итерации `HashMap` в min-node).
const BYTES_ON_WIRE_SPREAD_CEIL: f64 = 0.05;

/// Факты одного прогона determinism-сцены — разложенные по тому, что прибор
/// закрепляет, и что не закрепляет.
struct DetFacts {
    /// e2e-`sent`. **Арифметика расписания**, см. шаг 1 теста.
    sent: u64,
    delivered: u64,
    /// План отправок: `(отправитель, адресат)` в порядке команд. Единственная
    /// величина сцены, которую выбирает workload-RNG, — на ней и проверяется
    /// детерминизм.
    plan: Vec<(u32, u32)>,
    /// Транспортный слой: НЕ закреплён, сторожится полосой.
    bytes_on_wire: u64,
}

/// Один прогон mesh-4 с заданным seed'ом и потерями; план отправок снимается
/// с трейса, а не выводится — иначе рука утверждала бы про путь, который не
/// исполняла.
async fn determinism_run(seed: u64, loss_p: f64) -> DetFacts {
    // S1b-телеметрия: sum(node_metrics.rx) обязан сходиться с e2e delivered
    // (rx инкрементится на LxmfReceived — все workload-LXMF маркированы,
    // дублей на wired-линке нет).
    let scenario = Scenario {
        seed,
        nodes: 4,
        topology: Topology::FullMesh,
        default_link: LinkModel {
            loss: LossModel::Uniform { p: loss_p },
            ..wired_link()
        },
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: DET_DURATION_MS,
        workload: Workload::Uniform {
            warmup_ms: 10_000,
            period_ms: DET_PERIOD_MS,
            payload_bytes: 64,
            pairs: PairSelection::RandomPairs,
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |_: NodeId| fast_announce();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn mesh-4");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    run.run().await.expect("workload run");
    let report = run.shutdown().await;
    let e2e = report.e2e.expect("e2e");
    let rx_sum: u64 = report.node_metrics.iter().map(|m| m.rx).sum();
    assert_eq!(
        rx_sum, e2e.delivered,
        "телеметрия узлов расходится с e2e-отчётом"
    );

    let mut plan = Vec::new();
    while let Ok(record) = trace_rx.try_recv() {
        if let TraceEvent::LxmfSent { node, to, .. } = record.event {
            plan.push((node, to));
        }
    }
    DetFacts {
        sent: e2e.sent,
        delivered: e2e.delivered,
        plan,
        bytes_on_wire: report.transport.bytes_on_wire,
    }
}

/// Детерминизм прибора: что закреплено — и, отдельно, что НЕ закреплено.
///
/// **`SIM-SENT-IS-ARITHMETIC-NOT-EVIDENCE`.** Прежняя редакция закрепляла
/// «один seed ⇒ идентичный `sent` под loss». Это тождество, а не
/// свидетельство: `sent` инкрементируется ровно раз за итерацию цикла с
/// фиксированным `period_ms` (`harness.rs`, `run_uniform`), то есть
/// `sent = duration_ms / period_ms` при ЛЮБОМ RNG — RNG выбирает, КТО шлёт,
/// а не СКОЛЬКО. Контрфакт «заменить `seed_from_u64` на `from_entropy`»
/// оставил бы тот assert зелёным, то есть рука не исполняла заявленный путь.
/// Здесь арифметика названа арифметикой (шаг 1), детерминизм проверяется на
/// величине, которую RNG действительно выбирает — на ПЛАНЕ отправок (шаг 2),
/// а шаг 3 — положительный контроль: другой seed обязан дать другой план,
/// иначе шаг 2 сторожит пустоту.
///
/// **`SIM-LOSS-FREE-RUNS-ARE-NOT-IDENTICAL`.** Прежняя редакция утверждала
/// «loss-free ⇒ прогоны идентичны целиком», сравнивая при этом пару
/// `(sent, delivered)`, обе половины которой на loss-free сцене приколочены.
/// Замер 2026-08-31: девять прогонов (`tcp_lan`, `loss_p = 0.0`, full_mesh 4,
/// seed 7) дают одинаковые `sent`/`delivered`/`lost`/`p50`/`p95`, но
/// `transport.bytes_on_wire` — ДВА разных значения (509429 ×7, 514490 ×2,
/// разброс 0.99%), а `transport.delivered` — 1613/1616. Поэтому шаг 4
/// закрепляет ровно то, что держится, а байты сторожит полосой
/// [`BYTES_ON_WIRE_SPREAD_CEIL`].
///
/// **SIM-FIND-2 (2026-07-13):** `delivered` ПОД LOSS двумя прогонами НЕ
/// совпадает (наблюдалось 16 vs 9 при p=0.1) и это НЕ часы: остаточная
/// недетерминированность = OsRng узла (link_id/эфемерные ключи/ML-KEM —
/// crypto-RNG менять нельзя, red-line) + порядок итерации HashMap ⇒ порядок
/// пакетов между прогонами различен ⇒ seeded loss-поток бьёт по разным
/// пакетам. Полный byte-детерминизм под loss = отдельный carry (`SIM-DET-RNG`
/// в рамках `SIM-1`, обе записи внутренние), НЕ гарантия S1b.
#[tokio::test(start_paused = true)]
async fn same_seed_same_send_plan() {
    const SEED: u64 = 42;
    /// Второй seed для положительного контроля — любой другой.
    const OTHER_SEED: u64 = 43;
    let expected_sent = DET_DURATION_MS / DET_PERIOD_MS;

    // Шаг 1: `sent` — арифметика расписания. Названа явно, чтобы её равенство
    // между прогонами больше не читалось как свидетельство о RNG.
    let lossy_a = determinism_run(SEED, 0.1).await;
    assert_eq!(
        lossy_a.sent, expected_sent,
        "sent обязан равняться duration_ms/period_ms — если это перестало \
         быть тождеством, значит расписание отправок больше не метроном, и \
         шаг 2 надо перечитывать"
    );

    // Шаг 2: под loss детерминирован ПЛАН отправок. Справка об исполнении —
    // непустой план ровно на `sent` записей: пустой трейс дал бы зелёное
    // сравнение двух пустых векторов.
    let lossy_b = determinism_run(SEED, 0.1).await;
    assert_eq!(
        lossy_a.plan.len() as u64,
        expected_sent,
        "трейс не увидел заявленных отправок — рука не прошла путь"
    );
    assert_eq!(lossy_b.sent, expected_sent);
    assert_eq!(
        lossy_a.plan, lossy_b.plan,
        "один seed ⇒ один план отправок (workload-RNG сидирован seed'ом \
         сцены через WORKLOAD_SEED_SALT)"
    );

    // Шаг 3: положительный контроль. Без него шаг 2 зеленел бы и на
    // несидированном RNG, если бы план оказался вырожденным.
    let lossy_other = determinism_run(OTHER_SEED, 0.1).await;
    assert_ne!(
        lossy_a.plan, lossy_other.plan,
        "другой seed обязан дать другой план: если планы совпали, workload-RNG \
         не участвует в выборе пар и шаг 2 сторожит пустоту"
    );

    // Шаг 4: loss-free. Закреплено — `sent`, доставка и план; НЕ закреплены
    // байты на проводе и число транспортных передач.
    let clean_a = determinism_run(SEED, 0.0).await;
    let clean_b = determinism_run(SEED, 0.0).await;
    assert_eq!(
        clean_a.delivered, clean_a.sent,
        "loss-free ⇒ delivered == sent (нет establish-timeout по real-clock)"
    );
    assert_eq!(
        (clean_a.sent, clean_a.delivered),
        (clean_b.sent, clean_b.delivered),
        "loss-free ⇒ sent и доставка стабильны"
    );
    assert_eq!(clean_a.plan, clean_b.plan, "loss-free ⇒ план стабилен");
    let spread = (clean_a.bytes_on_wire as f64 - clean_b.bytes_on_wire as f64).abs()
        / clean_a.bytes_on_wire.max(1) as f64;
    assert!(
        spread <= BYTES_ON_WIRE_SPREAD_CEIL,
        "разброс bytes_on_wire {spread:.4} превысил полосу \
         {BYTES_ON_WIRE_SPREAD_CEIL}: {} против {} — равенства прибор не \
         обещает (SIM-DET-RNG), но такой разъезд означает потерю сравнимости \
         прогонов",
        clean_a.bytes_on_wire,
        clean_b.bytes_on_wire
    );
}
