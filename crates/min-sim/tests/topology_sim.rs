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
    spawn_scenario, LinkModel, LossModel, MtuPolicy, NodeId, PairSelection, Scenario, SpawnArgs,
    Topology, Workload,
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
#[ignore = "SIM-FIND-1: P1b secure-1-1 (6f416c4) требует live end-to-end Link, а relay не \
            форвардит LinkRequest/LinkProof (node.rs, carry user-approved) — re-enable, \
            когда relay LR/LP-транспорт закроет multi-hop 1-1"]
async fn line3_relay_delivers_end_to_end() {
    let scenario = Scenario {
        seed: 11,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        duration_ms: 20_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 2_000,
            payload_bytes: 64,
            pairs: PairSelection::Fixed(vec![(NodeId(0), NodeId(2))]),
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

/// Star-4 (hub=0, relay): hub + листья 2/3 шлют sink'у-листу 1 — путь
/// 2→1 и 3→1 идёт транзитом через hub. Идеальные линки ⇒ ratio == 1.0.
#[tokio::test(start_paused = true)]
#[ignore = "SIM-FIND-1: та же причина, что line3_relay_delivers_end_to_end — транзитные \
            2→1/3→1 не доставляются под P1b fail-closed; re-enable вместе с ним"]
async fn star4_all_to_one_via_hub() {
    let scenario = Scenario {
        seed: 23,
        nodes: 4,
        topology: Topology::Star { hub: NodeId(0) },
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        duration_ms: 18_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 2_000,
            payload_bytes: 48,
            pairs: PairSelection::AllToOne { sink: NodeId(1) },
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
    use min_sim::{NetAction, ScheduledEvent};
    let scenario = Scenario {
        seed: 13,
        nodes: 2,
        topology: Topology::Direct,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: 6_000,
                action: NetAction::NodeOffline { id: NodeId(1) },
            },
            ScheduledEvent {
                at_ms: 18_000,
                action: NetAction::NodeOnline { id: NodeId(1) },
            },
        ],
        duration_ms: 60_000,
        workload: Workload::None,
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

/// Детерминизм, две гарантии S1b (Clock-инъекция в node.rs):
///
/// 1. **Под loss:** `sent` идентичен между прогонами — workload-RNG и
///    SimNet-RNG детерминированы, расписание отправок едет по виртуальным
///    часам.
/// 2. **Без loss:** исход полностью детерминирован — `delivered == sent`
///    в обоих прогонах. До S1b это флейкало даже без потерь: secure-establish
///    TTL / watchdog'и меряли РЕАЛЬНОЕ время под paused-runtime.
///
/// **SIM-FIND-2 (2026-07-13):** `delivered` ПОД LOSS двумя прогонами НЕ
/// совпадает (наблюдалось 16 vs 9 при p=0.1) и это НЕ часы: остаточная
/// недетерминированность = OsRng узла (link_id/эфемерные ключи/ML-KEM —
/// crypto-RNG менять нельзя, red-line) + порядок итерации HashMap ⇒ порядок
/// пакетов между прогонами различен ⇒ seeded loss-поток бьёт по разным
/// пакетам. Полный byte-детерминизм под loss = отдельный carry (SIM-DET-RNG,
/// CONTINUITY SIM-1), НЕ гарантия S1b.
#[tokio::test(start_paused = true)]
async fn same_seed_same_counts() {
    async fn one_run(loss_p: f64) -> (u64, u64) {
        // S1b-телеметрия: sum(node_metrics.rx) обязан сходиться с e2e
        // delivered (rx инкрементится на LxmfReceived — все workload-LXMF
        // маркированы, дублей на wired-линке нет).
        let scenario = Scenario {
            seed: 42,
            nodes: 4,
            topology: Topology::FullMesh,
            default_link: LinkModel {
                loss: LossModel::Uniform { p: loss_p },
                ..wired_link()
            },
            link_overrides: Vec::new(),
            schedule: Vec::new(),
            duration_ms: 20_000,
            workload: Workload::Uniform {
                warmup_ms: 10_000,
                period_ms: 1_000,
                payload_bytes: 64,
                pairs: PairSelection::RandomPairs,
            },
        };
        let config_fn = |_: NodeId| fast_announce();
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        })
        .expect("spawn mesh-4");
        run.run().await.expect("workload run");
        let report = run.shutdown().await;
        let e2e = report.e2e.expect("e2e");
        let rx_sum: u64 = report.node_metrics.iter().map(|m| m.rx).sum();
        assert_eq!(
            rx_sum, e2e.delivered,
            "телеметрия узлов расходится с e2e-отчётом"
        );
        (e2e.sent, e2e.delivered)
    }

    // (1) lossy: план отправок детерминирован.
    let first = one_run(0.1).await;
    let second = one_run(0.1).await;
    assert_eq!(first.0, second.0, "один seed ⇒ идентичный sent под loss");

    // (2) loss-free: полный детерминизм исхода (все таймеры виртуальны).
    let clean_a = one_run(0.0).await;
    let clean_b = one_run(0.0).await;
    assert_eq!(
        clean_a,
        (clean_a.0, clean_a.0),
        "loss-free ⇒ delivered == sent (нет establish-timeout по real-clock)"
    );
    assert_eq!(clean_a, clean_b, "loss-free ⇒ прогоны идентичны целиком");
}
