// SPDX-License-Identifier: Apache-2.0
//! `PROP-DELIVERY-FANOUT-UNCAPPED`: сколько Link'ов доставки propagation-нода
//! держит В ПОЛЁТЕ ОДНОВРЕМЕННО, когда адресат возвращается к очереди из N
//! конвертов.
//!
//! Сцена — `prop_fanout_concurrency.toml` (заведена `PKT-F9b`-роликами и
//! `5d7de04`): A(0) отправитель, C(1) propagation-нода, B(2) адресат, линия
//! 0-1-2, C **не** relay ⇒ транспортного пути A<->B нет ни в один момент, и
//! единственный мост между ними — propagation-плечо. N отправок уходят В ОДИН
//! МОМЕНТ (t=5 с), пока B офлайн; B возвращается на 90-й секунде, и C выдаёт
//! всю очередь разом.
//!
//! Прибор — `node_metrics[1].prop_delivery_links_inflight_max`: пик числа
//! доставок, чей Link ещё не апгрейднут (`ClientLeg::Deliver`; до
//! `LINK-PQ-DELIVERY-LEGS` — карта `pending_delivery_links`, Link отправлен,
//! `LinkProof` ещё не пришёл), снимаемый ВНУТРИ цикла раздачи. Сумма на вопрос строки не отвечает: она не
//! отличает N последовательных Link'ов от N одновременных.
//!
//! Число отправок правится в загруженной сцене, а не в TOML: `--sweep` умеет
//! скаляр, а здесь развёртка идёт по ДЛИНЕ массива расписания.

// Замерные руки печатают таблицу — она и есть их выход. Тот же приём, что в
// `clock_hazard.rs`.
#![allow(clippy::print_stdout)]

use min_sim::{
    load_scenario_str, run_once, LoadedScenario, NodeId, RunOnceArgs, ScheduledAction,
    ScheduledEvent, TraceLevel,
};

const SCENARIO: &str = include_str!("../scenarios/prop_fanout_concurrency.toml");

/// Момент одномоментной пачки отправок — тот же, что в TOML.
const SEND_AT_MS: u64 = 5_000;
const PAYLOAD_BYTES: usize = 128;
/// A send after the recipient's first announce once it is back (240 s, the
/// production cadence the arms below run at): its envelope reaches C after
/// the delivery pass.
const LATE_SEND_AT_MS: u64 = 245_000;

// The diagnostic fields below are read only through `Debug`, in assertion
// messages, which dead-code analysis does not count as a read.
#[derive(Debug)]
#[allow(dead_code)]
struct Measured {
    /// Пик одновременных `LinkRequest`'ов доставки на ноде C(1) — фаза 1,
    /// ровно та величина, о которой говорит строка бэклога.
    links_max: u64,
    /// Пик конвертов, которые C(1) ведёт одновременно, — обе фазы. Именно её
    /// держит потолок.
    inflight_max: u64,
    /// Самый глубокий остаток, придержанный потолком за один проход.
    deferred: u64,
    /// TASK-189: most envelopes one pass found queued and not in flight.
    eligible: u64,
    /// Сколько LXMF реально доехало до B(2).
    delivered: u64,
    /// Справка об исполнении рычага каденции: сколько announce'ов услышала
    /// нода C(1). Без неё «deferred одинаков на всех каденциях» неотличимо от
    /// «рычаг не подключён».
    announce_rx: u64,
    /// Сколько Resource'ов нода C(1) начала — цена слива.
    resource_tx_started: u64,
    /// `PROP-FANOUT-CAP-FLAKE`: сколько конвертов C(1) сохранила. Падение
    /// `links_max` не воспроизвелось за ~315 прогонов, поэтому эти поля едут в
    /// текст утверждения — следующий красный прогон сам скажет, дошли ли все
    /// конверты до C и сколько апгрейдов стоила заливка с A(0).
    stored: u64,
    /// PQ-апгрейды Link'ов, начатые узлом A(0) (заливка на C с повторами).
    a_upgrades_started: u64,
    /// Из них завершившиеся успешно.
    a_upgrades_ok: u64,
}

/// Прогнать сцену ровно с `n` одномоментными отправками A->B.
///
/// `cap` — `propagation.max_concurrent_deliveries` ноды; `0` = контрфактная
/// рука «потолка нет» (поведение до строки).
fn run_with_sends(n: usize, seed: u64, duration_ms: u64, cap: usize) -> Measured {
    run_full(n, seed, duration_ms, cap, None)
}

/// То же, плюс интервал self-announce: остаток очереди добирает СЛЕДУЮЩИЙ
/// announce получателя, значит темп слива зависит от его каденции — и это
/// зависимость надо не предположить, а померить.
fn run_full(
    n: usize,
    seed: u64,
    duration_ms: u64,
    cap: usize,
    announce_secs: Option<u64>,
) -> Measured {
    run_sends_at(&vec![SEND_AT_MS; n], seed, duration_ms, cap, announce_secs)
}

/// То же, но каждая отправка A->B — в свой момент `sends_at_ms`.
fn run_sends_at(
    sends_at_ms: &[u64],
    seed: u64,
    duration_ms: u64,
    cap: usize,
    announce_secs: Option<u64>,
) -> Measured {
    let mut loaded: LoadedScenario = load_scenario_str(SCENARIO).expect("сценарий парсится");
    loaded.scenario.seed = seed;
    loaded.scenario.duration_ms = duration_ms;
    loaded.prop_max_concurrent_deliveries = Some(cap);
    if let Some(secs) = announce_secs {
        loaded.announce_interval_secs = Some(secs);
    }
    loaded
        .scenario
        .schedule
        .retain(|ev| !matches!(ev.action, ScheduledAction::Send { .. }));
    for &at_ms in sends_at_ms {
        loaded.scenario.schedule.push(ScheduledEvent {
            at_ms,
            action: ScheduledAction::Send {
                who: NodeId(0),
                to: NodeId(2),
                payload_bytes: PAYLOAD_BYTES,
            },
        });
    }
    loaded.scenario.schedule.sort_by_key(|ev| ev.at_ms);
    loaded.scenario.validate().expect("сцена валидна");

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
    let m = &out.summary.node_metrics;
    Measured {
        links_max: m[1].prop_delivery_links_inflight_max,
        inflight_max: m[1].prop_delivery_inflight_max,
        deferred: m[1].prop_delivery_deferred_max,
        eligible: m[1].prop_delivery_pass_eligible_max,
        delivered: m[2].rx,
        announce_rx: m[1].announce_rx,
        resource_tx_started: m[1].resource_tx_started,
        stored: m[1].prop_ingest_stored,
        a_upgrades_started: m[0].link_pq_upgrade_started,
        a_upgrades_ok: m[0].link_pq_upgrade_ok,
    }
}

/// Развёртка по N в ДВУХ руках: `cap=0` (контрфакт «потолка нет») и `cap=4`
/// (дефолт узла). Игнорируется по умолчанию — это замер, а не гейт.
#[test]
#[ignore = "замер: cargo test -p min-sim --test prop_fanout_cap -- --ignored --nocapture"]
fn measure_fanout_sweep() {
    println!("cap\tN\tseed\tlinks_max\tinflight_max\tdeferred\tdelivered");
    for cap in [0usize, 4] {
        for n in [1usize, 2, 4, 8, 16, 32, 50] {
            for seed in [1u64, 2, 3] {
                let r = run_with_sends(n, seed, 960_000, cap);
                println!(
                    "{cap}\t{n}\t{seed}\t{}\t{}\t{}\t{}",
                    r.links_max, r.inflight_max, r.deferred, r.delivered
                );
            }
        }
    }
}

/// Чувствительность потолка к каденции announce'а получателя.
///
/// Остаток очереди добирает следующий announce — значит редкий announce
/// растягивает слив. Вопрос замера: превращается ли растяжение в ПОТЕРЮ на
/// окне сцены. Обе руки (`cap=0` / `cap=4`) на одной и той же каденции, иначе
/// сравнивались бы две разные сцены.
#[test]
#[ignore = "замер: cargo test -p min-sim --test prop_fanout_cap -- --ignored --nocapture"]
fn measure_cap_vs_announce_cadence() {
    println!("announce_s\tcap\tN\tseed\tinflight_max\tdeferred\tdelivered\tannounce_rx\tres_tx");
    for announce_secs in [2u64, 60, 240] {
        for cap in [0usize, 4] {
            for seed in [1u64, 2, 3] {
                let r = run_full(50, seed, 960_000, cap, Some(announce_secs));
                println!(
                    "{announce_secs}\t{cap}\t50\t{seed}\t{}\t{}\t{}\t{}\t{}",
                    r.inflight_max, r.deferred, r.delivered, r.announce_rx, r.resource_tx_started
                );
            }
        }
    }
}

/// `PROP-DELIVERY-FANOUT-UNCAPPED` — рука ДО лечения, она же страж сцены.
///
/// Стоит первой не для симметрии: без неё «capped даёт 4» зеленело бы и от
/// сцены, на которой не поехало вообще ничего. Здесь потолок снят
/// (`cap = 0`), и та же сцена обязана показать ровно тот развал, о котором
/// строка: каждый конверт, который проход застал, — свой `LinkRequest`, все
/// разом.
///
/// `PROP-FANOUT-CAP-FLAKE` (TASK-189): the fan is checked against what the
/// pass found, not against the number of sends. The 50 uploads from A ride
/// PQ upgrades with retries (about 95 started for 51 ok), and the order of
/// same-instant events follows the blocking pool, so under machine load one
/// upload now and then needs a retry past the recipient's announce at 240 s
/// and rides the next pass: 49 then 1, both correct. Measured 2026-10-04:
/// 72 of 72 runs with every upload before 240 s read 50, the one run with an
/// upload at 260 s read 49; `a_late_upload_rides_the_next_pass` is that run
/// made deterministic.
#[test]
fn uncapped_arm_fans_out_one_link_per_envelope() {
    const N: usize = 50;
    let r = run_full(N, 1, 960_000, 0, Some(240));
    assert_eq!(
        r.links_max, r.eligible,
        "снятый потолок обязан дать Link на КАЖДЫЙ застанный конверт разом\n{r:?}"
    );
    assert!(
        r.eligible > min_node::config::DEFAULT_MAX_CONCURRENT_DELIVERIES as u64,
        "сцена перестала выражать веер шире потолка, и гейт ниже пуст\n{r:?}"
    );
    assert_eq!(r.deferred, 0, "потолка нет — придерживать нечем\n{r:?}");
    assert_eq!(
        r.delivered, N as u64,
        "без потолка сцена доставляет всё\n{r:?}"
    );
}

/// `PROP-FANOUT-CAP-FLAKE` (TASK-189): a send that reaches C after the
/// delivery pass rides the next pass — the shape of the flake, made
/// deterministic. The pass fans out a Link for each of the 49 it found, the
/// late one goes with the next announce, and all 50 arrive.
#[test]
fn a_late_upload_rides_the_next_pass() {
    const N: usize = 50;
    let mut sends = vec![SEND_AT_MS; N - 1];
    sends.push(LATE_SEND_AT_MS);
    let r = run_sends_at(&sends, 1, 960_000, 0, Some(240));
    assert_eq!(
        (r.links_max, r.eligible),
        (N as u64 - 1, N as u64 - 1),
        "{r:?}"
    );
    assert_eq!(r.delivered, N as u64, "{r:?}");
}

/// Приёмка потолка — ПАРА чисел, и вторая половина здесь главная.
///
/// Каденция announce взята **продовая** (240 с,
/// `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`), а не сценовая (2 с), потому что
/// именно на ней потолок один раз уже оказался регрессом: пока остаток очереди
/// ждал СЛЕДУЮЩЕГО announce адресата, доставка падала до **12 из 50** против
/// 50 из 50 без потолка. Добор остатка тиком `path_retry_tick` это снял.
/// Снимите добор — и красным станет `delivered`, а не `inflight_max`.
#[test]
fn cap_holds_fanout_without_losing_delivery() {
    const N: usize = 50;
    const CAP: usize = 4;
    let r = run_full(N, 1, 960_000, CAP, Some(240));
    assert!(
        r.inflight_max <= CAP as u64,
        "потолок не удержал: вели {} конвертов при cap={CAP}",
        r.inflight_max
    );
    // Справка об исполнении: без неё «<= 4» зеленеет и тогда, когда потолок
    // не срабатывал ни разу, — то есть тест сторожил бы пустоту.
    assert!(
        r.deferred > 0,
        "потолок ни разу не сработал ⇒ первое утверждение ни о чём"
    );
    assert_eq!(
        r.delivered, N as u64,
        "потолок, уронивший доставку, — провал лечения, а не успех"
    );
}
