// SPDX-License-Identifier: Apache-2.0
//! `SIM-LINK-LIFECYCLE-SCENE` + `PKT-F6b`: жизненный цикл Link'а на проводе.
//!
//! Чего не хватало. Замер `SIM-COVERAGE-MATRIX` (2026-08-02, разбор —
//! `docs/sim-coverage-matrix.md`) показал, что `keepalive` (0xFA),
//! `link_close` (0xFC) и `lrrtt` (0xFE) не исполняются НИ ОДНОЙ из 27 сцен.
//! Причины были РАЗНЫЕ, и это существенно:
//!
//! - keepalive/teardown — арифметика сцены: `KEEPALIVE` = 360 с, teardown
//!   = 725 с, а самая длинная сцена с линками была 300 с;
//! - LRRTT — дефект кода (`PKT-F6b`): единственный вызов
//!   `build_lrrtt_packet` стоял на ветке PQ-Link'а, у которой нет
//!   production-входа (`PKT-F4`), поэтому RTT линка был неизвестен ВСЕГДА.
//!
//! Замер этой сцены (seed 1, `--trace packets`), он же ожидаемая раскладка:
//!
//! | t, мс     | пакет        | что означает                                  |
//! |-----------|--------------|-----------------------------------------------|
//! | 5 005     | `lrrtt`      | establish → RTT ушёл пиру (`PKT-F6b`)         |
//! | 370 001   | `keepalive`  | probe инициатора (тишина ≥ 360 с)             |
//! | 370 003   | `keepalive`  | **эхо адресата** — посылка `PKT-F8`           |
//! | 735 001   | `keepalive`  | probe без ответа (пир ушёл на 400 с)          |
//! | 1 095 001 | `keepalive`  | третья probe, там же Active → Stale           |
//! | 1 100 001 | `link_close` | teardown                                      |
//!
//! **Ключевое число — 1 100 001.** Без эха отсчёт STALE шёл бы от establish'а
//! (5 с) и teardown случился бы на ~730 с. Разница в 370 с и есть измеренное
//! доказательство того, что `note_inbound` освежается keepalive-эхом.

use std::time::Duration;

use min_node::link_state::{KEEPALIVE, STALE_GRACE, STALE_TIME};
use min_sim::{load_scenario_str, run_once, PktCtx, RunOnceArgs, TraceEvent, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/link_lifecycle.toml");

/// Узел-адресат сцены (line 0—1—2, relay = 1).
const PEER: u32 = 2;

struct Outcome {
    ratio: f64,
    /// Передачи по механизмам (`summary.transport.tx_by_ctx`).
    tx: std::collections::BTreeMap<PktCtx, u64>,
    /// `(t, from)` каждой ПЕРВОЙ передачи пакета данного механизма
    /// (`hops == 0`, то есть оригинал, а не ретрансляция relay-узла).
    originals: Vec<(u64, PktCtx, u32)>,
    duration_ms: u64,
}

fn run_scene() -> Outcome {
    run_scene_with(|_| {})
}

fn run_scene_with(mutate: impl FnOnce(&mut min_sim::LoadedScenario)) -> Outcome {
    let mut loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    mutate(&mut loaded);
    let duration_ms = loaded.scenario.duration_ms;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Packets,
        }))
        .expect("прогон");
    let e2e = out.summary.e2e.expect("workload задан ⇒ e2e-отчёт есть");
    let mut originals = Vec::new();
    for rec in &out.trace {
        if let TraceEvent::Pkt {
            from, ctx, hops, ..
        } = rec.event
        {
            if hops == Some(0) {
                if let Some(ctx) = ctx {
                    originals.push((rec.t, ctx, from));
                }
            }
        }
    }
    Outcome {
        ratio: e2e.delivery_ratio,
        tx: out.summary.transport.tx_by_ctx.clone(),
        originals,
        duration_ms,
    }
}

fn count(o: &Outcome, ctx: PktCtx) -> u64 {
    o.tx.get(&ctx).copied().unwrap_or(0)
}

/// Первое появление механизма в эфире как оригинал (не ретрансляция).
fn first_at(o: &Outcome, ctx: PktCtx) -> Option<(u64, u32)> {
    o.originals
        .iter()
        .find(|(_, c, _)| *c == ctx)
        .map(|(t, _, from)| (*t, *from))
}

/// Гейт против тихого укорачивания сцены. Проверяет не «1 200 000 ≥ 1 150 000»
/// (это была бы сверка литерала с литералом), а то, что окно сцены больше
/// РЕАЛЬНОГО бюджета жизненного цикла из `min-node`. Поднимут `KEEPALIVE` —
/// упадёт здесь, а не молча превратит сцену обратно в «линк просто жил».
#[test]
fn scene_outlives_the_link_lifecycle_budget() {
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
    // Худший случай: probe в момент ухода пира ⇒ отсчёт STALE начинается с
    // последнего эха, до которого могло пройти почти целое окно keepalive.
    let budget: Duration = KEEPALIVE + STALE_TIME + STALE_GRACE;
    assert!(
        u128::from(loaded.scenario.duration_ms) > budget.as_millis(),
        "сцена {} мс не доживает до teardown'а ({} мс бюджета): keepalive/\
         link_close снова перестанут исполняться, и об этом никто не узнает",
        loaded.scenario.duration_ms,
        budget.as_millis()
    );
}

/// `PKT-F6b`. До правки LRRTT слался ровно из одного места — с ветки PQ-Link'а,
/// у которой нет production-вызова, поэтому на живом (классическом) establish'е
/// он не уходил никогда, и Resource-ARQ всюду брал константу `ASSUMED_RTT`
/// вместо `2·RTT`. Контрфакт прямой: снять вызов `note_and_send_link_rtt` из
/// `node.rs` — тест падает.
#[test]
fn classic_establish_sends_lrrtt() {
    let o = run_scene();
    assert!(
        count(&o, PktCtx::Lrrtt) > 0,
        "LRRTT не ушёл: классический establish снова не сообщает пиру RTT \
         (PKT-F6b). tx_by_ctx = {:?}",
        o.tx
    );
    let (t, from) = first_at(&o, PktCtx::Lrrtt).expect("есть выше");
    assert_eq!(
        from, 0,
        "LRRTT обязан идти от ИНИЦИАТОРА (узел 0), а не от {from}"
    );
    assert!(
        t < 60_000,
        "LRRTT ушёл на {t} мс — это не «сразу после establish'а»; \
         значит его послал какой-то другой путь, и тест меряет не то"
    );
}

/// Половина сцены про живой Link: probe уходит и **пир на него отвечает**.
/// Эхо — не деталь: именно оно освежает `last_inbound`, и на этом стоит
/// формулировка `PKT-F8` («при отвечающем пире Link не стареет вовсе»).
#[test]
fn keepalive_probe_is_answered_by_the_peer() {
    let o = run_scene();
    assert_eq!(o.ratio, 1.0, "сообщение сцены должно доехать до ухода пира");
    assert!(
        count(&o, PktCtx::Keepalive) > 0,
        "keepalive не сработал ни разу — сцена снова короче окна KEEPALIVE"
    );
    // Эхо опознаётся источником: probe шлёт инициатор (0), эхо — адресат (2).
    let echoed = o
        .originals
        .iter()
        .any(|(_, ctx, from)| *ctx == PktCtx::Keepalive && *from == PEER);
    assert!(
        echoed,
        "адресат не ответил на keepalive: в эфире нет ни одного 0xFA от узла \
         {PEER}. Оригиналы: {:?}",
        o.originals
    );
}

/// Вторая половина: пир ушёл, probe остались без ответа, Link умер сам.
///
/// Проверяется не только факт teardown'а, но и его МОМЕНТ — он и есть замер
/// посылки `PKT-F8`. Отсчёт `STALE_TIME` идёт от последнего входящего, то есть
/// от эха (~370 с), а не от establish'а (~5 с): без эха LINKCLOSE случился бы
/// примерно на 730 с.
#[test]
fn unanswered_keepalive_leads_to_teardown_counted_from_the_echo() {
    let o = run_scene();
    assert!(
        count(&o, PktCtx::LinkClose) > 0,
        "teardown не наступил: Link пережил ~{} мс тишины, хотя STALE_TIME = {} мс",
        o.duration_ms,
        STALE_TIME.as_millis()
    );
    let (t, from) = first_at(&o, PktCtx::LinkClose).expect("есть выше");
    assert_eq!(
        from, 0,
        "LINKCLOSE ожидался от инициатора (0), пришёл от {from}"
    );
    // Нижняя граница = «если бы эхо НЕ освежало last_inbound»: establish на
    // ~5 с + 725 с ≈ 730 с. Всё, что позже, доказывает освежение.
    let without_echo_ms = (STALE_TIME + STALE_GRACE).as_millis() as u64 + 30_000;
    assert!(
        t > without_echo_ms,
        "LINKCLOSE на {t} мс — это отсчёт от establish'а, а не от эха \
         (граница {without_echo_ms} мс). Значит keepalive-эхо перестало \
         освежать last_inbound, и посылка PKT-F8 больше не верна"
    );
}

/// **Контрфакт к предыдущему тесту, и рычаг в нём ровно один** — момент ухода
/// пира. Уводим его ДО первой probe: отвечать некому, `last_inbound` остаётся
/// временем establish'а, и Link умирает на ~730 с вместо ~1100 с.
///
/// Без этой руки утверждение «370 с разницы дало эхо» держалось бы на
/// арифметике в комментарии. Здесь оно замерено: та же сцена, та же жизнь
/// Link'а, разница только в том, успел ли пир ответить.
#[test]
fn without_the_echo_the_link_dies_370s_earlier() {
    let answered = run_scene();
    let unanswered = run_scene_with(|loaded| {
        for ev in &mut loaded.scenario.schedule {
            // 100 с — заведомо раньше первой probe (~365 с) и позже отправки
            // сообщения (5 с): Link успевает подняться, эхо — нет.
            ev.at_ms = 100_000;
        }
    });

    let no_echo = !unanswered
        .originals
        .iter()
        .any(|(_, ctx, from)| *ctx == PktCtx::Keepalive && *from == PEER);
    assert!(
        no_echo,
        "пир ответил на probe, хотя ушёл на 100 с — рука не изолирует эхо: {:?}",
        unanswered.originals
    );

    let (t_answered, _) = first_at(&answered, PktCtx::LinkClose).expect("teardown в основной руке");
    let (t_unanswered, _) =
        first_at(&unanswered, PktCtx::LinkClose).expect("teardown в контрфакте");
    assert!(
        t_unanswered < t_answered,
        "без эха Link прожил не меньше, чем с эхом ({t_unanswered} против \
         {t_answered} мс) — значит teardown отсчитывается не от last_inbound"
    );
    // Разница обязана быть порядка окна keepalive, а не «на пару тиков».
    let delta = t_answered - t_unanswered;
    assert!(
        delta >= KEEPALIVE.as_millis() as u64 - 30_000,
        "эхо продлило жизнь Link'а всего на {delta} мс при окне keepalive \
         {} мс — это не освежение last_inbound, а совпадение",
        KEEPALIVE.as_millis()
    );
}
