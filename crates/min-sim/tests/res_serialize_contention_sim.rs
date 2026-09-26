// SPDX-License-Identifier: Apache-2.0
//! `RES-OUTGOING-NOT-SERIALIZED` измерение (не постоянный регресс-тест):
//! проверка на реалистичной сцене min-sim, воспроизводит ли «первый контакт
//! двух узлов» (тело LXMF 32 КБ + встречная подтяжка PQ-бандла) ту самую
//! коллизию, которой боится бэклог-строка — большая tracked-передача и
//! маленький untracked-ответ (`start_send_untracked`, ANNOUNCE-A3b) на ОДНОМ
//! `ResourceLinkContext`.
//!
//! # Результат — ОТРИЦАТЕЛЬНЫЙ, и это само по себе измерение
//!
//! Нет: на первом контакте коллизия НЕ воспроизводится, потому что тело и
//! бандл-ответ едут по РАЗНЫМ Link'ам. `dump_full_causal_order_diagnostic`
//! печатает полную хронологию — по ней видно: узел 0 поднимает Link 0→1 для
//! своего тела; узел 1, не зная узла 0, поднимает СВОЙ, отдельный Link 1→0
//! под запрос бандла (`initiate_bundle_pull` → «поднять классический Link»,
//! `crates/min-node/src/node.rs` doc у `ANNOUNCE-A3b`: «курицы-с-яйцом не
//! создаёт» — ML-KEM/ratchet для тела ещё не готовы, а бандл именно их и
//! везёт). Link ID — хэш эфемерных ключей хендшейка, у двух разных
//! хендшейков он не совпадёт НИКОГДА. Ответ на PqBundleReq
//! (`state.resource_links.get_mut(&link_id)`, node.rs ~7259) ищет rctx по
//! link_id, на котором ПРИШЁЛ запрос, — то есть по Link'у узла 1, где тела
//! нет и никогда не будет. Рычаг `set_serialize_outgoing_measurement` в
//! `measure_serialize_outgoing_head_of_line_cost` ниже честно НЕ срабатывает
//! ни разу (числа расходятся на единицы мс — джиттер выравнивания раундов,
//! не эффект рычага): `outgoing` узла 0 на Link'е бандл-ответа пуст всегда,
//! потому что там никогда не было тела.
//!
//! Прямое измерение цены коллизии — не здесь: `.entry(link_id)
//! .or_insert_with(...)` реюз ОДНОГО Link'а несколькими исходящими
//! Resource'ами реально происходит на других сайтах (`PKT-F12-mtu-policy`,
//! mail-sync `PKT-F10d G1`) — там несколько tracked/delivery передач делят
//! один `outgoing`. Эта форма измерена напрямую на `ResourceLinkContext`,
//! без гонки за тем, совпадут ли Link ID двух независимых хендшейков (не
//! совпадут): `crates/min-node/tests/res_serialize_head_of_line_measure.rs`.
//! Числа оттуда: под `serialize=true` малая передача, вставшая в очередь
//! позади большой, дожидается своей очереди почти до конца большой (шаг 7 →
//! 84 из 84 при `serialize=false`/`true` соответственно, синтетическая
//! шкала обменов) — то есть цена head-of-line blocking, которой боится
//! бэклог-строка, реальна на ПУТИ, где Link реально разделяется, просто НЕ
//! на пути «первый контакт + бандл».
//!
//! Печать в stdout — назначение файла (замерный стенд, гоняется вручную:
//! `cargo test -p min-sim --test res_serialize_contention_sim -- --nocapture
//! --test-threads=1`). `--test-threads=1` обязателен: рычаг — process-wide
//! `AtomicBool` (см. doc `set_serialize_outgoing_measurement` — глобальный
//! умышленно, не поле на 12 конструкторов в `node.rs`), и параллельный тест
//! в этом же бинаре читал бы чужой режим.
#![allow(clippy::print_stdout)]

use min_node::resource_session::set_serialize_outgoing_measurement;
use min_sim::{
    load_scenario_str, run_once, PktCtx, PktOutcome, RunOnceArgs, TraceEvent, TraceLevel,
};

const SCENARIO: &str = include_str!("../scenarios/res_serialize_contention.toml");

struct ModeResult {
    /// `t` (виртуальные мс) всех ДОШЕДШИХ `ResourceAdv` 0→1, по возрастанию — один от
    /// тела, один от бандл-ответа, но с РАЗНЫХ Link'ов (см. doc файла): по
    /// самому факту "который по счёту" принадлежность не восстановить,
    /// печатается как сырые числа.
    adv_0_to_1_ms: Vec<u64>,
    /// Сколько раз узел 1 запросил чужой бандл — сцена обязана дать 1.
    bundle_pulls: u64,
    /// Медиана e2e-задержки workload-сообщения (тела), виртуальные мс.
    p50_ms: Option<u64>,
    delivered: u64,
    sent: u64,
}

fn run_mode(serialize: bool) -> ModeResult {
    set_serialize_outgoing_measurement(serialize);
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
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
    set_serialize_outgoing_measurement(false);

    let mut adv_0_to_1_ms = Vec::new();
    for rec in &out.trace {
        if let TraceEvent::Pkt {
            from: 0,
            to: 1,
            ctx: Some(PktCtx::ResourceAdv),
            outcome: PktOutcome::Ok,
            ..
        } = &rec.event
        {
            adv_0_to_1_ms.push(rec.t);
        }
    }
    adv_0_to_1_ms.sort_unstable();

    let bundle_pulls = out
        .summary
        .node_metrics
        .iter()
        .map(|m| m.pq_bundle_pull_started)
        .sum();
    let e2e = out.summary.e2e;
    ModeResult {
        adv_0_to_1_ms,
        bundle_pulls,
        p50_ms: e2e
            .as_ref()
            .and_then(|e| e.latency.as_ref())
            .map(|l| l.p50_ms),
        delivered: e2e.as_ref().map(|e| e.delivered).unwrap_or(0),
        sent: e2e.as_ref().map(|e| e.sent).unwrap_or(0),
    }
}

/// Сцена обязана воспроизводить ситуацию (не саму коллизию — см. doc файла):
/// ровно одна подтяжка бандла (узел 1 → узел 0), пять `ResourceAdv` 0→1
/// (тело + стадии PQ-хендшейка над Link'ом, на разных Link'ах). Если сцена
/// перестанет это давать — числа ниже про другую ситуацию.
///
/// **Число 0→1-объявлений выросло 2 → 5, решением автора 2026-09-15
/// (`RELAY-DOES-NOT-CHECK-MTU`, дизайн R): PQ-хендшейк над Link'ом теперь
/// сам едет через Resource** (был один ответ с бандлом монолитом, стало
/// несколько Resource-передач на стадии хендшейка), а не только тело и
/// финальный ответ с бандлом. Вывод шапки файла («тело и бандл-ответ едут
/// по РАЗНЫМ Link'ам, коллизия НЕ воспроизводится») этим ростом не отменён:
/// `measure_serialize_outgoing_head_of_line_cost` ниже, перепрогнанный на
/// той же сцене, даёт те же 5 таймстемпов что при `serialize=false`, что при
/// `serialize=true` — рычаг по-прежнему не срабатывает, все пять по-прежнему
/// на РАЗНЫХ Link'ах.
///
/// **5 → 7 (`LINK-PQ-DELIVERY-LEGS` step 3, §16.5 D5):** the chat Link now
/// upgrades before its BUNDLE, and its upgrade adds two transfers 0→1 — M1
/// and M3 (M2 goes 1→0, M4 is a raw packet). Counted since then are the
/// advertisements that **arrived**, not those sent: the upgrade shifted every
/// later packet in the medium's loss sequence, and the BUNDLE_REQUEST's ADV
/// became the lost one (`61095 Loss`, re-advertised at `63034`). A lost and
/// re-advertised ADV is one transfer, and which packet the medium drops moves
/// with every packet added ahead of it.
///
/// **Pulls 1 → 0 (TASK-149):** M3 of the chat upgrade proves node 0 to node
/// 1, which now keeps that identity, so node 1 no longer pulls node 0's
/// bundle on a Link of its own. The header's finding only gets stronger: on
/// first contact there is no bundle reply left to collide with. The count of
/// arrived ADVs 0→1 stayed seven (measured); why the missing bundle reply did
/// not lower it — the medium's shifted loss sequence, as above — is
/// `UNCONFIRMED`.
#[test]
fn scene_reproduces_first_contact_traffic() {
    let r = run_mode(false);
    assert_eq!(
        r.bundle_pulls, 0,
        "TASK-149: M3 proves node 0 to node 1, so no bundle pull is expected; the scene gave {}",
        r.bundle_pulls
    );
    assert_eq!(
        r.adv_0_to_1_ms.len(),
        7,
        "ожидалось ровно семь дошедших ResourceAdv 0→1 (тело + стадии PQ-хендшейка над Link'ом + M1 и M3 апгрейда), а сцена дала {}: {:?}",
        r.adv_0_to_1_ms.len(),
        r.adv_0_to_1_ms
    );
    assert_eq!(
        r.sent, 1,
        "сцена рассчитана на одну отправку workload (period_ms > duration_ms)"
    );
}

/// Хронология Resource*/PqBundleReq/Ratchet/LinkRequest событий — прямое
/// доказательство находки файла: `ResourceAdv` тела и `ResourceAdv` бандла
/// едут по разным Link'ам (видно по паре `LinkRequest`/`LinkProof` ДО
/// каждого — два независимых хендшейка, 0→1 и 1→0).
#[test]
fn dump_full_causal_order_diagnostic() {
    set_serialize_outgoing_measurement(false);
    let loaded = load_scenario_str(SCENARIO).expect("сценарий парсится");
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
    println!("=== полная хронология (parallel/default) ===");
    for rec in &out.trace {
        if let TraceEvent::Pkt {
            from,
            to,
            bytes,
            outcome,
            ctx: Some(ctx),
            ..
        } = &rec.event
        {
            // ResourcePart/ResourceHmu/Announce — объёмный шум (десятки
            // штук на 76-частный body / 5с self-announce), причинную
            // картину они не решают.
            if matches!(
                ctx,
                PktCtx::ResourcePart | PktCtx::ResourceHmu | PktCtx::Announce
            ) {
                continue;
            }
            println!(
                "t={:>7} {}→{} {:>5}B {:?} ctx={:?}",
                rec.t, from, to, bytes, outcome, ctx
            );
        }
    }
}

/// `RES-OUTGOING-NOT-SERIALIZED` измерение само: прогнать ОБА режима на
/// идентичной сцене. Ожидаемый (и найденный) результат — числа НЕ
/// расходятся: см. doc файла, почему это правильный отрицательный результат,
/// а не сломанный рычаг. Вердикт «какой режим лучше» здесь не выносится —
/// решение за пользователем (`RES-OUTGOING-NOT-SERIALIZED`).
#[test]
fn measure_serialize_outgoing_head_of_line_cost() {
    let parallel = run_mode(false);
    let serialize = run_mode(true);

    println!("=== RES-OUTGOING-NOT-SERIALIZED измерение (первый контакт) ===");
    println!(
        "parallel (сегодня, рычаг off):  ADV 0→1 = {:?} мс; тело delivered={}/{} p50={:?} мс",
        parallel.adv_0_to_1_ms, parallel.delivered, parallel.sent, parallel.p50_ms
    );
    println!(
        "serialize N=1 (рычаг on):       ADV 0→1 = {:?} мс; тело delivered={}/{} p50={:?} мс",
        serialize.adv_0_to_1_ms, serialize.delivered, serialize.sent, serialize.p50_ms
    );
    println!(
        "ожидание: числа СОВПАДАЮТ (± джиттер) — тело и бандл-ответ на разных Link'ах, \
         рычаг здесь не может сработать (см. doc файла и \
         crates/min-node/tests/res_serialize_head_of_line_measure.rs за прямым измерением)"
    );
}
