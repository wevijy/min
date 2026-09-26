// SPDX-License-Identifier: Apache-2.0
//! `RES-OUTGOING-NOT-SERIALIZED` измерение (не постоянный регресс-тест):
//! прямая цена head-of-line blocking на `ResourceLinkContext`, если один
//! Link когда-либо несёт ОБА — большую tracked-передачу (тело/вложение) и
//! маленькую untracked-передачу (форма ответа с PQ-бандлом, ANNOUNCE-A3b) —
//! под рычагом `min_node::resource_session::set_serialize_outgoing_measurement`.
//!
//! # Почему НЕ через `min-sim` (см. `crates/min-sim/tests/
//! res_serialize_contention_sim.rs`, диагностика там же)
//!
//! Прогон полной сцены `min-sim` с первым контактом двух узлов показал: ADV
//! бандл-ответа (`ANNOUNCE-A3b`, `start_send_untracked`) и ADV тела LXMF
//! (`start_send_tracked`/`via_resource`) НИКОГДА не делят один
//! `ResourceLinkContext` при первом контакте — архитектурно. Подтяжка бандла
//! поднимает СВОЙ отдельный «классический» Link (`node.rs`, doc
//! `initiate_bundle_pull`: «курицы-с-яйцом не создаёт» — ML-KEM/ratchet ещё
//! нет, тело же едет по ratchet-сессии, для которой бандл как раз и нужен).
//! Link ID криптографически различны (эфемерные ключи каждого хендшейка),
//! поэтому `state.resource_links.get_mut(&link_id)` в обработчике A3b
//! (node.rs, ~7259) физически не может найти rctx с чужим телом внутри — на
//! ЭТОМ конкретном пути (первый контакт) коллизия из бэклог-строки
//! НЕДОСТИЖИМА, рычаг там никогда не сработает (в диагностике сим-сцены
//! `RES-SERIALIZE` не сработал ни разу под `serialize=true`).
//!
//! Это НЕ закрывает `RES-OUTGOING-NOT-SERIALIZED` целиком: `.entry(link_id)
//! .or_insert_with(...)` реюз ОДНОГО Link'а для НЕСКОЛЬКИХ исходящих
//! Resource'ов встречается на других сайтах (`PKT-F12-mtu-policy`
//! node.rs:11114, mail-sync `PKT-F10d G1` node.rs:12508+) — там несколько
//! tracked/delivery передач ДЕЙСТВИТЕЛЬНО делят один `outgoing`. Этот файл
//! меряет именно ТУ форму коллизии напрямую на `ResourceLinkContext` — тем
//! же слоем, каким её видит код, без гонки за тем, соберёт ли `min-sim`
//! сцену, где два реальных Link-хендшейка совпадут по `link_id` (не
//! совпадут никогда — id эфемерный).
//!
//! # Метод
//! Один `ResourceLinkContext` (`a`, Initiator) держит ОБЕ передачи к `b`
//! (Responder): сперва большое tracked-тело (32 КиБ, как `PKT-F12-mtu-policy`
//! реально гоняет вложения), затем — сразу следом, БЕЗ ожидания — маленькое
//! untracked-сообщение (300 Б, тот же порядок величины, что и реальный ответ
//! A3b: сцена `res_serialize_contention_sim.rs` замерила ADV бандл-ответа в
//! 191–468 Б). Прогоняется до сборки ОБЕИХ сторон на `b`; `step` — синтетический
//! счётчик обменов пакетами (не виртуальные мс — cравнение режимов
//! относительное, абсолютные секунды здесь ничего не значат).
#![allow(clippy::print_stdout)]

use min_node::events::LinkRole;
use min_node::resource_session::{
    set_serialize_outgoing_measurement, OutPacket, ResourceLinkContext,
};
use std::collections::VecDeque;

const DK: [u8; 64] = [0x91u8; 64];
const LINK_ID: [u8; 16] = [0x2Du8; 16];

/// Несжимаемое тело — как в `resource_budget_is_cumulative.rs`, чтобы
/// объявленный размер не схлопнулся bz2 и передача реально многочастная.
fn incompressible(len: usize, seed: u32) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut s = seed;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

struct Outcome {
    /// Синтетический шаг, на котором `b` собрал малую передачу (`None` —
    /// не собралась за `MAX_STEPS`, сцена сломана).
    small_done_at: Option<u32>,
    /// Синтетический шаг, на котором `b` собрал большую передачу.
    large_done_at: Option<u32>,
    /// Итоговый шаг (когда обе стороны замолчали — обе передачи сошлись).
    total_steps: u32,
}

const MAX_STEPS: u32 = 200_000;

fn run(serialize: bool) -> Outcome {
    set_serialize_outgoing_measurement(serialize);
    let mut a = ResourceLinkContext::new(DK, LINK_ID, LinkRole::Initiator);
    let mut b = ResourceLinkContext::new(DK, LINK_ID, LinkRole::Responder);

    let large = incompressible(32_768, 0xA11C_E000);
    let small = incompressible(300, 0xB0DE_11E5);

    // Большая tracked-передача уходит первой (как тело LXMF при отправке).
    let adv_large = a
        .start_send_tracked(&large, &[1, 1, 1, 1], &[2, 2, 2, 2], "large".to_string(), 1)
        .expect("start_send_tracked (large)")
        .expect("large не может быть отложена — outgoing пуст в начале");

    // Малая untracked-передача — СРАЗУ следом, тот же Link, `outgoing` уже
    // занят большой. Под `serialize=false` (сегодня) уходит параллельно
    // (`Some`); под `serialize=true` — встаёт в очередь (`None`).
    let adv_small_now = a
        .start_send_untracked(&small, &[3, 3, 3, 3], &[4, 4, 4, 4])
        .expect("start_send_untracked (small)");
    assert_eq!(
        adv_small_now.is_none(),
        serialize,
        "queued⇔serialize: под serialize=false малая обязана уйти сразу, под serialize=true — встать в очередь"
    );

    let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv_large]);
    if let Some(adv_small) = adv_small_now {
        to_b.push_back(adv_small);
    }
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();

    let mut small_done_at = None;
    let mut large_done_at = None;
    let mut step = 0u32;
    let now = || 0.0f64; // синтетическая шкала — см. doc файла

    loop {
        if step >= MAX_STEPS {
            panic!("сцена не сошлась за {MAX_STEPS} шагов (serialize={serialize})");
        }
        step += 1;

        let mut progressed = false;
        if let Some((ctx, p)) = to_b.pop_front() {
            progressed = true;
            let r = b.on_link_packet(ctx, &p, now());
            if let Some(data) = r.completed_lxmf {
                if data.len() == small.len() && small_done_at.is_none() {
                    small_done_at = Some(step);
                } else if data.len() == large.len() && large_done_at.is_none() {
                    large_done_at = Some(step);
                }
            }
            to_a.extend(r.sends);
        }
        if let Some((ctx, p)) = to_a.pop_front() {
            progressed = true;
            let r = a.on_link_packet(ctx, &p, now());
            to_b.extend(r.sends);
        }

        // Тик обеих сторон каждый шаг — только тут срабатывает дозапуск
        // отложенной под serialize передачи (`ResourceLinkContext::tick`).
        let ta = a.tick(now());
        let tb = b.tick(now());
        if !ta.sends.is_empty() || !tb.sends.is_empty() {
            progressed = true;
        }
        to_b.extend(ta.sends);
        to_a.extend(tb.sends);

        if small_done_at.is_some() && large_done_at.is_some() && to_a.is_empty() && to_b.is_empty()
        {
            break;
        }
        if !progressed && to_a.is_empty() && to_b.is_empty() {
            // Обе очереди пусты и тик ничего не дал — сцена встала. Если обе
            // передачи уже собраны, это штатное завершение (проверка выше
            // должна была его поймать первой); иначе — зависание.
            if small_done_at.is_none() || large_done_at.is_none() {
                panic!(
                    "обмен встал (step={step}): small_done={:?} large_done={:?} (serialize={serialize})",
                    small_done_at, large_done_at
                );
            }
            break;
        }
    }

    set_serialize_outgoing_measurement(false);
    Outcome {
        small_done_at,
        large_done_at,
        total_steps: step,
    }
}

/// `RES-OUTGOING-NOT-SERIALIZED` измерение само: цена head-of-line
/// blocking для маленькой передачи, вставшей в очередь позади большой на
/// ОДНОМ Link'е. Вердикт не выносится — числа для решения пользователя
/// (`RES-OUTGOING-NOT-SERIALIZED`).
#[test]
fn measure_small_send_queued_behind_large_send() {
    let parallel = run(false);
    let serialize = run(true);

    println!("=== RES-OUTGOING-NOT-SERIALIZED: head-of-line на ResourceLinkContext ===");
    println!(
        "parallel (сегодня, рычаг off):  small_done_at={:?} large_done_at={:?} total_steps={}",
        parallel.small_done_at, parallel.large_done_at, parallel.total_steps
    );
    println!(
        "serialize N=1 (рычаг on):       small_done_at={:?} large_done_at={:?} total_steps={}",
        serialize.small_done_at, serialize.large_done_at, serialize.total_steps
    );
    if let (Some(sp), Some(ss)) = (parallel.small_done_at, serialize.small_done_at) {
        println!(
            "малая передача (форма PQ-бандл-ответа): под serialize собралась позже на {} шагов ({sp} → {ss})",
            ss.saturating_sub(sp)
        );
    }
    if let (Some(lp), Some(ls)) = (parallel.large_done_at, serialize.large_done_at) {
        println!(
            "большая передача (тело): под serialize собралась {} на {} шагов ({lp} → {ls})",
            if ls <= lp {
                "раньше/так же"
            } else {
                "позже"
            },
            ls.abs_diff(lp)
        );
    }
    println!(
        "суммарный обмен до сборки ОБЕИХ: parallel={} шагов, serialize={} шагов (Δ={})",
        parallel.total_steps,
        serialize.total_steps,
        serialize.total_steps as i64 - parallel.total_steps as i64
    );

    assert!(
        parallel.small_done_at.is_some() && parallel.large_done_at.is_some(),
        "parallel: обе передачи обязаны собраться"
    );
    assert!(
        serialize.small_done_at.is_some() && serialize.large_done_at.is_some(),
        "serialize: обе передачи обязаны собраться (регрессия-safety: очередь не должна терять передачу)"
    );
}
