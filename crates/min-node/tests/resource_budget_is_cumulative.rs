// SPDX-License-Identifier: Apache-2.0
//! `PROP-TRANSFER-LIMITS-UNPORTED` — накопительная половина: доказать через
//! **боевой** путь узла, что глобальный бюджет ограничивает не только
//! ОДНОВРЕМЕННУЮ занятость, но и НАКОПИТЕЛЬНЫЙ поток повторных завершённых
//! передач.
//!
//! Уцелевшая дыра строки: `incoming_declared_bytes()` складывает только живые
//! приёмники, поэтому завершённая передача бюджет освобождает — и повторными
//! синками пир вытягивает N × cap подряд, чего ни один из трёх потолков не
//! видит. Лечение (шаг 4 слайса) — тот же `GlobalRxBudget` как token bucket:
//! допуск ТРАТИТ токены ставки, сборка их не возвращает.
//!
//! # Пред-регистрация (оба исхода названы ДО прогона)
//!
//! Рычаг сцены — `refill_bps` (контрфакт против продукта), потолок занятости
//! `cap` в обеих руках равен размеру ОДНОЙ передачи, так что занятость никогда
//! не лимитирует (каждая передача завершается и освобождает её) — изолирован
//! ровно накопительный механизм.
//!
//! · **контрфакт `refill_bps = 0`** (ставка снята): все N завершённых передач
//!   проходят — это и есть демонстрация сегодняшней дыры;
//! · **продукт `refill_bps > 0`**: проходит ровно burst (= `cap` = одна
//!   передача), следующая отказана ГЛОБАЛЬНЫМ бюджетом при СВОБОДНОЙ занятости,
//!   а после пополнения ведра во времени приём возобновляется.
//!
//! Если продукт пропустил бы столько же, сколько контрфакт, — ведро не
//! потребляется на завершённых передачах, и лечение мнимо.

// Печать в stdout — назначение файла (замерный стенд).
#![allow(clippy::print_stdout)]

use min_node::events::LinkRole;
use min_node::resource_budget::GlobalRxBudget;
use min_node::resource_session::{OutPacket, ResourceLinkContext};
use std::collections::VecDeque;

const DK: [u8; 64] = [0x7Au8; 64];
const LINK_ID: [u8; 16] = [0x5Cu8; 16];

/// Несжимаемое тело фиксированного размера ⇒ multi-part Resource, чей
/// объявленный размер (`adv.t`) не схлопывается bz2.
fn body() -> Vec<u8> {
    let mut v = vec![0u8; 8192];
    let mut s: u32 = 0x1234_5678;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

/// Прогнать одну передачу A→B до сборки; B идёт через ГЛОБАЛЬНЫЙ бюджет.
/// `Some(peak_level)` — B собрал (пик занятости за передачу);
/// `None` — B отказал ADV глобальным бюджетом (`refused_global`).
fn pump_one(
    a: &mut ResourceLinkContext,
    b: &mut ResourceLinkContext,
    budget: &mut GlobalRxBudget,
    now: f64,
    nonce: u8,
) -> Option<usize> {
    let data = body();
    // Разные random'ы на передачу ⇒ разный resource_hash ⇒ новый приёмник.
    let adv = a
        .start_send_tracked(
            &data,
            &[nonce, 1, 2, 3],
            &[nonce, 9, 8, 7],
            format!("snd-{nonce}"),
            nonce as i64,
        )
        .expect("start_send_tracked")
        .expect("not queued (serialize_outgoing off)");

    let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut peak = 0usize;
    for _ in 0..2_000_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.on_link_packet_budgeted(ctx, &p, now, budget);
            if r.refused_global > 0 {
                return None;
            }
            peak = peak.max(budget.level());
            if r.completed_lxmf.as_deref() == Some(data.as_slice()) {
                return Some(peak);
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.on_link_packet(ctx, &p, now);
            to_b.extend(r.sends);
        } else {
            break;
        }
    }
    panic!("передача не сошлась и не была отказана — сцена сломана");
}

fn fresh_pair() -> (ResourceLinkContext, ResourceLinkContext) {
    (
        ResourceLinkContext::new(DK, LINK_ID, LinkRole::Initiator),
        ResourceLinkContext::new(DK, LINK_ID, LinkRole::Responder),
    )
}

#[test]
fn a_rate_bucket_stops_repeated_completed_transfers_that_the_occupancy_cap_lets_through() {
    // --- Probe: снять объявленный размер одной передачи боевым путём. ---
    let declared = {
        let (mut a, mut b) = fresh_pair();
        let mut probe = GlobalRxBudget::unlimited();
        pump_one(&mut a, &mut b, &mut probe, 0.0, 0).expect("probe: передача прошла")
    };
    assert!(
        declared >= 8192,
        "объявлено {declared} Б — тело 8 КиБ, не сжалось"
    );

    // Потолок занятости = ровно одна передача: занятость НИКОГДА не лимитирует
    // (каждая завершается), лимитирует только ставка.
    let cap = declared;
    const N: u8 = 4;

    // --- Контрфакт: ставка снята ⇒ все N завершённых передач проходят. ---
    let counterfactual_completed = {
        let (mut a, mut b) = fresh_pair();
        let mut budget = GlobalRxBudget::with_refill(cap, 0);
        let mut done = 0u8;
        for i in 0..N {
            if pump_one(&mut a, &mut b, &mut budget, 0.0, i).is_some() {
                done += 1;
            }
        }
        done
    };
    assert_eq!(
        counterfactual_completed, N,
        "без ставки все {N} передач проходят — сегодняшняя дыра"
    );

    // --- Продукт: refill_bps > 0. Burst = cap = одна передача. ---
    // Ставка: `declared` байт в секунду ⇒ ровно одна передача пополняется за 1 с.
    let refill_bps = declared as u64;
    let (mut a, mut b) = fresh_pair();
    let mut budget = GlobalRxBudget::with_refill(cap, refill_bps);

    // Фаза burst при now=0 (пополнения нет): проходит ровно 1, остальные отказ.
    let mut burst_completed = 0u8;
    let mut refused = 0u8;
    for i in 0..N {
        match pump_one(&mut a, &mut b, &mut budget, 0.0, i) {
            Some(peak) => {
                assert!(
                    peak <= cap,
                    "занятость {peak} за передачу не превысила cap {cap}"
                );
                burst_completed += 1;
            }
            None => refused += 1,
        }
    }
    assert_eq!(burst_completed, 1, "burst = cap = одна передача");
    assert_eq!(refused, N - 1, "остальные отказаны глобальным бюджетом");

    // Фаза возобновления: занятость свободна (0), но приём стоит без токенов;
    // через 1 с ведро пополняется на одну передачу — приём возобновляется.
    assert_eq!(budget.level(), 0, "после сборок занятость свободна");
    assert_eq!(
        pump_one(&mut a, &mut b, &mut budget, 0.0, 200),
        None,
        "без времени — всё ещё отказ, значит стоял не occupancy"
    );
    let resumed = pump_one(&mut a, &mut b, &mut budget, 1.0, 201);
    assert!(
        resumed.is_some(),
        "через 1 с ведро пополнилось на одну передачу — приём возобновился"
    );

    println!(
        "declared={declared} cap={cap} refill_bps={refill_bps} \
         counterfactual={counterfactual_completed}/{N} product_burst={burst_completed} \
         refused={refused} resumed_after_refill=yes"
    );
}
