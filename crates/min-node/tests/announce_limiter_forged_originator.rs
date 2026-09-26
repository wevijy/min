#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR` — красная рука.
//!
//! Запись говорит: «сломана посылка, а не вывод». Обоснование residual'а
//! записано в самом лимитере (`announce_rate.rs:129-134`): «стоимость для нас
//! ограничена внешним per-neighbor cap'ом». Ключ этой оси —
//! `TransportAddr::Udp { addr, scope_id }`, и на `auto_iface` его выбирает
//! атакующий. Значит внешний cap не ограничивает ничего: сменил адрес — завёл
//! новое ведро.
//!
//! Рука показывает, что **враждебный вход достигает эффекта**, а не что
//! «проверки нет в коде»: считается не наличие ветки, а исход для ЧЕСТНОЙ
//! визитки жертвы.
//!
//! # Лечение применено 2026-09-01 — рука стала приёмкой
//!
//! `allow` расщеплён на допуск (pre-verify) и
//! `IncomingPerSourceLimiter::charge_originator` (после `verify()`), вызов
//! зачёта стоит в `node.rs` внутри `if let Some(outcome) =
//! handle_incoming_announce`. Рука покраснела ровно там, где рука C и
//! обещала, и её два числа переставлены **по замеру**, а не по ожиданию:
//!
//! | утверждение | ДО лечения | ПОСЛЕ |
//! |---|---|---|
//! | подделок принято допуском | 10 (= весь бюджет жертвы) | 30 (= все) |
//! | честная визитка жертвы | ДРОПНУТА | принята |
//!
//! Смысл руки при этом не сменился на противоположный: она по-прежнему
//! спрашивает «доживает ли честная визитка жертвы до допуска», и ответ на
//! этот вопрос обязан быть «да». Что подделки теперь проходят допуск —
//! не послабление: их режет `verify()`, а до лечения их резал ЧУЖОЙ бюджет,
//! чем атака и пользовалась.
//!
//! Обратная половина — «кап автора не удалён, а работает по проверенному» —
//! живёт unit-руками `announce_rate.rs`
//! (`the_author_cap_still_bites_for_verified_announces`,
//! `a_forged_flood_does_not_populate_the_author_map`): здесь её проверить
//! нечем, потому что `verify()` в эту сцену не входит.

use min_identity::ADDRESS_LEN;
use min_node::announce_rate::{
    IncomingPerSourceLimiter, PER_ORIGINATOR_ANNOUNCE_CAPACITY, PER_SOURCE_ANNOUNCE_WINDOW,
};
use min_transport::TransportAddr;
use std::net::Ipv6Addr;
use std::time::Instant;

/// Сколько подделок подаёт атакующий. Больше, чем бюджет автора (10), но
/// осмысленно меньше, чем per-neighbor cap (128) — чтобы нельзя было сказать
/// «он просто упёрся в соседский потолок».
const FORGERIES: u32 = PER_ORIGINATOR_ANNOUNCE_CAPACITY * 3;

/// Адрес источника номер `i`. На `auto_iface` его выбирает атакующий: сменил
/// младшие биты IPv6 — получил новое ведро соседа.
fn attacker_source(i: u32) -> TransportAddr {
    TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, (i >> 16) as u16, (i & 0xffff) as u16),
        scope_id: 1,
    }
}

fn victim() -> [u8; ADDRESS_LEN] {
    [0x7Eu8; ADDRESS_LEN]
}

/// Положительный контроль прибора: без потока честная визитка жертвы
/// проходит. Без него «не прошла» читалось бы как «лимитер вообще всех режет».
#[test]
fn without_a_flood_the_victims_own_announce_is_admitted() {
    let mut limiter = IncomingPerSourceLimiter::new();
    let now = Instant::now();
    let honest_neighbour = TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdead, 0xbeef),
        scope_id: 1,
    };
    assert!(
        limiter.allow(honest_neighbour, victim(), now),
        "контроль: на пустом лимитере визитка жертвы обязана пройти"
    );
}

/// Приёмка: подделки с адресом жертвы, поданные с МЕНЯЮЩИХСЯ источников,
/// больше не выжигают её per-originator бюджет.
///
/// Справка об исполнении: рука утверждает, что подделки БЫЛИ ПРИНЯТЫ
/// допуском (иначе она проверяла бы отсев по внешней оси, а не бюджет
/// автора), и считает, сколько именно.
#[test]
fn a_flood_from_rotating_sources_does_not_burn_the_victims_originator_budget() {
    let mut limiter = IncomingPerSourceLimiter::new();
    let now = Instant::now();

    let mut admitted = 0u32;
    for i in 0..FORGERIES {
        // Каждая подделка — со СВОЕГО источника: внешняя ось не срабатывает
        // ни разу, её ведро каждый раз новое.
        if limiter.allow(attacker_source(i), victim(), now) {
            admitted += 1;
        }
    }
    println!(
        "MEASURE подделок подано={FORGERIES} принято лимитером={admitted} \
         при бюджете автора {PER_ORIGINATOR_ANNOUNCE_CAPACITY} и \
         per-neighbor 128"
    );
    assert_eq!(
        admitted, FORGERIES,
        "все подделки обязаны пройти ДОПУСК: их режет verify, а не чужой \
         бюджет. Принято {PER_ORIGINATOR_ANNOUNCE_CAPACITY} ⇒ ось автора \
         снова заряжается заявленным адресом, и запись открыта заново"
    );

    // Эффект: настоящая визитка жертвы, пришедшая от честного соседа.
    let honest_neighbour = TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdead, 0xbeef),
        scope_id: 1,
    };
    let genuine = limiter.allow(honest_neighbour, victim(), now);
    println!(
        "MEASURE честная визитка жертвы после потока: {} \
         (окно {} с)",
        if genuine {
            "принята"
        } else {
            "ДРОПНУТА"
        },
        PER_SOURCE_ANNOUNCE_WINDOW.as_secs()
    );
    assert!(
        genuine,
        "визитка жертвы ДРОПНУТА — значит её бюджет снова тратят подделки, \
         и {} с молчания вернулись",
        PER_SOURCE_ANNOUNCE_WINDOW.as_secs()
    );
}

/// Вторая половина посылки: цена для АТАКУЮЩЕГО, ради которой запись и
/// называет «внешний cap не ограничивает».
///
/// Если бы источник был фиксирован, per-neighbor cap = 128 отсёк бы поток на
/// 128-й подделке. Со сменой источника не отсекается ни одна: рука подаёт
/// вдвое больше и считает отказы ПО ОСИ СОСЕДА отдельно.
///
/// ⚠️ **Предсказание руки C о том, что эти числа упадут вместе с лечением,
/// не сбылось, и это проверено прогоном, а не рассуждением:** 128/300 стоят
/// и до, и после. Авторы здесь РАЗНЫЕ, по одной визитке на каждого, поэтому
/// оси автора эта сцена не касается вовсе — она мерит только внешнюю ось, а
/// лечение внешнюю ось не трогало. Рука осталась зелёной в обоих плечах и
/// потому годится как контроль: покраснение соседней руки нельзя списать на
/// «сломали лимитер целиком».
#[test]
fn rotating_the_source_never_hits_the_per_neighbour_cap() {
    let now = Instant::now();

    // Плечо A — фиксированный источник, разные авторы: внешняя ось живая.
    let mut fixed = IncomingPerSourceLimiter::new();
    let one_source = attacker_source(0);
    let mut admitted_fixed = 0u32;
    for i in 0..300u32 {
        let mut author = [0u8; ADDRESS_LEN];
        author[..4].copy_from_slice(&i.to_be_bytes());
        if fixed.allow(one_source, author, now) {
            admitted_fixed += 1;
        }
    }

    // Плечо B — тот же поток, но источник меняется на каждой визитке.
    let mut rotating = IncomingPerSourceLimiter::new();
    let mut admitted_rotating = 0u32;
    for i in 0..300u32 {
        let mut author = [0u8; ADDRESS_LEN];
        author[..4].copy_from_slice(&i.to_be_bytes());
        if rotating.allow(attacker_source(i), author, now) {
            admitted_rotating += 1;
        }
    }

    println!(
        "MEASURE 300 визиток: источник фиксирован ⇒ принято {admitted_fixed}; \
         источник меняется ⇒ принято {admitted_rotating}"
    );
    assert_eq!(
        admitted_fixed, 128,
        "контроль: при фиксированном источнике per-neighbor cap живой"
    );
    assert_eq!(
        admitted_rotating, 300,
        "и это цена обхода: смена источника снимает внешнюю ось целиком"
    );
}
