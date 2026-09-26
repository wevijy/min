#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `INBOUND-MTU-UNENFORCED` — красно-зелёная пара по остатку строки.
//!
//! Что запись уже установила замером 2026-08-31 (разрыв 148.4×) и что здесь
//! перепроверяется своим прибором: приёмник Resource'а кладёт `part_data` в
//! слот, ни с чем не сверяя его длину, — `sdu` участвует только в `accept()`
//! при расчёте `total_parts` и на приёмнике **не хранится**
//! (`grep -c 'self\.sdu' crates/min-resource/src/receiver.rs` = 0).
//!
//! Глобальный бюджет разрыв не зажимает **по построению**: он номинирован в
//! ОБЪЯВЛЕННЫХ байтах (`incoming_declared_bytes` + `adv.t`), а память
//! расходуется на ДОСТАВЛЕННЫЕ.
//!
//! Пред-регистрация, оба исхода названы ДО прогона:
//! · удержано ≫ объявлено ⇒ дефект жив, и лечение обязано сравнивать длину
//!   part'а с тем самым `sdu`, от которого считался `total_parts`;
//! · удержано ≈ объявлено ⇒ что-то уже режет длину, посылка опровергнута,
//!   и надо назвать — что.
//!
//! Лечение живёт в `resource_session.rs` — файле руки C. Оно НЕ «проверять
//! MTU на приёме» (потолок кадра `MAX_PENDING_FRAME` = 64 КиБ зажать до 500 Б
//! нельзя, это убило бы preauth-фрагменты и сам Resource), а «part длиннее
//! `sdu` невалиден по протоколу Resource».

use min_node::resource_session::ResourceLinkState;
use min_packet::resource::{
    compose_adv_flags, ResourceAdvertisement, MAPHASH_LEN, RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT,
};
use min_resource::consts::SDU;
use min_resource::hash::map_hash;

const DK: [u8; 64] = [0x7Au8; 64];
/// Кадр, который транспорт пропускает: `MAX_PENDING_FRAME` = 64 КиБ.
/// 60 КиБ — заведомо в пределах кадра и в 142 раза больше `SDU` = 431.
const OVERSIZE: usize = 60 * 1024;
/// Один полный сегмент хэш-карты. Больше не нужно: механизм линеен по слотам.
const PARTS: usize = 74;

/// Part номер `i` — ровно `OVERSIZE` байт, различимые между собой.
fn oversize_part(i: usize) -> Vec<u8> {
    let mut v = vec![0u8; OVERSIZE];
    v[0] = i as u8;
    v[1] = (i >> 8) as u8;
    v
}

/// Объявление, чья хэш-карта указывает на негабаритные part'ы.
///
/// Объявленный размер честен по арифметике (`t = n × SDU`, иначе `accept`
/// отвергнет по `n`), и в этом весь фокус: бюджет считает `t`, а приедет
/// в 142 раза больше.
fn advertisement_pointing_at_oversize_parts() -> ResourceAdvertisement {
    let random_hash = vec![0xA1u8, 0xB2, 0xC3, 0xD4];
    let mut m = Vec::with_capacity(PARTS * MAPHASH_LEN);
    for i in 0..PARTS {
        m.extend_from_slice(&map_hash(&oversize_part(i), &random_hash));
    }
    ResourceAdvertisement {
        t: (PARTS * SDU) as u64,
        d: (PARTS * SDU) as u64,
        n: PARTS as u64,
        h: vec![0x5Au8; 32],
        r: random_hash,
        o: vec![0x5Au8; 32],
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, false, false, false, false, false),
        m,
    }
}

/// Прогнать сцену: объявление + `feed` негабаритных part'ов.
/// Возвращает `(объявлено, пик заполненных слотов, отказов по длине)`.
fn run_scene(feed: usize) -> (usize, usize, u64) {
    let mut state = ResourceLinkState::new(DK);
    let adv = advertisement_pointing_at_oversize_parts();
    let out = state.route(RESOURCE_ADV_CONTEXT, &adv.pack(0), 0.0);
    assert_eq!(
        out.accepted, 1,
        "справка об исполнении: приёмник заведён — иначе рука мерила бы \
         отказ на объявлении, а не длину part'а"
    );
    let declared = state.incoming_declared_bytes();

    let mut peak = 0usize;
    let mut refused = 0u64;
    for i in 0..feed {
        let r = state.route(RESOURCE_CONTEXT, &oversize_part(i), i as f64);
        refused += r.refused_part_len;
        let (filled, _) = state.incoming_parts();
        peak = peak.max(filled);
    }
    (declared, peak, refused)
}

/// Негабаритный part не попадает в слот, а объявленный бюджет остаётся тем,
/// чем был.
///
/// ДО лечения та же рука давала `peak = 73`, то есть 4 484 KiB удержанных
/// против 31 KiB объявленных — **142×**.
#[test]
fn a_part_longer_than_the_sdu_never_reaches_a_slot() {
    // На один меньше полного набора: полный набор запустил бы сборку и снял
    // приёмник, а рука мерит именно удержание.
    let (declared, peak, refused) = run_scene(PARTS - 1);
    let retained = peak * OVERSIZE;
    println!(
        "MEASURE подано part'ов={} по {OVERSIZE} B (SDU={SDU}); \
         объявлено={declared} B, пик заполненных слотов={peak}, \
         удержано={retained} B, отказов по длине={refused}",
        PARTS - 1
    );
    println!(
        "MEASURE разрыв удержано/объявлено = ×{:.1} (до правки было ×146.4)",
        retained as f64 / declared.max(1) as f64
    );
    // Справка об исполнении: рука утверждает, что путь ИСПОЛНЯЛСЯ — каждый
    // поданный part дошёл до потолка и был им отвергнут. Без счётчика ноль
    // слотов значил бы «не видно», а не «не легло».
    assert_eq!(
        refused,
        (PARTS - 1) as u64,
        "каждый негабаритный part обязан быть отвергнут ИМЕННО потолком длины"
    );
    assert_eq!(
        peak, 0,
        "part длиннее SDU не имеет права занять слот — занято {peak}"
    );
}

/// Контрфакт на ТОЙ ЖЕ сцене: единственный подменённый рычаг — длина part'а.
///
/// Без него «ноль слотов» читалось бы как «сцена вообще не работает»: карта
/// могла бы не совпасть, приёмник мог бы не завестись, `route` мог бы
/// молчать по любой другой причине.
#[test]
fn the_same_scene_with_parts_of_exactly_sdu_fills_its_slots() {
    let random_hash = vec![0xA1u8, 0xB2, 0xC3, 0xD4];
    let part = |i: usize| {
        let mut v = vec![0u8; SDU];
        v[0] = i as u8;
        v[1] = (i >> 8) as u8;
        v
    };
    let mut m = Vec::with_capacity(PARTS * MAPHASH_LEN);
    for i in 0..PARTS {
        m.extend_from_slice(&map_hash(&part(i), &random_hash));
    }
    let adv = ResourceAdvertisement {
        t: (PARTS * SDU) as u64,
        d: (PARTS * SDU) as u64,
        n: PARTS as u64,
        h: vec![0x5Au8; 32],
        r: random_hash,
        o: vec![0x5Au8; 32],
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, false, false, false, false, false),
        m,
    };

    let mut state = ResourceLinkState::new(DK);
    assert_eq!(
        state
            .route(RESOURCE_ADV_CONTEXT, &adv.pack(0), 0.0)
            .accepted,
        1,
        "справка об исполнении: приёмник заведён"
    );
    let mut peak = 0usize;
    for i in 0..PARTS - 1 {
        state.route(RESOURCE_CONTEXT, &part(i), i as f64);
        let (filled, _) = state.incoming_parts();
        peak = peak.max(filled);
    }
    println!("MEASURE контрфакт: part ровно SDU={SDU} B ⇒ пик слотов={peak}");
    assert!(
        peak > 0,
        "сцена обязана работать при легальной длине — иначе предыдущая рука \
         мерила сломанный стенд, а не длину part'а"
    );
}
