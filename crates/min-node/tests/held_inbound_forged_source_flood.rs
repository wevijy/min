#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE` — красно-зелёная пара.
//!
//! Запись подана с ярлыком `UNCONFIRMED`: «заполнение карты одним плечом
//! прогоном не снималось». Здесь оно снято, и двумя руками, потому что
//! утверждений в записи два и они независимы.
//!
//! 1. **Достижимость.** Ключ карты придержанных — `lxmf.source_hash` из
//!    wire'а, чью подпись проверить не удалось. Значит ключ выбирает
//!    отправитель. Рука подаёт `MAX_HELD_SENDERS` пакетов **одним** ключом
//!    атакующего, подменяя в каждом только эти 24 байта — подпись даже не
//!    пересчитывается, её на этом пути не проверяет никто, — и считает,
//!    сколько РАЗЛИЧНЫХ ключей карты получилось. Справка об исполнении:
//!    каждый пакет обязан вернуть `needs_bundle`, и ключ обязан совпасть
//!    ровно с тем, что написал атакующий.
//! 2. **Эффект.** Карта, занятая таким потоком, отказывает честному
//!    отправителю, чью визитку мы слышали. До лечения — `RefusedSenders`
//!    (замер: 64 сквоттера ⇒ отказ), после — `Held`.
//!
//! Граница названа: отправитель, чей адрес нам **вовсе** неизвестен, этой
//! правкой не защищён и защищён быть не может — от анонима его не отличает
//! ничто. Третья рука читает именно этот второй исход, чтобы «зелено» не
//! читалось шире, чем есть.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::handlers::handle_incoming_data;
use min_node::held_inbound::{
    HeldInbound, HoldOutcome, SenderKnowledge, MAX_HELD_SENDERS, MAX_HELD_UNKNOWN_SENDERS,
};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_node::Clock;
use min_path::PathTable;

fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&min_node::config::PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// Wire с ПОДМЕНЁННЫМ `source_hash`. Подпись не пересчитывается намеренно:
/// на этом пути её не проверяет никто (отправитель неизвестен), и цена
/// подделки для атакующего ровно нулевая — это и есть предмет строки.
fn wire_claiming_source(
    att: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    claimed: [u8; ADDRESS_LEN],
    body: &[u8],
) -> Vec<u8> {
    let mut wire = min_lxmf::build(att, dest, 1700.0, body);
    let src_at = min_lxmf::DESTINATION_LEN;
    wire[src_at..src_at + ADDRESS_LEN].copy_from_slice(&claimed);
    wire
}

/// Адрес сквоттера номер `i`. Различаются только байтами, которые атакующий
/// пишет сам.
fn squatter(i: usize) -> [u8; ADDRESS_LEN] {
    let mut a = [0u8; ADDRESS_LEN];
    a[0] = i as u8;
    a[1] = 0xAB;
    a
}

/// Достижимость: один ключ атакующего даёт `MAX_HELD_SENDERS` различных
/// ключей карты, и каждый из них — то, что он написал в пакете.
#[test]
fn one_attacker_key_reaches_the_map_with_as_many_keys_as_it_writes() {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();
    let att = PrivateIdentity::generate();
    let table = PathTable::new();
    let gate = no_stamp_gate();
    let mut nonce = NonceTracker::new();

    let mut keys = std::collections::HashSet::new();
    for i in 0..MAX_HELD_SENDERS {
        let claimed = squatter(i);
        let wire = wire_claiming_source(&att, my_lxmf.hash, claimed, b"squat");
        let token = min_crypto::encrypt(&me.public(), &wire);
        let data = min_packet::DataPacket::new(my_lxmf.hash, token, min_packet::CONTEXT_NONE);
        let out = handle_incoming_data(
            Clock::real(),
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &gate,
            &mut nonce,
        );
        let (key, _) = out
            .needs_bundle
            .expect("непроверяемый отправитель обязан быть помечен к удержанию");
        assert_eq!(key, claimed, "ключ карты — ровно то, что написал атакующий");
        keys.insert(key);
    }
    println!(
        "MEASURE различных ключей карты от ОДНОГО ключа атакующего: {} \
         (пакетов подано {MAX_HELD_SENDERS}, подпись не пересчитывалась ни разу)",
        keys.len()
    );
    assert_eq!(
        keys.len(),
        MAX_HELD_SENDERS,
        "справка об исполнении: все ключи различны, потока хватает на всю карту"
    );
}

/// Эффект: поток подделанных `source_hash` больше не съедает слоты тех, чью
/// визитку мы слышали.
///
/// ДО лечения тот же прогон давал `RefusedSenders` — карта была одна на всех.
#[test]
fn a_flood_of_forged_sources_no_longer_starves_a_sender_whose_card_we_heard() {
    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();

    let mut squatted = 0usize;
    let mut refused = 0usize;
    for i in 0..MAX_HELD_SENDERS {
        match held.hold(squatter(i), vec![0u8; 400], now, SenderKnowledge::Unknown) {
            HoldOutcome::Held => squatted += 1,
            _ => refused += 1,
        }
    }
    // Справка об исполнении: поток исполнен целиком, и его исход разложен.
    assert_eq!(
        squatted + refused,
        MAX_HELD_SENDERS,
        "рука подала весь поток"
    );
    assert_eq!(
        squatted, MAX_HELD_UNKNOWN_SENDERS,
        "неизвестным доступна доля карты, а не вся карта"
    );

    let honest = [0xEEu8; ADDRESS_LEN];
    let outcome = held.hold(honest, vec![0u8; 400], now, SenderKnowledge::PathKnown);
    println!(
        "MEASURE сквоттеров легло={squatted} отказано={refused}; \
         честный с известным путём: {outcome:?}"
    );
    assert_eq!(
        outcome,
        HoldOutcome::Held,
        "поток подделанных source_hash не должен съедать слоты тех, чью визитку мы слышали"
    );
}

/// Второй исход, названный вслух: незнакомец под потоком по-прежнему теряет
/// сообщение, и это не недоделка, а граница различителя.
///
/// Рука существует затем, чтобы зелёная предыдущая не читалась как «удержание
/// защищено»: защищена ровно та половина, которую отличает путь.
#[test]
fn a_wholly_unknown_stranger_is_still_starved_and_that_is_the_named_limit() {
    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();
    for i in 0..MAX_HELD_UNKNOWN_SENDERS {
        assert_eq!(
            held.hold(squatter(i), vec![0u8; 400], now, SenderKnowledge::Unknown),
            HoldOutcome::Held,
            "сквоттер {i} занял слот из доли неизвестных"
        );
    }
    let stranger = [0xEEu8; ADDRESS_LEN];
    assert_eq!(
        held.hold(stranger, vec![0u8; 400], now, SenderKnowledge::Unknown),
        HoldOutcome::RefusedSenders,
        "честный НЕЗНАКОМЕЦ под потоком по-прежнему теряет сообщение — \
         отличить его от анонима нечем"
    );
}

/// Байтовая ось разделена так же, как ось слотов.
///
/// Без этой руки предыдущие были бы обойдены на Resource-плече: `hold`
/// проверяет байты ПЕРВЫМ, и поток крупных тел выбрал бы весь
/// `MAX_HELD_BYTES` раньше, чем кончились бы 48 слотов.
#[test]
fn the_byte_budget_is_split_along_the_same_line() {
    use min_node::held_inbound::{MAX_HELD_BYTES, MAX_HELD_UNKNOWN_BYTES, MAX_HELD_WIRE};
    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();

    // Поток крупных тел от неизвестных: 48 отправителей × 8 сообщений по 8 КБ
    // = 3 МБ заявки при потолке доли 768 КБ.
    let mut bytes_admitted = 0usize;
    for i in 0..MAX_HELD_UNKNOWN_SENDERS {
        for _ in 0..8 {
            if held.hold(
                squatter(i),
                vec![0u8; MAX_HELD_WIRE],
                now,
                SenderKnowledge::Unknown,
            ) == HoldOutcome::Held
            {
                bytes_admitted += MAX_HELD_WIRE;
            }
        }
    }
    assert_eq!(
        bytes_admitted,
        held.bytes(),
        "счётчик руки сошёлся с картой"
    );
    assert!(
        held.bytes() <= MAX_HELD_UNKNOWN_BYTES,
        "неизвестным доступна доля байтов ({} из {MAX_HELD_BYTES})",
        held.bytes()
    );
    println!(
        "MEASURE байт занято неизвестными = {} при доле {MAX_HELD_UNKNOWN_BYTES} \
         и общем потолке {MAX_HELD_BYTES}",
        held.bytes()
    );

    let honest = [0xEEu8; ADDRESS_LEN];
    assert_eq!(
        held.hold(
            honest,
            vec![0u8; MAX_HELD_WIRE],
            now,
            SenderKnowledge::PathKnown
        ),
        HoldOutcome::Held,
        "остаток байтового бюджета принадлежит тем, чью визитку мы слышали"
    );
}
