// SPDX-License-Identifier: Apache-2.0
//! `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: чужой поток `min:kp_req` не имеет
//! права убивать уже висящее приглашение.
//!
//! Механизм строки. Память о выдаче (`issued_keypackages`) делает бесплатным
//! только повтор **от того же адреса**; запрос с нового адреса всегда чеканит
//! новый KeyPackage, а чеканка сверх `min_ratchet::MAX_PENDING_KEY_PACKAGES`
//! вытесняет самый старый приватный init-key — то есть ровно тот, которым
//! жертва будет расшифровывать приехавший Welcome. Приглашающий при этом уже
//! провернул epoch и считает жертву членом, а у жертвы приглашение умирает
//! молча.
//!
//! Комментарий `group_session.rs:2113-2126` описывает этот же отказ в
//! **само-нанесённой** форме (ретрай приглашающего раз в 5 с), и лечение
//! «memo по источнику» покрывает только её: у каждого источника свой кап,
//! а атакующий берёт числом источников.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

const T0: i64 = 1_000;

/// Сколько посторонних адресов присылает `kp_req`. Кап
/// `MAX_PENDING_KEY_PACKAGES` = 64, приглашение Алисы стоит в голове очереди
/// ⇒ 64 чужих чеканки его уже вытесняют; 70 берётся с запасом, чтобы число
/// вытесненных было заметно больше нуля и его нельзя было принять за шум.
const FLOOD: usize = 70;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn stranger_dest(i: usize) -> [u8; ADDRESS_LEN] {
    let mut d = [0xEE; ADDRESS_LEN];
    d[0..8].copy_from_slice(&(i as u64).to_le_bytes());
    d
}

#[test]
fn a_flood_of_kp_requests_does_not_kill_a_pending_invite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let _gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, T0)
        .expect("create_group");

    // Боб отвечает на `kp_req` Алисы: приватный init-key оседает у него.
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0)
        .expect("bob kp_req");
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        1,
        "справка об исполнении: чеканка Алисы действительно легла в пул",
    );

    // Поток посторонних. Отказ обслуживать их — законный исход, поэтому
    // ошибки здесь считаются, а не паникуют.
    let mut minted = 0usize;
    let mut refused = 0usize;
    for i in 0..FLOOD {
        match bob_reg.handle_kp_request(&bob, stranger_dest(i), T0) {
            Ok(_) => minted += 1,
            Err(_) => refused += 1,
        }
    }
    assert_eq!(
        minted + refused,
        FLOOD,
        "справка об исполнении: все {FLOOD} запросов дошли до тракта",
    );

    let evicted = bob_reg.evicted_keypackage_count();

    // Алиса завершает приглашение и шлёт Welcome.
    let out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("handle_kp_response")
        .expect("pending-invite Боба найден");

    // И вот здесь приглашение либо живо, либо умерло молча.
    let joined = bob_reg.handle_welcome(&bob, &out.welcome_bytes, Some(alice_dest), &mut bob_store);
    assert!(
        joined.is_ok(),
        "приглашение убито потоком: чеканок {minted}, отказов {refused}, \
         вытеснено {evicted}, ошибка join'а: {:?}",
        joined.err(),
    );
    assert_eq!(
        evicted, 0,
        "ни один приватный init-key не имеет права быть вытеснен чужим потоком",
    );
    // Справка об исполнении: зелёная рука обязана утверждать, что новая
    // ветка ИСПОЛНЯЛАСЬ, а не что тест не упал. Бюджет — чеканок за окно,
    // одну из них потратила Алиса ⇒ посторонним остаётся ровно на одну
    // меньше, остальные обязаны получить отказ.
    assert_eq!(
        minted,
        min_ratchet::MAX_PENDING_KEY_PACKAGES - 1,
        "чеканок посторонним сверх ожидаемого бюджета",
    );
    assert_eq!(
        refused,
        FLOOD - (min_ratchet::MAX_PENDING_KEY_PACKAGES - 1),
        "бюджет не сработал: отказов меньше, чем требует окно",
    );
}
