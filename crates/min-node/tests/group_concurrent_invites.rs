// SPDX-License-Identifier: Apache-2.0
//! `F4-MULTI-GROUP-IDENTITY` gate: двое приглашают одного и того же
//! человека **одновременно**, и оба вступления обязаны состояться.
//!
//! Механизм (до фикса): pre-join `Identity` — singleton на узел, и в нём
//! лежат приватные init-key ВСЕХ выданных KeyPackage'ей.
//! `Session::join_from_welcome` берёт `Identity` **по значению**, то есть
//! первый же обработанный Welcome уносит провайдер целиком. Второй Welcome
//! приходит к вновь созданной пустой identity — приватного init-key под его
//! KeyPackage там нет, вступление отказано навсегда. Приглашающий при этом
//! уже провернул epoch и считает приглашённого членом ⇒ участник, не
//! читающий ни одного сообщения.
//!
//! Последовательные вступления (`full_2node_create_kp_welcome_flow`)
//! работают и до фикса — ломаются именно **перекрывающиеся**, поэтому
//! оба KeyPackage'а здесь выдаются ДО того, как приходит первый Welcome.
//!
//! Смежная строка того же корня — `WELCOME-IDENTITY-BURN`: `?` на
//! `join_from_welcome` роняет `Identity` и при ОШИБКЕ тоже, обнуляя все
//! in-flight приглашения узла. Проверяется вторым тестом.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

/// Свести приглашающего и приглашённого: приглашающий создаёт группу,
/// приглашённый отдаёт KeyPackage, приглашающий возвращает Welcome.
/// Welcome НЕ обрабатывается — это делает вызывающий, в нужном порядке.
fn issue_welcome(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
    now_ms: i64,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, now_ms)
        .expect("create_group");
    // Приглашённый чеканит СВЕЖИЙ KeyPackage: приватный init-key оседает
    // в его singleton-Identity.
    let kp = invitee_reg
        .handle_kp_request(invitee, inviter.public().hash(), 1_000)
        .expect("kp_req");
    let out = inviter_reg
        .handle_kp_response(invitee_source, &kp, inviter_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    (gid, out.welcome_bytes)
}

#[test]
fn overlapping_invites_both_join() {
    let alice = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut carol_store = min_store::Store::open_in_memory().expect("carol store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // ПЕРЕКРЫТИЕ: оба KeyPackage'а Боба выданы до того, как он обработал
    // хоть один Welcome. Оба приватных init-key лежат в одном провайдере.
    let (gid_a, welcome_a) = issue_welcome(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        1_000,
    );
    let (gid_c, welcome_c) = issue_welcome(
        &carol,
        &mut carol_reg,
        &mut carol_store,
        &bob,
        &mut bob_reg,
        1_000,
    );
    assert_ne!(gid_a, gid_c, "две разные группы");

    // Первый Welcome — работал и раньше.
    let joined_a = bob_reg
        .handle_welcome(&bob, &welcome_a, None, &mut bob_store)
        .expect("Боб вступает в группу Алисы");
    assert_eq!(joined_a.group_id, gid_a);

    // Второй Welcome — вот здесь всё и ломалось.
    let joined_c = bob_reg
        .handle_welcome(&bob, &welcome_c, None, &mut bob_store)
        .expect("Боб вступает в группу Кэрол (перекрывающееся приглашение)");
    assert_eq!(joined_c.group_id, gid_c);

    assert_eq!(bob_reg.group_count(), 2, "Боб состоит в обеих группах");

    // Мало «вступить» — надо читать: приглашённый, который не расшифровывает,
    // и есть тот самый молчаливый исход F4. Проверяем обе группы.
    for (gid, inviter_reg, tag) in [
        (&gid_a, &mut alice_reg, &b"hello from alice"[..]),
        (&gid_c, &mut carol_reg, &b"hello from carol"[..]),
    ] {
        let ct = inviter_reg
            .session_mut(gid)
            .expect("сессия приглашающего")
            .encrypt(tag)
            .expect("encrypt");
        let pt = bob_reg
            .session_mut(gid)
            .expect("сессия Боба")
            .decrypt(&ct)
            .expect("Боб обязан расшифровать — иначе он «член», который ничего не читает");
        assert_eq!(pt, tag);
    }
}

#[test]
fn replayed_welcome_does_not_roll_the_group_back() {
    // Оборотная сторона того, что identity переживает join: использованный
    // init-key остаётся в singleton'е, значит старый Welcome, приехавший
    // повторно, снова расшифровался бы и перезаписал активную запись
    // состоянием на epoch'е вступления. Раньше это не выстреливало по
    // случайной причине — identity сжигалась. Теперь нужен явный барьер.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash;
    let dave_source: [u8; ADDRESS_LEN] = dave.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut dave_reg = GroupRegistry::new();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome_a) = issue_welcome(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        1_000,
    );
    bob_reg
        .handle_welcome(&bob, &welcome_a, Some(alice_dest), &mut bob_store)
        .expect("Боб вступает");
    let epoch_after_join = bob_reg.session_mut(&gid).expect("сессия").current_epoch();

    // Алиса добавляет Дэйва — epoch едет вперёд, Боб применяет commit.
    alice_reg
        .register_pending_invite(&alice, &gid, dave_source, 2_000)
        .expect("invite dave");
    let dave_kp = dave_reg
        .handle_kp_request(&dave, alice.public().hash(), 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(dave_source, &dave_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out.commit_bytes,
            &alice_dest,
            &alice_dest,
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .expect("Боб применяет commit");
    let epoch_now = bob_reg.session_mut(&gid).expect("сессия").current_epoch();
    assert!(epoch_now > epoch_after_join, "epoch обязана была уехать");

    // Реплей исходного Welcome: отвергнут, состояние не откатилось.
    let replay = bob_reg.handle_welcome(&bob, &welcome_a, Some(alice_dest), &mut bob_store);
    assert!(replay.is_err(), "повторный Welcome в свою группу — отказ");
    assert_eq!(bob_reg.group_count(), 1);
    assert_eq!(
        bob_reg.session_mut(&gid).expect("сессия").current_epoch(),
        epoch_now,
        "реплей не имеет права откатить epoch на момент вступления"
    );
}

#[test]
fn rejected_welcome_does_not_burn_pending_invites() {
    // `WELCOME-IDENTITY-BURN`: вход дешёвый — валидный Welcome чужой группы,
    // отвергнутый ПОСЛЕ join-попытки. Сегодня отказ даёт TOFU-пин: Боб
    // сканировал QR Алисы, а owner binding группы Mallory называет Mallory.
    // До фикса `?` уносил Identity вместе с приватными init-key всех уже
    // выданных KeyPackage'ей ⇒ легитимное приглашение, висевшее in-flight,
    // становилось мёртвым молча.
    let alice = PrivateIdentity::generate();
    let mallory = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut mallory_store = min_store::Store::open_in_memory().expect("mallory store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut mallory_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // Легитимное приглашение Алисы — выдано, Welcome ещё в пути.
    let (gid_a, welcome_a) = issue_welcome(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        1_000,
    );

    // Mallory тоже зовёт Боба — Welcome настоящий, группа её собственная.
    let (_gid_m, welcome_m) = issue_welcome(
        &mallory,
        &mut mallory_reg,
        &mut mallory_store,
        &bob,
        &mut bob_reg,
        1_000,
    );

    // Боб отвергает Welcome Mallory: он ждёт Welcome от Алисы (QR-пин на её
    // LXMF-адрес, её ключ подписи и её group_id), а owner binding группы —
    // Mallory ⇒ fail-closed отказ ПОСЛЕ join-попытки.
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .expect("alice lxmf dest")
        .hash;
    bob_reg.expect_welcome_owner(
        alice_dest,
        alice.public().sign_pub_bytes(),
        gid_a.clone(),
        1_000,
    );
    let rejected = bob_reg.handle_welcome(&bob, &welcome_m, None, &mut bob_store);
    assert!(rejected.is_err(), "подменённый owner обязан быть отвергнут");
    assert_eq!(bob_reg.group_count(), 0, "отказ не создаёт группу");

    // И вот главное: висевшее приглашение Алисы обязано остаться живым.
    let joined = bob_reg
        .handle_welcome(&bob, &welcome_a, None, &mut bob_store)
        .expect("отвергнутый чужой Welcome не имеет права убивать чужие приглашения");
    assert_eq!(joined.group_id, gid_a);
    assert_eq!(bob_reg.group_count(), 1);
}
