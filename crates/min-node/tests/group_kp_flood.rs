//! `KP-MINT-UNBOUNDED` на уровне узла: поток чужих `min:kp_req` не имеет
//! права растить память узла без предела, и легитимное приглашение под этим
//! потоком обязано доезжать.
//!
//! Вход в `handle_kp_request` фильтруется всего двумя условиями (`node.rs`:
//! «есть path» и «не заблокирован в наших группах»), поэтому источником
//! потока годится любой анонсировавшийся пир. Каждая выдача клала приватный
//! init-key в singleton-`Identity` и не убирала его никогда: замер на родителе
//! — 1996 Б на запрос, 200 запросов = 404 КБ, и это ровно линия без верха.
//!
//! Единица наблюдения здесь — счётчики реестра, а байтовый замер живёт в
//! `min-ratchet/tests/keypackage_cap.rs` (там он выражен через
//! `serialize_state`, существовавший и до фикса, и падает на родителе).

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;
use min_ratchet::MAX_PENDING_KEY_PACKAGES;

/// Приглашающий создаёт группу, приглашённый отдаёт KeyPackage, приглашающий
/// возвращает Welcome. `spam_before_welcome` — сколько ЧУЖИХ `kp_req`
/// приглашённый обслуживает между выдачей своего KeyPackage'а и приходом
/// Welcome'а (ровно то окно, в котором его может вытеснить поток).
fn invite_under_flood(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
    spam_before_welcome: usize,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, 1_000)
        .expect("create_group");
    let kp = invitee_reg.handle_kp_request(invitee).expect("kp_req");
    for _ in 0..spam_before_welcome {
        invitee_reg.handle_kp_request(invitee).expect("флуд");
    }
    let out = inviter_reg
        .handle_kp_response(invitee_source, &kp, inviter_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    (gid, out.welcome_bytes)
}

#[test]
fn kp_request_flood_is_capped() {
    let me = PrivateIdentity::generate();
    let mut reg = GroupRegistry::new();
    assert_eq!(
        reg.pending_keypackage_count(),
        0,
        "identity создаётся лениво — до первого kp_req держать нечего"
    );

    let flood = MAX_PENDING_KEY_PACKAGES * 4;
    for _ in 0..flood {
        reg.handle_kp_request(&me).expect("kp_req");
    }

    assert_eq!(
        reg.pending_keypackage_count(),
        MAX_PENDING_KEY_PACKAGES,
        "поток обязан упереться в кап, а не в объём памяти"
    );
    assert_eq!(
        reg.evicted_keypackage_count(),
        (flood - MAX_PENDING_KEY_PACKAGES) as u64,
        "вытеснение обязано быть посчитано без остатка — счётчик и есть \
         сигнал «запросов больше, чем узел держит»"
    );
}

#[test]
fn legitimate_invite_survives_flood_below_the_cap() {
    // Кап не имеет права ломать штатный сценарий: выдал KeyPackage → пришёл
    // Welcome → вступил. Проверяем при заполненной под завязку очереди
    // (на один запрос меньше капа — легитимная запись ещё жива).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        MAX_PENDING_KEY_PACKAGES - 1,
    );
    assert_eq!(bob_reg.evicted_keypackage_count(), 0, "кап не достигнут");

    let joined = bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("под капом приглашение обязано доехать");
    assert_eq!(joined.group_id, gid);

    // И вступивший обязан читать — «член, который ничего не расшифровывает»
    // здесь был бы тем же молчаливым исходом, что в F4.
    let ct = alice_reg
        .session_mut(&gid)
        .expect("сессия Алисы")
        .encrypt(b"hello")
        .expect("encrypt");
    assert_eq!(
        bob_reg
            .session_mut(&gid)
            .expect("сессия Боба")
            .decrypt(&ct)
            .expect("decrypt"),
        b"hello"
    );
}

#[test]
fn flood_past_the_cap_kills_the_pending_invite() {
    // Честная цена капа, зафиксированная явно: спамер, успевший вложить в окно
    // «выдали KeyPackage → приехал Welcome» больше запросов, чем кап, всё же
    // вытеснит приглашение — и приглашение умрёт МОЛЧА, приглашающий уже
    // провернул epoch.
    //
    // Тест держит эту границу видимой: сдвинется поведение — сдвинется он.
    // Лечится не размером капа, а rate-limit'ом `kp_req` по источнику на
    // входе узла (`KP-REQ-NO-RATE-LIMIT`).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (_gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        MAX_PENDING_KEY_PACKAGES,
    );
    assert_eq!(bob_reg.evicted_keypackage_count(), 1);

    let joined = bob_reg.handle_welcome(&bob, &welcome, None, &mut bob_store);
    assert!(
        joined.is_err(),
        "вытесненное приглашение не может вступить — это и есть цена капа"
    );
    assert_eq!(bob_reg.group_count(), 0);
}

#[test]
fn joining_returns_the_slot() {
    // Вступление обязано освобождать слот: иначе каждая группа, в которую
    // узел когда-либо вступал, съедала бы место у ЖИВЫХ приглашений, и
    // эффективная ёмкость капа падала бы с каждым join'ом.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        0,
    );
    assert_eq!(bob_reg.pending_keypackage_count(), 1);

    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("join");
    assert_eq!(bob_reg.group_count(), 1);
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        0,
        "потраченный init-key не имеет права занимать слот после вступления"
    );
    let _ = gid;
}
