// SPDX-License-Identifier: Apache-2.0
//! `KP-MINT-UNBOUNDED` gate: чеканка KeyPackage'ей ограничена сверху, и
//! ограничение это настоящее — вытесненный KeyPackage перестаёт работать.
//!
//! Механизм (до фикса): каждый входящий `min:kp_req` вызывает
//! [`Identity::keypackage`], и приватный init-key выданного KeyPackage'а
//! оседает в storage'е pre-join identity. Ни капа, ни GC. Замерено на
//! родителе: **1996 Б на выдачу** сериализованного состояния, строго линейно
//! (`base 603 Б → 10 KP: 20 831 Б → 200 KP: 404 517 Б`). Фильтров на входе два
//! — «есть path» и «не заблокирован» — то есть любой анонсировавшийся пир
//! растит память узла запросами.
//!
//! Почему строка выстрелила именно сейчас: до `4e8e8bb` singleton-`Identity`
//! уносился `take()` на каждом успешном вступлении и пересоздавался пустым,
//! то есть работал случайным сборщиком мусора. Копия вместо `take()` этот
//! побочный GC убрала, и рост стал по-настоящему безграничным.
//!
//! Тесты здесь измеряют РАЗМЕР, а не только счётчики: счётчики появились
//! вместе с фиксом, а `serialize_state()` был и до него — [`minting_is_bounded`]
//! падает на неисправленном коде без единой правки.

use min_ratchet::{Identity, Session, MAX_PENDING_KEY_PACKAGES};

/// Верхняя оценка одной storage-записи KeyPackage'а. Замер даёт 1996-2030 Б;
/// берём с запасом, чтобы тест ловил ОТСУТСТВИЕ капа, а не дрейф сериализации
/// openmls на десяток байт.
const KEYPACKAGE_BYTES_CEILING: usize = 2500;

#[test]
fn minting_is_bounded() {
    let me = min_identity::PrivateIdentity::generate();
    let identity = Identity::from_min_identity(&me).expect("identity");
    let base = identity.serialize_state().expect("base state").len();

    // Спам: втрое больше капа.
    let mint_count = MAX_PENDING_KEY_PACKAGES * 3 + 8;
    for _ in 0..mint_count {
        identity.keypackage().expect("kp");
    }

    let grown = identity.serialize_state().expect("state").len();
    let ceiling = base + (MAX_PENDING_KEY_PACKAGES + 1) * KEYPACKAGE_BYTES_CEILING;
    assert!(
        grown <= ceiling,
        "storage вырос до {grown} Б после {mint_count} выдач при потолке {ceiling} Б — \
         cap не работает (на родителе здесь было ≈{} Б)",
        base + mint_count * 2019,
    );

    // И то же самое счётчиками — они говорят, ЧТО именно удержало рост.
    assert_eq!(
        identity.pending_keypackage_count(),
        MAX_PENDING_KEY_PACKAGES,
        "очередь обязана стоять ровно на капе"
    );
    assert_eq!(
        identity.evicted_keypackage_count(),
        (mint_count - MAX_PENDING_KEY_PACKAGES) as u64,
        "всё, что не поместилось, обязано быть вытеснено — без остатка"
    );
}

#[test]
fn eviction_actually_drops_the_oldest_keypackage() {
    // Нулевой рост и зелёный счётчик ничего не доказывают: вытеснение должно
    // быть наблюдаемо СНАРУЖИ. Наблюдаемое следствие ровно одно — по
    // вытесненному KeyPackage'у больше не вступить.
    //
    // Две руки на одной сцене, различаются ТОЛЬКО числом последующих выдач.

    // Рука A: после первой выдачи чеканим ровно столько, чтобы вытолкнуть её.
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob = Identity::from_min_identity(&bob_id).expect("bob");
    let evicted_kp = bob.keypackage().expect("первый kp");
    for _ in 0..MAX_PENDING_KEY_PACKAGES {
        bob.keypackage().expect("спам");
    }
    assert_eq!(bob.evicted_keypackage_count(), 1, "вытеснена ровно первая");

    let alice = Identity::new(b"alice").expect("alice");
    let mut alice_group = Session::create_group(alice).expect("группа");
    let welcome = alice_group
        .add_member(&evicted_kp)
        .expect("KeyPackage публично валиден — приглашающий ничего не заметит")
        .welcome;
    let join = Session::join_from_welcome(bob.try_clone().expect("copy"), &welcome);
    assert!(
        join.is_err(),
        "вступление по вытесненному KeyPackage'у обязано отказать — иначе \
         вытеснения не произошло"
    );

    // Рука B (контроль): та же сцена, но выдач на одну меньше — кап не
    // достигнут, и вступление обязано СОСТОЯТЬСЯ. Без этой руки отказ выше
    // не отличим от «сцена сломана по любой другой причине».
    let bob2_id = min_identity::PrivateIdentity::generate();
    let bob2 = Identity::from_min_identity(&bob2_id).expect("bob2");
    let surviving_kp = bob2.keypackage().expect("первый kp");
    for _ in 0..(MAX_PENDING_KEY_PACKAGES - 1) {
        bob2.keypackage().expect("спам");
    }
    assert_eq!(bob2.evicted_keypackage_count(), 0, "кап не достигнут");

    let alice2 = Identity::new(b"alice").expect("alice2");
    let mut alice2_group = Session::create_group(alice2).expect("группа");
    let welcome2 = alice2_group.add_member(&surviving_kp).expect("add").welcome;
    let mut bob2_session = Session::join_from_welcome(bob2.try_clone().expect("copy"), &welcome2)
        .expect("под капом вступление обязано пройти");
    let ct = alice2_group.encrypt(b"hi").expect("encrypt");
    assert_eq!(
        bob2_session.decrypt(&ct).expect("decrypt"),
        b"hi",
        "и вступивший обязан читать, а не просто числиться"
    );
}

#[test]
fn join_frees_the_keypackage_it_consumed() {
    // GC-половина. openmls удаляет востребованный KeyPackage сам
    // (`keys_for_welcome` → `delete_key_package`), но в том провайдере,
    // который получил join — а получает его КОПИЯ. В singleton'е потраченный
    // init-key поэтому остаётся, занимая слот капа и переживая своё
    // назначение.
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob = Identity::from_min_identity(&bob_id).expect("bob");
    let kp = bob.keypackage().expect("kp");
    assert_eq!(bob.pending_keypackage_count(), 1);

    let alice = Identity::new(b"alice").expect("alice");
    let mut alice_group = Session::create_group(alice).expect("группа");
    let welcome = alice_group.add_member(&kp).expect("add").welcome;

    let copy = bob.try_clone().expect("copy");
    Session::join_from_welcome(copy, &welcome).expect("join");
    assert_eq!(
        bob.pending_keypackage_count(),
        1,
        "join забрал запись у КОПИИ — singleton её всё ещё держит"
    );

    let freed = bob
        .forget_welcome_keypackages(&welcome)
        .expect("forget_welcome_keypackages");
    assert_eq!(freed, 1, "Welcome тратит ровно один наш KeyPackage");
    assert_eq!(
        bob.pending_keypackage_count(),
        0,
        "потраченный init-key не имеет права занимать слот"
    );

    // Идемпотентность: повторный вызов не должен ни падать, ни «освобождать»
    // ещё раз (replay Welcome'а приходит регулярно — дедуп ловит его позже).
    assert_eq!(bob.forget_welcome_keypackages(&welcome).expect("повтор"), 0);
}

#[test]
fn cloned_identity_carries_the_cap_state() {
    // `try_clone` идёт через snapshot, а snapshot очереди не хранит. Если бы
    // копия заводила очередь пустой при непустой карте, кап на ней считал бы
    // ноль — то есть отключался бы там, где storage уже полон.
    let me = min_identity::PrivateIdentity::generate();
    let identity = Identity::from_min_identity(&me).expect("identity");
    for _ in 0..7 {
        identity.keypackage().expect("kp");
    }
    let copy = identity.try_clone().expect("try_clone");
    assert_eq!(
        copy.pending_keypackage_count(),
        7,
        "копия обязана видеть уже лежащие в storage'е KeyPackage'и"
    );
}

/// TASK-225: `holds_keypackage` answers what a Welcome to the KeyPackage
/// would meet — held after the mint, gone after an eviction and after the
/// Welcome to it was declined.
#[test]
fn holds_keypackage_tracks_the_private_half() {
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob = Identity::from_min_identity(&bob_id).expect("bob");
    let declined_kp = bob.keypackage().expect("kp to decline");
    let evicted_kp = bob.keypackage().expect("kp to evict");
    assert!(bob.holds_keypackage(&declined_kp).expect("held"));
    assert!(bob.holds_keypackage(&evicted_kp).expect("held"));

    let alice = Identity::new(b"alice").expect("alice");
    let mut group = Session::create_group(alice).expect("group");
    let welcome = group.add_member(&declined_kp).expect("add").welcome;
    assert_eq!(bob.forget_welcome_keypackages(&welcome).expect("forget"), 1);
    assert!(!bob.holds_keypackage(&declined_kp).expect("declined"));
    assert!(bob.holds_keypackage(&evicted_kp).expect("still held"));

    for _ in 0..MAX_PENDING_KEY_PACKAGES {
        bob.keypackage().expect("spam");
    }
    assert!(bob.evicted_keypackage_count() >= 1);
    assert!(!bob.holds_keypackage(&evicted_kp).expect("evicted"));
}
