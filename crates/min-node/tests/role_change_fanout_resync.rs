//! `ROLE-CHANGE-FANOUT-NO-RESYNC`: свидетель половины, помеченной в записи
//! `UNCONFIRMED`, — и после лечения свидетель самого лечения.
//!
//! Запись утверждала: член, бывший офлайн в момент повышения, **навсегда**
//! держит у себя `Member` для нового Admin'а, и `apply_commit_for_group`
//! отвергает все его Add/Remove-коммиты ⇒ член застревает на старой epoch'е.
//! Половина «навсегда» была снята прибором (волна 4, `6f6ea31`) и оказалась
//! ШИРЕ заголовка строки: первый отказ по `Unauthorized` epoch не портит,
//! застревание создаёт СЛЕДУЮЩИЙ, полностью законный commit владельца,
//! которому не на что лечь — звено цепочки выброшено.
//!
//! Лечение — очередь отложенных commit'ов в `GroupRegistry`: commit, который
//! не лёг по восстановимой причине (гейт не знает роли актора / epoch из
//! будущего), не выбрасывается, а ждёт и перепрогоняется на каждый следующий
//! входящий commit. Знание о роли по-прежнему обязано доехать проводом —
//! `role_change_gate_indistinguishable` показывает, что локально различить
//! законного Admin'а и форжа нечем. Здесь измеряется другое: **что меняет
//! опоздавшее знание, когда оно всё-таки приезжает.**
//!
//! M2 (role certificates) moved the scene from Add to Remove. An admin's Add
//! now carries the owner's certificate in his leaf, so a member who missed
//! the promotion applies it at once
//! (`group_role_cert::a_certified_admin_adds_a_member_and_everyone_lands_on_one_epoch`),
//! and an Add without one is no longer authorized by the role arriving late
//! (`a_late_role_no_longer_authorizes_an_uncertified_add` below). Remove
//! still rides on the role alone, and that is where deferral is measured.
//!
//! Сцена трёхузловая, но собрана на реестрах напрямую, а не в симуляторе:
//! механизм живёт в `apply_commit_for_group`, а не в доставке, и sim добавил
//! бы к замеру только свои таймауты.
//!
//! Прогон: `cargo test -p min-node --test role_change_fanout_resync`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::GroupRegistry;
use min_node::roles::Role;

const T0: i64 = 1_000;
/// LXMF-timestamp повышения. Одно число на обе руки — LWW-регистр
/// `apply_role_change` сравнивает именно его.
const PROMOTION_TS: f64 = 100.0;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn epoch(reg: &mut GroupRegistry, gid: &[u8]) -> u64 {
    reg.session_mut(gid)
        .expect("группа на месте")
        .current_epoch()
}

/// The scene shared by the arms: Alice owns the group, Bob is promoted to
/// Admin, Carol misses the promotion, Bob removes Dave and moves the epoch,
/// and Alice catches up. Returns what the measurement on Carol's side needs.
struct Scene {
    alice: PrivateIdentity,
    alice_dest: [u8; ADDRESS_LEN],
    bob_dest: [u8; ADDRESS_LEN],
    bob_identity: [u8; ADDRESS_LEN],
    bob_sign_pub: [u8; ED25519_PUB_LEN],
    gid: Vec<u8>,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    bob_reg: GroupRegistry,
    carol: PrivateIdentity,
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    /// Admin Bob's commit (remove Dave). Carol takes Bob for a plain member.
    bob_commit: Vec<u8>,
    /// The group's epoch after Bob's commit (Alice and Bob are on it).
    epoch_after_bob: u64,
    /// The epoch Carol stayed on, having missed the promotion.
    epoch_before_bob: u64,
}

/// The owner adds `newcomer` (whose registry mints the KeyPackage) and
/// every listed member applies the commit. Returns the Welcome; joining is
/// the caller's business.
fn owner_adds(
    alice: &PrivateIdentity,
    alice_reg: &mut GroupRegistry,
    alice_store: &mut min_store::Store,
    gid: &[u8],
    newcomer: (&PrivateIdentity, &mut GroupRegistry),
    members: &mut [(&PrivateIdentity, &mut GroupRegistry, &mut min_store::Store)],
) -> Vec<u8> {
    let (newcomer, newcomer_reg) = newcomer;
    let alice_dest = lxmf_dest(alice);
    let newcomer_dest = lxmf_dest(newcomer);
    alice_reg
        .register_pending_invite(alice, gid, newcomer_dest, T0)
        .expect("the owner invites");
    let kp = newcomer_reg
        .handle_kp_request(newcomer, alice_dest, T0)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(newcomer_dest, &kp, alice_store)
        .expect("kp_resp")
        .expect("pending invite matched");
    for (member, reg, store) in members.iter_mut() {
        reg.apply_commit_for_group(
            member,
            &out.commit_bytes,
            &alice_dest,
            &alice.public().hash(),
            &alice.public().sign_pub_bytes(),
            store,
        )
        .expect("member applies the owner's add")
        .expect("commit applied");
    }
    out.welcome_bytes
}

fn build_scene() -> Scene {
    let alice = PrivateIdentity::generate(); // owner
    let bob = PrivateIdentity::generate(); // promoted to Admin
    let carol = PrivateIdentity::generate(); // misses the promotion
    let dave = PrivateIdentity::generate(); // removed by Bob

    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("store a");
    let mut bob_store = min_store::Store::open_in_memory().expect("store b");
    let mut carol_store = min_store::Store::open_in_memory().expect("store c");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[], &mut alice_store, T0)
        .expect("create_group");

    // Bob joins (epoch 1).
    let welcome = owner_adds(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &gid,
        (&bob, &mut bob_reg),
        &mut [],
    );
    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("bob join");

    // Carol joins (epoch 2); Bob applies her add.
    let welcome = owner_adds(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &gid,
        (&carol, &mut carol_reg),
        &mut [(&bob, &mut bob_reg, &mut bob_store)],
    );
    carol_reg
        .handle_welcome(&carol, &welcome, None, &mut carol_store)
        .expect("carol join");

    // Dave is added (epoch 3); Bob and Carol apply.
    owner_adds(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &gid,
        (&dave, &mut GroupRegistry::new()),
        &mut [
            (&bob, &mut bob_reg, &mut bob_store),
            (&carol, &mut carol_reg, &mut carol_store),
        ],
    );

    let epoch_before_bob = epoch(&mut alice_reg, &gid);
    assert_eq!(epoch(&mut bob_reg, &gid), epoch_before_bob, "Bob in step");
    assert_eq!(
        epoch(&mut carol_reg, &gid),
        epoch_before_bob,
        "Carol in step"
    );

    // Alice promotes Bob. Bob learns it, Carol does NOT (her `role_change`
    // was dropped: the fan-out is one-shot and opportunistic).
    for (reg, store) in [
        (&mut alice_reg, &mut alice_store),
        (&mut bob_reg, &mut bob_store),
    ] {
        reg.apply_role_change(
            &gid,
            &alice_dest,
            &alice.public().hash(),
            &bob_dest,
            Role::Admin.to_u8(),
            PROMOTION_TS,
            store,
        )
        .expect("role_change accepted");
    }
    assert_eq!(
        carol_reg.role_of(&gid, &bob_dest),
        Some(Role::Member),
        "scene control: Carol still takes Bob for a plain member",
    );

    // Admin Bob removes Dave and moves the epoch on his side. The pair
    // (Dave's address → credential) comes the way a joiner learns it.
    let dave_dest = lxmf_dest(&dave);
    let dave_credential = min_ratchet::Identity::from_min_identity(&dave)
        .expect("dave identity")
        .credential_pubkey();
    bob_reg
        .learn_member_credentials(&gid, &[(dave_dest, dave_credential)], &mut bob_store)
        .expect("bob learns dave's credential");
    let remove_dave = bob_reg
        .remove_member(&bob, &gid, dave_dest, &mut bob_store)
        .expect("an admin may remove a member");

    let epoch_after_bob = epoch(&mut bob_reg, &gid);
    assert!(
        epoch_after_bob > epoch_before_bob,
        "proof of execution: Bob did move the epoch",
    );

    // Alice knows Bob is an admin ⇒ applies.
    alice_reg
        .apply_commit_for_group(
            &alice,
            &remove_dave.commit_bytes,
            &bob_dest,
            &bob.public().hash(),
            &bob.public().sign_pub_bytes(),
            &mut alice_store,
        )
        .expect("alice applies")
        .expect("the owner applies the commit");
    assert_eq!(
        epoch(&mut alice_reg, &gid),
        epoch_after_bob,
        "Alice caught up with Bob",
    );

    Scene {
        alice,
        alice_dest,
        bob_identity: bob.public().hash(),
        bob_sign_pub: bob.public().sign_pub_bytes(),
        bob_dest,
        gid,
        alice_reg,
        alice_store,
        bob_reg,
        carol,
        carol_reg,
        carol_store,
        bob_commit: remove_dave.commit_bytes,
        epoch_after_bob,
        epoch_before_bob,
    }
}

/// Владелец добавляет ещё одного члена (Эрин) — это тот самый «следующий,
/// полностью законный commit», который в дефектной редакции Кэрол уже не
/// поднимал. Возвращает его байты и epoch группы после него.
fn owner_adds_erin(s: &mut Scene) -> (Vec<u8>, u64) {
    let erin = PrivateIdentity::generate();
    let erin_dest = lxmf_dest(&erin);
    let mut erin_reg = GroupRegistry::new();
    s.alice_reg
        .register_pending_invite(&s.alice, &s.gid, erin_dest, T0 + 2_000)
        .expect("владелец вправе приглашать");
    let erin_kp = erin_reg
        .handle_kp_request(&erin, s.alice_dest, T0 + 2_000)
        .expect("erin kp_req");
    let add_erin = s
        .alice_reg
        .handle_kp_response(erin_dest, &erin_kp, &mut s.alice_store)
        .expect("add erin")
        .expect("pending Эрин");
    let epoch_after = epoch(&mut s.alice_reg, &s.gid);
    assert!(
        epoch_after > s.epoch_after_bob,
        "справка об исполнении: владелец провернул ещё одну epoch'у",
    );
    (add_erin.commit_bytes, epoch_after)
}

/// Главная рука. Опоздавшее повышение доезжает — и **разматывает** обе
/// пропущенные ступени цепочки разом.
#[test]
fn a_member_who_missed_the_promotion_catches_up_once_the_role_arrives() {
    let mut s = build_scene();

    // 1. Кэрол получает commit Боба, ещё не зная о его повышении. Применить
    //    его она не вправе — и это правильно (см.
    //    `role_change_gate_indistinguishable`). Важно, что байты не выброшены.
    let carol_on_bob_commit = s
        .carol_reg
        .apply_commit_for_group(
            &s.carol,
            &s.bob_commit,
            &s.bob_dest,
            &s.bob_identity,
            &s.bob_sign_pub,
            &mut s.carol_store,
        )
        .expect("вызов не падает — отказ тихий");
    assert!(
        carol_on_bob_commit.is_none(),
        "пока роль не доехала, commit применяться НЕ должен",
    );
    assert_eq!(
        epoch(&mut s.carol_reg, &s.gid),
        s.epoch_before_bob,
        "epoch Кэрол не сдвинулась",
    );
    assert_eq!(
        s.carol_reg.deferred_count_for_group(&s.gid),
        1,
        "справка об исполнении: commit лёг в очередь отложенных, а не в мусор",
    );

    // 2. Повышение Боба наконец доезжает до Кэрол (повтор fan-out'а, anchor,
    //    любой более поздний носитель — здесь важен только факт прихода).
    s.carol_reg
        .apply_role_change(
            &s.gid,
            &s.alice_dest,
            &s.alice.public().hash(),
            &s.bob_dest,
            Role::Admin.to_u8(),
            PROMOTION_TS,
            &mut s.carol_store,
        )
        .expect("опоздавший role_change принят");
    assert_eq!(
        s.carol_reg.role_of(&s.gid, &s.bob_dest),
        Some(Role::Admin),
        "контроль: знание доехало",
    );
    assert_eq!(
        epoch(&mut s.carol_reg, &s.gid),
        s.epoch_before_bob,
        "сам по себе role_change epoch не двигает — очередь ждёт commit'а",
    );

    // 3. Следующий commit ВЛАДЕЛЬЦА. В дефектной редакции именно он
    //    доказывал «навсегда»: лечь ему было не на что.
    let (owner_commit, epoch_after_owner) = owner_adds_erin(&mut s);
    let carol_on_owner_commit = s
        .carol_reg
        .apply_commit_for_group(
            &s.carol,
            &owner_commit,
            &s.alice_dest,
            &s.alice.public().hash(),
            &s.alice.public().sign_pub_bytes(),
            &mut s.carol_store,
        )
        .expect("вызов не падает");

    let out = carol_on_owner_commit.expect("Кэрол приняла commit владельца");
    let carol_epoch_final = epoch(&mut s.carol_reg, &s.gid);
    assert_eq!(carol_epoch_final, epoch_after_owner, "Кэрол догнала группу",);
    assert_eq!(
        out.new_epoch, epoch_after_owner,
        "наружу отдана ПОСЛЕДНЯЯ epoch'а — по ней caller эмитит событие и \
         перепрогоняет буфер app-msg'ей",
    );
    // Справка об исполнении, из-за которой зелёное не может быть
    // тавтологией: одним вызовом Кэрол прошла ДВЕ ступени цепочки —
    // отложенный commit Боба И свежий commit владельца. Applied-only-один
    // дал бы epoch на единицу меньше, а пропуск отложенного невозможен:
    // commit владельца физически не ложится на epoch Боба.
    assert_eq!(
        carol_epoch_final - s.epoch_before_bob,
        2,
        "исполнены обе ступени: {} → {}",
        s.epoch_before_bob,
        carol_epoch_final,
    );
    assert_eq!(
        s.carol_reg.deferred_count_for_group(&s.gid),
        0,
        "очередь пуста — размотана целиком",
    );
}

/// Контроль, без которого главная рука ничего не стоит: отложенность **не
/// открывает гейт**. Знание не доехало — Кэрол так и не применит ни commit
/// Боба, ни следующий commit владельца, сколько бы их ни пришло.
#[test]
fn deferral_alone_does_not_authorize_the_unknown_admin() {
    let mut s = build_scene();

    let first = s
        .carol_reg
        .apply_commit_for_group(
            &s.carol,
            &s.bob_commit,
            &s.bob_dest,
            &s.bob_identity,
            &s.bob_sign_pub,
            &mut s.carol_store,
        )
        .expect("вызов не падает");
    assert!(
        first.is_none(),
        "commit неизвестного Admin'а не применяется"
    );

    // Роль НЕ доезжает. Приходит следующий законный commit владельца.
    let (owner_commit, _) = owner_adds_erin(&mut s);
    let second = s
        .carol_reg
        .apply_commit_for_group(
            &s.carol,
            &owner_commit,
            &s.alice_dest,
            &s.alice.public().hash(),
            &s.alice.public().sign_pub_bytes(),
            &mut s.carol_store,
        )
        .expect("вызов не падает");

    assert!(
        second.is_none(),
        "без роли актора очередь размотаться не может — звено цепочки \
         по-прежнему не легло",
    );
    assert_eq!(
        epoch(&mut s.carol_reg, &s.gid),
        s.epoch_before_bob,
        "epoch Кэрол стоит на месте",
    );
    assert_eq!(
        s.carol_reg.deferred_count_for_group(&s.gid),
        2,
        "оба commit'а ждут в очереди, ни один не применён",
    );
}

/// M2: the late role authorizes Bob's Remove but no longer an Add without a
/// certificate. Bob forces an Add of Frank on top of his Remove; Carol holds
/// both, the promotion arrives, and a repeat of the Add unwinds the queue up
/// to the Add and no further.
#[test]
fn a_late_role_no_longer_authorizes_an_uncertified_add() {
    let mut s = build_scene();
    let frank = PrivateIdentity::generate();
    let mut frank_reg = GroupRegistry::new();
    let frank_kp = frank_reg
        .handle_kp_request(&frank, s.bob_dest, T0 + 3_000)
        .expect("frank kp_req");
    let forced_add = s
        .bob_reg
        .session_mut(&s.gid)
        .expect("bob's session")
        .add_member(&frank_kp)
        .expect("the session builds the commit")
        .commit;

    for commit in [&s.bob_commit, &forced_add] {
        let out = s
            .carol_reg
            .apply_commit_for_group(
                &s.carol,
                commit,
                &s.bob_dest,
                &s.bob_identity,
                &s.bob_sign_pub,
                &mut s.carol_store,
            )
            .expect("the call does not fail");
        assert!(out.is_none(), "nothing applies before the role arrives");
    }
    assert_eq!(s.carol_reg.deferred_count_for_group(&s.gid), 2);

    s.carol_reg
        .apply_role_change(
            &s.gid,
            &s.alice_dest,
            &s.alice.public().hash(),
            &s.bob_dest,
            Role::Admin.to_u8(),
            PROMOTION_TS,
            &mut s.carol_store,
        )
        .expect("the late role_change is accepted");
    let repeat = s
        .carol_reg
        .apply_commit_for_group(
            &s.carol,
            &forced_add,
            &s.bob_dest,
            &s.bob_identity,
            &s.bob_sign_pub,
            &mut s.carol_store,
        )
        .expect("the call does not fail");

    assert_eq!(
        repeat.map(|out| out.new_epoch),
        Some(s.epoch_after_bob),
        "the Remove lands and the Add does not",
    );
    assert_eq!(epoch(&mut s.carol_reg, &s.gid), s.epoch_after_bob);
    assert_eq!(
        s.carol_reg.deferred_count_for_group(&s.gid),
        1,
        "the uncertified Add stays deferred",
    );
}
