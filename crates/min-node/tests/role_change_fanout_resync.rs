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
//! Сцена трёхузловая, но собрана на реестрах напрямую, а не в симуляторе:
//! механизм живёт в `apply_commit_for_group`, а не в доставке, и sim добавил
//! бы к замеру только свои таймауты.
//!
//! Прогон: `cargo test -p min-node --test role_change_fanout_resync`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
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

/// Общая сцена обеих рук: Алиса-владелец, Боб повышен до Admin'а, Кэрол
/// повышения НЕ получила, Боб добавил Дэйва и провернул epoch, Алиса его
/// догнала. Возвращает всё, что нужно для замера на стороне Кэрол.
struct Scene {
    alice: PrivateIdentity,
    alice_dest: [u8; ADDRESS_LEN],
    bob_dest: [u8; ADDRESS_LEN],
    bob_identity: [u8; ADDRESS_LEN],
    gid: Vec<u8>,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    carol: PrivateIdentity,
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    /// Commit Боба-Admin'а (add Dave). Кэрол считает Боба рядовым членом.
    bob_commit: Vec<u8>,
    /// Epoch группы после commit'а Боба (Алиса и Боб на ней).
    epoch_after_bob: u64,
    /// Epoch, на которой Кэрол осталась, пропустив повышение.
    epoch_before_bob: u64,
}

fn build_scene() -> Scene {
    let alice = PrivateIdentity::generate(); // owner
    let bob = PrivateIdentity::generate(); // повышается до Admin
    let carol = PrivateIdentity::generate(); // пропускает повышение
    let dave = PrivateIdentity::generate(); // кого добавляет Боб

    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);
    let carol_dest = lxmf_dest(&carol);
    let dave_dest = lxmf_dest(&dave);

    let mut alice_store = min_store::Store::open_in_memory().expect("store a");
    let mut bob_store = min_store::Store::open_in_memory().expect("store b");
    let mut carol_store = min_store::Store::open_in_memory().expect("store c");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();
    let mut dave_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut alice_store, T0)
        .expect("create_group");

    // Боб вступает (epoch 1).
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0)
        .expect("bob kp_req");
    let add_bob = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("add bob")
        .expect("pending Боба");
    bob_reg
        .handle_welcome(
            &bob,
            &add_bob.welcome_bytes,
            Some(alice_dest),
            &mut bob_store,
        )
        .expect("bob join");

    // Кэрол вступает (epoch 2); Боб применяет commit её добавления.
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice_dest, T0)
        .expect("carol kp_req");
    let add_carol = alice_reg
        .handle_kp_response(carol_dest, &carol_kp, &mut alice_store)
        .expect("add carol")
        .expect("pending Кэрол");
    bob_reg
        .apply_commit_for_group(
            &bob,
            &add_carol.commit_bytes,
            &alice_dest,
            &alice.public().hash(),
            &mut bob_store,
        )
        .expect("bob applies add-carol")
        .expect("commit применён");
    carol_reg
        .handle_welcome(
            &carol,
            &add_carol.welcome_bytes,
            Some(alice_dest),
            &mut carol_store,
        )
        .expect("carol join");

    let epoch_before_bob = epoch(&mut alice_reg, &gid);
    assert_eq!(
        epoch(&mut bob_reg, &gid),
        epoch_before_bob,
        "Боб в ногу с Алисой"
    );
    assert_eq!(
        epoch(&mut carol_reg, &gid),
        epoch_before_bob,
        "Кэрол в ногу"
    );

    // Алиса повышает Боба до Admin. Боб узнаёт, Кэрол — НЕТ (её `role_change`
    // дропнут: рассылка одноразовая и оппортунистическая).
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
        .expect("role_change принят");
    }
    assert_eq!(
        carol_reg.role_of(&gid, &bob_dest),
        Some(Role::Member),
        "контроль сцены: Кэрол по-прежнему считает Боба рядовым",
    );

    // Боб-Admin приглашает Дэйва и проворачивает epoch у себя.
    bob_reg
        .register_pending_invite(&bob, &gid, dave_dest, T0 + 1_000)
        .expect("Боб вправе приглашать");
    let dave_kp = dave_reg
        .handle_kp_request(&dave, bob_dest, T0 + 1_000)
        .expect("dave kp_req");
    let add_dave = bob_reg
        .handle_kp_response(dave_dest, &dave_kp, &mut bob_store)
        .expect("add dave")
        .expect("pending Дэйва");

    let epoch_after_bob = epoch(&mut bob_reg, &gid);
    assert!(
        epoch_after_bob > epoch_before_bob,
        "справка об исполнении: Боб действительно провернул epoch",
    );

    // Алиса знает Боба Admin'ом ⇒ применяет.
    alice_reg
        .apply_commit_for_group(
            &alice,
            &add_dave.commit_bytes,
            &bob_dest,
            &bob.public().hash(),
            &mut alice_store,
        )
        .expect("alice applies")
        .expect("commit применён владельцем");
    assert_eq!(
        epoch(&mut alice_reg, &gid),
        epoch_after_bob,
        "Алиса догнала Боба",
    );

    Scene {
        alice,
        alice_dest,
        bob_dest,
        bob_identity: bob.public().hash(),
        gid,
        alice_reg,
        alice_store,
        carol,
        carol_reg,
        carol_store,
        bob_commit: add_dave.commit_bytes,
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
