//! `ROLE-CHANGE-FANOUT-NO-RESYNC`: свидетель половины, помеченной в записи
//! `UNCONFIRMED`.
//!
//! Запись утверждала: член, бывший офлайн в момент повышения, **навсегда**
//! держит у себя `Member` для нового Admin'а, и `apply_commit_for_group`
//! отвергает все его Add/Remove-коммиты ⇒ член застревает на старой epoch'е.
//! Половина «навсегда» стояла `UNCONFIRMED` — рука не гонялась. Различитель,
//! который запись сама и назвала: сцена, где `role_change` до одного члена
//! дропается, с замером, **применит ли он следующий commit**.
//!
//! Сцена трёхузловая, но собрана на реестрах напрямую, а не в симуляторе:
//! механизм живёт в `apply_commit_for_group`, а не в доставке, и sim добавил
//! бы к замеру только свои таймауты.
//!
//! Тест помечен `#[ignore]`: он утверждает ДЕФЕКТНОЕ поведение (Кэрол коммит
//! отвергает), и активным красил бы дефект зелёным. Инвертировать вместе с
//! лечением.
//! Прогон: `cargo test -p min-node --test role_change_fanout_resync -- --ignored`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

const T0: i64 = 1_000;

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

#[test]
#[ignore = "свидетель дефекта ROLE-CHANGE-FANOUT-NO-RESYNC: утверждает текущее \
            (дефектное) поведение; инвертировать вместе с лечением"]
fn a_member_who_missed_the_promotion_rejects_the_new_admins_commit() {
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
    let dave_store = min_store::Store::open_in_memory().expect("store d");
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

    let epoch_all = epoch(&mut alice_reg, &gid);
    assert_eq!(epoch(&mut bob_reg, &gid), epoch_all, "Боб в ногу с Алисой");
    assert_eq!(epoch(&mut carol_reg, &gid), epoch_all, "Кэрол в ногу");

    // Алиса повышает Боба до Admin. Боб узнаёт, Кэрол — НЕТ (её `role_change`
    // дропнут: рассылка одноразовая и оппортунистическая).
    let admin_byte = 1u8; // Role::Admin
    for (reg, store) in [
        (&mut alice_reg, &mut alice_store),
        (&mut bob_reg, &mut bob_store),
    ] {
        reg.apply_role_change(
            &gid,
            &alice_dest,
            &alice.public().hash(),
            &bob_dest,
            admin_byte,
            /* ts = */ 100.0,
            store,
        )
        .expect("role_change принят");
    }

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
    let _ = dave_store;
    let _ = dave_reg;

    let epoch_bob_after = epoch(&mut bob_reg, &gid);
    assert!(
        epoch_bob_after > epoch_all,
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
        epoch_bob_after,
        "Алиса догнала Боба",
    );

    // И вот замер, ради которого сцена: применит ли его Кэрол.
    let carol_applied = carol_reg
        .apply_commit_for_group(
            &carol,
            &add_dave.commit_bytes,
            &bob_dest,
            &bob.public().hash(),
            &mut carol_store,
        )
        .expect("вызов не падает — отказ тихий");
    let carol_epoch_after_reject = epoch(&mut carol_reg, &gid);

    // Вторая половина записи — «навсегда». Проверяется не отсутствием кода
    // ресинка, а следующим коммитом ВЛАДЕЛЬЦА: его-то Кэрол считает вправе
    // (owner-pin), и если бы отставание было восстановимо, он бы и восстановил.
    let erin = PrivateIdentity::generate();
    let erin_dest = lxmf_dest(&erin);
    let mut erin_reg = GroupRegistry::new();
    alice_reg
        .register_pending_invite(&alice, &gid, erin_dest, T0 + 2_000)
        .expect("владелец вправе приглашать");
    let erin_kp = erin_reg
        .handle_kp_request(&erin, alice_dest, T0 + 2_000)
        .expect("erin kp_req");
    let add_erin = alice_reg
        .handle_kp_response(erin_dest, &erin_kp, &mut alice_store)
        .expect("add erin")
        .expect("pending Эрин");
    let carol_on_owner_commit = carol_reg.apply_commit_for_group(
        &carol,
        &add_erin.commit_bytes,
        &alice_dest,
        &alice.public().hash(),
        &mut carol_store,
    );
    let carol_epoch_final = epoch(&mut carol_reg, &gid);

    assert!(
        carol_applied.is_some(),
        "Кэрол отвергла commit нового Admin'а (её epoch {carol_epoch_after_reject} \
         против {epoch_bob_after} у группы); следующий commit ВЛАДЕЛЬЦА \
         тоже не поднял её: {carol_on_owner_commit:?}, epoch {carol_epoch_final}",
    );
}
