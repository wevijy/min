// SPDX-License-Identifier: Apache-2.0
//! `GROUP-REMOVE-NO-LOCAL-AUTHZ`: сторона, которая **начинает** действие,
//! спрашивает права у той же матрицы [`can`], что и получатели.
//!
//! Раньше локальная сторона не спрашивала ничего — ни на Invite, ни на Kick.
//! Вся авторизация жила у получателей commit'а (`apply_commit_gated`), и
//! это выглядело достаточным ровно до вопроса «а что происходит с
//! инициатором». Происходило вот что: неправомочное действие успевало
//! провернуть epoch **у него**, все остальные его Commit отвергали, и он
//! оставался один на новой epoch'е. Не отказ, а тихий раскол — причём
//! молчаливый: ни ошибки, ни события, а UI рисовал успех.
//!
//! Докстринг `register_pending_invite` при этом утверждал, что «caller уже
//! проверил, что мы owner/admin группы». Не проверял никто: во всём
//! `min-node` было четыре сайта `can(...)`, и все четыре — на приёме.
//!
//! Проверяются обе половины класса (Invite и Kick) и обе стороны каждой:
//! отказ неправомочному И проход правомочному. Без второй руки «отказал»
//! неотличимо от «сломано вообще всё».

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::{GroupRegistry, GroupRegistryError};
use min_node::roles::{Action, Role};

/// Сцена: Алиса создаёт группу, Боб вступает по Welcome'у владельца.
/// Возвращает `group_id`. Боб после этого — рядовой `Member`: реестр ролей
/// группы пуст.
fn alice_creates_group_and_bob_joins(
    alice: &PrivateIdentity,
    alice_reg: &mut GroupRegistry,
    alice_store: &mut min_store::Store,
    bob: &PrivateIdentity,
    bob_reg: &mut GroupRegistry,
    bob_store: &mut min_store::Store,
) -> Vec<u8> {
    let bob_source: [u8; ADDRESS_LEN] = lxmf_dest(bob);
    let gid = alice_reg
        .create_group(alice, &[bob_source], alice_store, 1_000)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(bob_source, &kp, alice_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    bob_reg
        .handle_welcome(
            bob,
            &out.welcome_bytes,
            Some(alice.public().hash()),
            bob_store,
        )
        .expect("Боб вступает");
    gid
}

#[test]
fn a_welcomed_member_cannot_start_an_invite() {
    // Рядовой член жмёт «добавить участника». До правки это проходило
    // целиком: pending-invite регистрировался, kp_req уходил, а на kp_resp
    // Боб проворачивал у себя epoch, который остальные отвергали по
    // `can(Member, Invite) = false` в закрытой группе.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_creates_group_and_bob_joins(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        &mut bob_store,
    );
    assert_eq!(
        bob_reg.role_of(&gid, &lxmf_dest(&bob)),
        Some(Role::Member),
        "сцена подразумевает рядового члена — иначе тест ни о чём"
    );

    let carol = PrivateIdentity::generate();
    let err = bob_reg
        .register_pending_invite(&bob, &gid, carol.public().hash(), 2_000)
        .expect_err("рядовой член в закрытой группе не вправе звать");

    match err {
        GroupRegistryError::NotAuthorized {
            action,
            actor_role,
            target_role,
            ..
        } => {
            assert_eq!(action, Action::Invite);
            assert_eq!(actor_role, Role::Member);
            assert_eq!(target_role, None, "Invite безадресен");
        }
        other => panic!("отказ обязан быть типизирован, получено: {other:?}"),
    }
    assert_eq!(
        bob_reg.pending_count(),
        0,
        "отказ обязан быть до всякого побочного эффекта"
    );
}

#[test]
fn the_owner_still_starts_invites() {
    // Контрольная рука к предыдущему тесту. Без неё «Боб получил отказ»
    // неотличимо от «гейт отвергает вообще всех».
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_creates_group_and_bob_joins(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        &mut bob_store,
    );

    let carol = PrivateIdentity::generate();
    alice_reg
        .register_pending_invite(&alice, &gid, carol.public().hash(), 2_000)
        .expect("владелец зовёт всегда");
}

#[test]
fn an_admin_starts_an_invite_once_his_promotion_lands() {
    // TASK-139: the role is what the group state says, so Bob invites from
    // the moment his own node has applied the owner's promotion commit, and
    // not before.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_creates_group_and_bob_joins(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        &mut bob_store,
    );
    let promotion = change_role(&mut alice_reg, &mut alice_store, &gid, &bob, Role::Admin);

    let carol = PrivateIdentity::generate();
    let err = bob_reg
        .register_pending_invite(&bob, &gid, carol.public().hash(), 2_000)
        .expect_err("the promotion has not reached Bob's state");
    assert!(
        matches!(
            err,
            GroupRegistryError::NotAuthorized {
                action: Action::Invite,
                actor_role: Role::Member,
                ..
            }
        ),
        "refused as a Member, got: {err:?}"
    );
    assert_eq!(bob_reg.pending_count(), 0, "refused before any side effect");

    apply(&mut bob_reg, &bob, &mut bob_store, &promotion, &alice);
    bob_reg
        .register_pending_invite(&bob, &gid, carol.public().hash(), 2_000)
        .expect("an admin starts the invite");
}

#[test]
fn demotion_takes_the_kick_power_away_and_the_epoch_stays_put() {
    // Единственный путь, которым рядовой член честно получает чужой
    // credential: побыть админом и позвать кого-то лично. Понижение обязано
    // забирать право обратно — иначе «понизили» означает лишь «перестали
    // рисовать кнопку», а действие остаётся доступным.
    //
    // Проверяется и epoch: сам по себе `Err` не сказал бы, успела ли сессия
    // мутировать. Мутировавшая сессия при отказе — это и есть раскол.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();
    let gid = alice_creates_group_and_bob_joins(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        &mut bob_store,
    );

    // Владелец повышает Боба до Admin коммитом, и Боб его применяет.
    let bob_dest = lxmf_dest(&bob);
    let promotion = change_role(&mut alice_reg, &mut alice_store, &gid, &bob, Role::Admin);
    apply(&mut bob_reg, &bob, &mut bob_store, &promotion, &alice);

    // Админ зовёт Кэрол лично ⇒ её credential попадает в карту Боба.
    let carol_source: [u8; ADDRESS_LEN] = carol.public().hash();
    bob_reg
        .register_pending_invite(&bob, &gid, carol_source, 2_000)
        .expect("admin вправе звать");
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .expect("kp_req");
    let add_carol = bob_reg
        .handle_kp_response(carol_source, &carol_kp, &mut bob_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    // Alice applies the admin's Add, so the demotion below is built on the
    // epoch Bob is at.
    apply(
        &mut alice_reg,
        &alice,
        &mut alice_store,
        &add_carol.commit_bytes,
        &bob,
    );
    assert!(
        bob_reg.member_credential(&gid, &carol_source).is_some(),
        "сцена подразумевает известный credential — иначе упрёмся не в тот отказ"
    );

    // Владелец понижает Боба обратно.
    let demotion = change_role(&mut alice_reg, &mut alice_store, &gid, &bob, Role::Member);
    apply(&mut bob_reg, &bob, &mut bob_store, &demotion, &alice);
    assert_eq!(bob_reg.role_of(&gid, &bob_dest), Some(Role::Member));

    let epoch_before = bob_reg.session_mut(&gid).expect("сессия").current_epoch();
    let err = bob_reg
        .remove_member(&bob, &gid, carol_source, &mut bob_store)
        .expect_err("понижённый больше не вправе исключать");

    match err {
        GroupRegistryError::NotAuthorized {
            action,
            actor_role,
            target_role,
            ..
        } => {
            assert_eq!(action, Action::Kick);
            assert_eq!(actor_role, Role::Member);
            assert_eq!(target_role, Some(Role::Member));
        }
        other => panic!("отказ обязан быть типизирован, получено: {other:?}"),
    }
    assert_eq!(
        bob_reg.session_mut(&gid).expect("сессия").current_epoch(),
        epoch_before,
        "отказ обязан быть до мутации — мутировавшая сессия при отказе и есть раскол"
    );
    assert!(
        bob_reg.member_credential(&gid, &carol_source).is_some(),
        "и карта не должна была потерять пару"
    );
}

/// The owner changes `member`'s role and returns the commit.
fn change_role(
    owner_reg: &mut GroupRegistry,
    owner_store: &mut min_store::Store,
    gid: &[u8],
    member: &PrivateIdentity,
    role: Role,
) -> Vec<u8> {
    owner_reg
        .change_role(gid, lxmf_dest(member), role, owner_store)
        .expect("the owner changes a role")
        .expect("the role changed")
        .commit_bytes
}

/// `me` applies `commit` from `actor` through the production gate.
fn apply(
    reg: &mut GroupRegistry,
    me: &PrivateIdentity,
    store: &mut min_store::Store,
    commit: &[u8],
    actor: &PrivateIdentity,
) {
    reg.apply_commit_for_group(
        me,
        commit,
        &lxmf_dest(actor),
        &actor.public().hash(),
        &actor.public().sign_pub_bytes(),
        store,
        0,
    )
    .expect("apply_commit_for_group")
    .expect("the commit lands");
}

/// LXMF delivery-dest — тот же ключ, которым группа адресует членов.
fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("single_input")
        .hash
}
