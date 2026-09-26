// SPDX-License-Identifier: Apache-2.0
//! HUNT-C2: authz-гейт на входящие MLS-commit'ы (`apply_commit_for_group`).
//!
//! MLS сам ролей не несёт (RFC 9750) — `process_message` подтверждает лишь
//! ЧТО commit подписан валидным членом, но НЕ вправе ли он менять состав.
//! Без гейта ЛЮБОЙ член мог бы добавить/удалить кого угодно. Тесты доказывают:
//! - Member'ом скрафченный Remove/Add чужого члена ⇒ отклонён (epoch не растёт);
//! - owner'ов Remove ⇒ применяется (positive control).
//!
//! Actor резолвится из LXMF source_hash (mirror `apply_member_block`):
//! owner-pin → роль из состояния группы (`F`, TASK-139) → дефолт Member.

use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_node::group_session::GroupRegistry;
use min_node::roles::Role;

/// LXMF delivery-dest владельца — тот самый ключ, который `create_group`
/// кладёт в `owner_dest_hash`.
fn owner_dest_hash(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

struct Fx {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    alice_reg: GroupRegistry,
    bob_reg: GroupRegistry,
    carol_reg: GroupRegistry,
    alice_store: min_store::Store,
    bob_store: min_store::Store,
    gid: Vec<u8>,
}

/// 3-node группа (Alice owner, Bob + Carol members) на epoch=2.
fn setup() -> Fx {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    // The owner pin is the LXMF delivery dest named by the owner binding.
    let alice_dest = owner_dest_hash(&alice);

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_store = min_store::Store::open_in_memory().unwrap();

    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    // Alice создаёт группу с Bob'ом (initial member) → epoch 1.
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_bob = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &out_bob.welcome_bytes, None, &mut bob_store)
        .unwrap();

    // Alice добавляет Carol → epoch 2. Bob применяет commit (actor = owner).
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_carol = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out_carol.commit_bytes,
            &alice_dest,
            &alice_dest,
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .unwrap()
        .expect("owner add applied");
    carol_reg
        .handle_welcome(&carol, &out_carol.welcome_bytes, None, &mut carol_store)
        .unwrap();

    assert_eq!(bob_reg.session_mut(&gid).unwrap().current_epoch(), 2);
    Fx {
        alice,
        bob,
        carol,
        alice_reg,
        bob_reg,
        carol_reg,
        alice_store,
        bob_store,
        gid,
    }
}

#[test]
fn member_forged_remove_commit_rejected() {
    let mut fx = setup();
    let carol_dest: [u8; ADDRESS_LEN] = fx.carol.public().hash();

    // Carol (Member) крафтит remove-commit убирающий другого члена — MLS это
    // ПОЗВОЛЯЕТ (любой член вправе commit'нуть Remove-proposal).
    let victim = fx
        .carol_reg
        .session_mut(&fx.gid)
        .unwrap()
        .other_members_credentials()[0]
        .clone();
    let evil_commit = fx
        .carol_reg
        .session_mut(&fx.gid)
        .unwrap()
        .remove_member_by_identity(&victim)
        .expect("carol крафтит remove-commit");

    let epoch_before = fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch();
    let out = fx
        .bob_reg
        .apply_commit_for_group(
            &fx.bob,
            &evil_commit,
            &carol_dest,
            &carol_dest,
            &fx.carol.public().sign_pub_bytes(),
            &mut fx.bob_store,
            0,
        )
        .expect("apply не должен ошибаться — тихий authz-drop");
    assert!(
        out.is_none(),
        "member-скрафченный Remove должен быть отклонён (can(Member,Kick)=false)"
    );
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before,
        "отклонённый commit не двигает epoch Bob'а"
    );
}

#[test]
fn member_forged_add_commit_rejected() {
    let mut fx = setup();
    let carol_dest: [u8; ADDRESS_LEN] = fx.carol.public().hash();

    // Carol (Member) крафтит add-commit, приглашающий Mallory.
    let mallory = PrivateIdentity::generate();
    let mut mallory_reg = GroupRegistry::new();
    let mallory_kp = mallory_reg
        .handle_kp_request(&mallory, fx.carol.public().hash(), 1_000)
        .unwrap();
    let arts = fx
        .carol_reg
        .session_mut(&fx.gid)
        .unwrap()
        .add_member(&mallory_kp)
        .expect("carol крафтит add-commit");

    let epoch_before = fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch();
    let out = fx
        .bob_reg
        .apply_commit_for_group(
            &fx.bob,
            &arts.commit,
            &carol_dest,
            &carol_dest,
            &fx.carol.public().sign_pub_bytes(),
            &mut fx.bob_store,
            0,
        )
        .expect("apply не должен ошибаться — тихий authz-drop");
    assert!(
        out.is_none(),
        "member-скрафченный Add должен быть отклонён (can(Member,Invite,Closed)=false)"
    );
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before,
        "отклонённый Add не двигает epoch Bob'а"
    );
}

#[test]
fn owner_remove_commit_applied() {
    // Positive control: owner (Alice) удаляет Carol ⇒ Bob применяет.
    let mut fx = setup();
    let alice_dest = owner_dest_hash(&fx.alice);
    let carol_src: [u8; ADDRESS_LEN] = fx.carol.public().hash();

    let ro = fx
        .alice_reg
        .remove_member(&fx.alice, &fx.gid, carol_src, &mut fx.alice_store)
        .expect("owner remove");
    let epoch_before = fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch();
    let out = fx
        .bob_reg
        .apply_commit_for_group(
            &fx.bob,
            &ro.commit_bytes,
            &alice_dest,
            &alice_dest,
            &fx.alice.public().sign_pub_bytes(),
            &mut fx.bob_store,
            0,
        )
        .expect("apply ok")
        .expect("owner remove авторизован ⇒ Some");
    assert_eq!(out.new_epoch, epoch_before + 1);
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before + 1,
        "owner-remove продвигает epoch Bob'а"
    );
}

/// Alice promotes Bob to Admin with a commit, and Bob applies it: both
/// nodes then read the same role off the same state (TASK-139).
fn promote_bob(fx: &mut Fx) {
    let bob_dest: [u8; ADDRESS_LEN] = fx.bob.public().hash();
    let alice_dest = owner_dest_hash(&fx.alice);
    let promotion = fx
        .alice_reg
        .change_role(&fx.gid, bob_dest, Role::Admin, &mut fx.alice_store)
        .expect("owner вправе повысить member'а")
        .expect("the role changes");
    fx.bob_reg
        .apply_commit_for_group(
            &fx.bob,
            &promotion.commit_bytes,
            &alice_dest,
            &alice_dest,
            &fx.alice.public().sign_pub_bytes(),
            &mut fx.bob_store,
            0,
        )
        .expect("apply ok")
        .expect("bob applies the promotion");
    assert_eq!(fx.bob_reg.role_of(&fx.gid, &bob_dest), Some(Role::Admin));
}

/// `GROUP-COMMIT-GATE-BLIND-TO-SELF-ROLE`: Admin строит commit, удаляющий
/// Owner'а, и шлёт его **самому Owner'у**.
///
/// Роль удаляемого гейт резолвит credential → `dest_hash_map`, а собственная
/// пара узла в эту карту не попадает никогда (все её источники кладут ЧУЖИЕ
/// credential'ы). До фикса цель читалась по ветке «неизвестна» как `Member`,
/// `can(Admin, Kick, Member)` = `true`, и владелец применял к себе
/// self-removing commit: `openmls` мёрджит его без ошибки, группа уходит в
/// `Inactive`, а вернуться в неё нечем — Welcome выдаёт владелец.
#[test]
fn admin_remove_of_owner_rejected_on_owners_own_node() {
    let mut fx = setup();
    let bob_dest: [u8; ADDRESS_LEN] = fx.bob.public().hash();
    let alice_owner_dest = owner_dest_hash(&fx.alice);

    promote_bob(&mut fx);
    assert_eq!(
        fx.alice_reg.role_of(&fx.gid, &bob_dest),
        Some(Role::Admin),
        "предпосылка сцены: на узле Alice Bob именно Admin"
    );

    // Bob (Admin) крафтит commit, удаляющий Alice — MLS это ПОЗВОЛЯЕТ.
    let alice_cred = min_ratchet::Identity::from_min_identity(&fx.alice)
        .expect("identity Alice")
        .credential_pubkey();
    let evil_commit = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("сессия Bob'а")
        .remove_member_by_identity(&alice_cred)
        .expect("Bob крафтит remove-commit против владельца");

    // Справка об исполнении: путь действительно доходит до Remove-ветки гейта
    // — Alice видит собственный credential среди удаляемых.
    assert!(
        fx.alice_reg
            .session_mut(&fx.gid)
            .expect("сессия Alice")
            .other_members_credentials()
            .iter()
            .all(|c| c != &alice_cred),
        "credential Alice в её собственной сессии — не 'другой член'"
    );
    assert_eq!(
        fx.alice_reg.member_credential(&fx.gid, &alice_owner_dest),
        None,
        "предпосылка дефекта: своей пары в dest_hash_map нет ⇒ ветка None"
    );

    let epoch_before = fx.alice_reg.session_mut(&fx.gid).unwrap().current_epoch();
    let out = fx
        .alice_reg
        .apply_commit_for_group(
            &fx.alice,
            &evil_commit,
            &bob_dest,
            &bob_dest,
            &fx.bob.public().sign_pub_bytes(),
            &mut fx.alice_store,
            0,
        )
        .expect("apply не должен ошибаться — тихий authz-drop");
    assert!(
        out.is_none(),
        "Admin не вправе кикнуть Owner'а: can(Admin, Kick, Owner) = false"
    );
    assert_eq!(
        fx.alice_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before,
        "отклонённый self-removing commit не двигает epoch владельца"
    );
    assert!(
        fx.alice_reg.am_member_of(&fx.gid),
        "владелец остаётся членом собственной группы"
    );
}

/// Positive control к предыдущему: тот же путь и тот же актор-Admin, но цель —
/// Member, а не Owner. Commit применяется. Без этой руки `Ok(None)` выше не
/// отличить от «гейт режет всё подряд».
#[test]
fn admin_remove_of_member_applied_on_owner_node() {
    let mut fx = setup();
    let bob_dest: [u8; ADDRESS_LEN] = fx.bob.public().hash();

    promote_bob(&mut fx);

    // Bob (Admin) удаляет Carol (Member).
    let carol_cred = min_ratchet::Identity::from_min_identity(&fx.carol)
        .expect("identity Carol")
        .credential_pubkey();
    let commit = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("сессия Bob'а")
        .remove_member_by_identity(&carol_cred)
        .expect("Bob крафтит remove-commit против Carol");

    let epoch_before = fx.alice_reg.session_mut(&fx.gid).unwrap().current_epoch();
    let out = fx
        .alice_reg
        .apply_commit_for_group(
            &fx.alice,
            &commit,
            &bob_dest,
            &bob_dest,
            &fx.bob.public().sign_pub_bytes(),
            &mut fx.alice_store,
            0,
        )
        .expect("apply ok")
        .expect("admin-remove Member'а авторизован ⇒ Some");
    assert_eq!(out.new_epoch, epoch_before + 1);
}
