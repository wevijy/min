//! HUNT-C2: authz-гейт на входящие MLS-commit'ы (`apply_commit_for_group`).
//!
//! MLS сам ролей не несёт (RFC 9750) — `process_message` подтверждает лишь
//! ЧТО commit подписан валидным членом, но НЕ вправе ли он менять состав.
//! Без гейта ЛЮБОЙ член мог бы добавить/удалить кого угодно. Тесты доказывают:
//! - Member'ом скрафченный Remove/Add чужого члена ⇒ отклонён (epoch не растёт);
//! - owner'ов Remove ⇒ применяется (positive control).
//!
//! Actor резолвится из LXMF source_hash (mirror `apply_member_block`):
//! owner-pin → role_table → дефолт Member.

use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_node::group_session::GroupRegistry;

struct Fx {
    alice: PrivateIdentity,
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
    let alice_id: [u8; ADDRESS_LEN] = alice.public().hash();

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
        .handle_welcome(&bob, &out_bob.welcome_bytes, Some(alice_id), &mut bob_store)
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
            &out_carol.commit_bytes,
            &alice_id,
            &alice_id,
            &mut bob_store,
        )
        .unwrap()
        .expect("owner add applied");
    carol_reg
        .handle_welcome(
            &carol,
            &out_carol.welcome_bytes,
            Some(alice_id),
            &mut carol_store,
        )
        .unwrap();

    assert_eq!(bob_reg.session_mut(&gid).unwrap().current_epoch(), 2);
    Fx {
        alice,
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
        .apply_commit_for_group(&evil_commit, &carol_dest, &carol_dest, &mut fx.bob_store)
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
        .apply_commit_for_group(&arts.commit, &carol_dest, &carol_dest, &mut fx.bob_store)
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
    let alice_id: [u8; ADDRESS_LEN] = fx.alice.public().hash();
    let carol_src: [u8; ADDRESS_LEN] = fx.carol.public().hash();

    let ro = fx
        .alice_reg
        .remove_member(&fx.alice, &fx.gid, carol_src, &mut fx.alice_store)
        .expect("owner remove");
    let epoch_before = fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch();
    let out = fx
        .bob_reg
        .apply_commit_for_group(&ro.commit_bytes, &alice_id, &alice_id, &mut fx.bob_store)
        .expect("apply ok")
        .expect("owner remove авторизован ⇒ Some");
    assert_eq!(out.new_epoch, epoch_before + 1);
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before + 1,
        "owner-remove продвигает epoch Bob'а"
    );
}
