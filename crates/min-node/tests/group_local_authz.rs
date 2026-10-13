// SPDX-License-Identifier: Apache-2.0
//! `GROUP-REMOVE-NO-LOCAL-AUTHZ`: the side that **starts** an action
//! asks for permission from the same matrix [`can`] as the recipients do.
//!
//! Before, the local side asked nothing — neither on Invite nor on Kick.
//! All authorization lived with the commit's recipients (`apply_commit_gated`), and
//! this looked sufficient exactly up to the question "and what happens to the
//! initiator". What happened was this: the unauthorized action managed to advance the
//! epoch **on its side**, all the others rejected its Commit, and it
//! remained alone on the new epoch. Not a refusal but a silent split — and
//! silent at that: no error, no event, while the UI drew success.
//!
//! The `register_pending_invite` docstring, meanwhile, claimed that "the caller has already
//! verified that we are the owner/admin of the group". Nobody verified it: throughout
//! `min-node` there were four `can(...)` sites, and all four were on the receiving side.
//!
//! Both halves of the class (Invite and Kick) are checked, and both sides of each:
//! a refusal to the unauthorized AND a pass for the authorized. Without the second arm "refused"
//! is indistinguishable from "everything is broken".

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::{GroupRegistry, GroupRegistryError};
use min_node::roles::{Action, Role};

/// Scene: Alice creates a group, Bob joins by the owner's Welcome.
/// Returns `group_id`. After this Bob is an ordinary `Member`: the group's role registry
/// is empty.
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
        .expect("Bob joins");
    gid
}

#[test]
fn a_welcomed_member_cannot_start_an_invite() {
    // An ordinary member presses "add a participant". Before the fix this went
    // through entirely: the pending invite was registered, kp_req went out, and on the kp_resp
    // Bob advanced the epoch on his side, which the others rejected by
    // `can(Member, Invite) = false` in a closed group.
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
        "the scene assumes an ordinary member — otherwise the test means nothing"
    );

    let carol = PrivateIdentity::generate();
    let err = bob_reg
        .register_pending_invite(&bob, &gid, carol.public().hash(), 2_000)
        .expect_err("an ordinary member of a closed group may not invite");

    match err {
        GroupRegistryError::NotAuthorized {
            action,
            actor_role,
            target_role,
            ..
        } => {
            assert_eq!(action, Action::Invite);
            assert_eq!(actor_role, Role::Member);
            assert_eq!(target_role, None, "Invite is not addressed");
        }
        other => panic!("the refusal must be typed, got: {other:?}"),
    }
    assert_eq!(
        bob_reg.pending_count(),
        0,
        "the refusal must come before any side effect"
    );
}

#[test]
fn the_owner_still_starts_invites() {
    // A control arm for the previous test. Without it "Bob got a refusal"
    // is indistinguishable from "the gate rejects absolutely everyone".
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
        .expect("the owner may always invite");
}

#[test]
fn an_admin_starts_an_invite_once_his_promotion_lands() {
    // The role is what the group state says, so Bob invites from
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
    // The only path by which an ordinary member honestly gets someone else's
    // credential: be an admin and invite someone personally. Demotion must
    // take the right back — otherwise "demoted" would mean merely "the button is no longer drawn",
    // while the action stays available.
    //
    // The epoch is checked as well: `Err` on its own would not say whether the session
    // had mutated. A mutated session on refusal is exactly the split.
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

    // The owner promotes Bob to Admin with a commit, and Bob applies it.
    let bob_dest = lxmf_dest(&bob);
    let promotion = change_role(&mut alice_reg, &mut alice_store, &gid, &bob, Role::Admin);
    apply(&mut bob_reg, &bob, &mut bob_store, &promotion, &alice);

    // The admin invites Carol personally ⇒ her credential lands in Bob's map.
    let carol_source: [u8; ADDRESS_LEN] = carol.public().hash();
    bob_reg
        .register_pending_invite(&bob, &gid, carol_source, 2_000)
        .expect("an admin may invite");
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
        "the scene assumes a known credential — otherwise we hit a different refusal"
    );

    // The owner demotes Bob back.
    let demotion = change_role(&mut alice_reg, &mut alice_store, &gid, &bob, Role::Member);
    apply(&mut bob_reg, &bob, &mut bob_store, &demotion, &alice);
    assert_eq!(bob_reg.role_of(&gid, &bob_dest), Some(Role::Member));

    let epoch_before = bob_reg.session_mut(&gid).expect("session").current_epoch();
    let err = bob_reg
        .remove_member(&bob, &gid, carol_source, &mut bob_store)
        .expect_err("the demoted member may no longer kick");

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
        other => panic!("the refusal must be typed, got: {other:?}"),
    }
    assert_eq!(
        bob_reg.session_mut(&gid).expect("session").current_epoch(),
        epoch_before,
        "the refusal must come before the mutation — a session that mutated and then refused is the split"
    );
    assert!(
        bob_reg.member_credential(&gid, &carol_source).is_some(),
        "and the map must not have lost the pair"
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

/// LXMF delivery dest — the same key with which the group addresses members.
fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("single_input")
        .hash
}
