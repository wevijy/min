// SPDX-License-Identifier: Apache-2.0
//! HUNT-C2: authz gate on incoming MLS commits (`apply_commit_for_group`).
//!
//! MLS carries no roles of its own (RFC 9750) — `process_message` only confirms
//! that the commit is signed by a valid member, but NOT whether it may change the membership.
//! Without the gate ANY member could add/remove anyone. The tests prove:
//! - a Remove/Add of another member crafted by a Member ⇒ rejected (epoch does not grow);
//! - an owner's Remove ⇒ applied (positive control).
//!
//! The actor is resolved from the LXMF source_hash (mirror of `apply_member_block`):
//! owner pin → role from the group state (`F`) → default Member.

use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_node::group::session::GroupRegistry;
use min_node::roles::Role;

/// The LXMF delivery-dest of the owner — the very key that `create_group`
/// puts into `owner_dest_hash`.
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

/// A 3-node group (Alice owner, Bob + Carol members) at epoch=2.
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

    // Alice creates the group with Bob (initial member) → epoch 1.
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

    // Alice adds Carol → epoch 2. Bob applies the commit (actor = owner).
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

    // Carol (Member) crafts a remove commit removing another member — MLS
    // ALLOWS this (any member may commit a Remove proposal).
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
        .expect("carol crafts a remove-commit");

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
        .expect("apply must not fail — a silent authz-drop");
    assert!(
        out.is_none(),
        "a member-crafted Remove must be rejected (can(Member,Kick)=false)"
    );
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before,
        "a rejected commit does not advance Bob's epoch"
    );
}

#[test]
fn member_forged_add_commit_rejected() {
    let mut fx = setup();
    let carol_dest: [u8; ADDRESS_LEN] = fx.carol.public().hash();

    // Carol (Member) crafts an add commit inviting Mallory.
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
        .expect("carol crafts an add-commit");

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
        .expect("apply must not fail — a silent authz-drop");
    assert!(
        out.is_none(),
        "a member-crafted Add must be rejected (can(Member,Invite,Closed)=false)"
    );
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before,
        "a rejected Add does not advance Bob's epoch"
    );
}

#[test]
fn owner_remove_commit_applied() {
    // Positive control: owner (Alice) removes Carol ⇒ Bob applies.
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
        .expect("owner remove authorized => Some");
    assert_eq!(out.new_epoch, epoch_before + 1);
    assert_eq!(
        fx.bob_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before + 1,
        "owner-remove advances Bob's epoch"
    );
}

/// Alice promotes Bob to Admin with a commit, and Bob applies it: both
/// nodes then read the same role off the same state.
fn promote_bob(fx: &mut Fx) {
    let bob_dest: [u8; ADDRESS_LEN] = fx.bob.public().hash();
    let alice_dest = owner_dest_hash(&fx.alice);
    let promotion = fx
        .alice_reg
        .change_role(&fx.gid, bob_dest, Role::Admin, &mut fx.alice_store)
        .expect("the owner may promote a member")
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

/// `GROUP-COMMIT-GATE-BLIND-TO-SELF-ROLE`: an Admin builds a commit removing
/// an Owner, and sends it **to the Owner themselves**.
///
/// The gate resolves the removed party's role via credential → `dest_hash_map`, and the node's own
/// pair never gets into that map (all its sources put in OTHER
/// credentials). Before the fix the target was read through the "unknown" branch as `Member`,
/// `can(Admin, Kick, Member)` = `true`, and the owner applied to itself
/// a self-removing commit: `openmls` merges it without error, the group goes into
/// `Inactive`, and there is nothing to return with — the Welcome is issued by the owner.
#[test]
fn admin_remove_of_owner_rejected_on_owners_own_node() {
    let mut fx = setup();
    let bob_dest: [u8; ADDRESS_LEN] = fx.bob.public().hash();
    let alice_owner_dest = owner_dest_hash(&fx.alice);

    promote_bob(&mut fx);
    assert_eq!(
        fx.alice_reg.role_of(&fx.gid, &bob_dest),
        Some(Role::Admin),
        "scene precondition: on Alice's node Bob is Admin"
    );

    // Bob (Admin) crafts a commit removing Alice — MLS ALLOWS this.
    let alice_cred = min_ratchet::Identity::from_min_identity(&fx.alice)
        .expect("identity Alice")
        .credential_pubkey();
    let evil_commit = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("Bob's session")
        .remove_member_by_identity(&alice_cred)
        .expect("Bob crafts a remove-commit against the owner");

    // Execution reference: the path does reach the Remove branch of the gate
    // — Alice sees her own credential among those removed.
    assert!(
        fx.alice_reg
            .session_mut(&fx.gid)
            .expect("Alice's session")
            .other_members_credentials()
            .iter()
            .all(|c| c != &alice_cred),
        "Alice's credential in her own session — not 'another member'"
    );
    assert_eq!(
        fx.alice_reg.member_credential(&fx.gid, &alice_owner_dest),
        None,
        "defect precondition: there is no pair for self in dest_hash_map => the None branch"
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
        .expect("apply must not fail — a silent authz-drop");
    assert!(
        out.is_none(),
        "an Admin may not kick the Owner: can(Admin, Kick, Owner) = false"
    );
    assert_eq!(
        fx.alice_reg.session_mut(&fx.gid).unwrap().current_epoch(),
        epoch_before,
        "a rejected self-removing commit does not advance the owner's epoch"
    );
    assert!(
        fx.alice_reg.am_member_of(&fx.gid),
        "the owner remains a member of their own group"
    );
}

/// Positive control for the previous: the same path and the same Admin actor, but the target is
/// a Member, not an Owner. The commit applies. Without this arm, `Ok(None)` above could not be
/// told apart from "the gate cuts everything".
#[test]
fn admin_remove_of_member_applied_on_owner_node() {
    let mut fx = setup();
    let bob_dest: [u8; ADDRESS_LEN] = fx.bob.public().hash();

    promote_bob(&mut fx);

    // Bob (Admin) removes Carol (Member).
    let carol_cred = min_ratchet::Identity::from_min_identity(&fx.carol)
        .expect("identity Carol")
        .credential_pubkey();
    let commit = fx
        .bob_reg
        .session_mut(&fx.gid)
        .expect("Bob's session")
        .remove_member_by_identity(&carol_cred)
        .expect("Bob crafts a remove-commit against Carol");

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
        .expect("admin-remove of a Member authorized => Some");
    assert_eq!(out.new_epoch, epoch_before + 1);
}
