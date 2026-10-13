// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::group::session::GroupRegistry;
use crate::roles::Role;
use min_identity::PrivateIdentity;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`, the third leg: the snapshot of roles
/// must be authoritative, not a reflection of the departed copy.
///
/// Scene: the owner knows three members (himself, Bob, Carol), while the UI mirror
/// after backgrounding remembers only himself — exactly what event losses do on
/// both sides. The previous arm filtered by the list sent in, so it answered
/// the hydration request with the same single address: resync was
/// impossible — there was no one to resync with.
#[test]
fn the_snapshot_is_authoritative_not_a_mirror_of_the_caller() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);
    let carol_dest = lxmf_dest(&carol);

    let mut store = min_store::Store::open_in_memory().expect("store");
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
        .expect("create_group");

    for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(who, alice_dest, 1_000)
            .expect("kp_req");
        alice_reg
            .handle_kp_response(dest, &kp, &mut store)
            .expect("kp_resp")
            .expect("pending found");
    }
    assert_eq!(
        alice_reg.known_member_dests(&gid).len(),
        3,
        "execution proof: the node really knows three",
    );

    // The UI mirror after backgrounding: it remembers only itself.
    let drifted_mirror = [alice_dest];
    let (members, _open, _my_invite_role) = group_roles_snapshot(&alice_reg, &gid, &drifted_mirror);
    assert_eq!(
        members.len(),
        3,
        "snapshot returned {} of 3: no one to resync with",
        members.len(),
    );
}

/// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5: `my_invite_role` is the
/// owner for the binding's own node, and for anyone else the role the
/// group state gives them: Member until the promotion commit
/// lands, Admin once it has.
#[test]
fn my_invite_role_follows_the_group_state() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .expect("create_group");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, 1_000)
        .expect("bob kp_req");
    let add_bob = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("add bob")
        .expect("bob's pending invite");
    bob_reg
        .handle_welcome(&bob, &add_bob.welcome_bytes, None, &mut bob_store)
        .expect("bob join");

    let (_, _, owner_role) = group_roles_snapshot(&alice_reg, &gid, &[]);
    assert_eq!(
        owner_role,
        Role::Owner.to_u8(),
        "the binding's own node reads as Owner regardless of role_table",
    );

    let (_, _, before) = group_roles_snapshot(&bob_reg, &gid, &[]);
    assert_eq!(before, Role::Member.to_u8(), "no promotion yet");

    let promotion = alice_reg
        .change_role(&gid, bob_dest, Role::Admin, &mut alice_store)
        .expect("owner promotes bob")
        .expect("the role changes");
    let (_, _, not_landed) = group_roles_snapshot(&bob_reg, &gid, &[]);
    assert_eq!(
        not_landed,
        Role::Member.to_u8(),
        "the promotion has not reached bob's state yet",
    );
    bob_reg
        .apply_commit_for_group(
            &bob,
            &promotion.commit_bytes,
            &alice_dest,
            &alice.public().hash(),
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            1_000,
        )
        .expect("bob applies the promotion")
        .expect("the commit lands");
    let (_, _, promoted) = group_roles_snapshot(&bob_reg, &gid, &[]);
    assert_eq!(promoted, Role::Admin.to_u8());
}
