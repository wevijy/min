//! `ROLE-CHANGE-FANOUT-NO-RESYNC` tripwire, rewritten for M2: **the owner's
//! role certificate tells a legitimate admin from a forging member**, where
//! the local role table could not.
//!
//! The former arm measured two scenes that fed the commit gate one input:
//! Carol, who missed Bob's promotion, receiving admin Bob's Add, and Bob
//! receiving an Add forged by plain member Carol. In both the actor's
//! effective role was `Member`, openness `Closed`, and the commit carried an
//! Add, so a policy inside `apply_commit_for_group` could not accept one and
//! refuse the other. The cure had to deliver an owner-certified role over the
//! wire; M2 delivers it inside the commit, as a certificate in the admin's
//! MLS leaf.
//!
//! The local inputs below are still identical, and the controls say so
//! before either commit is applied. The outcomes now differ, and the one
//! thing that differs between the two commits is the certificate.
//!
//! Run: `cargo test -p min-node --test role_change_gate_indistinguishable`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;
use min_node::roles::{Openness, Role};

const T0: i64 = 1_000;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

#[test]
fn the_certificate_tells_a_legitimate_admin_from_a_forging_member() {
    let alice = PrivateIdentity::generate(); // owner
    let bob = PrivateIdentity::generate(); // promoted to Admin and certified
    let carol = PrivateIdentity::generate(); // misses the promotion
    let dave = PrivateIdentity::generate(); // added by Bob
    let erin = PrivateIdentity::generate(); // "added" by Carol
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
    let mut erin_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut alice_store, T0)
        .expect("create_group");

    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0)
        .expect("bob kp_req");
    let add_bob = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("add bob")
        .expect("Bob's pending invite");
    bob_reg
        .handle_welcome(&bob, &add_bob.welcome_bytes, None, &mut bob_store)
        .expect("bob join");

    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice_dest, T0)
        .expect("carol kp_req");
    let add_carol = alice_reg
        .handle_kp_response(carol_dest, &carol_kp, &mut alice_store)
        .expect("add carol")
        .expect("Carol's pending invite");
    bob_reg
        .apply_commit_for_group(
            &bob,
            &add_carol.commit_bytes,
            &alice_dest,
            &alice.public().hash(),
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
        )
        .expect("bob applies add-carol")
        .expect("commit applied");
    carol_reg
        .handle_welcome(&carol, &add_carol.welcome_bytes, None, &mut carol_store)
        .expect("carol join");

    // Alice promotes and certifies Bob; Carol receives neither.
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
            /* ts = */ 100.0,
            store,
        )
        .expect("role_change accepted");
    }
    let cert = alice_reg
        .issue_role_cert(&gid, bob_dest)
        .expect("the owner certifies Bob");
    bob_reg
        .accept_role_cert(&bob, &gid, &cert, &mut bob_store)
        .expect("Bob accepts his certificate");

    // Controls: the node states diverged, and the gate's local inputs of the
    // two scenes are the same role and the same openness.
    assert_eq!(bob_reg.role_of(&gid, &bob_dest), Some(Role::Admin));
    assert_eq!(carol_reg.role_of(&gid, &bob_dest), Some(Role::Member));
    assert_eq!(
        carol_reg.role_of(&gid, &bob_dest),
        bob_reg.role_of(&gid, &carol_dest),
        "scene A's actor and scene B's actor carry one local role",
    );
    assert_eq!(
        (carol_reg.openness_of(&gid), bob_reg.openness_of(&gid)),
        (Some(Openness::Closed), Some(Openness::Closed)),
    );

    // Scene A: admin Bob adds Dave with his certificate.
    bob_reg
        .register_pending_invite(&bob, &gid, dave_dest, T0)
        .expect("a certified admin invites");
    let dave_kp = dave_reg
        .handle_kp_request(&dave, bob_dest, T0)
        .expect("dave kp_req");
    let add_dave = bob_reg
        .handle_kp_response(dave_dest, &dave_kp, &mut bob_store)
        .expect("add dave")
        .expect("Dave's pending invite");

    // Scene B: plain member Carol forges an Add of Erin, built on the same
    // epoch Bob's Add leaves the group at.
    let carol_applied = carol_reg
        .apply_commit_for_group(
            &carol,
            &add_dave.commit_bytes,
            &bob_dest,
            &bob.public().hash(),
            &bob.public().sign_pub_bytes(),
            &mut carol_store,
        )
        .expect("the call does not fail");
    assert!(
        carol_applied.is_some(),
        "scene A: the certificate lets Carol apply the admin's Add",
    );
    let erin_kp = erin_reg
        .handle_kp_request(&erin, carol_dest, T0)
        .expect("erin kp_req");
    let forged = carol_reg
        .session_mut(&gid)
        .expect("carol's session")
        .add_member(&erin_kp)
        .expect("the session builds the commit");
    let bob_applied = bob_reg
        .apply_commit_for_group(
            &bob,
            &forged.commit,
            &carol_dest,
            &carol.public().hash(),
            &carol.public().sign_pub_bytes(),
            &mut bob_store,
        )
        .expect("the call does not fail");
    assert!(
        bob_applied.is_none(),
        "scene B: without a certificate the member's Add is refused",
    );
}
