// SPDX-License-Identifier: Apache-2.0
//! `F4-MULTI-GROUP-IDENTITY` gate: two people invite the same
//! person **simultaneously**, and both joins must succeed.
//!
//! Mechanism (before the fix): the pre-join `Identity` is a singleton per node, and it
//! holds the private init keys of ALL issued KeyPackages.
//! `Session::join_from_welcome` takes the `Identity` **by value**, so the first
//! processed Welcome takes the whole provider away. The second Welcome
//! arrives at a freshly created empty identity — there is no private init key
//! for its KeyPackage there, and the join is refused forever. The inviter meanwhile
//! has already advanced the epoch and counts the invitee as a member ⇒ a participant that
//! reads no messages at all.
//!
//! Sequential joins (`full_2node_create_kp_welcome_flow`)
//! work even before the fix — it is the **overlapping** ones that break,
//! so both KeyPackages are issued HERE before the first Welcome arrives.
//!
//! A related line of the same root — `WELCOME-IDENTITY-BURN`: `?` on
//! `join_from_welcome` drops the `Identity` on an ERROR as well, zeroing all
//! in-flight invitations of the node. It is checked by a second test.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::GroupRegistry;

/// Bring the inviter and the invitee together: the inviter creates the group,
/// the invitee hands over a KeyPackage, the inviter returns the Welcome.
/// The Welcome is NOT processed — the caller does that, in the required order.
fn issue_welcome(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
    now_ms: i64,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, now_ms)
        .expect("create_group");
    // The invitee mints a FRESH KeyPackage: its private init key settles
    // into its singleton Identity.
    let kp = invitee_reg
        .handle_kp_request(invitee, inviter.public().hash(), 1_000)
        .expect("kp_req");
    let out = inviter_reg
        .handle_kp_response(invitee_source, &kp, inviter_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    (gid, out.welcome_bytes)
}

#[test]
fn overlapping_invites_both_join() {
    let alice = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut carol_store = min_store::Store::open_in_memory().expect("carol store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // OVERLAP: both of Bob's KeyPackages are issued before he processes
    // even one Welcome. Both private init keys lie in one provider.
    let (gid_a, welcome_a) = issue_welcome(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        1_000,
    );
    let (gid_c, welcome_c) = issue_welcome(
        &carol,
        &mut carol_reg,
        &mut carol_store,
        &bob,
        &mut bob_reg,
        1_000,
    );
    assert_ne!(gid_a, gid_c, "two different groups");

    // The first Welcome — worked before too.
    let joined_a = bob_reg
        .handle_welcome(&bob, &welcome_a, None, &mut bob_store)
        .expect("Bob joins Alice's group");
    assert_eq!(joined_a.group_id, gid_a);

    // The second Welcome — this is where everything used to break.
    let joined_c = bob_reg
        .handle_welcome(&bob, &welcome_c, None, &mut bob_store)
        .expect("Bob joins Carol's group (overlapping invite)");
    assert_eq!(joined_c.group_id, gid_c);

    assert_eq!(bob_reg.group_count(), 2, "Bob is in both groups");

    // Joining is not enough — one must read: an invitee who does not decrypt
    // is exactly the silent outcome of F4. We check both groups.
    for (gid, inviter_reg, tag) in [
        (&gid_a, &mut alice_reg, &b"hello from alice"[..]),
        (&gid_c, &mut carol_reg, &b"hello from carol"[..]),
    ] {
        let ct = inviter_reg
            .session_mut(gid)
            .expect("the inviter's session")
            .encrypt(tag)
            .expect("encrypt");
        let pt = bob_reg
            .session_mut(gid)
            .expect("Bob's session")
            .decrypt(&ct)
            .expect("Bob must decrypt — otherwise he is a 'member' who reads nothing");
        assert_eq!(pt, tag);
    }
}

#[test]
fn replayed_welcome_does_not_roll_the_group_back() {
    // The reverse side of identity surviving a join: the used
    // init key stays in the singleton, so an old Welcome that arrives
    // again would decrypt once more and overwrite the active record
    // with the state at the join epoch. Before, this did not fire by
    // accident — the identity was burned. Now an explicit barrier is needed.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash;
    let dave_source: [u8; ADDRESS_LEN] = dave.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut dave_reg = GroupRegistry::new();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome_a) = issue_welcome(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        1_000,
    );
    bob_reg
        .handle_welcome(&bob, &welcome_a, Some(alice_dest), &mut bob_store)
        .expect("Bob joins");
    let epoch_after_join = bob_reg.session_mut(&gid).expect("session").current_epoch();

    // Alice adds Dave — the epoch moves forward, Bob applies the commit.
    alice_reg
        .register_pending_invite(&alice, &gid, dave_source, 2_000)
        .expect("invite dave");
    let dave_kp = dave_reg
        .handle_kp_request(&dave, alice.public().hash(), 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(dave_source, &dave_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out.commit_bytes,
            &alice_dest,
            &alice_dest,
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .expect("Bob applies the commit");
    let epoch_now = bob_reg.session_mut(&gid).expect("session").current_epoch();
    assert!(
        epoch_now > epoch_after_join,
        "the epoch was required to advance"
    );

    // Replay of the original Welcome: rejected, the state did not roll back.
    let replay = bob_reg.handle_welcome(&bob, &welcome_a, Some(alice_dest), &mut bob_store);
    assert!(
        replay.is_err(),
        "a repeat Welcome into his own group — refused"
    );
    assert_eq!(bob_reg.group_count(), 1);
    assert_eq!(
        bob_reg.session_mut(&gid).expect("session").current_epoch(),
        epoch_now,
        "a replay must not roll the epoch back to the join moment"
    );
}

#[test]
fn rejected_welcome_does_not_burn_pending_invites() {
    // `WELCOME-IDENTITY-BURN`: entry is cheap — a valid Welcome of a foreign group,
    // rejected AFTER the join attempt. Today the refusal gives a TOFU pin: Bob
    // scanned Alice's QR, and the group's owner binding names Mallory as the owner.
    // Before the fix `?` took the Identity away together with the private init keys of all
    // the already issued KeyPackages ⇒ a legitimate invitation pending in flight
    // silently became dead.
    let alice = PrivateIdentity::generate();
    let mallory = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut mallory_store = min_store::Store::open_in_memory().expect("mallory store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut mallory_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // Alice's legitimate invitation — issued, the Welcome is still on its way.
    let (gid_a, welcome_a) = issue_welcome(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        1_000,
    );

    // Mallory also invites Bob — the Welcome is genuine, the group is her own.
    let (_gid_m, welcome_m) = issue_welcome(
        &mallory,
        &mut mallory_reg,
        &mut mallory_store,
        &bob,
        &mut bob_reg,
        1_000,
    );

    // Bob rejects Mallory's Welcome: he waits for a Welcome from Alice (a QR pin on her
    // LXMF address, her signing key and her group_id), and the group's owner binding is
    // Mallory ⇒ a fail-closed refusal AFTER the join attempt.
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .expect("alice lxmf dest")
        .hash;
    bob_reg.expect_welcome_owner(
        alice_dest,
        alice.public().sign_pub_bytes(),
        gid_a.clone(),
        1_000,
    );
    let rejected = bob_reg.handle_welcome(&bob, &welcome_m, None, &mut bob_store);
    assert!(rejected.is_err(), "a substituted owner must be rejected");
    assert_eq!(
        bob_reg.group_count(),
        0,
        "the refusal does not create a group"
    );

    // And here is the main point: Alice's pending invitation must stay alive.
    let joined = bob_reg
        .handle_welcome(&bob, &welcome_a, None, &mut bob_store)
        .expect("a rejected foreign Welcome must not be allowed to kill other people's invites");
    assert_eq!(joined.group_id, gid_a);
    assert_eq!(bob_reg.group_count(), 1);
}
