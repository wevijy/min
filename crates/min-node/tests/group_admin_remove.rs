// SPDX-License-Identifier: Apache-2.0
//! `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: removing a member refuses NOT silently,
//! and a joiner no longer arrives in the group with a completely empty map
//! `dest_hash → credential`.
//!
//! Mechanism: MLS removes by credential, the UI knows only the LXMF `dest_hash`;
//! the bridge between them is `GroupEntry::dest_hash_map`. Exactly one site filled it —
//! `handle_kp_response`, i.e. only the one who invited.
//! For a joiner via Welcome the map was empty **by construction**, and any
//! removal hit `Registry("not in group map (owner-only)")` —
//! a string error, which the command handler printed as a `warn!` and silently
//! returned. For the user it looked like this: the "remove" button was pressed,
//! nothing happened, and nobody said anything.
//!
//! Three things are checked here: the owner pair is recorded, and recorded
//! only when it is authenticated; refusals are distinguishable by the error variant, and
//! not by the text; the owner is not removed even now, when its credential is
//! known to us.

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::{GroupRegistry, GroupRegistryError};

/// LXMF delivery dest: the owner dest a joiner reads from the owner binding.
fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

/// The inviter creates the group and brings the invitee to the Welcome.
fn issue_welcome(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, 1_000)
        .expect("create_group");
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
fn the_welcome_records_the_owner_pair_named_by_the_binding() {
    // The `(owner_dest → owner credential)` pair is the one a joiner can
    // record honestly: both halves come from the owner binding in the
    // verified GroupContext, and in an owned group the credential equals the
    // signature key the binding names.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("Bob joins via the owner's Welcome");

    let cred = bob_reg
        .member_credential(&gid, &alice_dest)
        .expect("the joiner's map is non-empty by construction");
    assert_eq!(
        cred,
        alice.public().sign_pub_bytes(),
        "the recorded credential must be the creator's, i.e. their Ed25519 key"
    );
}

#[test]
fn a_carrier_supplied_dest_records_nothing() {
    // Control to the test above and its whole point: the pair is recorded
    // under the dest the binding names, not under whatever hash the carrier
    // supplies. Otherwise it would be exactly the "first hash in the packet"
    // substitution the map exists to prevent. The carrier-side value here is
    // Alice's identity hash, handed in as the inviter hint.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carrier_hint: [u8; ADDRESS_LEN] = alice.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome(&bob, &welcome, Some(carrier_hint), &mut bob_store)
        .expect("join");

    assert!(
        bob_reg.member_credential(&gid, &carrier_hint).is_none(),
        "a pair under a value from the relay must not enter the map"
    );
    assert!(
        bob_reg
            .member_credential(&gid, &lxmf_dest(&alice))
            .is_some(),
        "proof of execution: join succeeded and the pair is recorded under the dest from the binding"
    );
}

#[test]
fn removing_someone_we_never_invited_names_the_reason() {
    // The main complaint of the record: the joiner has none of the credentials of ordinary
    // members, and the refusal must name EXACTLY that — by parsing the variant, not
    // the text. `Registry(String)` at the top is indistinguishable from any other breakage, and
    // the command handler therefore printed it to the log.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let carol_dest = [0x5c_u8; ADDRESS_LEN];
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome(&bob, &welcome, Some(alice_dest), &mut bob_store)
        .expect("join");

    let err = bob_reg
        .remove_member(&bob, &gid, carol_dest, &mut bob_store)
        .expect_err("Carol's credential is unknown to us");
    assert!(
        matches!(err, GroupRegistryError::MemberCredentialUnknown { .. }),
        "the refusal must be typed, got: {err:?}"
    );
}

#[test]
fn the_owner_cannot_be_removed_and_the_epoch_stays_put() {
    // The reverse side of the recorded owner pair. `remove_member` has no
    // authorization of its own — it lives with the recipients of the commit
    // (`apply_commit_gated` + `can(Admin, Kick, Owner) = false`). So without an
    // explicit ban the initiator would advance the epoch on its own side, all the others
    // would reject its Commit, and instead of a removal the group would silently split.
    //
    // We check not only the refusal but also that the epoch did NOT advance: the Err on its own
    // would say nothing about whether the session had changed.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome(&bob, &welcome, Some(alice_dest), &mut bob_store)
        .expect("join");
    let epoch_before = bob_reg.session_mut(&gid).expect("session").current_epoch();

    let err = bob_reg
        .remove_member(&bob, &gid, alice_dest, &mut bob_store)
        .expect_err("the owner cannot be removed");
    assert!(
        matches!(err, GroupRegistryError::MemberIsOwner { .. }),
        "got: {err:?}"
    );
    assert_eq!(
        bob_reg.session_mut(&gid).expect("session").current_epoch(),
        epoch_before,
        "the refusal must come before any mutation — otherwise this is the split"
    );
    assert_eq!(bob_reg.group_count(), 1);
}

#[test]
fn the_inviter_can_still_remove_whom_they_invited() {
    // Regression on the working path: the inviter knows the invitee's credential
    // from `kp_resp`, and the removal must pass in full — with the epoch advancing
    // and the pair disappearing from the map.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, _welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    assert!(
        alice_reg.member_credential(&gid, &bob_dest).is_some(),
        "the inviter knows the invitee's credential"
    );
    let epoch_before = alice_reg
        .session_mut(&gid)
        .expect("session")
        .current_epoch();

    alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .expect("removing the invitee must succeed");

    assert!(
        alice_reg.member_credential(&gid, &bob_dest).is_none(),
        "the removed member leaves the map too"
    );
    assert!(
        alice_reg
            .session_mut(&gid)
            .expect("session")
            .current_epoch()
            > epoch_before,
        "the Remove-Commit must advance the epoch"
    );
}

/// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: the joiner learns the group roster.
///
/// Before this fix `GroupMemberAdded` was emitted from exactly one place and only
/// on the owner side, so for a joiner via Welcome the roster stayed forever
/// `{the inviter}`. They saw nobody they had not invited themselves — and so could not
/// remove them by construction. That, not the refusal itself, was the root
/// of the complaint "the admin cannot remove".
#[test]
fn a_joiner_learns_the_rest_of_the_group_from_announce_verified_keys() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut carol_store = min_store::Store::open_in_memory().expect("carol store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    // Alice invites Carol, then Bob: by the time of Bob's Welcome, Carol is already in the
    // tree, but Bob knows her credential from nowhere.
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    let gid = alice_reg
        .create_group(&alice, &[carol_src], &mut alice_store, 1_000)
        .expect("create_group");
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .expect("kp_req");
    let carol_out = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    carol_reg
        .handle_welcome(&carol, &carol_out.welcome_bytes, None, &mut carol_store)
        .expect("Carol joins");

    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    alice_reg
        .register_pending_invite(&alice, &gid, bob_src, 2_000)
        .expect("pending invite");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let bob_out = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    bob_reg
        .handle_welcome(&bob, &bob_out.welcome_bytes, None, &mut bob_store)
        .expect("Bob joins");

    let carol_dest = [0xc0_u8; ADDRESS_LEN];
    assert!(
        bob_reg.member_credential(&gid, &carol_dest).is_none(),
        "the scene assumes ignorance — otherwise the test means nothing"
    );

    // The pair comes from outside: `dest` ↔ the Ed25519 key with which the announce is signed.
    let carol_cred = carol.public().sign_pub_bytes().to_vec();
    let learned = bob_reg
        .learn_member_credentials(&gid, &[(carol_dest, carol_cred.clone())], &mut bob_store)
        .expect("learn");
    assert_eq!(learned, vec![carol_dest], "the new pair must be named");
    assert_eq!(
        bob_reg.member_credential(&gid, &carol_dest),
        Some(carol_cred.as_slice()),
        "now the joiner sees someone they did not invite"
    );

    // A repeat of the same pair is no news, otherwise the UI would draw "added" on
    // every sneeze.
    assert!(bob_reg
        .learn_member_credentials(&gid, &[(carol_dest, carol_cred)], &mut bob_store)
        .expect("learn again")
        .is_empty());
}

/// The map must describe the GROUP, not what the caller managed to find:
/// a pair with a credential that is not in the tree is discarded.
#[test]
fn a_credential_that_is_not_in_the_tree_never_enters_the_map() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let stranger = PrivateIdentity::generate();
    let alice_dest: [u8; ADDRESS_LEN] = alice.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) =
        issue_welcome(&alice, &mut alice_reg, &mut alice_store, &bob, &mut bob_reg);
    bob_reg
        .handle_welcome(&bob, &welcome, Some(alice_dest), &mut bob_store)
        .expect("join");

    let fake_dest = [0xee_u8; ADDRESS_LEN];
    let learned = bob_reg
        .learn_member_credentials(
            &gid,
            &[(fake_dest, stranger.public().sign_pub_bytes().to_vec())],
            &mut bob_store,
        )
        .expect("learn");
    assert!(
        learned.is_empty(),
        "a foreign credential must not be accepted"
    );
    assert!(bob_reg.member_credential(&gid, &fake_dest).is_none());
}
