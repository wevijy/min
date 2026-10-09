// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6: pre-parse group_id from commit bytes WITHOUT provider state.
//! The receiver-side router uses this to direct an incoming
//! `min:mls_commit` to the right `Session` among several groups.

use min_ratchet::{peek_group_id, Identity, Session};

#[test]
fn peek_returns_group_id_for_add_commit() {
    // Alice creates a group, adds Bob → gets commit bytes for
    // existing-members fan-out. peek_group_id must extract group_id
    // without provider state (no Session::reload, no keys).
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let artifacts = alice.add_member(&bob_kp).expect("invite bob");

    let alice_gid = alice.group_id_bytes();
    let peeked = peek_group_id(&artifacts.commit).expect("peek commit gid");

    assert_eq!(peeked, alice_gid, "peeked group_id == sender group_id");
}

#[test]
fn peek_returns_group_id_for_remove_commit() {
    // The same contract for a Remove commit. Bob and Charlie are both in the group;
    // Alice does remove_member_by_identity(Bob) → commit for the remaining members.
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("+bob");
    let mut _bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob");
    let add_charlie = alice.add_member(&charlie_kp).expect("+charlie");
    let mut _charlie = Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("c");

    let alice_gid = alice.group_id_bytes();
    let remove_commit = alice.remove_member_by_identity(b"bob").expect("remove bob");
    let peeked = peek_group_id(&remove_commit).expect("peek remove commit");

    assert_eq!(peeked, alice_gid);
}

#[test]
fn peek_rejects_garbage_bytes() {
    // Adversarial: invalid/truncated bytes ⇒ Err (the caller treats it as
    // drop, not panic). Protection of the receiver router against malformed wire.
    let garbage = vec![0xFFu8; 32];
    assert!(peek_group_id(&garbage).is_err());
    assert!(peek_group_id(&[]).is_err());
}
