// SPDX-License-Identifier: Apache-2.0
//! TASK-177: what a rolled-back MLS state does. Neither at-rest sealing nor
//! SQLCipher catches an old but genuine copy of the state, so the copy
//! loads; these arms measure what follows instead of reasoning about it.
//!
//! Pre-registered readings:
//! - sender rolled back: its next message reuses the message key of a
//!   generation already sent (`two_ciphertexts_share_one_message_key`), and
//!   a receiver that consumed that generation refuses it — the message is
//!   lost, not read twice;
//! - receiver rolled back: it opens a message it had opened before, so a
//!   captured copy reads again and a deleted key is back;
//! - sender rolled back across a commit: its message under the old epoch does
//!   not open at a receiver past that epoch.

use min_ratchet::{Identity, Session};

/// Alice and Bob in one group, Alice's state before any message.
fn pair() -> (Session, Session, Vec<u8>) {
    let alice = Identity::new(b"alice").expect("alice");
    let bob = Identity::new(b"bob").expect("bob");
    let bob_kp = bob.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice).expect("create");
    let artifacts = alice.add_member(&bob_kp).expect("add bob");
    let bob = Session::join_from_welcome(bob, &artifacts.welcome).expect("join");
    let snapshot = alice.snapshot().expect("snapshot");
    (alice, bob, snapshot)
}

#[test]
fn rolled_back_sender_is_refused_by_a_receiver_past_that_generation() {
    let (mut alice, mut bob, before) = pair();
    let first = alice.encrypt(b"first").expect("encrypt first");
    assert_eq!(bob.decrypt(&first).expect("bob opens first"), b"first");

    let mut rolled = Session::from_snapshot(&before).expect("roll back");
    let second = rolled.encrypt(b"second").expect("encrypt after rollback");
    assert!(
        bob.decrypt(&second).is_err(),
        "the generation was consumed: the message is lost, not read"
    );
}

#[test]
fn two_ciphertexts_share_one_message_key() {
    let (mut alice, bob, before) = pair();
    let bob_before = bob.snapshot().expect("bob snapshot");
    drop(bob);
    let first = alice.encrypt(b"first").expect("encrypt first");
    let mut rolled = Session::from_snapshot(&before).expect("roll back");
    let second = rolled.encrypt(b"second").expect("encrypt after rollback");
    assert_ne!(first, second, "the ciphertexts differ");

    // One fresh receiver per ciphertext: each opens its message at the same
    // first generation, so both were sealed under that generation's key.
    let mut bob_a = Session::from_snapshot(&bob_before).expect("bob a");
    let mut bob_b = Session::from_snapshot(&bob_before).expect("bob b");
    assert_eq!(bob_a.decrypt(&first).expect("first opens"), b"first");
    assert_eq!(bob_b.decrypt(&second).expect("second opens"), b"second");
    // And one receiver opens only one of them: the key went with the first.
    assert!(bob_a.decrypt(&second).is_err());
}

#[test]
fn rolled_back_receiver_opens_a_message_again() {
    let (mut alice, bob, _) = pair();
    let bob_before = bob.snapshot().expect("bob snapshot");
    let mut bob = bob;
    let first = alice.encrypt(b"first").expect("encrypt");
    assert_eq!(bob.decrypt(&first).expect("opens"), b"first");
    assert!(
        bob.decrypt(&first).is_err(),
        "a live receiver refuses the copy"
    );

    let mut rolled = Session::from_snapshot(&bob_before).expect("roll back bob");
    assert_eq!(
        rolled.decrypt(&first).expect("the copy opens again"),
        b"first"
    );
}

#[test]
fn rolled_back_sender_across_a_commit_is_not_read() {
    let (mut alice, mut bob, before) = pair();
    let carol = Identity::new(b"carol").expect("carol");
    let carol_kp = carol.keypackage().expect("carol kp");
    let artifacts = alice.add_member(&carol_kp).expect("add carol");
    bob.apply_commit(&artifacts.commit).expect("bob applies");
    assert_eq!(bob.current_epoch(), alice.current_epoch());

    let mut rolled = Session::from_snapshot(&before).expect("roll back");
    assert!(rolled.current_epoch() < bob.current_epoch());
    let stale = rolled.encrypt(b"stale").expect("encrypt at the old epoch");
    assert!(
        bob.decrypt(&stale).is_err(),
        "a message under a past epoch does not open"
    );
}

/// TASK-409: the cure for a rolled-back sender. A self-update moves the group
/// to a fresh epoch, whose message keys no ciphertext has used yet, so the
/// next message opens at a receiver that had consumed the old generations.
#[test]
fn rolled_back_sender_after_a_self_update_is_read() {
    let (mut alice, mut bob, before) = pair();
    let first = alice.encrypt(b"first").expect("encrypt first");
    assert_eq!(bob.decrypt(&first).expect("bob opens first"), b"first");

    let mut rolled = Session::from_snapshot(&before).expect("roll back");
    let epoch_before = rolled.current_epoch();
    let commit = rolled.self_update().expect("self-update");
    assert!(rolled.current_epoch() > epoch_before, "a new epoch");
    bob.apply_commit(&commit).expect("bob applies the update");
    assert_eq!(bob.current_epoch(), rolled.current_epoch());

    let second = rolled.encrypt(b"second").expect("encrypt after the update");
    assert_eq!(bob.decrypt(&second).expect("the message opens"), b"second");
}
