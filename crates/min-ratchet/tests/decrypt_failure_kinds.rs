// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §5 (instruments): a failed group decrypt names its kind, so the
//! node can count `group_decrypt_failed{past,future,epoch,other}` instead of
//! reading a string. Each arm drives openmls into one refusal with the
//! default sender ratchet (5 back, 1000 forward).

use min_ratchet::{DecryptFailure, Identity, RatchetError, Session};

fn pair() -> (Session, Session, Identity) {
    let alice = Identity::new(b"alice").expect("alice");
    let bob = Identity::new(b"bob").expect("bob");
    let carol = Identity::new(b"carol").expect("carol");
    let bob_kp = bob.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice).expect("group");
    let add = alice.add_member(&bob_kp).expect("add bob");
    let bob = Session::join_from_welcome(bob, &add.welcome).expect("bob joins");
    (alice, bob, carol)
}

fn kind(err: RatchetError) -> Option<DecryptFailure> {
    match err {
        RatchetError::Decrypt(kind) => Some(kind),
        _ => None,
    }
}

/// TASK-177: a generation already opened, whether by a copy of the same
/// message or by another message a rolled-back sender sealed under it.
#[test]
fn a_spent_generation_is_reused() {
    let (mut alice, mut bob, _) = pair();
    let before = alice.snapshot().expect("snapshot");
    let first = alice.encrypt(b"first").expect("encrypt");
    bob.decrypt(&first).expect("opens");
    let err = bob.decrypt(&first).expect_err("a copy");
    assert_eq!(kind(err), Some(DecryptFailure::Reused), "copy");
    let mut rolled = Session::from_snapshot(&before).expect("roll back");
    let second = rolled.encrypt(b"second").expect("encrypt again");
    let err = bob.decrypt(&second).expect_err("the generation is spent");
    assert_eq!(kind(err), Some(DecryptFailure::Reused), "rollback");
}

#[test]
fn a_generation_behind_the_window_is_past() {
    let (mut alice, mut bob, _) = pair();
    let cts: Vec<_> = (0..11)
        .map(|i| alice.encrypt(&[i]).expect("encrypt"))
        .collect();
    bob.decrypt(&cts[10]).expect("the newest opens");
    let err = bob
        .decrypt(&cts[3])
        .expect_err("7 back is past the window of 5");
    assert_eq!(kind(err), Some(DecryptFailure::TooFarPast));
}

#[test]
fn a_generation_past_the_forward_window_is_future() {
    let (mut alice, mut bob, _) = pair();
    let mut last = Vec::new();
    for _ in 0..1002 {
        last = alice.encrypt(b"x").expect("encrypt");
    }
    let err = bob
        .decrypt(&last)
        .expect_err("1001 ahead is past the window of 1000");
    assert_eq!(kind(err), Some(DecryptFailure::TooFarFuture));
}

#[test]
fn a_message_of_another_epoch_is_epoch_both_ways() {
    let (mut alice, mut bob, carol) = pair();
    let old = alice.encrypt(b"epoch 1").expect("encrypt");
    let add = alice
        .add_member(&carol.keypackage().expect("carol kp"))
        .expect("add carol");
    let ahead = alice.encrypt(b"epoch 2").expect("encrypt");
    let err = bob.decrypt(&ahead).expect_err("bob is still at epoch 1");
    assert_eq!(kind(err), Some(DecryptFailure::WrongEpoch), "ahead");

    bob.apply_commit(&add.commit).expect("bob applies");
    let err = bob
        .decrypt(&old)
        .expect_err("no past epoch secrets are kept");
    assert_eq!(kind(err), Some(DecryptFailure::WrongEpoch), "behind");
}

#[test]
fn garbage_is_not_a_named_kind() {
    let (_, mut bob, _) = pair();
    let err = bob.decrypt(b"not mls").expect_err("garbage");
    assert_eq!(kind(err), None);
}

/// TASK-220: the epoch a message names tells "behind, a Commit will open
/// it" from "left behind, it never opens", with no attempt to open it.
#[test]
fn a_message_names_its_epoch_unopened() {
    let (mut alice, bob, carol) = pair();
    let old = alice.encrypt(b"epoch 1").expect("encrypt");
    alice
        .add_member(&carol.keypackage().expect("carol kp"))
        .expect("add carol");
    let ahead = alice.encrypt(b"epoch 2").expect("encrypt");
    assert_eq!(bob.current_epoch(), 1, "scene: bob at epoch 1");
    assert_eq!(min_ratchet::message_epoch(&old), Some(1));
    assert_eq!(min_ratchet::message_epoch(&ahead), Some(2));
    assert_eq!(min_ratchet::message_epoch(b"not mls"), None);
}
