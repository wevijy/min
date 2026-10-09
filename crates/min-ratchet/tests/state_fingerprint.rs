// SPDX-License-Identifier: Apache-2.0
//! A-S1-persist-startup-wiring S1: `Session::state_fingerprint` —
//! drift detection between two peers for restore-LR.
//!
//! Invariants:
//! - two synced peers ⇒ same fingerprint (epoch + bytes)
//! - same group, different epoch ⇒ different epoch component
//! - the epoch advances per Commit ⇒ the fingerprint changes

use min_ratchet::{Identity, Session, StateFingerprint};

#[test]
fn synced_peers_compute_identical_fingerprint() {
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let artifacts = alice.add_member(&bob_kp).expect("invite bob");
    let bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("bob joins");

    let fp_alice = alice.state_fingerprint();
    let fp_bob = bob.state_fingerprint();
    assert_eq!(
        fp_alice, fp_bob,
        "synced peers must produce identical fingerprints (drift-detection invariant)"
    );
    assert_eq!(fp_alice.epoch, 1, "after the first add — epoch=1");
}

#[test]
fn fingerprint_changes_when_epoch_advances() {
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let carol_id = Identity::new(b"carol").expect("carol id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let carol_kp = carol_id.keypackage().expect("carol kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let _ = alice.add_member(&bob_kp).expect("invite bob");
    let fp_after_bob = alice.state_fingerprint();

    let _ = alice.add_member(&carol_kp).expect("invite carol");
    let fp_after_carol = alice.state_fingerprint();

    assert_ne!(
        fp_after_bob.epoch, fp_after_carol.epoch,
        "epoch advanced after the second Commit"
    );
    assert_ne!(
        fp_after_bob.fingerprint, fp_after_carol.fingerprint,
        "fingerprint changes on every epoch — the basis of drift detection"
    );
}

#[test]
fn drift_detection_pre_apply_commit() {
    // Scenario: Alice made a Commit (added Carol), but Bob has not yet
    // applied it. Their states differ: the fingerprint must catch this.
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let carol_id = Identity::new(b"carol").expect("carol id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let carol_kp = carol_id.keypackage().expect("carol kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let bob_artifacts = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &bob_artifacts.welcome).expect("bob joins");

    // Pre-drift: synced.
    assert_eq!(
        alice.state_fingerprint(),
        bob.state_fingerprint(),
        "before drift the fingerprints match"
    );

    // Alice adds Carol: epoch 1→2 on Alice's side, Bob is still on 1.
    let carol_artifacts = alice.add_member(&carol_kp).expect("invite carol");
    assert_ne!(
        alice.state_fingerprint(),
        bob.state_fingerprint(),
        "drift detected: different epochs"
    );

    // Bob applies the commit from Alice: they synchronize again.
    bob.apply_commit(&carol_artifacts.commit)
        .expect("bob applies commit");
    assert_eq!(
        alice.state_fingerprint(),
        bob.state_fingerprint(),
        "after apply_commit the fingerprints match again"
    );
}

#[test]
fn fingerprint_is_deterministic_on_same_state() {
    // We called state_fingerprint() twice on the same state frames: they must
    // get a byte-identical result (the caller can safely compare).
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("alice group");
    let _ = alice.add_member(&bob_kp).expect("invite bob");

    let fp1 = alice.state_fingerprint();
    let fp2 = alice.state_fingerprint();
    assert_eq!(
        fp1, fp2,
        "stateless: a repeated call gives the same fingerprint"
    );
}

#[test]
fn fingerprint_struct_field_widths_are_locked() {
    // Wire shape: epoch=u64 BE (8 B), fingerprint=[u8;16]. A regression if someone
    // accidentally changes the widths: the wire format of A-S1-S2 (LR extension) would break.
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("alice group");
    let _ = alice.add_member(&bob_kp).expect("invite bob");

    let fp: StateFingerprint = alice.state_fingerprint();
    let _epoch_bytes: [u8; 8] = fp.epoch.to_be_bytes(); // type-enforce 8B
    let _fp_bytes: [u8; 16] = fp.fingerprint; // type-enforce 16B
}
