// SPDX-License-Identifier: Apache-2.0
//! A-S1-persist-startup-wiring S1: `Session::state_fingerprint` —
//! drift-detection между двумя пирами для restore-LR.
//!
//! Invariants:
//! - two synced peers ⇒ same fingerprint (epoch + bytes)
//! - same group, different epoch ⇒ different epoch component
//! - epoch advances per Commit ⇒ fingerprint меняется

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
    assert_eq!(fp_alice.epoch, 1, "после первого add — epoch=1");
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
        "epoch продвинулся после второго Commit'а"
    );
    assert_ne!(
        fp_after_bob.fingerprint, fp_after_carol.fingerprint,
        "fingerprint меняется на каждой epoch — основа drift-detection"
    );
}

#[test]
fn drift_detection_pre_apply_commit() {
    // Сценарий: Alice сделала Commit (добавила Carol), но Bob его ещё не
    // apply'нул. Их state'ы разные — fingerprint должен это поймать.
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
        "до drift'а fingerprint'ы совпадают"
    );

    // Alice добавляет Carol — epoch 1→2 на Alice'е, Bob ещё на 1.
    let carol_artifacts = alice.add_member(&carol_kp).expect("invite carol");
    assert_ne!(
        alice.state_fingerprint(),
        bob.state_fingerprint(),
        "drift detected: разные epoch'и"
    );

    // Bob apply'ит commit от Alice — снова синхронизируются.
    bob.apply_commit(&carol_artifacts.commit)
        .expect("bob applies commit");
    assert_eq!(
        alice.state_fingerprint(),
        bob.state_fingerprint(),
        "после apply_commit fingerprint'ы снова совпадают"
    );
}

#[test]
fn fingerprint_is_deterministic_on_same_state() {
    // Дважды вызвали state_fingerprint() на тех же кадрах state'а — должны
    // получить байт-идентичный результат (caller может safely сравнивать).
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("alice group");
    let _ = alice.add_member(&bob_kp).expect("invite bob");

    let fp1 = alice.state_fingerprint();
    let fp2 = alice.state_fingerprint();
    assert_eq!(
        fp1, fp2,
        "stateless: повторный вызов даёт тот же fingerprint"
    );
}

#[test]
fn fingerprint_struct_field_widths_are_locked() {
    // Wire-shape: epoch=u64 BE (8B), fingerprint=[u8;16]. Регрессия if кто-то
    // случайно поменяет ширины — wire-format A-S1-S2 (LR-extension) сломается.
    let alice_id = Identity::new(b"alice").expect("alice id");
    let bob_id = Identity::new(b"bob").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("alice group");
    let _ = alice.add_member(&bob_kp).expect("invite bob");

    let fp: StateFingerprint = alice.state_fingerprint();
    let _epoch_bytes: [u8; 8] = fp.epoch.to_be_bytes(); // type-enforce 8B
    let _fp_bytes: [u8; 16] = fp.fingerprint; // type-enforce 16B
}
