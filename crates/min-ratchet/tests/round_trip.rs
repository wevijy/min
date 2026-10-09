// SPDX-License-Identifier: Apache-2.0
//! A-S1: in-process round-trip of two participants + (stub) persistence-
//! reload through the in-memory provider.
//!
//! A full reload-invariance will be added in A-S3/A-S4, when the provider
//! becomes serializable into `min-store` (sealed at-rest). Right now the
//! `OpenMlsRustCrypto` — in-memory by design ⇒ «reload» = drop+recreate
//! state ⇒ it cannot be tested. See acceptance criterion A-S1 item 5
//! («persistence binding deferred to A-S3»).

use min_ratchet::{Identity, Session};

#[test]
fn two_party_round_trip() {
    let alice_id = Identity::new(b"alice").expect("alice identity");
    let bob_id = Identity::new(b"bob").expect("bob identity");

    let bob_kp = bob_id.keypackage().expect("bob keypackage");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let artifacts = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("bob joins");

    // Alice → Bob
    let ct = alice.encrypt(b"hello bob").expect("alice encrypts");
    let pt = bob.decrypt(&ct).expect("bob decrypts");
    assert_eq!(pt, b"hello bob");

    // Bob → Alice
    let ct = bob.encrypt(b"hello alice").expect("bob encrypts");
    let pt = alice.decrypt(&ct).expect("alice decrypts");
    assert_eq!(pt, b"hello alice");
}

#[test]
fn ratchet_advances_each_message() {
    // Forward-secrecy smoke: a byte-identical plaintext must
    // encrypt into DIFFERENT ciphertexts (epoch/key ratchet forward).
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("group");
    let artifacts = alice.add_member(&bob_kp).expect("invite");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("join");

    let ct1 = alice.encrypt(b"same payload").expect("ct1");
    let ct2 = alice.encrypt(b"same payload").expect("ct2");
    assert_ne!(ct1, ct2, "ratchet должен продвигаться между сообщениями");

    let pt1 = bob.decrypt(&ct1).expect("pt1");
    let pt2 = bob.decrypt(&ct2).expect("pt2");
    assert_eq!(pt1, b"same payload");
    assert_eq!(pt2, b"same payload");
}

#[test]
fn corrupted_envelope_rejected() {
    // Carry: openmls 0.8.1 `private_message_in.rs:136` uses assert!()
    // for AEAD-fail instead of Result: tampering with the ciphertext tail panics
    // instead of a graceful reject. Here we break a TLS-header byte: this gives a
    // codec error on decode (not an AEAD fail), which is caught correctly.
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("group");
    let artifacts = alice.add_member(&bob_kp).expect("invite");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("join");

    let mut ct = alice.encrypt(b"payload").expect("ct");
    ct[0] ^= 0xFF;
    assert!(
        bob.decrypt(&ct).is_err(),
        "corrupt envelope-byte должен быть отклонён без паники"
    );
}
