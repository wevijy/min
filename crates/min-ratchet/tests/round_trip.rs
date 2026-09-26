// SPDX-License-Identifier: Apache-2.0
//! A-S1: in-process round-trip двух участников + (заглушка) persistence-
//! reload через in-memory provider.
//!
//! Полноценная reload-инвариантность будет добавлена в A-S3/A-S4, когда
//! провайдер станет сериализуем в `min-store` (sealed at-rest). Сейчас
//! `OpenMlsRustCrypto` — in-memory by design ⇒ «reload» = drop+recreate
//! state ⇒ нельзя протестировать. См. acceptance criterion A-S1 п. 5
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
    // Forward-secrecy smoke: байт-идентичный plaintext должен
    // шифроваться в РАЗНЫЕ ciphertext'ы (epoch/key ratchet'ятся).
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
    // Carry: openmls 0.8.1 `private_message_in.rs:136` использует assert!()
    // для AEAD-fail вместо Result — tampering хвоста ciphertext'а паникует
    // вместо graceful-reject. Здесь ломаем TLS-header'ный байт — это даёт
    // codec-error на decode (а не AEAD-fail), что корректно ловится.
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
