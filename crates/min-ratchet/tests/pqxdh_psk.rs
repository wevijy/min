// SPDX-License-Identifier: Apache-2.0
//! A-S2 integration: PQXDH hybrid secret → ExternalPsk → MLS group key schedule.
//!
//! Сценарий «настоящий PQ-выигрыш в hybrid»: Alice и Bob проводят PQXDH
//! (X25519 + ML-KEM-768) офф-MLS, получают идентичный 32-байтный hybrid-
//! секрет, регистрируют его в provider'ах через `register_new_external_psk`/
//! `import_external_psk`. Затем Alice создаёт MLS-группу, вешает `propose_
//! external_psk` в pending-proposals и вызывает `add_member(bob_kp)` — PSK
//! proposal попадает в commit + welcome. Bob join'ится из welcome → epoch-1
//! key-schedule подмешивает PSK ⇒ raw-материал epoch-секретов зависит И от
//! MLS handshake, И от PQ hybrid-секрета.
//!
//! AND-composition: компрометация одного из (classical X25519, post-quantum
//! ML-KEM, MLS handshake) НЕ восстанавливает application-ключи.

use min_ratchet::{pqxdh, Identity, Session};

/// Mini-helper: оба провайдера получают идентичный 32-байтный hybrid-секрет
/// через настоящий PQXDH-handshake.
fn pqxdh_hybrid_secret() -> [u8; pqxdh::PQXDH_HYBRID_SECRET_LEN] {
    let (eph, bundle) = pqxdh::initiator_start();
    let context = b"pqxdh-psk-test-session";
    let (resp_secret, response) =
        pqxdh::responder_complete(&bundle, context).expect("responder complete");
    let init_secret = pqxdh::initiator_finish(eph, &response, context).expect("initiator finish");
    assert_eq!(*resp_secret, *init_secret, "hybrid secrets must match");
    *init_secret
}

#[test]
fn pqxdh_psk_protected_round_trip() {
    let hybrid = pqxdh_hybrid_secret();

    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");

    // Alice регистрирует hybrid как новый ExternalPsk; экспортирует id для Bob.
    let psk_id_bytes_pub = b"min-pqxdh-session-001".to_vec();
    let alice_psk = alice_id
        .register_new_external_psk(psk_id_bytes_pub.clone(), &hybrid)
        .expect("alice register psk");
    let psk_id_handle = alice_psk.id_bytes().expect("export id");

    // Bob импортирует тот же id + тот же секрет в свой provider.
    let _bob_psk = bob_id
        .import_external_psk(&psk_id_handle, &hybrid)
        .expect("bob import psk");

    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    alice
        .propose_external_psk(&alice_psk)
        .expect("alice propose psk");
    let artifacts = alice.add_member(&bob_kp).expect("alice invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("bob joins");

    let ct = alice.encrypt(b"hybrid-protected").expect("alice encrypts");
    let pt = bob.decrypt(&ct).expect("bob decrypts");
    assert_eq!(pt, b"hybrid-protected");
}

#[test]
fn psk_mismatch_breaks_join() {
    // Carry-doc: если Bob импортирует ДРУГОЙ psk-секрет под тем же id, MLS
    // join из welcome должен провалиться (PSK-derived epoch-secret разный ⇒
    // confirmation tag не сойдётся).
    let hybrid_alice = pqxdh_hybrid_secret();
    let mut hybrid_bob = hybrid_alice;
    hybrid_bob[0] ^= 0xFF;

    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");

    let psk_id_bytes = b"min-pqxdh-mismatch".to_vec();
    let alice_psk = alice_id
        .register_new_external_psk(psk_id_bytes, &hybrid_alice)
        .expect("alice register");
    let psk_id_handle = alice_psk.id_bytes().expect("export id");

    let _bob_psk = bob_id
        .import_external_psk(&psk_id_handle, &hybrid_bob)
        .expect("bob import (mismatched secret accepted, validation on use)");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("alice group");
    alice
        .propose_external_psk(&alice_psk)
        .expect("alice propose");
    let artifacts = alice.add_member(&bob_kp).expect("alice invite");

    // Welcome processing у Bob'а должен провалиться из-за расхождения PSK.
    assert!(
        Session::join_from_welcome(bob_id, &artifacts.welcome).is_err(),
        "mismatched PSK secret должен валить join"
    );
}
