// SPDX-License-Identifier: Apache-2.0
//! A-S2 integration: PQXDH hybrid secret → ExternalPsk → MLS group key schedule.
//!
//! Scenario "a real PQ gain in hybrid": Alice and Bob run PQXDH
//! (X25519 + ML-KEM-768) off-MLS, obtaining an identical 32-byte hybrid
//! secret, registering it in the providers via `register_new_external_psk` /
//! `import_external_psk`. Then Alice creates an MLS group, attaches `propose_
//! external_psk` to the pending proposals and calls `add_member(bob_kp)`: the PSK
//! proposal goes into the commit + welcome. Bob joins from the welcome → the epoch-1
//! key schedule mixes in the PSK ⇒ the raw epoch-secret material depends on BOTH
//! the MLS handshake AND the PQ hybrid secret.
//!
//! AND composition: compromising one of (classical X25519, post-quantum
//! ML-KEM, MLS handshake) does NOT recover the application keys.

use min_ratchet::{pqxdh, Identity, Session};

/// Mini helper: both providers get an identical 32-byte hybrid secret
/// through a real PQXDH handshake.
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

    // Alice registers the hybrid as a new ExternalPsk; exports the id for Bob.
    let psk_id_bytes_pub = b"min-pqxdh-session-001".to_vec();
    let alice_psk = alice_id
        .register_new_external_psk(psk_id_bytes_pub.clone(), &hybrid)
        .expect("alice register psk");
    let psk_id_handle = alice_psk.id_bytes().expect("export id");

    // Bob imports the same id + the same secret into his provider.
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
    // Carry doc: if Bob imports a DIFFERENT psk secret under the same id, the MLS
    // join from the welcome must fail (the PSK-derived epoch secret differs ⇒
    // the confirmation tag will not match.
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

    // Welcome processing at Bob must fail because of the PSK mismatch.
    assert!(
        Session::join_from_welcome(bob_id, &artifacts.welcome).is_err(),
        "mismatched PSK secret должен валить join"
    );
}
