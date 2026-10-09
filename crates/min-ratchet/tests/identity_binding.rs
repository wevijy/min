// SPDX-License-Identifier: Apache-2.0
//! A-S4a: identity binding between `min-identity::PrivateIdentity` and MLS
//! BasicCredential.
//!
//! What we prove:
//! 1. `Identity::from_min_identity` uses THE SAME Ed25519 that is in
//!    `PrivateIdentity`: `credential_pubkey()` matches
//!    `PublicIdentity::sign_pub_bytes()`.
//! 2. A round-trip between two such identities works (signatures from
//!    the reused keys are valid in the MLS handshake).
//!
//! Without this binding the handshake is MITM-able: the attacker replaces the KeyPackage
//! with its own fresh Ed25519, the recipient has a "secure session" with the attacker, the lock
//! icon lights up, security = 0. This is the critical goal of A-S4a.

use min_ratchet::{Identity, Session};

#[test]
fn credential_pubkey_matches_min_identity() {
    let priv_id = min_identity::PrivateIdentity::generate();
    let expected_pub = priv_id.public().sign_pub_bytes();

    let ratchet_id = Identity::from_min_identity(&priv_id).expect("bind");
    let actual_pub = ratchet_id.credential_pubkey();

    assert_eq!(
        actual_pub.as_slice(),
        expected_pub.as_slice(),
        "MLS credential pubkey MUST match the min-identity Ed25519 pub"
    );
}

#[test]
fn round_trip_with_min_identity_signer() {
    // Sanity: real min-identity keys work as signers in MLS
    // (the commit is signed → the receiving side verifies it → join succeeds).
    let alice_pid = min_identity::PrivateIdentity::generate();
    let bob_pid = min_identity::PrivateIdentity::generate();

    let alice_id = Identity::from_min_identity(&alice_pid).expect("alice bind");
    let bob_id = Identity::from_min_identity(&bob_pid).expect("bob bind");

    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let artifacts = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("bob joins");

    let ct = alice.encrypt(b"bound by identity").expect("ct");
    let pt = bob.decrypt(&ct).expect("pt");
    assert_eq!(pt, b"bound by identity");
}

#[test]
fn distinct_min_identities_produce_distinct_credentials() {
    // Sanity check against regression: different PrivateIdentity → different
    // pubkey in the MLS credential.
    let id_a = min_identity::PrivateIdentity::generate();
    let id_b = min_identity::PrivateIdentity::generate();
    assert_ne!(
        id_a.public().sign_pub_bytes(),
        id_b.public().sign_pub_bytes(),
        "min-identity::generate must give different keys"
    );

    let ratchet_a = Identity::from_min_identity(&id_a).expect("a");
    let ratchet_b = Identity::from_min_identity(&id_b).expect("b");
    assert_ne!(
        ratchet_a.credential_pubkey(),
        ratchet_b.credential_pubkey(),
        "different identities → different credential pubkeys"
    );
}
