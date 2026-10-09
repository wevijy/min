// SPDX-License-Identifier: Apache-2.0
//! A-S4c1: mock byte exchange of the full PQXDH → MLS handshake.
//!
//! Verifies the protocol in isolation, without transport and without min-node:
//! - the two sides exchange ONLY serialized bytes;
//! - after 2 RTT both sides have an Established `Session`;
//! - encrypt/decrypt round-trip works on the obtained sessions;
//! - PSK binding holds: substituting bytes responder→initiator breaks the join.

use min_ratchet::handshake::{HandshakeInitiator, HandshakeResponder, HS_TYPE_BUNDLE_REQUEST};
use min_ratchet::Identity;

fn make_identities() -> (Identity, Identity, [u8; min_identity::ADDRESS_LEN]) {
    let alice_pid = min_identity::PrivateIdentity::generate();
    let bob_pid = min_identity::PrivateIdentity::generate();
    let alice = Identity::from_min_identity(&alice_pid).expect("alice bind");
    let bob = Identity::from_min_identity(&bob_pid).expect("bob bind");
    let alice_dest =
        min_identity::Destination::single_input(&alice_pid.public(), "lxmf", &["delivery"])
            .expect("alice dest")
            .hash;
    (alice, bob, alice_dest)
}

#[test]
fn full_handshake_via_bytes_then_app_round_trip() {
    let (alice_id, bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    // RT1↑
    let bundle_req = alice.start().expect("start");
    assert_eq!(bundle_req[0], HS_TYPE_BUNDLE_REQUEST);

    // RT1↓
    let (got_alice_dest, response_kp) = bob.on_bundle_request(&bundle_req).expect("bob processes");
    assert_eq!(
        got_alice_dest, alice_dest,
        "initiator_lxmf_dest_hash is passed to the caller byte-for-byte"
    );

    // Alice local: process response → register PSK → create_group → add_member → welcome
    let welcome = alice.on_response(&response_kp).expect("alice processes");

    // RT2↑
    bob.on_welcome(&welcome).expect("bob joins");

    let mut alice_session = alice.into_session().expect("alice Established");
    let mut bob_session = bob.into_session().expect("bob Established");

    // App message back and forth.
    let ct = alice_session
        .encrypt(b"hello from secure session")
        .expect("encrypt");
    let pt = bob_session.decrypt(&ct).expect("decrypt");
    assert_eq!(pt, b"hello from secure session");

    let ct = bob_session.encrypt(b"reply").expect("encrypt");
    let pt = alice_session.decrypt(&ct).expect("decrypt");
    assert_eq!(pt, b"reply");
}

#[test]
fn handshake_rejects_wrong_subtype() {
    let (alice_id, bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    let mut bundle_req = alice.start().expect("start");
    bundle_req[0] = 0xFF;
    assert!(
        bob.on_bundle_request(&bundle_req).is_err(),
        "subtype 0xFF in BUNDLE_REQUEST must be rejected"
    );
}

#[test]
fn handshake_rejects_truncated_message() {
    let (alice_id, bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let truncated = &bundle_req[..bundle_req.len() - 10];
    assert!(bob.on_bundle_request(truncated).is_err());
}

#[test]
fn tampered_response_breaks_handshake() {
    // Substituting a byte inside RESPONSE_AND_KP must break the handshake:
    // either a decode error or an MLS join fail (KP invalid signature / corrupted).
    let (alice_id, bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let (_got_dest, mut response_kp) = bob.on_bundle_request(&bundle_req).expect("bob");

    // Corrupt a byte inside the payload (NOT the subtype): a KP byte.
    let mid = response_kp.len() - 5;
    response_kp[mid] ^= 0xFF;

    let alice_result = alice.on_response(&response_kp);
    assert!(
        alice_result.is_err(),
        "tampered response must break the handshake"
    );
}

#[test]
fn double_start_rejected() {
    let (alice_id, _bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    alice.start().expect("first start");
    assert!(alice.start().is_err(), "repeated start is forbidden");
}

#[test]
fn other_member_credential_matches_peer_ed25519() {
    // A-S4c2 identity-binding helper: after an established 1:1 session,
    // `Session::other_member_credential()` must return the Ed25519 pubkey
    // of the peer from its `min-identity` (the invariant of `from_min_identity` + 1:1).
    let alice_pid = min_identity::PrivateIdentity::generate();
    let bob_pid = min_identity::PrivateIdentity::generate();
    let alice_dest =
        min_identity::Destination::single_input(&alice_pid.public(), "lxmf", &["delivery"])
            .expect("alice dest")
            .hash;
    let alice_pub_ed25519 = alice_pid.public().sign_pub_bytes().to_vec();
    let bob_pub_ed25519 = bob_pid.public().sign_pub_bytes().to_vec();

    let alice_id = Identity::from_min_identity(&alice_pid).expect("alice bind");
    let bob_id = Identity::from_min_identity(&bob_pid).expect("bob bind");
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let (_, response_kp) = bob.on_bundle_request(&bundle_req).expect("bob");
    let welcome = alice.on_response(&response_kp).expect("alice");
    bob.on_welcome(&welcome).expect("bob joins");

    let alice_session = alice.into_session().expect("alice Established");
    let bob_session = bob.into_session().expect("bob Established");
    assert_eq!(
        alice_session
            .other_member_credential()
            .expect("alice sees bob"),
        bob_pub_ed25519,
        "alice sees Bob's Ed25519"
    );
    assert_eq!(
        bob_session
            .other_member_credential()
            .expect("bob sees alice"),
        alice_pub_ed25519,
        "bob sees Alice's Ed25519"
    );
}

/// Bob's KeyPackage from `RESPONSE_AND_KP`:
/// `subtype | response | psk_id_len(4 BE) | psk_id | kp_len(4 BE) | kp`.
fn kp_from_response(msg: &[u8]) -> Vec<u8> {
    let psk_len_off = 1 + min_ratchet::pqxdh::PQXDH_RESPONSE_WIRE_LEN;
    let psk_len = u32::from_be_bytes(msg[psk_len_off..psk_len_off + 4].try_into().unwrap());
    let kp_len_off = psk_len_off + 4 + psk_len as usize;
    let kp_len = u32::from_be_bytes(msg[kp_len_off..kp_len_off + 4].try_into().unwrap());
    msg[kp_len_off + 4..kp_len_off + 4 + kp_len as usize].to_vec()
}

/// `WELCOME` framing: `subtype | len(4 BE) | welcome`.
fn frame_welcome(welcome: &[u8]) -> Vec<u8> {
    let mut out = vec![min_ratchet::handshake::HS_TYPE_WELCOME];
    out.extend_from_slice(&(welcome.len() as u32).to_be_bytes());
    out.extend_from_slice(welcome);
    out
}

/// TASK-198: a modified initiator skips the PQXDH PSK proposal and adds Bob
/// by his KeyPackage alone. The Welcome is valid MLS, but the session is
/// classical — the hybrid baseline is gone without a signal. Bob must refuse.
#[test]
fn welcome_without_the_registered_psk_is_refused() {
    let (alice_id, bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let (_, response_kp) = bob.on_bundle_request(&bundle_req).expect("bob processes");

    let (downgrader, _, _) = make_identities();
    let mut session = min_ratchet::Session::create_group(downgrader).expect("group");
    let artifacts = session
        .add_member(&kp_from_response(&response_kp))
        .expect("add bob without psk");

    let joined = bob.on_welcome(&frame_welcome(&artifacts.welcome));
    assert!(
        matches!(joined, Err(min_ratchet::RatchetError::MissingHandshakePsk)),
        "Welcome without the PQXDH PSK must not join: {joined:?}"
    );
    assert!(
        bob.into_session().is_none(),
        "no session after a refused Welcome"
    );
}
