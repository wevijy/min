// SPDX-License-Identifier: Apache-2.0
//! A-S4c1: mock-byte-exchange полного PQXDH→MLS handshake'а.
//!
//! Проверяет protocol изолированно — без транспорта, без min-node:
//! - две стороны обмениваются ТОЛЬКО серилизованными байтами;
//! - после 2 RTT обе стороны имеют Established `Session`;
//! - encrypt/decrypt round-trip работает на полученных сессиях;
//! - PSK-binding соблюдён: подмена байтов responder→initiator ломает join.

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
        "initiator_lxmf_dest_hash байт-в-байт пробрасывается caller'у"
    );

    // Alice local: process response → register PSK → create_group → add_member → welcome
    let welcome = alice.on_response(&response_kp).expect("alice processes");

    // RT2↑
    bob.on_welcome(&welcome).expect("bob joins");

    let mut alice_session = alice.into_session().expect("alice Established");
    let mut bob_session = bob.into_session().expect("bob Established");

    // App-сообщение туда-обратно.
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
        "subtype 0xFF в BUNDLE_REQUEST должен отвергаться"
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
    // Подмена байта внутри RESPONSE_AND_KP должна развалить handshake:
    // либо decode-error, либо MLS join-fail (KP invalid signature / corrupted).
    let (alice_id, bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let (_got_dest, mut response_kp) = bob.on_bundle_request(&bundle_req).expect("bob");

    // Корраптим байт внутри payload (НЕ subtype): KP-байт.
    let mid = response_kp.len() - 5;
    response_kp[mid] ^= 0xFF;

    let alice_result = alice.on_response(&response_kp);
    assert!(
        alice_result.is_err(),
        "tampered response должен ломать handshake"
    );
}

#[test]
fn double_start_rejected() {
    let (alice_id, _bob_id, alice_dest) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id, alice_dest);
    alice.start().expect("first start");
    assert!(alice.start().is_err(), "повторный start запрещён");
}

#[test]
fn other_member_credential_matches_peer_ed25519() {
    // A-S4c2 identity-binding helper: после установленной 1:1-сессии
    // `Session::other_member_credential()` обязан вернуть Ed25519-pubkey
    // пира из его `min-identity` (инвариант `from_min_identity` + 1:1).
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
        "alice видит Ed25519 Bob'а"
    );
    assert_eq!(
        bob_session
            .other_member_credential()
            .expect("bob sees alice"),
        alice_pub_ed25519,
        "bob видит Ed25519 Alice'ы"
    );
}
