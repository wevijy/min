//! A-S4c1: mock-byte-exchange полного PQXDH→MLS handshake'а.
//!
//! Проверяет protocol изолированно — без транспорта, без min-node:
//! - две стороны обмениваются ТОЛЬКО серилизованными байтами;
//! - после 2 RTT обе стороны имеют Established `Session`;
//! - encrypt/decrypt round-trip работает на полученных сессиях;
//! - PSK-binding соблюдён: подмена байтов responder→initiator ломает join.

use min_ratchet::handshake::{HandshakeInitiator, HandshakeResponder, HS_TYPE_BUNDLE_REQUEST};
use min_ratchet::Identity;

fn make_identities() -> (Identity, Identity) {
    let alice_pid = min_identity::PrivateIdentity::generate();
    let bob_pid = min_identity::PrivateIdentity::generate();
    let alice = Identity::from_min_identity(&alice_pid).expect("alice bind");
    let bob = Identity::from_min_identity(&bob_pid).expect("bob bind");
    (alice, bob)
}

#[test]
fn full_handshake_via_bytes_then_app_round_trip() {
    let (alice_id, bob_id) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id);
    let mut bob = HandshakeResponder::new(bob_id);

    // RT1↑
    let bundle_req = alice.start().expect("start");
    assert_eq!(bundle_req[0], HS_TYPE_BUNDLE_REQUEST);

    // RT1↓
    let response_kp = bob.on_bundle_request(&bundle_req).expect("bob processes");

    // Alice local: process response → register PSK → create_group → add_member → welcome
    let welcome = alice.on_response(&response_kp).expect("alice processes");

    // RT2↑
    bob.on_welcome(&welcome).expect("bob joins");

    let mut alice_session = alice.into_session().expect("alice Established");
    let mut bob_session = bob.into_session().expect("bob Established");

    // App-сообщение туда-обратно.
    let ct = alice_session.encrypt(b"hello from secure session").expect("encrypt");
    let pt = bob_session.decrypt(&ct).expect("decrypt");
    assert_eq!(pt, b"hello from secure session");

    let ct = bob_session.encrypt(b"reply").expect("encrypt");
    let pt = alice_session.decrypt(&ct).expect("decrypt");
    assert_eq!(pt, b"reply");
}

#[test]
fn handshake_rejects_wrong_subtype() {
    let (alice_id, bob_id) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id);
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
    let (alice_id, bob_id) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let truncated = &bundle_req[..bundle_req.len() - 10];
    assert!(bob.on_bundle_request(truncated).is_err());
}

#[test]
fn tampered_response_breaks_handshake() {
    // Подмена байта внутри RESPONSE_AND_KP должна развалить handshake:
    // либо decode-error, либо MLS join-fail (KP invalid signature / corrupted).
    let (alice_id, bob_id) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id);
    let mut bob = HandshakeResponder::new(bob_id);

    let bundle_req = alice.start().expect("start");
    let mut response_kp = bob.on_bundle_request(&bundle_req).expect("bob");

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
    let (alice_id, _bob_id) = make_identities();
    let mut alice = HandshakeInitiator::new(alice_id);
    alice.start().expect("first start");
    assert!(alice.start().is_err(), "повторный start запрещён");
}
