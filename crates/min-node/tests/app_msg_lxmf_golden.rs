// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F5 golden round-trip: a real MLS ciphertext from
//! `min_ratchet::Session::encrypt()` travels back and forth through
//! `min_lxmf::build_mls_app_msg` / `parse` byte-for-byte.
//!
//! Why: F5 in min-lxmf is tested here end-to-end with a real
//! group (Alice + Bob via Welcome). It pins: (a) the real
//! ciphertext under ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_
//! SHA256_Ed25519` fits into [`min_lxmf::MAX_GROUP_MSG_BYTES`];
//! (b) the wire round-trip does not corrupt the structure of the pair (gid, ct).

use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_mls_app_msg, parse, verify, MAX_GROUP_MSG_BYTES};
use min_ratchet::{Identity, Session};

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

#[test]
fn app_msg_roundtrip_with_real_ciphertext() {
    let alice_min = PrivateIdentity::generate();
    let bob_min = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob_min);

    // Alice creates the group, Bob KP, Welcome → Bob joins.
    let alice_id = Identity::from_min_identity(&alice_min).expect("alice mls");
    let bob_id = Identity::from_min_identity(&bob_min).expect("bob mls");
    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice_session = Session::create_group(alice_id).expect("create_group");
    let welcome = alice_session.add_member(&bob_kp).expect("add_member");
    let _bob_session =
        Session::join_from_welcome(bob_id, &welcome.welcome).expect("join_from_welcome");

    // Alice encrypt → real MLS ciphertext.
    let plaintext = b"hello, group from Alice";
    let ciphertext = alice_session.encrypt(plaintext).expect("encrypt");
    let group_id = alice_session.group_id_bytes();

    // Pin: the real ciphertext does not exceed the cap. If a future
    // version of OpenMLS / the ciphersuite inflates the framing, this assert will fail
    // earlier than the sender path hits drop-as-too-big.
    assert!(
        (ciphertext.len() as u64) <= MAX_GROUP_MSG_BYTES,
        "реальный ciphertext ({} байт) > cap ({}) — пересмотреть cap или \
         перевести app_msg на Resource-over-Link",
        ciphertext.len(),
        MAX_GROUP_MSG_BYTES,
    );

    // Wire round-trip.
    let wire = build_mls_app_msg(&alice_min, bob_dest, 42.0, &group_id, &ciphertext);
    let parsed = parse(&wire).expect("parse app_msg");
    verify(&parsed, &alice_min.public(), &wire).expect("alice sig");

    // Plaintext fields are empty (the plaintext travels inside the ciphertext).
    assert!(parsed.title.is_empty(), "title пусто");
    assert!(parsed.content.is_empty(), "content пусто");
    assert!(!parsed.kp_request);
    assert!(parsed.kp_response.is_none());
    assert!(parsed.mls_welcome.is_none());

    let app = parsed.group_msg.as_ref().expect("group_msg present");
    assert_eq!(app.group_id, group_id, "byte-exact gid roundtrip");
    assert_eq!(
        app.ciphertext, ciphertext,
        "byte-exact ciphertext roundtrip"
    );
}

#[test]
fn app_msg_oversized_ciphertext_dropped() {
    // Forward-compat / cap: if a sender by mistake passes a ct > cap,
    // the builder silently does NOT write the field (the caller gets app_msg=None
    // on receive — a defensive layer). The plaintext title/content are empty too,
    // so parse gives group_msg=None.
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let gid = vec![0u8; 32];
    let huge = vec![0xAAu8; (MAX_GROUP_MSG_BYTES + 1) as usize];
    let wire = build_mls_app_msg(&me, peer_dest, 1.0, &gid, &huge);
    let parsed = parse(&wire).expect("parse");
    assert!(parsed.group_msg.is_none(), "oversized ct dropped silently");
}

#[test]
fn app_msg_empty_gid_dropped() {
    // An empty gid makes no sense (group_id is always >0 in MLS) — the atomic pair
    // is dropped, parse gives group_msg=None.
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let ct = vec![1u8; 100];
    let wire = build_mls_app_msg(&me, peer_dest, 1.0, &[], &ct);
    let parsed = parse(&wire).expect("parse");
    assert!(parsed.group_msg.is_none(), "empty gid dropped silently");
}
