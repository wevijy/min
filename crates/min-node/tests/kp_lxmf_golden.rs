// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F3 golden round-trip: a real MLS KeyPackage from
//! `min_ratchet::Identity::keypackage()` travels back and forth through
//! `min_lxmf::build_kp_response` / `parse` byte-for-byte.
//!
//! Why: F3 in min-lxmf was tested with opaque bytes (a proxy). This test is
//! an 'end-to-end typed' one — it pins: (a) the real size of a
//! KeyPackage under ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_
//! Ed25519` fits into `MAX_KP_RESP_BYTES=3072`; (b) the wire round-trip
//! does not corrupt the tls_codec structure (byte-equality). The type-correctness
//! of the KeyPackage is checked in F4 at the site `Session::add_member`.

use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_kp_request, build_kp_response, parse, verify, MAX_KP_RESP_BYTES};
use min_ratchet::Identity;

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

#[test]
fn kp_response_roundtrip_with_real_keypackage() {
    // Owner (Alice) sends kp_req to Bob; Bob answers kp_resp with the real
    // KeyPackage from its own MLS stack.
    let alice = PrivateIdentity::generate();
    let bob_min = PrivateIdentity::generate();

    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob_min);

    // Alice → Bob: kp_req (sanity check; the real semantics are in F4).
    let req_wire = build_kp_request(&alice, bob_dest, 1.0);
    let req_msg = parse(&req_wire).expect("parse kp_req");
    assert!(req_msg.kp_request, "kp_req marker должен быть true");
    assert!(req_msg.kp_response.is_none());
    verify(&req_msg, &alice.public(), &req_wire).expect("alice sig");

    // Bob: generates its own MLS Identity + a fresh KeyPackage.
    let bob_mls = Identity::from_min_identity(&bob_min).expect("mls identity");
    let kp_bytes = bob_mls.keypackage().expect("keypackage");

    // Pin: the real KP size does not exceed the cap and is small enough
    // for a single LXMF datapacket. If the ciphersuite later shifts and
    // the KP grows — this assert will fail earlier than the sender path hits
    // the Resource fallback. Then — reconsider `MAX_KP_RESP_BYTES`.
    assert!(
        (kp_bytes.len() as u64) <= MAX_KP_RESP_BYTES,
        "реальный KP ({} байт) превышает cap ({}) — пересмотреть cap или \
         перевести kp_resp на Resource-over-Link",
        kp_bytes.len(),
        MAX_KP_RESP_BYTES,
    );

    // Bob → Alice: kp_resp with the real tls_codec bytes.
    let resp_wire = build_kp_response(&bob_min, alice_dest, 2.0, &kp_bytes);
    let resp_msg = parse(&resp_wire).expect("parse kp_resp");
    assert!(!resp_msg.kp_request, "не должно быть request marker'а");
    let received_kp = resp_msg
        .kp_response
        .as_deref()
        .expect("kp_response present");
    assert_eq!(received_kp, kp_bytes.as_slice(), "byte-exact roundtrip");
    verify(&resp_msg, &bob_min.public(), &resp_wire).expect("bob sig");
}
