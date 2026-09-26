// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F3 golden round-trip: реальный MLS KeyPackage из
//! `min_ratchet::Identity::keypackage()` едет туда-обратно через
//! `min_lxmf::build_kp_response` / `parse` byte-в-byte.
//!
//! Зачем: F3 в min-lxmf тестировался opaque-байтами (proxy). Этот тест —
//! «end-to-end типизированный» — запинивает: (a) реальный размер
//! KeyPackage по ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_
//! Ed25519` помещается в `MAX_KP_RESP_BYTES=3072`; (b) wire-роундтрип
//! не повреждает tls_codec-структуру (byte-equality). Type-correctness
//! KeyPackage'а проверяется на F4 на сайте `Session::add_member`.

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
    // Owner (Alice) шлёт kp_req к Bob; Bob отвечает kp_resp с реальным
    // KeyPackage из своего MLS-stack'а.
    let alice = PrivateIdentity::generate();
    let bob_min = PrivateIdentity::generate();

    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob_min);

    // Alice → Bob: kp_req (sanity-check; реальная семантика в F4).
    let req_wire = build_kp_request(&alice, bob_dest, 1.0);
    let req_msg = parse(&req_wire).expect("parse kp_req");
    assert!(req_msg.kp_request, "kp_req marker должен быть true");
    assert!(req_msg.kp_response.is_none());
    verify(&req_msg, &alice.public(), &req_wire).expect("alice sig");

    // Bob: генерирует свой MLS Identity + свежий KeyPackage.
    let bob_mls = Identity::from_min_identity(&bob_min).expect("mls identity");
    let kp_bytes = bob_mls.keypackage().expect("keypackage");

    // Запинить: реальный размер KP не превышает cap и достаточно мал
    // для single LXMF datapacket. Если ciphersuite позже сдвинется и
    // KP вырастет — этот assert упадёт раньше, чем sender path упрётся
    // в Resource-fallback. Тогда — пересмотреть `MAX_KP_RESP_BYTES`.
    assert!(
        (kp_bytes.len() as u64) <= MAX_KP_RESP_BYTES,
        "реальный KP ({} байт) превышает cap ({}) — пересмотреть cap или \
         перевести kp_resp на Resource-over-Link",
        kp_bytes.len(),
        MAX_KP_RESP_BYTES,
    );

    // Bob → Alice: kp_resp с реальными tls_codec-байтами.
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
