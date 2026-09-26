// SPDX-License-Identifier: Apache-2.0
//! A-S4-group-wire S1 golden + canary: запинить, что групповой MLS-путь
//! (`min:mls_*` + app-msg) едет на wire под WIRE-CRYPTO-2 suite
//! (XChaCha20-Poly1305, suite-tag `0x02`) и что downgrade/tamper режется
//! fail-closed.
//!
//! Контекст: реальный send-path для всех `min:mls_*` сообщений —
//! `send_opportunistic` → `min_crypto::encrypt` (identity-envelope,
//! флипнут на XChaCha20-Poly1305 AEAD в WIRE-CRYPTO-2 S3 `1d81706`).
//! Эти тесты пинят, что групповой путь наследует ту же suite + hard
//! cutover (а не остаточный AES-256-CBC). Golden здесь = структурный
//! (suite-tag + layout) + send→wire→receive round-trip; byte-exact
//! KAT невозможен (ephemeral X25519 + random 192-бит nonce per-msg).
//!
//! Зеркалит реальный send-path:
//!   build_mls_* → signed_lxmf → min_crypto::encrypt(recipient_pub, ·)
//!     → DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
//!   ── wire ──
//!   DataPacket::from_bytes → min_crypto::decrypt(me, encrypted_token)

use min_crypto::suite::{SUITE_TAG_CLASSIC_RNS_CBC, SUITE_TAG_XCHACHA_PQ_HYBRID};
use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_mls_app_msg, build_mls_commit, build_mls_welcome, parse, verify};
use min_packet::{DataPacket, CONTEXT_NONE};

/// Длина ephemeral X25519 pub-префикса в identity-envelope.
const EPHEMERAL_PUB_LEN: usize = 32;
/// Offset suite-tag байта в envelope (`eph_pub(32) || suite_tag(1) || …`).
const SUITE_TAG_OFFSET: usize = EPHEMERAL_PUB_LEN;
/// Минимум: eph_pub(32) + suite(1) + nonce(24) + tag(16).
const MIN_GROUP_ENVELOPE_LEN: usize = EPHEMERAL_PUB_LEN + 1 + 24 + 16;

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Запинить, что `signed_lxmf` (готовое `min:mls_*` сообщение) после
/// реального send→wire→receive цикла: (a) запечатан под suite-tag `0x02`;
/// (b) имеет ожидаемый envelope-layout; (c) расшифровывается byte-exact.
/// Возвращает восстановленный plaintext для дополнительных проверок.
fn assert_group_wire_on_new_suite(
    sender: &PrivateIdentity,
    recipient: &PrivateIdentity,
    signed_lxmf: &[u8],
    label: &str,
) -> Vec<u8> {
    let recipient_dest = lxmf_dest(recipient);

    // send-path seal (зеркало send_opportunistic / build_lxmf_channel_datapacket).
    let envelope = min_crypto::encrypt(&recipient.public(), signed_lxmf);

    // (a) golden wire-format: suite-tag = XChaCha (НЕ legacy AES-CBC).
    assert!(
        envelope.len() >= MIN_GROUP_ENVELOPE_LEN,
        "{label}: envelope {} < минимум {MIN_GROUP_ENVELOPE_LEN}",
        envelope.len(),
    );
    assert_eq!(
        envelope[SUITE_TAG_OFFSET], SUITE_TAG_XCHACHA_PQ_HYBRID,
        "{label}: групповой wire ОБЯЗАН нести suite-tag 0x02 (XChaCha20-Poly1305), \
         а не остаточный AES-256-CBC",
    );

    // (b) полный DataPacket wire round-trip (send → receive).
    let pkt = DataPacket::new(recipient_dest, envelope, CONTEXT_NONE);
    let wire = pkt.to_bytes();
    let parsed_pkt = DataPacket::from_bytes(&wire).expect("DataPacket parse");

    // (c) receive-path open: byte-exact восстановление signed_lxmf.
    let plain = min_crypto::decrypt(recipient, &parsed_pkt.encrypted_token)
        .unwrap_or_else(|e| panic!("{label}: decrypt после wire round-trip упал: {e}"));
    assert_eq!(
        plain, signed_lxmf,
        "{label}: signed_lxmf byte-exact после send→wire→receive",
    );

    // Восстановленное сообщение всё ещё валидно подписано отправителем.
    let reparsed = parse(&plain).unwrap_or_else(|e| panic!("{label}: re-parse: {e:?}"));
    verify(&reparsed, &sender.public(), &plain)
        .unwrap_or_else(|e| panic!("{label}: подпись отправителя не верифицируется: {e:?}"));

    plain
}

#[test]
fn mls_app_msg_wire_on_xchacha_suite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let group_id = [0x11u8; 32];
    let ciphertext = vec![0xABu8; 200]; // synthetic MLS PrivateMessage
    let signed = build_mls_app_msg(&alice, bob_dest, 42.0, &group_id, &ciphertext);

    let plain = assert_group_wire_on_new_suite(&alice, &bob, &signed, "mls_app_msg");

    // app-msg-специфика: group_msg доезжает byte-exact внутри envelope.
    let parsed = parse(&plain).expect("parse");
    let app = parsed.group_msg.as_ref().expect("group_msg present");
    assert_eq!(app.group_id, group_id, "gid byte-exact через wire");
    assert_eq!(app.ciphertext, ciphertext, "ct byte-exact через wire");
}

#[test]
fn mls_welcome_wire_on_xchacha_suite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let welcome_bytes = vec![0xC3u8; 512]; // synthetic MLS Welcome
    let signed = build_mls_welcome(&alice, bob_dest, 7.0, &welcome_bytes).expect("fits the cap");

    let plain = assert_group_wire_on_new_suite(&alice, &bob, &signed, "mls_welcome");
    let parsed = parse(&plain).expect("parse");
    assert!(parsed.mls_welcome.is_some(), "welcome доезжает через wire");
}

#[test]
fn mls_commit_wire_on_xchacha_suite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let commit_bytes = vec![0x5Au8; 256]; // synthetic MLS Commit
    let signed = build_mls_commit(&alice, bob_dest, 9.0, &commit_bytes).expect("fits the cap");

    // commit едет тем же запечатанным путём; pin = suite + round-trip.
    assert_group_wire_on_new_suite(&alice, &bob, &signed, "mls_commit");
}

/// Canary/cutover: групповой wire наследует hard-cutover S3 — downgrade на
/// legacy `0x01`, unknown suite-tag и tamper режутся fail-closed (Err, не
/// паника, не plaintext).
#[test]
fn mls_group_wire_rejects_downgrade_and_tamper() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let signed = build_mls_app_msg(&alice, bob_dest, 3.0, &[0x09u8; 32], &[0xCDu8; 80]);
    let envelope = min_crypto::encrypt(&bob.public(), &signed);

    // Sanity: чистый envelope расшифровывается.
    assert!(
        min_crypto::decrypt(&bob, &envelope).is_ok(),
        "чистый групповой envelope должен расшифровываться",
    );

    // (1) downgrade на legacy AES-CBC suite-tag 0x01 → fail-closed.
    let mut legacy = envelope.clone();
    legacy[SUITE_TAG_OFFSET] = SUITE_TAG_CLASSIC_RNS_CBC;
    assert!(
        min_crypto::decrypt(&bob, &legacy).is_err(),
        "legacy suite-tag 0x01 ОБЯЗАН быть отвергнут fail-closed (anti-downgrade)",
    );

    // (2) unknown suite-tag → fail-closed.
    let mut unknown = envelope.clone();
    unknown[SUITE_TAG_OFFSET] = 0x7F;
    assert!(
        min_crypto::decrypt(&bob, &unknown).is_err(),
        "unknown suite-tag ОБЯЗАН быть отвергнут fail-closed",
    );

    // (3) tamper последнего байта (Poly1305 tag) → AEAD reject.
    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        min_crypto::decrypt(&bob, &tampered).is_err(),
        "tampered групповой ciphertext ОБЯЗАН быть отвергнут (Poly1305)",
    );

    // (4) чужой получатель не расшифрует (привязка к ключу).
    let mallory = PrivateIdentity::generate();
    assert!(
        min_crypto::decrypt(&mallory, &envelope).is_err(),
        "чужой identity не должен расшифровать групповой envelope",
    );
}
