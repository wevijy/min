// SPDX-License-Identifier: Apache-2.0
//! A-S4-group-wire S2 golden + canary: запинить, что канальный путь
//! (модель A — `min:channel` fan-out / owner-relay) наследует ту же
//! WIRE-CRYPTO-2 suite (XChaCha20-Poly1305, suite-tag `0x02`), что и
//! групповой MLS-путь (S1), и что downgrade/tamper режется fail-closed.
//!
//! Verify-first (D2 2026-06-30): channel-post НЕ имеет своего wire-форка.
//! Все три send-сайта строят подписанный LXMF (`build_channel_post` /
//! `build_channel_post_relayed`) и шифруют его `min_crypto::encrypt`
//! (identity-envelope) к каждому получателю: `sender::build_lxmf_channel_
//! datapacket` (C-S1 direct fan-out) и `node.rs` owner re-fanout (×2,
//! `build_channel_post_relayed`). `min-node::sender` импортирует
//! `min_crypto::encrypt as identity_encrypt`, т.е. тот же примитив, что
//! флипнут на XChaCha в WIRE-CRYPTO-2 S3 (`1d81706`). S2 = no-op verify:
//! канал наследует suite автоматически, отдельного форка нет — этот тест
//! пинит инвариант на wire-уровне.
//!
//! Зеркалит реальный send-path:
//!   build_channel_post[_relayed] → min_crypto::encrypt(recipient_pub, ·)
//!     → DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
//!   ── wire ──
//!   DataPacket::from_bytes → min_crypto::decrypt(me, encrypted_token)

use min_crypto::suite::{SUITE_TAG_CLASSIC_RNS_CBC, SUITE_TAG_XCHACHA_PQ_HYBRID};
use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_channel_post, build_channel_post_relayed, parse, verify};
use min_packet::{DataPacket, CONTEXT_NONE};

/// Длина ephemeral X25519 pub-префикса в identity-envelope.
const EPHEMERAL_PUB_LEN: usize = 32;
/// Offset suite-tag байта в envelope (`eph_pub(32) || suite_tag(1) || …`).
const SUITE_TAG_OFFSET: usize = EPHEMERAL_PUB_LEN;
/// Минимум: eph_pub(32) + suite(1) + nonce(24) + tag(16).
const MIN_CHANNEL_ENVELOPE_LEN: usize = EPHEMERAL_PUB_LEN + 1 + 24 + 16;

/// roster_id в hex — ровно `ROSTER_ID_HEX_LEN`=32 hex-символа (16B id),
/// как `roster_create` отдаёт UI; иная длина ⇒ parse дропает min:channel.
const ROSTER_ID_HEX: &str = "11223344556677889900aabbccddeeff";

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Запинить, что подписанный channel-post `signed_lxmf` после реального
/// send→wire→receive цикла: (a) запечатан под suite-tag `0x02`; (b) имеет
/// ожидаемый envelope-layout; (c) расшифровывается byte-exact; (d) подпись
/// отправителя верифицируется. Возвращает восстановленный plaintext.
fn assert_channel_wire_on_new_suite(
    sender: &PrivateIdentity,
    recipient: &PrivateIdentity,
    signed_lxmf: &[u8],
    label: &str,
) -> Vec<u8> {
    let recipient_dest = lxmf_dest(recipient);

    // send-path seal (зеркало build_lxmf_channel_datapacket / owner re-fanout).
    let envelope = min_crypto::encrypt(&recipient.public(), signed_lxmf);

    // (a) golden wire-format: suite-tag = XChaCha (НЕ legacy AES-CBC).
    assert!(
        envelope.len() >= MIN_CHANNEL_ENVELOPE_LEN,
        "{label}: envelope {} < минимум {MIN_CHANNEL_ENVELOPE_LEN}",
        envelope.len(),
    );
    assert_eq!(
        envelope[SUITE_TAG_OFFSET], SUITE_TAG_XCHACHA_PQ_HYBRID,
        "{label}: канальный wire ОБЯЗАН нести suite-tag 0x02 (XChaCha20-Poly1305), \
         наследуя ту же suite, что групповой путь — а не остаточный AES-256-CBC",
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

    // (d) восстановленный post всё ещё валидно подписан отправителем
    //     (C-S2 receive-side требует source == roster.owner; подпись — база).
    let reparsed = parse(&plain).unwrap_or_else(|e| panic!("{label}: re-parse: {e:?}"));
    verify(&reparsed, &sender.public(), &plain)
        .unwrap_or_else(|e| panic!("{label}: подпись отправителя не верифицируется: {e:?}"));

    plain
}

#[test]
fn channel_post_wire_on_xchacha_suite() {
    let owner = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let member_dest = lxmf_dest(&member);

    let content = b"hello channel under new suite";
    let signed = build_channel_post(&owner, member_dest, 17.0, content, ROSTER_ID_HEX);

    let plain = assert_channel_wire_on_new_suite(&owner, &member, &signed, "channel_post");

    // channel-специфика: roster-метка + content доезжают byte-exact внутри envelope.
    let parsed = parse(&plain).expect("parse");
    assert_eq!(
        parsed.channel_id.as_deref(),
        Some(ROSTER_ID_HEX),
        "roster_id_hex (min:channel) byte-exact через wire",
    );
    assert_eq!(parsed.content, content, "content byte-exact через wire");
}

#[test]
fn channel_post_relayed_wire_on_xchacha_suite() {
    // owner re-fanout: пост от автора `author`, пересылаемый owner'ом члену.
    let owner = PrivateIdentity::generate();
    let author = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let member_dest = lxmf_dest(&member);
    // rel_from = Ed25519 pubkey hex (ровно REL_FROM_HEX_LEN=64 hex);
    // builder отбрасывает min:rel_from при иной длине ⇒ берём 32B sign-pub.
    let author_hex = hex::encode(author.public().sign_pub_bytes());

    let content = b"relayed post under new suite";
    let signed = build_channel_post_relayed(
        &owner,
        member_dest,
        18.0,
        content,
        ROSTER_ID_HEX,
        &author_hex,
    );

    let plain = assert_channel_wire_on_new_suite(&owner, &member, &signed, "channel_post_relayed");

    let parsed = parse(&plain).expect("parse");
    assert_eq!(
        parsed.channel_id.as_deref(),
        Some(ROSTER_ID_HEX),
        "roster_id_hex (min:channel) byte-exact через wire (relayed)",
    );
    assert_eq!(
        parsed.relayed_from.as_deref(),
        Some(author_hex.as_str()),
        "rel_from-атрибуция byte-exact через wire",
    );
    assert_eq!(
        parsed.content, content,
        "content byte-exact через wire (relayed)"
    );
}

/// Canary/cutover: канальный wire наследует hard-cutover S3 — downgrade на
/// legacy `0x01`, unknown suite-tag и tamper режутся fail-closed (Err, не
/// паника, не plaintext).
#[test]
fn channel_post_wire_rejects_downgrade_and_tamper() {
    let owner = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let member_dest = lxmf_dest(&member);

    let signed = build_channel_post(&owner, member_dest, 4.0, b"canary", ROSTER_ID_HEX);
    let envelope = min_crypto::encrypt(&member.public(), &signed);

    // Sanity: чистый envelope расшифровывается.
    assert!(
        min_crypto::decrypt(&member, &envelope).is_ok(),
        "чистый канальный envelope должен расшифровываться",
    );

    // (1) downgrade на legacy AES-CBC suite-tag 0x01 → fail-closed.
    let mut legacy = envelope.clone();
    legacy[SUITE_TAG_OFFSET] = SUITE_TAG_CLASSIC_RNS_CBC;
    assert!(
        min_crypto::decrypt(&member, &legacy).is_err(),
        "legacy suite-tag 0x01 ОБЯЗАН быть отвергнут fail-closed (anti-downgrade)",
    );

    // (2) unknown suite-tag → fail-closed.
    let mut unknown = envelope.clone();
    unknown[SUITE_TAG_OFFSET] = 0x7F;
    assert!(
        min_crypto::decrypt(&member, &unknown).is_err(),
        "unknown suite-tag ОБЯЗАН быть отвергнут fail-closed",
    );

    // (3) tamper последнего байта (Poly1305 tag) → AEAD reject.
    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        min_crypto::decrypt(&member, &tampered).is_err(),
        "tampered канальный ciphertext ОБЯЗАН быть отвергнут (Poly1305)",
    );

    // (4) чужой получатель не расшифрует (привязка к ключу).
    let mallory = PrivateIdentity::generate();
    assert!(
        min_crypto::decrypt(&mallory, &envelope).is_err(),
        "чужой identity не должен расшифровать канальный envelope",
    );
}
