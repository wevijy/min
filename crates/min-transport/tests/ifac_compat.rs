// SPDX-License-Identifier: Apache-2.0
//! IFAC cross-test — byte-exact против golden из РЕАЛЬНОГО python-rns 1.2.5.
//!
//! Источник векторов: `tests/interop/ifac_vectors.json` (committed `577c9e2`),
//! сгенерирован `tests/interop/gen_ifac_vectors.py` (TX/RX loops verbatim
//! `RNS/Transport.py:1038-1075/1384-1420`, KDF `Reticulum.py:898-915`).
//!
//! **C-S4 (2026-05-24, решение CC-1): legacy-regression.** Тесты
//! сохраняются как доказательство, что байт-точная RNS-совместимость когда-то
//! была реализована корректно. Новый код Min'а НЕ держим byte-exact против
//! python-rns: clean break is recorded as decision
//! CC-1; будущая bridge к чужим mesh-протоколам решается отдельно.

use min_identity::PrivateIdentity;
use min_transport::ifac::{
    apply_inbound, apply_outbound, derive_ifac_key, unwrap_inbound, wrap_outbound, IfacContext,
};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/ifac_vectors.json");

/// JSON `null` → `None`, строка → `Some(&str)` (поля network_name/passphrase).
fn opt_str(v: &Value) -> Option<&str> {
    if v.is_null() {
        None
    } else {
        Some(v.as_str().expect("string or null"))
    }
}

#[test]
fn ifac_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse ifac_vectors.json");
    let vectors = root["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 5, "expected 5 golden vectors");

    for (idx, v) in vectors.iter().enumerate() {
        let network_name = opt_str(&v["network_name"]);
        let passphrase = opt_str(&v["passphrase"]);
        let ifac_size = v["ifac_size"].as_u64().expect("ifac_size") as usize;
        let ifac_key_hex = v["ifac_key"].as_str().expect("ifac_key");
        let ifac_token_hex = v["ifac_token"].as_str().expect("ifac_token");
        let input_packet = hex::decode(v["input_packet"].as_str().unwrap()).unwrap();
        let wrapped_expected = hex::decode(v["wrapped"].as_str().unwrap()).unwrap();

        // (1) KDF-цепочка (без Ed25519) — самая узкая поверхность отказа.
        let ifac_key = derive_ifac_key(network_name, passphrase);
        assert_eq!(
            hex::encode(ifac_key),
            ifac_key_hex,
            "vec[{idx}] derive_ifac_key mismatch (net={network_name:?} pass={passphrase:?})"
        );

        // (2) Ed25519 RNS↔dalek паритет — ЭМПИРИЧЕСКОЕ доказательство, не допущение.
        let ident = PrivateIdentity::from_private_bytes(&ifac_key);
        let sig = ident.sign(&input_packet);
        let token = &sig[64 - ifac_size..];
        assert_eq!(
            hex::encode(token),
            ifac_token_hex,
            "vec[{idx}] ifac_token (sign parity) mismatch — RNS Ed25519 != dalek?"
        );

        // (3) wrap byte-exact.
        let wrapped = wrap_outbound(&input_packet, &ifac_key, ifac_size);
        assert_eq!(
            hex::encode(&wrapped),
            hex::encode(&wrapped_expected),
            "vec[{idx}] wrap_outbound mismatch"
        );

        // (4) round-trip: unwrap восстанавливает оригинал.
        let recovered = unwrap_inbound(&wrapped_expected, &ifac_key, ifac_size);
        assert_eq!(
            recovered.as_deref(),
            Some(input_packet.as_slice()),
            "vec[{idx}] unwrap_inbound round-trip failed"
        );

        // (5) негатив: порча байта payload → HMAC-verify fail → None.
        let mut tampered = wrapped_expected.clone();
        tampered[2 + ifac_size + 1] ^= 0xFF; // чистый payload-регион (не byte 0)
        assert_eq!(
            unwrap_inbound(&tampered, &ifac_key, ifac_size),
            None,
            "vec[{idx}] tampered payload must be rejected"
        );

        // (6) non-IFAC трафик (high bit снят) — отказ ДО verify.
        let mut no_flag = wrapped_expected.clone();
        no_flag[0] &= 0x7F;
        assert_eq!(
            unwrap_inbound(&no_flag, &ifac_key, ifac_size),
            None,
            "vec[{idx}] non-IFAC frame must be rejected"
        );
    }
}

/// Slice 3 pure-seam: `IfacContext` + `apply_outbound`/`apply_inbound`.
/// Тестируем ВОДОПРОВОД (None-passthrough/round-trip/mismatch), НЕ крипто
/// (она покрыта golden-тестом выше — advisor: тест держать узким).
#[test]
fn ifac_context_apply_wiring() {
    let plain = b"\x21\x00hello-min-packet-payload".to_vec(); // bit7 byte0 = 0

    // None ⇒ passthrough, wire-идентично (backward-compat red-line).
    assert_eq!(apply_outbound(None, &plain).as_ref(), plain.as_slice());
    assert_eq!(apply_inbound(None, plain.clone()), Some(plain.clone()));

    // Same-segment контекст: round-trip восстанавливает оригинал.
    let alpha = IfacContext::new(Some("alpha-net"), Some("pw"), 16);
    let wrapped = apply_outbound(Some(&alpha), &plain).into_owned();
    assert_ne!(wrapped, plain, "IFAC должен изменить байты");
    assert_eq!(
        apply_inbound(Some(&alpha), wrapped.clone()),
        Some(plain.clone()),
        "same-segment round-trip"
    );

    // Mismatch-сегмент (другой ключ) ⇒ membership-gate отбрасывает.
    let beta = IfacContext::new(Some("beta-net"), Some("pw"), 16);
    assert_eq!(
        apply_inbound(Some(&beta), wrapped.clone()),
        None,
        "чужой IFAC-сегмент должен быть отброшен"
    );

    // IFAC-нода получает non-IFAC кадр (нет 0x80) ⇒ отброс.
    assert_eq!(
        apply_inbound(Some(&alpha), plain.clone()),
        None,
        "non-IFAC кадр на IFAC-ноде отбрасывается"
    );

    // Honest passthrough: non-IFAC нода (None) на IFAC-кадр — отдаёт как есть
    // (drop garbled происходит дальше в panic-safe try_parse_packet, не тут).
    assert_eq!(apply_inbound(None, wrapped.clone()), Some(wrapped));
}
