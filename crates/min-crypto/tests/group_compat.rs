//! GROUP-destination crypto cross-test — byte-exact против golden из
//! РЕАЛЬНОГО python-rns 1.2.5. Шаг 7 (Каналы/Группы) тонкий клин S-CH1.
//!
//! Источник: `tests/interop/group_vectors.json`, сгенерирован
//! `tests/interop/gen_group_vectors.py`. КОРРЕКЦИЯ feasibility-дока:
//! GROUP encrypt/decrypt = ЧИСТЫЙ `Token(psk)` (`Destination.py:601-653`,
//! НЕТ HKDF/ratchet/context); PSK = сырой ключ Token (`Token.py:52-72`:
//! len64→AES-256, len32→AES-128). Адрес GROUP == SINGLE (PSK ортогонален).
//!
//! Проектный wire red-line: self-consistent Rust-тесты НЕдостаточны —
//! авторитет = что эмитит реальный python-rns (урок SEC-2). Этот тест
//! доказывает: `min-crypto::Token::from_derived_key(psk)` БЕЗ нового
//! кода уже байт-совместим с GROUP-destination wire python-rns.

use min_crypto::{GroupSecret, Token, TokenError, GROUP_SECRET_LEN};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/group_vectors.json");

fn hexd(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("hex string at {key}")))
        .unwrap_or_else(|_| panic!("decode hex at {key}"))
}

fn iv16(v: &Value, key: &str) -> [u8; 16] {
    let raw = hexd(v, key);
    assert_eq!(raw.len(), 16, "IV must be 16 bytes at {key}");
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&raw);
    iv
}

#[test]
fn group_crypto_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse group_vectors.json");

    // (0) Системные константы залочены против python (Token.py:52-72):
    //     PSK 64B ⇒ AES-256, 32B ⇒ AES-128 — связь константы с поведением.
    assert_eq!(root["aes256_key_len"].as_u64().unwrap(), 64);
    assert_eq!(root["aes128_key_len"].as_u64().unwrap(), 32);
    // SEC-11: 64-байт ⇒ type-enforced AES-256 (новый красно-линейный
    // конструктор). 32-байт ⇒ только legit fallback-конструктор.
    assert_eq!(
        format!("{:?}", Token::from_derived_key_256(&[0u8; 64]).mode()),
        "Aes256Cbc",
        "PSK 64B должен дать AES-256 (Token.py:67-70)"
    );
    assert_eq!(
        format!("{:?}", Token::from_derived_key_decrypt_fallback(&[0u8; 32]).unwrap().mode()),
        "Aes128Cbc",
        "PSK 32B должен дать AES-128 (Token.py:62-65)"
    );

    // (1) Детерминированный encrypt: фикс. IV ⇒ байт-в-байт == python.
    let dets = root["deterministic"].as_array().expect("deterministic array");
    assert!(!dets.is_empty());
    for (idx, v) in dets.iter().enumerate() {
        let psk = hexd(v, "psk_hex");
        let iv = iv16(v, "iv_hex");
        let pt = hexd(v, "plaintext_hex");
        let expected = hexd(v, "token_hex");
        let aes = v["aes"].as_u64().unwrap();

        let token = Token::from_derived_key_decrypt_fallback(&psk).expect("psk → Token");
        assert_eq!(
            hex::encode(token.encrypt_with_iv(&pt, iv)),
            hex::encode(&expected),
            "deterministic[{idx}] encrypt mismatch (aes={aes}, pt_len={})",
            pt.len()
        );
        assert_eq!(
            token.decrypt(&expected).expect("decrypt own"),
            pt,
            "deterministic[{idx}] decrypt roundtrip"
        );
    }

    // (2) Decrypt-направление: токены реального `Token(psk).encrypt`
    //     (random IV) — Rust обязан восстановить ровно plaintext.
    let decs = root["decrypt"].as_array().expect("decrypt array");
    assert!(!decs.is_empty());
    for (idx, v) in decs.iter().enumerate() {
        let psk = hexd(v, "psk_hex");
        let pt = hexd(v, "plaintext_hex");
        let token = hexd(v, "token_hex");
        assert_eq!(
            Token::from_derived_key_decrypt_fallback(&psk).unwrap().decrypt(&token).expect("decrypt python wire"),
            pt,
            "decrypt[{idx}] python-wire mismatch"
        );
    }

    // (3) End-to-end якорь коррекции: токены РЕАЛЬНОГО
    //     `Destination(IN,GROUP).encrypt` дешифруются ЧИСТЫМ
    //     `min-crypto::Token` ⇒ GROUP-wire == Token(psk)-wire.
    let gdd = root["group_dest_decrypt"].as_array().expect("group_dest_decrypt array");
    assert!(!gdd.is_empty());
    for (idx, v) in gdd.iter().enumerate() {
        let psk = hexd(v, "psk_hex");
        let pt = hexd(v, "plaintext_hex");
        let token = hexd(v, "token_hex");
        assert_eq!(
            Token::from_derived_key_decrypt_fallback(&psk).unwrap().decrypt(&token).expect("decrypt GROUP-dest wire"),
            pt,
            "group_dest_decrypt[{idx}]: GROUP-destination токен != Token(psk) wire \
             (если падает — feasibility-коррекция НЕВЕРНА, стоп)"
        );
    }
}

/// S-CH2: zeroizing-обёртка `GroupSecret` обязана быть wire-верна
/// тому же golden — расшифровывает токены РЕАЛЬНОГО
/// `Destination(IN,GROUP).encrypt` (не только сырой Token).
#[test]
fn group_secret_decrypts_real_group_dest_wire() {
    let root: Value = serde_json::from_str(VECTORS).unwrap();
    let gdd = root["group_dest_decrypt"].as_array().unwrap();
    let mut checked = 0usize;
    for (idx, v) in gdd.iter().enumerate() {
        // GroupSecret = AES-256/64B (red-line каналов); 128-векторы
        // покрывают сырой Token (тест выше), не канало-секрет.
        if v["aes"].as_u64().unwrap() != 256 {
            continue;
        }
        let psk = hexd(v, "psk_hex");
        let pt = hexd(v, "plaintext_hex");
        let token = hexd(v, "token_hex");

        let secret = GroupSecret::from_bytes(&psk).expect("64B PSK");
        assert_eq!(
            secret.token().decrypt(&token).expect("GroupSecret decrypt GROUP wire"),
            pt,
            "group_dest_decrypt[{idx}]: GroupSecret разошёлся с python-rns GROUP"
        );
        checked += 1;
    }
    assert!(checked >= 2, "ожидались ≥2 AES-256 GROUP-вектора, было {checked}");
}

/// `GroupSecret::from_bytes` принимает ровно 64 байта; иная длина —
/// ошибка, а не молчаливое усечение/паника.
#[test]
fn group_secret_rejects_wrong_length() {
    assert_eq!(GROUP_SECRET_LEN, 64);
    assert!(GroupSecret::from_bytes(&[0u8; 64]).is_ok());
    assert!(matches!(
        GroupSecret::from_bytes(&[0u8; 32]),
        Err(TokenError::InvalidKeyLength(32))
    ));
    assert!(matches!(
        GroupSecret::from_bytes(&[0u8; 63]),
        Err(TokenError::InvalidKeyLength(63))
    ));
    // Debug не должен светить секрет.
    let s = GroupSecret::from_bytes(&[0xABu8; 64]).unwrap();
    assert_eq!(format!("{s:?}"), "GroupSecret(<redacted 64B>)");
}

/// Негатив-инвариант поверх golden: подделанный HMAC = ошибка
/// (зеркало python `Token.verify_hmac` → `ValueError`, Token.py:77-84),
/// а не молчаливый возврат мусора.
#[test]
fn tampered_group_token_rejected() {
    let root: Value = serde_json::from_str(VECTORS).unwrap();
    let v = &root["deterministic"][1];
    let psk = hexd(v, "psk_hex");
    let mut token = hexd(v, "token_hex");
    let last = token.len() - 1;
    token[last] ^= 0x01; // флип 1 бита в HMAC-хвосте

    let token_obj = Token::from_derived_key_decrypt_fallback(&psk).unwrap();
    assert!(
        matches!(token_obj.decrypt(&token), Err(TokenError::BadHmac)),
        "подделанный токен обязан → BadHmac, а не plaintext/иную ошибку"
    );
}
