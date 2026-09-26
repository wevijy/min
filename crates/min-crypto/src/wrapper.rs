// SPDX-License-Identifier: Apache-2.0
//! C-S1a (wire-revision): external wrapper для Token (anti-downgrade, future-proof).
//!
//! Wire-layout (decision
//! 2026-05-24 «лучше для безопасности и функционала, не учитывая время»):
//!
//! ```text
//! [version(1) || flags(1) || wrapper_hmac(32) || Token{iv||ct||hmac}]
//!  \___________________ покрыто wrapper_hmac _____________________/
//! ```
//!
//! **Назначение.** Внешний контейнер вокруг inner [`crate::Token`] добавляет:
//! - `version` — algo-tag для wire-эволюции (закрывает SEC-12). Своей версии
//!   ratchet-пакеты не получили: едут под `WRAPPER_VERSION_V1`, различаясь `flags`;
//! - `flags` — резерв для future опций (identity-stamp — `F_HAS_IDENTITY_STAMP`);
//! - `wrapper_hmac` — anti-downgrade: атакующий не может подменить version
//!   на «слабый» алгоритм (HMAC сломается: он покрывает version, flags и inner Token).
//!
//! **Domain separation.** Wrapper-mac-key выводится HKDF'ом из того же base
//! derived_key, что и inner Token, через info=`min-wrapper-mac-v1` — это
//! гарантирует криптографически независимый ключ, не leaks inner Token HMAC
//! key и наоборот (Signal/MLS-style key separation).
//!
//! **Sans-io.** Чистая функция: ноль randomness (IV генерится внутри
//! Token::encrypt; version+flags задаёт caller).

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Текущая wire-версия Min wrapper'а (CC-3: atomic wire-bump).
pub const WRAPPER_VERSION_V1: u8 = 0x01;

/// Битовые маски `flags`-байта. Резерв на будущие опции.
pub mod flags {
    /// Зарезервировано для B-S3: identity-stamp в body wrapper'а (упаковка
    /// stamp на wire делегирована external-wrapper-flag после C1 clean-break).
    pub const F_HAS_IDENTITY_STAMP: u8 = 0b0000_0001;
    /// A-S1 (RATCHET-1): полезная нагрузка — сериализованный MLS
    /// `PrivateMessage` (см. `min-ratchet`). Outer Token шифрует на link-key,
    /// inner MLS шифрует ratchet'ом на per-message ключе.
    pub const F_MLS_APP_MESSAGE: u8 = 0b0000_0010;
    /// A-S3/A-S4: MLS handshake-сообщение (KeyPackage, Welcome, Commit).
    /// Wiring в `min-node` сделан — флаг ставится и разбирается в
    /// `ratchet_session` (см. `wrap_for_ratchet` / разбор входящего).
    pub const F_MLS_HANDSHAKE: u8 = 0b0000_0100;
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): маркер «следующий Resource на этом
    /// Link'е — рукопожатие», отправляется пустым `plain` непосредственно
    /// перед ADV. Нужен ТОЛЬКО для BUNDLE_REQUEST — единственной стадии,
    /// адресованной стороне, у которой ещё нет `dest_for_link` (см.
    /// `ratchet_session::accepts_resource_handshake`); RESPONSE_AND_KP и
    /// WELCOME уже находят её через штатный `dest_for_link`.
    pub const F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE: u8 = 0b0000_1000;
    // Future: F_PADDED, F_FRAGMENTED, F_COMPRESSED, ...
}

const VERSION_LEN: usize = 1;
const FLAGS_LEN: usize = 1;
const WRAPPER_HMAC_LEN: usize = 32;
/// Размер wrapper-header'а (version+flags+wrapper_hmac).
pub const WRAPPER_HEADER_LEN: usize = VERSION_LEN + FLAGS_LEN + WRAPPER_HMAC_LEN;

/// HKDF info для derive'а wrapper-mac-key. **Не менять** без wire-bump'а:
/// меняет mac-key всем существующим receiver'ам.
const WRAPPER_KDF_INFO: &[u8] = b"min-wrapper-mac-v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WrapperError {
    /// Слишком короткий буфер (меньше wrapper-header'а).
    #[error("wrapped slice too short: {got} < {min} bytes header")]
    TooShort { got: usize, min: usize },
    /// wrapper-HMAC не совпадает: tampered version/flags/inner-Token, либо
    /// неверный base_derived_key.
    #[error("wrapper HMAC mismatch (tampered version/flags/Token, or wrong wrapper key)")]
    BadHmac,
    /// Неизвестная wire-версия (forward-compat: новые версии добавлять явно).
    #[error("unknown wrapper version 0x{0:02x}")]
    UnknownVersion(u8),
}

/// Вывести wrapper-mac-key из base derived_key.
///
/// HKDF-Extract-and-Expand с domain-sep [`WRAPPER_KDF_INFO`] — wrapper-key
/// криптографически независим от inner-Token-key.
fn derive_wrapper_mac_key(base_derived_key: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, base_derived_key);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(WRAPPER_KDF_INFO, out.as_mut())
        .expect("HKDF-Expand 32 bytes < 255*HashLen");
    out
}

/// Посчитать wrapper-HMAC поверх version+flags+inner_token_bytes.
fn wrapper_hmac(
    mac_key: &[u8; 32],
    version: u8,
    flags: u8,
    token_bytes: &[u8],
) -> [u8; WRAPPER_HMAC_LEN] {
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("HMAC-SHA256 accepts any key length");
    mac.update(&[version, flags]);
    mac.update(token_bytes);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; WRAPPER_HMAC_LEN];
    out.copy_from_slice(&result);
    out
}

/// Wire-обёртка вокруг inner [`crate::Token`].
pub struct WireToken;

impl WireToken {
    /// Обернуть `token_bytes` (результат `Token::encrypt`) в Min wrapper.
    ///
    /// `base_derived_key` — тот же 64-байт ключ, что передаётся в
    /// `Token::from_derived_key_256` (wrapper-mac-key выводится HKDF'ом).
    pub fn wrap(token_bytes: &[u8], version: u8, flags: u8, base_derived_key: &[u8]) -> Vec<u8> {
        let mac_key = derive_wrapper_mac_key(base_derived_key);
        let mac = wrapper_hmac(&mac_key, version, flags, token_bytes);
        let mut out = Vec::with_capacity(WRAPPER_HEADER_LEN + token_bytes.len());
        out.push(version);
        out.push(flags);
        out.extend_from_slice(&mac);
        out.extend_from_slice(token_bytes);
        out
    }

    /// Развернуть Min wrapper. Constant-time HMAC compare.
    ///
    /// Возвращает `(version, flags, inner_token_bytes)`. Caller передаёт
    /// `inner_token_bytes` в `Token::decrypt` соответствующего этой `version`
    /// алгоритма.
    pub fn unwrap<'a>(
        wrapped: &'a [u8],
        base_derived_key: &[u8],
    ) -> Result<(u8, u8, &'a [u8]), WrapperError> {
        if wrapped.len() < WRAPPER_HEADER_LEN {
            return Err(WrapperError::TooShort {
                got: wrapped.len(),
                min: WRAPPER_HEADER_LEN,
            });
        }
        let version = wrapped[0];
        let flags = wrapped[1];
        let received_mac = &wrapped[2..2 + WRAPPER_HMAC_LEN];
        let token_bytes = &wrapped[WRAPPER_HEADER_LEN..];

        // Version-gate перед HMAC: unknown version отвергается явно (не как
        // BadHmac), чтобы парсер давал meaningful error caller'у вместо
        // generic «mac mismatch».
        if version != WRAPPER_VERSION_V1 {
            return Err(WrapperError::UnknownVersion(version));
        }

        let mac_key = derive_wrapper_mac_key(base_derived_key);
        let expected_mac = wrapper_hmac(&mac_key, version, flags, token_bytes);
        if expected_mac.ct_eq(received_mac).unwrap_u8() == 0 {
            return Err(WrapperError::BadHmac);
        }
        Ok((version, flags, token_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Token;

    fn sample_key() -> [u8; 64] {
        [0xABu8; 64]
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let key = sample_key();
        let token = Token::from_derived_key_256(&key);
        let plain = b"hello world";
        let token_bytes = token.encrypt(plain);
        let wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key);
        let (v, f, inner) = WireToken::unwrap(&wrapped, &key).unwrap();
        assert_eq!(v, WRAPPER_VERSION_V1);
        assert_eq!(f, 0);
        assert_eq!(inner, token_bytes);
        let recovered = token.decrypt(inner).unwrap();
        assert_eq!(recovered, plain);
    }

    #[test]
    fn wrapper_overhead_is_34_bytes() {
        let key = sample_key();
        let token = Token::from_derived_key_256(&key);
        let token_bytes = token.encrypt(b"x");
        let wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key);
        assert_eq!(wrapped.len(), token_bytes.len() + WRAPPER_HEADER_LEN);
        assert_eq!(WRAPPER_HEADER_LEN, 34);
    }

    #[test]
    fn flags_preserved_through_roundtrip() {
        let key = sample_key();
        let token_bytes = Token::from_derived_key_256(&key).encrypt(b"data");
        for flags in [0u8, 0x01, 0x80, 0xFF] {
            let wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, flags, &key);
            let (_, f, _) = WireToken::unwrap(&wrapped, &key).unwrap();
            assert_eq!(f, flags);
        }
    }

    #[test]
    fn unknown_version_rejected_before_hmac() {
        // Tampered version → UnknownVersion (НЕ BadHmac): version-gate first.
        let key = sample_key();
        let token_bytes = Token::from_derived_key_256(&key).encrypt(b"x");
        let mut wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key);
        wrapped[0] = 0xFFu8;
        assert_eq!(
            WireToken::unwrap(&wrapped, &key),
            Err(WrapperError::UnknownVersion(0xFF))
        );
    }

    #[test]
    fn tampered_flags_fails_hmac() {
        let key = sample_key();
        let token_bytes = Token::from_derived_key_256(&key).encrypt(b"x");
        let mut wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key);
        wrapped[1] = 0xAA;
        assert_eq!(
            WireToken::unwrap(&wrapped, &key),
            Err(WrapperError::BadHmac)
        );
    }

    #[test]
    fn tampered_inner_token_fails_hmac() {
        let key = sample_key();
        let token_bytes = Token::from_derived_key_256(&key).encrypt(b"x");
        let mut wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key);
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0x01;
        assert_eq!(
            WireToken::unwrap(&wrapped, &key),
            Err(WrapperError::BadHmac)
        );
    }

    #[test]
    fn tampered_wrapper_hmac_fails() {
        let key = sample_key();
        let token_bytes = Token::from_derived_key_256(&key).encrypt(b"x");
        let mut wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key);
        wrapped[5] ^= 0x01;
        assert_eq!(
            WireToken::unwrap(&wrapped, &key),
            Err(WrapperError::BadHmac)
        );
    }

    #[test]
    fn wrong_key_fails_hmac() {
        let key_a = sample_key();
        let key_b = [0xCDu8; 64];
        let token_bytes = Token::from_derived_key_256(&key_a).encrypt(b"x");
        let wrapped = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0, &key_a);
        assert_eq!(
            WireToken::unwrap(&wrapped, &key_b),
            Err(WrapperError::BadHmac)
        );
    }

    #[test]
    fn too_short_wrapped_rejected() {
        let key = sample_key();
        let short = vec![0u8; WRAPPER_HEADER_LEN - 1];
        assert!(matches!(
            WireToken::unwrap(&short, &key),
            Err(WrapperError::TooShort { .. })
        ));
    }

    #[test]
    fn wrapper_key_independent_from_token_key() {
        // wrapper-mac-key детерминирован от base, но криптографически
        // независим: НЕ равен ни signing_key (base[..32]), ни encryption_key
        // (base[32..]) inner Token'а.
        let key = sample_key();
        let mac_key = derive_wrapper_mac_key(&key);
        assert_ne!(*mac_key, key[..32]);
        assert_ne!(*mac_key, key[32..]);
    }

    #[test]
    fn empty_inner_token_handled() {
        // Edge: theoretically wrapper можно вызвать с empty inner — wrapper
        // должен это съесть и round-trip'нуть (хотя real Token::encrypt
        // никогда не даёт empty, это робастность parser'а).
        let key = sample_key();
        let wrapped = WireToken::wrap(&[], WRAPPER_VERSION_V1, 0, &key);
        let (v, f, inner) = WireToken::unwrap(&wrapped, &key).unwrap();
        assert_eq!(v, WRAPPER_VERSION_V1);
        assert_eq!(f, 0);
        assert!(inner.is_empty());
    }

    #[test]
    fn deterministic_wrap_for_same_inputs() {
        // wrap = pure function: тот же token_bytes + version + flags + key
        // → тот же wrapper output (caller-controlled randomness через IV в
        // Token::encrypt; здесь — детерминированность wrapper-слоя).
        let key = sample_key();
        let token_bytes = vec![0x42u8; 50];
        let a = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0x01, &key);
        let b = WireToken::wrap(&token_bytes, WRAPPER_VERSION_V1, 0x01, &key);
        assert_eq!(a, b);
    }
}
