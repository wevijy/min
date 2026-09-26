// SPDX-License-Identifier: Apache-2.0
//! WIRE-CRYPTO-2 S1 — crypto-suite tag (SEC-12 crypto-agility, hard cutover).
//!
//! Каждый AEAD-конверт wire-слоя (Identity-envelope / Link-session / GROUP-PSK /
//! propagation) после cutover'а начинается с одного `suite_tag`-байта и **этот же
//! байт — первое поле AAD** на каждом сайте (P0-B, advisor-frozen 2026-06-23):
//!
//! ```text
//! envelope = [ suite_tag(1) || <suite-specific body> ]
//! AAD      = [ suite_tag(1) || <site-specific context> || nonce ]
//! ```
//!
//! Привязка `suite_tag` в AAD = anti-downgrade: атакующий не может подменить
//! tag на «слабый» suite, не сломав AEAD-тег (тот же приём, что `wrapper_hmac`
//! над `version` в `wrapper.rs`). Декодер диспетчеризует по tag'у
//! **fail-closed**: неизвестный или legacy-байт ⇒ `Err`, не молчаливый
//! mis-parse. Урок v5↔v6 (2026-06-01): `source_hash` сменил смысл
//! (identity-hash → delivery-dest) без метки на проводе, сборки до и после
//! правки перестали понимать друг друга, а отличить чужой формат было нечем —
//! приёмка требовала обоих устройств на новой сборке.
//!
//! **Жёсткий cutover (RNS-compat НЕ держим).** Pre-launch + ноль юзеров ⇒
//! flag-day: эмитится только текущий suite, прежний classic-RNS байт (`0x01`,
//! X25519+AES-256-CBC+HMAC) отвергается явно. RNS-совместимости на wire больше
//! нет — это сознательный размен: стойкость важнее совместимости с пока малой сетью.

use thiserror::Error;

/// Tag classic-RNS suite (X25519 + AES-256-CBC + HMAC-SHA256 + Ed25519).
/// Зарезервирован для **явного отказа** на cutover'е — на wire не эмитится.
pub const SUITE_TAG_CLASSIC_RNS_CBC: u8 = 0x01;

/// Tag cutover-suite (WIRE-CRYPTO-2): XChaCha20-Poly1305 AEAD +
/// X25519&ML-KEM-1024 KEM + Ed25519&ML-DSA-65 подписи.
pub const SUITE_TAG_XCHACHA_PQ_HYBRID: u8 = 0x02;

/// Crypto-suite, выбираемый `suite_tag`-байтом в начале AEAD-конверта.
///
/// Hard-cutover: единственный живой вариант — [`CryptoSuite::XChaChaPqHybrid`].
/// Classic-RNS suite намеренно **не** представлен как живой вариант — его tag
/// распознаётся только чтобы отвергнуть (см. [`CryptoSuite::from_tag`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoSuite {
    /// XChaCha20-Poly1305 (random 192-бит nonce, без counter) + X25519&ML-KEM-1024
    /// + Ed25519&ML-DSA-65. Max-security профиль (decided 2026-06-23).
    XChaChaPqHybrid,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SuiteError {
    /// Legacy classic-RNS suite-байт на cutover-wire — отвергнут (no-compat).
    #[error("legacy classic-RNS suite tag 0x{0:02x} rejected (hard cutover, no RNS compat)")]
    LegacyRejected(u8),
    /// Неизвестный/зарезервированный tag — fail-closed.
    #[error("unknown crypto-suite tag 0x{0:02x}")]
    Unknown(u8),
}

impl CryptoSuite {
    /// `suite_tag`-байт этого suite (первый байт конверта и AAD).
    pub fn tag(self) -> u8 {
        match self {
            CryptoSuite::XChaChaPqHybrid => SUITE_TAG_XCHACHA_PQ_HYBRID,
        }
    }

    /// Распознать suite по tag-байту. Fail-closed: legacy и неизвестные ⇒ `Err`.
    pub fn from_tag(tag: u8) -> Result<Self, SuiteError> {
        match tag {
            SUITE_TAG_XCHACHA_PQ_HYBRID => Ok(CryptoSuite::XChaChaPqHybrid),
            SUITE_TAG_CLASSIC_RNS_CBC => Err(SuiteError::LegacyRejected(tag)),
            other => Err(SuiteError::Unknown(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_roundtrip() {
        let s = CryptoSuite::XChaChaPqHybrid;
        assert_eq!(s.tag(), SUITE_TAG_XCHACHA_PQ_HYBRID);
        assert_eq!(CryptoSuite::from_tag(s.tag()).unwrap(), s);
    }

    #[test]
    fn legacy_classic_tag_rejected() {
        assert_eq!(
            CryptoSuite::from_tag(SUITE_TAG_CLASSIC_RNS_CBC),
            Err(SuiteError::LegacyRejected(SUITE_TAG_CLASSIC_RNS_CBC)),
        );
    }

    #[test]
    fn unknown_tag_fail_closed() {
        for tag in [0x00u8, 0x03, 0x7f, 0xff] {
            assert_eq!(CryptoSuite::from_tag(tag), Err(SuiteError::Unknown(tag)));
        }
    }
}
