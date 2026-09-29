// SPDX-License-Identifier: Apache-2.0
//! WIRE-CRYPTO-2 S2 — AEAD-примитив wire-слоя: XChaCha20-Poly1305.
//!
//! Единая точка nonce/suite/AAD-дисциплины (P0-B, advisor-frozen 2026-06-23).
//! Все wire-конверты после cutover'а шифруются через [`seal`] / [`open`]:
//!
//! ```text
//! wire = [ suite_tag(1) || nonce(24) || ciphertext || poly1305_tag(16) ]
//! AAD  = [ suite_tag(1) || aad_context || nonce(24) ]
//! ```
//!
//! - **XChaCha20-Poly1305**, nonce = **random 192-бит** (без счётчика). Random
//!   24-байтный nonce при коллизии ~2^96 убирает класс отказа counter-restore
//!   (P0-A) by construction — проект персистит/restore'ит сессии, счётчик был бы
//!   миной. Это max-security профиль (decided 2026-06-23): XChaCha единообразно на
//!   всех wire-путях, multi-sender-safe (GROUP), ordering mesh-у не нужен.
//! - **`suite_tag` в AAD** = anti-downgrade: подмена tag'а ломает Poly1305-тег.
//! - **`aad_context`** — site-specific привязка (identity: `eph_pub`; Link:
//!   `link_id‖dir`; GROUP: `group_dest‖sender_id`), задаёт caller (S3/S4/S5).
//!
//! Sans-randomness в открытии (`open` чист); `seal` берёт nonce из `OsRng`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;

use crate::suite::{CryptoSuite, SuiteError};

/// Длина XChaCha20 nonce (192 бита).
pub const AEAD_NONCE_LEN: usize = 24;
/// Длина Poly1305-тега.
pub const AEAD_TAG_LEN: usize = 16;
const SUITE_TAG_LEN: usize = 1;
/// Минимальный размер wire-конверта (suite_tag + nonce + пустой ct + тег).
pub const AEAD_MIN_WIRE_LEN: usize = SUITE_TAG_LEN + AEAD_NONCE_LEN + AEAD_TAG_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AeadError {
    /// Буфер короче `suite_tag + nonce + tag`.
    #[error("aead wire too short: {got} < {min}")]
    TooShort { got: usize, min: usize },
    /// suite_tag не распознан / legacy (fail-closed, см. [`CryptoSuite::from_tag`]).
    #[error("aead suite: {0}")]
    Suite(#[from] SuiteError),
    /// Poly1305-тег не сошёлся: подделка ct/AAD/nonce/suite или неверный ключ.
    #[error("aead decrypt failed (bad tag / wrong key / tampered aad)")]
    Decrypt,
}

/// Собрать AAD: `suite_tag(1) || aad_context || nonce(24)`.
fn build_aad(suite_tag: u8, aad_context: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SUITE_TAG_LEN + aad_context.len() + nonce.len());
    aad.push(suite_tag);
    aad.extend_from_slice(aad_context);
    aad.extend_from_slice(nonce);
    aad
}

/// Зашифровать `plaintext` ключом `key` под suite `suite`, привязав `aad_context`.
/// Возвращает wire `suite_tag(1) || nonce(24) || ct || tag(16)`.
pub fn seal(suite: CryptoSuite, key: &[u8; 32], aad_context: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);

    let suite_tag = suite.tag();
    let aad = build_aad(suite_tag, aad_context, &nonce_bytes);

    let cipher = XChaCha20Poly1305::new(key.into());
    // encrypt с AAD не падает на корректных входах (alloc-feature on).
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .expect("XChaCha20-Poly1305 encrypt (alloc) не падает на валидных входах");

    let mut out = Vec::with_capacity(SUITE_TAG_LEN + AEAD_NONCE_LEN + ct.len());
    out.push(suite_tag);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

/// Извлечь nonce (24B) из wire `suite_tag || nonce || ct || tag` без расшифровки.
/// Нужен caller'у для replay-cache nonce_id (anti-replay по уникальному per-msg
/// nonce). `None`, если буфер короче `suite_tag + nonce`.
pub fn nonce_of(wire: &[u8]) -> Option<[u8; AEAD_NONCE_LEN]> {
    if wire.len() < SUITE_TAG_LEN + AEAD_NONCE_LEN {
        return None;
    }
    let mut n = [0u8; AEAD_NONCE_LEN];
    n.copy_from_slice(&wire[SUITE_TAG_LEN..SUITE_TAG_LEN + AEAD_NONCE_LEN]);
    Some(n)
}

/// Расшифровать wire `suite_tag(1) || nonce(24) || ct || tag(16)` ключом `key`,
/// проверив привязку `aad_context`. Fail-closed по suite_tag.
pub fn open(key: &[u8; 32], aad_context: &[u8], wire: &[u8]) -> Result<Vec<u8>, AeadError> {
    if wire.len() < AEAD_MIN_WIRE_LEN {
        return Err(AeadError::TooShort {
            got: wire.len(),
            min: AEAD_MIN_WIRE_LEN,
        });
    }
    let suite_tag = wire[0];
    // Распознать suite fail-closed (legacy/unknown ⇒ Err до любой крипто-работы).
    let _suite = CryptoSuite::from_tag(suite_tag)?;

    let nonce_bytes = &wire[SUITE_TAG_LEN..SUITE_TAG_LEN + AEAD_NONCE_LEN];
    let ct = &wire[SUITE_TAG_LEN + AEAD_NONCE_LEN..];
    let nonce = XNonce::try_from(nonce_bytes).expect("the slice is AEAD_NONCE_LEN long");
    let aad = build_aad(suite_tag, aad_context, nonce_bytes);

    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| AeadError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::SUITE_TAG_CLASSIC_RNS_CBC;

    const KEY: [u8; 32] = [0x42; 32];
    const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;

    #[test]
    fn seal_open_roundtrip() {
        for pt in [
            b"".as_ref(),
            b"a".as_ref(),
            b"Hello, mesh!".as_ref(),
            &[0xABu8; 500],
        ] {
            let wire = seal(SUITE, &KEY, b"ctx", pt);
            assert_eq!(open(&KEY, b"ctx", &wire).unwrap(), pt);
        }
    }

    #[test]
    fn wire_layout_sizes() {
        let wire = seal(SUITE, &KEY, b"ctx", b"x");
        // suite_tag(1) + nonce(24) + ct(1) + tag(16)
        assert_eq!(wire.len(), 1 + 24 + 1 + 16);
        assert_eq!(wire[0], SUITE.tag());
    }

    #[test]
    fn wrong_key_fails() {
        let wire = seal(SUITE, &KEY, b"ctx", b"secret");
        let bad = [0x43u8; 32];
        assert_eq!(open(&bad, b"ctx", &wire), Err(AeadError::Decrypt));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut wire = seal(SUITE, &KEY, b"ctx", b"secret");
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        assert_eq!(open(&KEY, b"ctx", &wire), Err(AeadError::Decrypt));
    }

    #[test]
    fn aad_context_binding_enforced() {
        let wire = seal(SUITE, &KEY, b"ctx-A", b"secret");
        // Другой aad_context ⇒ AAD не сойдётся ⇒ tag-fail.
        assert_eq!(open(&KEY, b"ctx-B", &wire), Err(AeadError::Decrypt));
    }

    #[test]
    fn downgrade_suite_tag_rejected() {
        let mut wire = seal(SUITE, &KEY, b"ctx", b"secret");
        wire[0] = SUITE_TAG_CLASSIC_RNS_CBC; // попытка downgrade на legacy
        assert!(matches!(
            open(&KEY, b"ctx", &wire),
            Err(AeadError::Suite(_))
        ));
        wire[0] = 0x7f; // неизвестный suite
        assert!(matches!(
            open(&KEY, b"ctx", &wire),
            Err(AeadError::Suite(_))
        ));
    }

    #[test]
    fn short_wire_rejected() {
        assert!(matches!(
            open(&KEY, b"ctx", &[0u8; AEAD_MIN_WIRE_LEN - 1]),
            Err(AeadError::TooShort { .. })
        ));
    }

    #[test]
    fn nonce_of_matches_sealed_nonce() {
        let wire = seal(SUITE, &KEY, b"ctx", b"payload");
        let n = nonce_of(&wire).expect("wire длиннее suite_tag+nonce");
        // nonce живёт сразу после suite_tag-байта.
        assert_eq!(&n[..], &wire[1..1 + AEAD_NONCE_LEN]);
        assert_eq!(
            nonce_of(&[0u8; AEAD_NONCE_LEN]),
            None,
            "слишком короткий → None"
        );
    }

    #[test]
    fn nonce_is_random_per_seal() {
        let a = seal(SUITE, &KEY, b"ctx", b"same");
        let b = seal(SUITE, &KEY, b"ctx", b"same");
        assert_ne!(
            a, b,
            "две печати того же plaintext должны различаться по nonce"
        );
    }
}
