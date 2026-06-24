//! Link layer session key derivation.
//!
//! Reference: `RNS/Link.py::handshake` (строки 353-368).
//!
//! После X25519 ECDH между ephemeral X25519 ключами обеих сторон Link'а,
//! shared_key (32 байта) пропускается через HKDF-SHA256 с
//! `salt = link_id` (16 байт) и пустым `info`. Длина derived key —
//! 64 байта для `MODE_AES256_CBC` (32 байта HMAC + 32 байта AES-256).
//!
//! Полученный `derived_key` совместим с `min_crypto::Token::new` —
//! см. `RNS/Link.py::encrypt` (`Token(self.derived_key).encrypt`).

use zeroize::Zeroize;

use crate::aead::{self, AeadError};
use crate::hkdf_kdf::derive;
use crate::suite::CryptoSuite;

/// Длина derived session key для `MODE_AES256_CBC` (наш default).
pub const SESSION_KEY_LEN_AES256: usize = 64;

/// `dir`-байт AAD: пакет отправлен Initiator'ом Link-сессии.
pub const LINK_DIR_INITIATOR: u8 = 0;
/// `dir`-байт AAD: пакет отправлен Responder'ом Link-сессии.
pub const LINK_DIR_RESPONDER: u8 = 1;

/// Domain-sep для вывода 32B XChaCha-ключа Link-слоя из 64B session base.
const LINK_AEAD_INFO: &[u8] = b"min-link-aead-v2";
/// Ширина Link-AAD контекста: `link_id(16) ‖ dir(1) ‖ flags(1)`.
const LINK_AAD_LEN: usize = 16 + 1 + 1;

/// Вывести 32B XChaCha20-ключ Link-слоя из 64B session base (HKDF, domain-sep
/// [`LINK_AEAD_INFO`]). 64B base в registry/сигнатурах НЕ меняется — это
/// surgical-вывод под-ключа (как wrapper выводил mac-key), ортогональный
/// wire-layout. `base` уже link-bound (HKDF из `shared‖link_id`), поэтому
/// salt не нужен.
fn derive_link_aead_key(base: &[u8; SESSION_KEY_LEN_AES256]) -> [u8; 32] {
    let mut raw = derive(base, None, LINK_AEAD_INFO, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    raw.zeroize();
    out
}

/// Собрать Link-AAD: `link_id(16) ‖ dir(1) ‖ flags(1)`.
/// `dir` = роль ОТПРАВИТЕЛЯ (anti-reflection): отражённый назад пакет несёт
/// `dir` отправителя, открыватель ждёт ПРОТИВОПОЛОЖНый → Poly1305-тег не сойдётся.
/// `flags` аутентифицируются здесь, оставаясь cleartext-байтом на wire (ratchet-
/// диспетч).
fn link_aad(link_id: &[u8; 16], dir: u8, flags: u8) -> [u8; LINK_AAD_LEN] {
    let mut aad = [0u8; LINK_AAD_LEN];
    aad[..16].copy_from_slice(link_id);
    aad[16] = dir;
    aad[17] = flags;
    aad
}

/// Зашифровать Link-payload через XChaCha20-Poly1305 (WIRE-CRYPTO-2 S4).
///
/// Схлоп `WireToken`: `suite_tag` = anti-downgrade (вместо version),
/// Poly1305 = MAC (вместо wrapper_hmac), `dir`+`flags` связаны AAD.
///
/// ```text
/// wire = flags(1) ‖ aead::seal(suite, key32, aad, plain)
///      = flags(1) ‖ suite_tag(1) ‖ nonce(24) ‖ ct ‖ tag(16)
/// AAD  = suite_tag(1) ‖ [link_id(16) ‖ dir(1) ‖ flags(1)] ‖ nonce(24)
/// ```
///
/// `dir` = `LINK_DIR_INITIATOR`/`LINK_DIR_RESPONDER` роли ОТПРАВИТЕЛЯ.
/// `flags` = wrapper-флаги (0 для keepalive/identify/linkclose; MLS-флаги для
/// ratchet) — остаются cleartext на wire для диспетча, но аутентифицированы AAD.
pub fn seal_link(
    base: &[u8; SESSION_KEY_LEN_AES256],
    link_id: &[u8; 16],
    dir: u8,
    flags: u8,
    plain: &[u8],
) -> Vec<u8> {
    let mut key = derive_link_aead_key(base);
    let aad = link_aad(link_id, dir, flags);
    let sealed = aead::seal(CryptoSuite::XChaChaPqHybrid, &key, &aad, plain);
    key.zeroize();

    let mut wire = Vec::with_capacity(1 + sealed.len());
    wire.push(flags);
    wire.extend_from_slice(&sealed);
    wire
}

/// Расшифровать Link-payload, выданный [`seal_link`]. Возвращает `(flags, plain)`.
///
/// `dir` = ОЖИДАЕМАЯ роль отправителя (= ПРОТИВОПОЛОЖНАЯ нашей роли в сессии).
/// `flags` читаются из cleartext-байта wire и проверяются через AAD (подмена →
/// `AeadError::Decrypt`). Fail-closed по suite_tag (legacy/unknown ⇒ `Err`).
pub fn open_link(
    base: &[u8; SESSION_KEY_LEN_AES256],
    link_id: &[u8; 16],
    dir: u8,
    wire: &[u8],
) -> Result<(u8, Vec<u8>), AeadError> {
    if wire.is_empty() {
        return Err(AeadError::TooShort {
            got: 0,
            min: 1 + aead::AEAD_MIN_WIRE_LEN,
        });
    }
    let flags = wire[0];
    let aad = link_aad(link_id, dir, flags);
    let mut key = derive_link_aead_key(base);
    let res = aead::open(&key, &aad, &wire[1..]);
    key.zeroize();
    Ok((flags, res?))
}

/// Извлечь 24B AEAD-nonce из Link-wire (`flags ‖ suite_tag ‖ nonce ‖ …`) без
/// расшифровки — источник replay-cache nonce_id (заменяет trailing-HMAC после
/// cutover'а). `None`, если буфер короче `flags + suite_tag + nonce`.
pub fn link_nonce_of(wire: &[u8]) -> Option<[u8; aead::AEAD_NONCE_LEN]> {
    if wire.is_empty() {
        return None;
    }
    aead::nonce_of(&wire[1..])
}

/// Derive Link session key из X25519 shared secret и link_id (HKDF salt).
///
/// ```text
/// derived_key = HKDF-SHA256(
///     ikm    = shared_x25519 (32 bytes),
///     salt   = link_id (16 bytes),
///     info   = b"",
///     length = 64,
/// )
/// ```
///
/// `link_id` вычисляется из LinkRequest (`min_packet::link::compute_link_id`),
/// одинаково обеими сторонами. Возвращаемые 64 байта — `signing_key (32) || encryption_key (32)`
/// в порядке, ожидаемом `Token::new` для 64-байтового ключа.
pub fn derive_session_key(
    shared_x25519: &[u8; 32],
    link_id: &[u8; 16],
) -> [u8; SESSION_KEY_LEN_AES256] {
    let mut bytes = derive(shared_x25519, Some(link_id), b"", SESSION_KEY_LEN_AES256);
    let mut out = [0u8; SESSION_KEY_LEN_AES256];
    out.copy_from_slice(&bytes);
    // SEC-zeroize: занулить intermediate HKDF-выход после копии в out.
    // out (legitimate output) не меняется.
    bytes.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic() {
        let shared = [0x42u8; 32];
        let link_id = [0xAAu8; 16];
        let a = derive_session_key(&shared, &link_id);
        let b = derive_session_key(&shared, &link_id);
        assert_eq!(a, b);
    }

    #[test]
    fn different_link_id_changes_key() {
        let shared = [0x11u8; 32];
        let a = derive_session_key(&shared, &[0x01u8; 16]);
        let b = derive_session_key(&shared, &[0x02u8; 16]);
        assert_ne!(a, b);
    }

    #[test]
    fn different_shared_changes_key() {
        let link_id = [0xFFu8; 16];
        let a = derive_session_key(&[0x01u8; 32], &link_id);
        let b = derive_session_key(&[0x02u8; 32], &link_id);
        assert_ne!(a, b);
    }

    #[test]
    fn length_is_64_for_aes256_mode() {
        let key = derive_session_key(&[0u8; 32], &[0u8; 16]);
        assert_eq!(key.len(), 64);
    }

    const BASE: [u8; SESSION_KEY_LEN_AES256] = [0x5A; SESSION_KEY_LEN_AES256];
    const LID: [u8; 16] = [0x11; 16];

    #[test]
    fn seal_open_link_roundtrip() {
        for flags in [0u8, 0x01, 0x80] {
            let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, flags, b"hello-link");
            let (got_flags, plain) =
                open_link(&BASE, &LID, LINK_DIR_INITIATOR, &wire).expect("open ok");
            assert_eq!(got_flags, flags);
            assert_eq!(plain, b"hello-link");
            // flags-байт виден в cleartext на wire (ratchet-диспетч).
            assert_eq!(wire[0], flags);
        }
    }

    #[test]
    fn wrong_dir_rejected_anti_reflection() {
        // Отправитель = Initiator; открыватель, ждущий dir=Initiator, — ОК.
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0, b"secret");
        // Отражённый пакет: открыватель ждёт dir=Responder → AAD не сойдётся.
        assert_eq!(
            open_link(&BASE, &LID, LINK_DIR_RESPONDER, &wire),
            Err(AeadError::Decrypt)
        );
    }

    #[test]
    fn tampered_flags_byte_rejected() {
        let mut wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0x01, b"secret");
        wire[0] ^= 0x01; // подмена cleartext-flags → AAD не сойдётся
        assert_eq!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, &wire),
            Err(AeadError::Decrypt)
        );
    }

    #[test]
    fn wrong_link_id_rejected() {
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0, b"secret");
        let other = [0x22u8; 16];
        assert_eq!(
            open_link(&BASE, &other, LINK_DIR_INITIATOR, &wire),
            Err(AeadError::Decrypt)
        );
    }

    #[test]
    fn legacy_suite_tag_rejected_fail_closed() {
        let mut wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0, b"x");
        // suite_tag живёт сразу после flags-байта.
        wire[1] = crate::suite::SUITE_TAG_CLASSIC_RNS_CBC;
        assert!(matches!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, &wire),
            Err(AeadError::Suite(_))
        ));
    }

    #[test]
    fn empty_wire_too_short() {
        assert!(matches!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, &[]),
            Err(AeadError::TooShort { .. })
        ));
    }

    #[test]
    fn link_nonce_of_matches_aead_nonce() {
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0, b"payload");
        let n = link_nonce_of(&wire).expect("nonce present");
        // nonce живёт после flags(1)+suite_tag(1).
        assert_eq!(&n[..], &wire[2..2 + aead::AEAD_NONCE_LEN]);
        assert_eq!(link_nonce_of(&[]), None);
    }

    #[test]
    fn nonce_random_per_seal() {
        let a = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0, b"same");
        let b = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, 0, b"same");
        assert_ne!(a, b, "nonce должен быть случайным per-seal");
    }
}
