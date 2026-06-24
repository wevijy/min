//! SEC-1 at-rest envelope: запечатать произвольный секрет под 32-байтовый
//! device-DEK. AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC) через
//! [`crate::token::Token`] (RNS-Token-семантика) — DRY, без новой крипто и
//! без смены стека (SQLCipher/aes-gcm отвергнуты как stack-change).
//!
//! Формат blob'а:
//! ```text
//! MAGIC(4)=b"MNK1" || VERSION(1) || Token( iv(16) || ct(PKCS7) || hmac(32) )
//! ```
//!
//! Pure bytes-in / bytes-out — НИКАКИХ identity-типов (иначе цикл
//! min-identity ↔ min-crypto, т.к. min-crypto уже зависит от min-identity).
//!
//! **Domain-separation:** HKDF-salt = `domain`-аргумент. Разные контексты
//! (`min-identity-at-rest` для ключа vs `min-store` для messages.db Tier-2)
//! передают разную `domain`-строку → один device-DEK криптографически
//! изолированно ключует оба, без key-reuse.
//!
//! Девиация vs RNS: `RNS.Identity.to_file` пишет ключ plaintext (docstring
//! явно предупреждает). At-rest — платформенная отв-сть, RNS делегирует
//! caller'у; мы её закрываем. Расшифрованные байты byte-identical входу →
//! identity-hash / wire-совместимость не затрагиваются.

use thiserror::Error;

use crate::hkdf_kdf;
use crate::token::Token;

/// Маркер запечатанного blob'а: `MNK1` (Min Key, v1). Отличает at-rest от
/// legacy-plaintext (для identity — ровно 64 байта без префикса).
const MAGIC: [u8; 4] = *b"MNK1";
const VERSION: u8 = 1;
/// 64-байтовый derived → `Token` режим AES-256 (sign[..32] ‖ enc[32..]).
const SEALED_KEY_LEN: usize = 64;
/// Длина device-DEK (соответствует AES-256-ключу Android Keystore).
pub const DEK_LEN: usize = 32;
const HEADER_LEN: usize = 5; // MAGIC(4) + VERSION(1)

#[derive(Debug, Error)]
pub enum AtRestError {
    #[error("не запечатано (нет маркера MNK1)")]
    NotSealed,
    #[error("неподдерживаемая версия запечатывания: {0}")]
    UnsupportedVersion(u8),
    #[error("расшифровка не удалась (неверный DEK, домен или повреждение)")]
    Decrypt,
}

/// HKDF-расширение DEK → 64-байтовый ключ `Token` с domain-separation.
fn token_for(dek: &[u8; DEK_LEN], domain: &[u8]) -> Token {
    // SEC-11: type-enforced 256 — at-rest sealing wire всегда AES-256.
    let derived = hkdf_kdf::derive(dek, Some(domain), &[], SEALED_KEY_LEN);
    let derived_arr: &[u8; 64] = derived
        .as_slice()
        .try_into()
        .expect("hkdf_kdf::derive(...,SEALED_KEY_LEN=64) возвращает 64 байта");
    Token::from_derived_key_256(derived_arr)
}

/// `true`, если blob начинается маркером `MNK1` (детект миграции).
pub fn is_sealed(blob: &[u8]) -> bool {
    blob.len() >= MAGIC.len() && blob[..MAGIC.len()] == MAGIC
}

/// Запечатать `plaintext` под `dek` в контексте `domain`.
pub fn seal(plaintext: &[u8], dek: &[u8; DEK_LEN], domain: &[u8]) -> Vec<u8> {
    let body = token_for(dek, domain).encrypt(plaintext);
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&body);
    out
}

/// Распечатать blob. Ошибка (не паника/мусор) при неверном DEK/домене,
/// порче, отсутствии маркера или неизвестной версии.
pub fn unseal(blob: &[u8], dek: &[u8; DEK_LEN], domain: &[u8]) -> Result<Vec<u8>, AtRestError> {
    if !is_sealed(blob) || blob.len() < HEADER_LEN {
        return Err(AtRestError::NotSealed);
    }
    let version = blob[MAGIC.len()];
    if version != VERSION {
        return Err(AtRestError::UnsupportedVersion(version));
    }
    token_for(dek, domain)
        .decrypt(&blob[HEADER_LEN..])
        .map_err(|_| AtRestError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOM_ID: &[u8] = b"min-identity-at-rest-v1";
    const DOM_DB: &[u8] = b"min-store-blob-v1";

    fn dek_a() -> [u8; DEK_LEN] {
        [0xA5; DEK_LEN]
    }
    fn dek_b() -> [u8; DEK_LEN] {
        [0x5A; DEK_LEN]
    }

    #[test]
    fn seal_unseal_roundtrips_exact_bytes() {
        // RNS-compat red-line: байты ОБЯЗАНЫ быть byte-identical входу.
        let secret = (0u8..64).collect::<Vec<u8>>();
        let blob = seal(&secret, &dek_a(), DOM_ID);
        assert_eq!(unseal(&blob, &dek_a(), DOM_ID).unwrap(), secret);
    }

    #[test]
    fn empty_plaintext_roundtrips() {
        let blob = seal(&[], &dek_a(), DOM_ID);
        assert_eq!(unseal(&blob, &dek_a(), DOM_ID).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn sealed_blob_is_not_plaintext() {
        let secret = vec![0x11u8; 64];
        let blob = seal(&secret, &dek_a(), DOM_ID);
        assert_eq!(&blob[..4], b"MNK1");
        assert_eq!(blob[4], VERSION);
        assert!(blob.len() > secret.len());
        assert!(
            !blob.windows(secret.len()).any(|w| w == &secret[..]),
            "raw secret не должен утечь в blob"
        );
        assert!(is_sealed(&blob));
        assert!(!is_sealed(&secret));
    }

    #[test]
    fn wrong_dek_errs_not_garbage() {
        let blob = seal(b"topsecret", &dek_a(), DOM_ID);
        assert!(matches!(
            unseal(&blob, &dek_b(), DOM_ID).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    #[test]
    fn domain_separation_same_dek_isolated() {
        // Тот же DEK, другой домен → другой ключ → HMAC ловит (Tier-2 не
        // расшифрует Tier-1 blob и наоборот). Док-во изоляции контекстов.
        let blob = seal(b"identity-key-material", &dek_a(), DOM_ID);
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_DB).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    #[test]
    fn tampered_blob_errs() {
        let mut blob = seal(b"data", &dek_a(), DOM_ID);
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_ID).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    #[test]
    fn not_sealed_and_bad_version() {
        assert!(matches!(
            unseal(b"plain-not-sealed", &dek_a(), DOM_ID).unwrap_err(),
            AtRestError::NotSealed
        ));
        let mut blob = seal(b"x", &dek_a(), DOM_ID);
        blob[4] = 0xFF; // версия
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_ID).unwrap_err(),
            AtRestError::UnsupportedVersion(0xFF)
        ));
    }
}
