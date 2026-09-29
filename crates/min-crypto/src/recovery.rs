// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT трек **#1** — recovery-password. Запечатывает 32-байтовый
//! device-DEK под паролём, чтобы пользователь мог **выйти из аккаунта**
//! (Keystore-обёртка DEK стирается) и **войти обратно по паролю**.
//!
//! Шифр — `at_rest` (XChaCha20-Poly1305), **без PQ**: обмена ключами нет.
//! Argon2id выводит ТОЛЬКО KEK (key-encryption-key) из пароля. Blob,
//! записанный до версии 2 конверта, открывается: без пароля его не
//! перезапечатать.
//!
//! **#1 ≠ BIP39 25-е слово-passphrase** — это разные звери: #1 = локальная
//! ре-аутентификация в sealed-аккаунт на этом устройстве; мнемоника =
//! восстановление identity. Пользователи путают — фиксируется намеренно.
//!
//! Формат blob'а:
//! ```text
//! MAGIC(4)=b"MNR1" || VERSION(1) || salt(16) || at_rest::seal(dek, kek, RECOVERY_DOMAIN, RECOVERY_PLACE)
//! ```
//!
//! Параметры Argon2id запинены по OWASP Password Storage Cheat Sheet
//! (mobile-минимум, second-recommended): `m=19456 KiB, t=2, p=1`.
//! Тюнинг параметров в будущем ⇒ bump MAGIC `MNR1`→`MNR2` (param-agility:
//! старый blob распознаётся по магии и расшифровывается старыми
//! параметрами).

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::at_rest::{self, DEK_LEN};

/// Маркер recovery-blob'а: `MNR1` (Min Recovery, v1). Отличает от
/// at-rest `MNK1` и несёт версию параметров Argon2id.
const MAGIC: [u8; 4] = *b"MNR1";
const VERSION: u8 = 1;
use crate::pwkdf::SALT_LEN;
const HEADER_LEN: usize = 4 + 1 + SALT_LEN; // MAGIC(4) + VERSION(1) + salt(16)

/// HKDF-домен внутреннего `at_rest`-конверта. Изолирует recovery-обёрнутый
/// DEK от identity (`min-identity-at-rest-v1`) и store (`min-store-blob-v1`).
const RECOVERY_DOMAIN: &[u8] = b"min-recovery-dek-v1";
/// Place of the sealed DEK inside a recovery blob.
const RECOVERY_PLACE: &[u8] = b"recovery.dek";

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("не recovery-blob (нет маркера MNR1) или обрезан")]
    NotRecovery,
    #[error("неподдерживаемая версия recovery-blob: {0}")]
    UnsupportedVersion(u8),
    #[error("неверный пароль или повреждённый recovery-blob")]
    WrongPassword,
    #[error("ошибка argon2 (параметры/буфер): {0}")]
    Kdf(String),
}

/// Argon2id(пароль, соль) → 32-байтовый KEK. Тонкий делегат к
/// [`crate::pwkdf`] — параметры и реализация общие с [`crate::backup`].
/// Результат в [`Zeroizing`] (advisor #4: иначе «zeroize DEK in-memory» = ложь).
fn derive_kek(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>, RecoveryError> {
    crate::pwkdf::argon2id_kek(password, salt).map_err(RecoveryError::Kdf)
}

/// Запечатать `dek` под `password`. Свежая криптослучайная соль на
/// КАЖДЫЙ вызов (один пароль → разные blob'ы; KDF не реюзится).
pub fn wrap(dek: &[u8; DEK_LEN], password: &str) -> Result<Vec<u8>, RecoveryError> {
    let mut salt = [0u8; SALT_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut salt);
    let kek = derive_kek(password.as_bytes(), &salt)?;
    let inner = at_rest::seal(dek, &kek, RECOVERY_DOMAIN, RECOVERY_PLACE);
    let mut out = Vec::with_capacity(HEADER_LEN + inner.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Распечатать recovery-blob. Неверный пароль / порча / подмена →
/// [`RecoveryError::WrongPassword`] (НЕ паника и НЕ мусорный ключ —
/// тег `at_rest`-конверта ловит это до возврата).
pub fn unwrap(blob: &[u8], password: &str) -> Result<[u8; DEK_LEN], RecoveryError> {
    if blob.len() < HEADER_LEN || blob[..MAGIC.len()] != MAGIC {
        return Err(RecoveryError::NotRecovery);
    }
    let version = blob[MAGIC.len()];
    if version != VERSION {
        return Err(RecoveryError::UnsupportedVersion(version));
    }
    let salt = &blob[MAGIC.len() + 1..HEADER_LEN];
    let kek = derive_kek(password.as_bytes(), salt)?;
    let plain =
        at_rest::unseal_importing_v1(&blob[HEADER_LEN..], &kek, RECOVERY_DOMAIN, RECOVERY_PLACE)
            .map_err(|_| RecoveryError::WrongPassword)?;
    plain
        .as_slice()
        .try_into()
        .map_err(|_| RecoveryError::WrongPassword)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};

    fn dek() -> [u8; DEK_LEN] {
        let mut d = [0u8; DEK_LEN];
        for (i, b) in d.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        d
    }

    #[test]
    fn wrap_unwrap_roundtrips_exact_key() {
        let k = dek();
        let blob = wrap(&k, "correct horse battery staple").unwrap();
        assert_eq!(unwrap(&blob, "correct horse battery staple").unwrap(), k);
    }

    #[test]
    fn wrong_password_rejected_not_garbage() {
        let blob = wrap(&dek(), "right-pass-8chars").unwrap();
        assert!(matches!(
            unwrap(&blob, "wrong-pass-8chars").unwrap_err(),
            RecoveryError::WrongPassword
        ));
    }

    #[test]
    fn tampered_blob_rejected() {
        let mut blob = wrap(&dek(), "passw0rd-strong").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01; // порча ct/HMAC
        assert!(matches!(
            unwrap(&blob, "passw0rd-strong").unwrap_err(),
            RecoveryError::WrongPassword
        ));
    }

    #[test]
    fn tampered_salt_rejected() {
        // Подмена соли → другой KEK → тег at_rest ловит (не мусор).
        let mut blob = wrap(&dek(), "passw0rd-strong").unwrap();
        blob[MAGIC.len() + 1] ^= 0xFF;
        assert!(matches!(
            unwrap(&blob, "passw0rd-strong").unwrap_err(),
            RecoveryError::WrongPassword
        ));
    }

    #[test]
    fn not_recovery_and_bad_version() {
        assert!(matches!(
            unwrap(b"not-an-mnr1-blob-padding-pad", "x").unwrap_err(),
            RecoveryError::NotRecovery
        ));
        assert!(matches!(
            unwrap(b"MNR", "x").unwrap_err(),
            RecoveryError::NotRecovery
        ));
        let mut blob = wrap(&dek(), "passw0rd-strong").unwrap();
        blob[MAGIC.len()] = 0xFF; // версия
        assert!(matches!(
            unwrap(&blob, "passw0rd-strong").unwrap_err(),
            RecoveryError::UnsupportedVersion(0xFF)
        ));
    }

    #[test]
    fn recovery_file_written_before_v2_still_opens() {
        // A recovery file lives off the device and cannot be resealed in
        // place, so its inner v1 envelope must keep opening on import.
        let k = dek();
        let mut salt = [0u8; SALT_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let kek = derive_kek(b"passw0rd-strong", &salt).unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(&MAGIC);
        blob.push(VERSION);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&at_rest::seal_legacy_v1(&k, &kek, RECOVERY_DOMAIN));
        assert_eq!(unwrap(&blob, "passw0rd-strong").unwrap(), k);
    }

    #[test]
    fn distinct_salt_per_wrap_both_valid() {
        let k = dek();
        let b1 = wrap(&k, "same-password-123").unwrap();
        let b2 = wrap(&k, "same-password-123").unwrap();
        assert_ne!(b1, b2, "соль случайна на каждый wrap → blob'ы различны");
        assert_eq!(unwrap(&b1, "same-password-123").unwrap(), k);
        assert_eq!(unwrap(&b2, "same-password-123").unwrap(), k);
    }

    #[test]
    fn blob_shape_and_no_raw_key_leak() {
        let k = dek();
        let blob = wrap(&k, "passw0rd-strong").unwrap();
        assert_eq!(&blob[..4], b"MNR1");
        assert_eq!(blob[4], VERSION);
        assert!(blob.len() > HEADER_LEN);
        // inner начинается at_rest-маркером MNK1.
        assert_eq!(&blob[HEADER_LEN..HEADER_LEN + 4], b"MNK1");
        assert!(
            !blob.windows(DEK_LEN).any(|w| w == k),
            "сырой DEK не должен утечь в blob"
        );
    }

    /// Non-circular golden: RFC 9106 §5.3 Argon2id KAT (внешний
    /// авторитет, НЕ из крейта). Доказывает, что `argon2`-крейт считает
    /// спец-корректный Argon2id (вариант=id, version=0x13). Параметры
    /// KAT (secret+AD, m=32,t=3,p=4) ОТЛИЧНЫ от продовых — задача KAT
    /// «библиотека верна», корректность продовых параметров → из
    /// round-trip тестов.
    #[test]
    fn argon2id_rfc9106_kat() {
        let mut pb = ParamsBuilder::new();
        pb.m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(AssociatedData::new(&[0x04u8; 12]).unwrap());
        let params = pb.build().unwrap();
        let a2 = Argon2::new_with_secret(&[0x03u8; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap();
        let mut out = [0u8; 32];
        a2.hash_password_into(&[0x01u8; 32], &[0x02u8; 16], &mut out)
            .unwrap();
        let expected =
            hex::decode("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
                .unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }
}
