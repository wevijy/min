//! IDEXPORT трек **#3** — зашифрованный backup-конверт с **OR-gate**:
//! восстановление доступно по backup-**паролю** ЛИБО по **мнемонике**
//! (два независимых пути к одному содержимому — НЕ AND, т.к. AND даёт
//! двойной риск потери данных, против цели «не боюсь всё потерять»).
//!
//! **Чисто симметричный (ml-kem УБРАН 2026-05-19, advisor-чекпоинт):** в
//! OR-gate плечи альтернативны и оба уже PQ-стойки (AES-256), а ML-KEM-
//! ключ деривировался бы из тех же 128-бит мнемоники → ноль прироста
//! стойкости = PQ-театр по red-line проекта. Шифр везде — проверенный
//! [`crate::at_rest`]-Token (AES-256-CBC + HMAC-SHA256, encrypt-then-MAC):
//! DRY, без нового AEAD/PQ-крейта (red-line `feedback_crypto_aes256_pq`
//! цел — Argon2id/HKDF выводят ТОЛЬКО key-encryption-key).
//!
//! Конструкция KEM-DEM: случайный 32-байтовый **CEK** запечатывает
//! содержимое один раз; CEK независимо обёрнут двумя плечами:
//! - **arm-P:** `at_rest::seal(CEK, Argon2id(passphrase, salt))`
//! - **arm-M:** `at_rest::seal(CEK, HKDF(mnemonic_entropy))`
//!
//! Формат blob'а:
//! ```text
//! MAGIC(4)=b"MNB1" || VERSION(1) || salt(16) || arm_len(u16 BE)
//!   || arm_p[arm_len] || arm_m[arm_len] || sealed_content[rest]
//! ```
//! `arm_len` — явное поле (оба плеча равной длины, т.к. оба
//! запечатывают ровно 32-байтовый CEK). Девиация vs ранней план-заметки
//! «length-поля не нужны»: 2 байта декаплят фрейминг от PKCS7-внутренностей
//! `at_rest` (урок SEC-12: явный фрейминг > вывод длины из формата шифра).
//!
//! **Целостность само-аутентифицирована HMAC'ом содержимого.** Arm-swap
//! (подмена arm-P так, чтобы распечатался другой CEK) → HMAC `at_rest`
//! на содержимом не сойдётся ⇒ [`BackupError::Corrupt`]. Каждое плечо
//! само-валидируется trial-decrypt'ом своего HMAC — внешний MAC не нужен.
//!
//! Параметры Argon2id ОБЯЗАНЫ совпадать с [`crate::recovery`] (OWASP
//! Password Storage Cheat Sheet, mobile-минимум): `m=19456 KiB, t=2,
//! p=1`. Тюнинг ⇒ bump MAGIC `MNB1`→`MNB2` (param-agility).

use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::at_rest::{self, DEK_LEN};
use crate::hkdf_kdf;

/// Маркер backup-blob'а: `MNB1` (Min Backup, v1). Несёт версию
/// параметров Argon2id (см. модуль-док).
const MAGIC: [u8; 4] = *b"MNB1";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
/// MAGIC(4) + VERSION(1) + salt(16) + arm_len(u16) = 23.
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + 2;

/// HKDF-домены внутренних `at_rest`-Token'ов. Изолируют содержимое и
/// оба плеча друг от друга и от identity/store/recovery-доменов.
const BACKUP_CONTENT_DOMAIN: &[u8] = b"min-backup-content-v1";
const BACKUP_WRAP_PASS_DOMAIN: &[u8] = b"min-backup-wrap-pass-v1";
const BACKUP_WRAP_MNEM_DOMAIN: &[u8] = b"min-backup-wrap-mnem-v1";
/// HKDF-salt для мнемоника-плеча (отделяет от identity-seed-деривации
/// `min-identity-mnemonic-v1`: тот же entropy, другой ключ).
const MNEM_HKDF_SALT: &[u8] = b"min-backup-mnem-v1";

// OWASP Argon2id mobile-минимум — ОБЯЗАНЫ совпадать с recovery.rs.
const ARGON2_M_COST: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("не backup-blob (нет маркера MNB1) или обрезан")]
    NotBackup,
    #[error("неподдерживаемая версия backup-blob: {0}")]
    UnsupportedVersion(u8),
    #[error("неверный backup-пароль или повреждённое passphrase-плечо")]
    WrongPassphrase,
    #[error("неверная мнемоника или повреждённое mnemonic-плечо")]
    WrongMnemonic,
    #[error("плечо распечатано, но содержимое не прошло HMAC (порча/подмена)")]
    Corrupt,
    #[error("ошибка argon2 (параметры/буфер): {0}")]
    Kdf(String),
}

/// Argon2id(пароль, соль) → 32-байтовый KEK в [`Zeroizing`]. Параметры
/// идентичны [`crate::recovery`] (OWASP mobile-минимум).
fn argon2id_kek(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>, BackupError> {
    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(DEK_LEN))
        .map_err(|e| BackupError::Kdf(e.to_string()))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    a2.hash_password_into(password, salt, &mut kek[..])
        .map_err(|e| BackupError::Kdf(e.to_string()))?;
    Ok(kek)
}

/// HKDF-SHA256(entropy) → 32-байтовый KEK в [`Zeroizing`] для
/// мнемоника-плеча.
fn mnemonic_kek(entropy: &[u8]) -> Zeroizing<[u8; DEK_LEN]> {
    let derived = hkdf_kdf::derive(entropy, Some(MNEM_HKDF_SALT), &[], DEK_LEN);
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    kek.copy_from_slice(&derived);
    kek
}

/// Запечатать `content` под OR-gate. Свежие криптослучайные CEK и соль
/// на КАЖДЫЙ вызов. SEC-17: `mnemonic_entropy` — slice (16 или 32 байт);
/// HKDF-derive KEK работает с любой длиной IKM.
pub fn wrap(
    content: &[u8],
    passphrase: &str,
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let mut rng = rand::thread_rng();
    let cek = Zeroizing::new({
        let mut k = [0u8; DEK_LEN];
        rng.fill_bytes(&mut k);
        k
    });
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);

    let sealed_content = at_rest::seal(content, &cek, BACKUP_CONTENT_DOMAIN);

    let kek_p = argon2id_kek(passphrase.as_bytes(), &salt)?;
    let arm_p = at_rest::seal(&cek[..], &kek_p, BACKUP_WRAP_PASS_DOMAIN);

    let kek_m = mnemonic_kek(mnemonic_entropy);
    let arm_m = at_rest::seal(&cek[..], &kek_m, BACKUP_WRAP_MNEM_DOMAIN);

    // Оба плеча запечатывают ровно 32-байтовый CEK → длины равны.
    debug_assert_eq!(arm_p.len(), arm_m.len());
    let arm_len = u16::try_from(arm_p.len()).expect("arm-блоб 32B << u16::MAX");

    let mut out = Vec::with_capacity(HEADER_LEN + 2 * arm_p.len() + sealed_content.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&arm_len.to_be_bytes());
    out.extend_from_slice(&arm_p);
    out.extend_from_slice(&arm_m);
    out.extend_from_slice(&sealed_content);
    Ok(out)
}

/// Разобранный blob: соль + срезы обоих плеч + содержимого.
struct Parsed<'a> {
    salt: &'a [u8],
    arm_p: &'a [u8],
    arm_m: &'a [u8],
    content: &'a [u8],
}

fn parse(blob: &[u8]) -> Result<Parsed<'_>, BackupError> {
    if blob.len() < HEADER_LEN || blob[..MAGIC.len()] != MAGIC {
        return Err(BackupError::NotBackup);
    }
    let version = blob[MAGIC.len()];
    if version != VERSION {
        return Err(BackupError::UnsupportedVersion(version));
    }
    let salt_off = MAGIC.len() + 1;
    let salt = &blob[salt_off..salt_off + SALT_LEN];
    let arm_len = u16::from_be_bytes([blob[salt_off + SALT_LEN], blob[salt_off + SALT_LEN + 1]])
        as usize;
    let arm_p_off = HEADER_LEN;
    let arm_m_off = arm_p_off + arm_len;
    let content_off = arm_m_off + arm_len;
    if blob.len() < content_off {
        return Err(BackupError::NotBackup);
    }
    Ok(Parsed {
        salt,
        arm_p: &blob[arm_p_off..arm_m_off],
        arm_m: &blob[arm_m_off..content_off],
        content: &blob[content_off..],
    })
}

/// Распечатать CEK из плеча `arm` ключом `kek` в контексте `domain`.
fn cek_from_arm(
    arm: &[u8],
    kek: &[u8; DEK_LEN],
    domain: &[u8],
) -> Result<Zeroizing<[u8; DEK_LEN]>, ()> {
    let plain = at_rest::unseal(arm, kek, domain).map_err(|_| ())?;
    let arr: [u8; DEK_LEN] = plain.as_slice().try_into().map_err(|_| ())?;
    Ok(Zeroizing::new(arr))
}

/// Содержимое по CEK; HMAC `at_rest` ловит arm-swap/порчу до возврата.
fn content_with_cek(content: &[u8], cek: &[u8; DEK_LEN]) -> Result<Vec<u8>, BackupError> {
    at_rest::unseal(content, cek, BACKUP_CONTENT_DOMAIN).map_err(|_| BackupError::Corrupt)
}

/// Восстановить содержимое по backup-**паролю** (passphrase-плечо).
pub fn unwrap_with_passphrase(blob: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let kek = argon2id_kek(passphrase.as_bytes(), p.salt)?;
    let cek = cek_from_arm(p.arm_p, &kek, BACKUP_WRAP_PASS_DOMAIN)
        .map_err(|_| BackupError::WrongPassphrase)?;
    content_with_cek(p.content, &cek)
}

/// Восстановить содержимое по **мнемонике** (mnemonic-плечо). SEC-17:
/// slice (16 или 32 байт).
pub fn unwrap_with_mnemonic(
    blob: &[u8],
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let kek = mnemonic_kek(mnemonic_entropy);
    let cek = cek_from_arm(p.arm_m, &kek, BACKUP_WRAP_MNEM_DOMAIN)
        .map_err(|_| BackupError::WrongMnemonic)?;
    content_with_cek(p.content, &cek)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 128-бит тест-entropy (фиксированный паттерн). SEC-17: остаётся
    /// для V1 регрессии; для V2 теста — `entropy_hs()` ниже.
    fn entropy() -> [u8; 16] {
        let mut e = [0u8; 16];
        for (i, b) in e.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(7);
        }
        e
    }

    /// SEC-17: 256-бит тест-entropy (24-слов high-security plug).
    fn entropy_hs() -> [u8; 32] {
        let mut e = [0u8; 32];
        for (i, b) in e.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        e
    }

    const PASS: &str = "correct-horse-battery-staple-14+";
    const CONTENT: &[u8] = b"sealed identity || DEK || messages.db bytes || meta";

    #[test]
    fn roundtrip_via_passphrase_arm() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(unwrap_with_passphrase(&blob, PASS).unwrap(), CONTENT);
    }

    #[test]
    fn roundtrip_via_mnemonic_arm_independently() {
        // OR-gate: мнемоника-путь восстанавливает БЕЗ знания пароля.
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(unwrap_with_mnemonic(&blob, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn empty_content_roundtrips_both_arms() {
        let blob = wrap(&[], PASS, &entropy()).unwrap();
        assert!(unwrap_with_passphrase(&blob, PASS).unwrap().is_empty());
        assert!(unwrap_with_mnemonic(&blob, &entropy()).unwrap().is_empty());
    }

    #[test]
    fn wrong_passphrase_rejected_not_garbage() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(matches!(
            unwrap_with_passphrase(&blob, "wrong-passphrase-1234").unwrap_err(),
            BackupError::WrongPassphrase
        ));
    }

    #[test]
    fn wrong_mnemonic_rejected_not_garbage() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let mut bad = entropy();
        bad[0] ^= 0xFF;
        assert!(matches!(
            unwrap_with_mnemonic(&blob, &bad).unwrap_err(),
            BackupError::WrongMnemonic
        ));
    }

    #[test]
    fn tampered_content_rejected() {
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            unwrap_with_passphrase(&blob, PASS).unwrap_err(),
            BackupError::Corrupt
        ));
    }

    #[test]
    fn tampered_salt_rejected() {
        // Подмена соли → другой Argon2id-KEK → arm-P HMAC ловит.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len() + 1] ^= 0xFF;
        assert!(matches!(
            unwrap_with_passphrase(&blob, PASS).unwrap_err(),
            BackupError::WrongPassphrase
        ));
        // Мнемоника-плечо солью не зависит → всё ещё открывается.
        assert_eq!(unwrap_with_mnemonic(&blob, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn tampered_arm_p_rejected_as_wrong_passphrase() {
        // Порча байта внутри arm-P → его HMAC не сойдётся → плечо
        // само-валидируется, до содержимого не доходит.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[HEADER_LEN + 6] ^= 0x01; // внутрь arm-P ct/HMAC
        assert!(matches!(
            unwrap_with_passphrase(&blob, PASS).unwrap_err(),
            BackupError::WrongPassphrase
        ));
        // Мнемоника-плечо нетронуто → OR-gate всё ещё открывает.
        assert_eq!(unwrap_with_mnemonic(&blob, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn cross_blob_arm_paste_caught_by_content_hmac() {
        // Реальный arm-swap-backstop: вставляем (salt_b, arm_p_b) из
        // ДРУГОГО blob'а в blob_a. arm-P_b распечатается под
        // kek(PASS,salt_b) (HMAC сойдётся) → ВАЛИДНЫЙ, но ЧУЖОЙ CEK_b;
        // содержимое blob_a запечатано CEK_a → его HMAC падает.
        // Доказывает: внешний MAC не нужен, HMAC содержимого = backstop.
        let e = entropy();
        let blob_a = wrap(CONTENT, PASS, &e).unwrap();
        let blob_b = wrap(b"attacker-other-content", PASS, &e).unwrap();
        let arm_len = parse(&blob_a).unwrap().arm_p.len();
        let salt_off = MAGIC.len() + 1;

        let mut swapped = blob_a.clone();
        // соль B → kek(PASS, salt_b) распечатает arm_p_b валидно.
        swapped[salt_off..salt_off + SALT_LEN]
            .copy_from_slice(&blob_b[salt_off..salt_off + SALT_LEN]);
        swapped[HEADER_LEN..HEADER_LEN + arm_len]
            .copy_from_slice(&blob_b[HEADER_LEN..HEADER_LEN + arm_len]);

        assert!(matches!(
            unwrap_with_passphrase(&swapped, PASS).unwrap_err(),
            BackupError::Corrupt
        ));
    }

    #[test]
    fn distinct_blob_per_wrap_both_valid() {
        let e = entropy();
        let b1 = wrap(CONTENT, PASS, &e).unwrap();
        let b2 = wrap(CONTENT, PASS, &e).unwrap();
        assert_ne!(b1, b2, "CEK+соль случайны на каждый wrap");
        assert_eq!(unwrap_with_passphrase(&b1, PASS).unwrap(), CONTENT);
        assert_eq!(unwrap_with_mnemonic(&b2, &e).unwrap(), CONTENT);
    }

    #[test]
    fn high_security_32byte_entropy_roundtrips_both_arms() {
        // SEC-17: arm-M' принимает 32-байт IKM (slice-API), пароль-плечо
        // не зависит от entropy → симметрично с V1 регрессией.
        let e = entropy_hs();
        let blob = wrap(CONTENT, PASS, &e).unwrap();
        assert_eq!(unwrap_with_passphrase(&blob, PASS).unwrap(), CONTENT);
        assert_eq!(unwrap_with_mnemonic(&blob, &e).unwrap(), CONTENT);
    }

    #[test]
    fn mismatched_entropy_length_rejected_as_wrong_mnemonic() {
        // wrap 32-байт → unwrap 16-байт = другой HKDF-KEK → WrongMnemonic.
        let e32 = entropy_hs();
        let e16 = entropy();
        let blob = wrap(CONTENT, PASS, &e32).unwrap();
        assert!(matches!(
            unwrap_with_mnemonic(&blob, &e16).unwrap_err(),
            BackupError::WrongMnemonic
        ));
    }

    #[test]
    fn blob_shape_and_no_raw_leak() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(&blob[..4], b"MNB1");
        assert_eq!(blob[4], VERSION);
        let p = parse(&blob).unwrap();
        assert_eq!(p.arm_p.len(), p.arm_m.len());
        // Плечи начинаются at_rest-маркером MNK1.
        assert_eq!(&p.arm_p[..4], b"MNK1");
        assert_eq!(&p.arm_m[..4], b"MNK1");
        assert!(
            !blob.windows(CONTENT.len()).any(|w| w == CONTENT),
            "сырое содержимое не должно утечь в blob"
        );
    }

    #[test]
    fn not_backup_and_bad_version() {
        assert!(matches!(
            unwrap_with_passphrase(b"not-an-mnb1-blob-padding-x", "x").unwrap_err(),
            BackupError::NotBackup
        ));
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len()] = 0xFF;
        assert!(matches!(
            unwrap_with_passphrase(&blob, PASS).unwrap_err(),
            BackupError::UnsupportedVersion(0xFF)
        ));
    }
}
