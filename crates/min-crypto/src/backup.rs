// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT трек **#3** — зашифрованный backup-конверт с **AND-gate**:
//! распаковка требует И backup-**пароль**, И **мнемонику** identity.
//! Решение автора 2026-08-12: утёкший файл обязан быть бесполезен без
//! пароля, который знает только владелец. Цена названа явно — потеря
//! пароля убивает копию даже при целой мнемонике, обратной двери по
//! замыслу нет.
//!
//! **Чисто симметричный (ml-kem УБРАН 2026-05-19, advisor-чекпоинт):**
//! обмена ключами здесь нет, ML-KEM дал бы ноль дельты = PQ-театр по
//! red-line проекта. Шифр везде — [`crate::at_rest`] (XChaCha20-Poly1305,
//! заголовок и место под тегом); Argon2id/HKDF выводят ТОЛЬКО
//! key-encryption-key. Копия, записанная до версии 2 конверта (Token,
//! AES-256-CBC + HMAC-SHA256), открывается при импорте: файл живёт вне
//! устройства, и перезапечатать его на месте нечем.
//!
//! Конструкция KEM-DEM: случайный 32-байтовый **CEK** запечатывает
//! содержимое один раз; CEK обёрнут единственным плечом под ключом
//! `HKDF(Argon2id(пароль, salt) || entropy)`.
//!
//! **Почему KDF именно такой.** Пароль идёт через Argon2id (медленный
//! фактор), entropy подмешивается HKDF'ом. Атакующий, у которого есть И
//! файл, И мнемоника, платит ОДИН Argon2id за догадку пароля — это и есть
//! вся стойкость в том сценарии, ради которого построен AND-gate,
//! поэтому политика пароля выбрана замером, а не на глаз
//! (`ensure_strong_backup_passphrase` в `min-ffi`). Обратное направление
//! (есть файл и пароль, нет мнемоники) упирается в 2^128 и недостижимо.
//!
//! Формат blob'а:
//! ```text
//! MAGIC(4)=b"MNB1" || VERSION(1) || salt(16) || arm_len(u16 BE)
//!   || arm[arm_len] || sealed_content[rest]
//! ```
//! `arm_len` — явное поле (плечо запечатывает ровно 32-байтовый CEK).
//! Девиация vs ранней план-заметки «length-поля не нужны»: 2 байта
//! декаплят фрейминг от внутренностей `at_rest` (урок SEC-12:
//! явный фрейминг > вывод длины из формата шифра).
//!
//! **Целостность само-аутентифицирована HMAC'ом содержимого.** Arm-swap
//! (подмена плеча так, чтобы распечатался другой CEK) → тег `at_rest`
//! на содержимом не сойдётся ⇒ [`BackupError::Corrupt`]. Плечо
//! само-валидируется trial-decrypt'ом своего тега — внешний MAC не нужен.
//!
//! **Про версию.** До 2026-08-18 существовал OR-gate-формат (`VERSION`=1,
//! два плеча, хватало любого). Он **не дожил до релиза** — пользовательских
//! копий в этом формате физически не существует (decided 2026-08-18), поэтому
//! путь чтения V1 удалён целиком, а не оставлен «на всякий случай». Байт
//! `VERSION` при этом сохранён: он и отличает будущие раскладки, и даёт
//! случайному до-релизному файлу внятный отказ [`BackupError::UnsupportedVersion`]
//! вместо загадочной ошибки HMAC. Тюнинг параметров Argon2id ⇒ bump MAGIC
//! `MNB1`→`MNB2`; смена конструкции плеча ⇒ bump `VERSION`.
//!
//! Параметры Argon2id ОБЯЗАНЫ совпадать с [`crate::recovery`] (OWASP
//! Password Storage Cheat Sheet, mobile-минимум): `m=19456 KiB, t=2, p=1`.

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::at_rest::{self, DEK_LEN};
use crate::hkdf_kdf;

/// Маркер backup-blob'а: `MNB1` (Min Backup). Несёт версию параметров
/// Argon2id (см. модуль-док).
const MAGIC: [u8; 4] = *b"MNB1";
/// Единственная поддерживаемая раскладка: одно плечо, ключ от обоих
/// факторов. `1` навсегда занят до-релизным OR-gate и не переиспользуется.
const VERSION: u8 = 2;
use crate::pwkdf::SALT_LEN;
/// MAGIC(4) + VERSION(1) + salt(16) + arm_len(u16) = 23.
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + 2;

/// HKDF-домены внутренних `at_rest`-конвертов. Изолируют содержимое и
/// плечо друг от друга и от identity/store/recovery-доменов.
const BACKUP_CONTENT_DOMAIN: &[u8] = b"min-backup-content-v1";
const BACKUP_WRAP_DOMAIN: &[u8] = b"min-backup-wrap-and-v2";
/// Places of the two sealed parts inside a backup blob.
const BACKUP_CONTENT_PLACE: &[u8] = b"backup.content";
const BACKUP_ARM_PLACE: &[u8] = b"backup.arm";
/// HKDF-info, под которым Argon2id-выход смешивается с entropy.
const AND_KEK_INFO: &[u8] = b"min-backup-and-kek-v2";

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("не backup-blob (нет маркера MNB1) или обрезан")]
    NotBackup,
    #[error("неподдерживаемая версия backup-blob: {0}")]
    UnsupportedVersion(u8),
    #[error("неверный пароль или мнемоника (какой из двух — неизвестно)")]
    WrongSecrets,
    #[error("плечо распечатано, но содержимое не прошло HMAC (порча/подмена)")]
    Corrupt,
    #[error("ошибка argon2 (параметры/буфер): {0}")]
    Kdf(String),
}

/// Argon2id(пароль, соль) → 32-байтовый промежуточный ключ. Тонкий делегат
/// к [`crate::pwkdf`] — параметры и реализация общие с [`crate::recovery`].
fn argon2id_kek(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>, BackupError> {
    crate::pwkdf::argon2id_kek(password, salt).map_err(BackupError::Kdf)
}

/// KEK плеча: **оба** фактора обязательны. Знание одного не сокращает
/// работу по второму.
fn wrap_kek(
    passphrase: &str,
    mnemonic_entropy: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; DEK_LEN]>, BackupError> {
    let pass_kek = argon2id_kek(passphrase.as_bytes(), salt)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(DEK_LEN + mnemonic_entropy.len()));
    ikm.extend_from_slice(&pass_kek[..]);
    ikm.extend_from_slice(mnemonic_entropy);
    Ok(hkdf_kdf::derive_array::<DEK_LEN>(
        &ikm,
        Some(salt),
        AND_KEK_INFO,
    ))
}

/// Запечатать `content` под AND-gate. Свежие криптослучайные CEK и соль
/// на КАЖДЫЙ вызов. SEC-17: `mnemonic_entropy` — slice (16 или 32 байт);
/// HKDF работает с любой длиной IKM.
pub fn wrap(
    content: &[u8],
    passphrase: &str,
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let cek = Zeroizing::new({
        let mut k = [0u8; DEK_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut k);
        k
    });
    let mut salt = [0u8; SALT_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut salt);

    let sealed_content = at_rest::seal(content, &cek, BACKUP_CONTENT_DOMAIN, BACKUP_CONTENT_PLACE);

    let kek = wrap_kek(passphrase, mnemonic_entropy, &salt)?;
    let arm = at_rest::seal(&cek[..], &kek, BACKUP_WRAP_DOMAIN, BACKUP_ARM_PLACE);
    let arm_len = u16::try_from(arm.len()).expect("arm-блоб 32B << u16::MAX");

    let mut out = Vec::with_capacity(HEADER_LEN + arm.len() + sealed_content.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&arm_len.to_be_bytes());
    out.extend_from_slice(&arm);
    out.extend_from_slice(&sealed_content);
    Ok(out)
}

/// Разобранный blob: соль + плечо + содержимое.
struct Parsed<'a> {
    salt: &'a [u8],
    arm: &'a [u8],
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
    let arm_len =
        u16::from_be_bytes([blob[salt_off + SALT_LEN], blob[salt_off + SALT_LEN + 1]]) as usize;
    let content_off = HEADER_LEN
        .checked_add(arm_len)
        .ok_or(BackupError::NotBackup)?;
    if blob.len() < content_off {
        return Err(BackupError::NotBackup);
    }
    Ok(Parsed {
        salt,
        arm: &blob[HEADER_LEN..content_off],
        content: &blob[content_off..],
    })
}

/// Восстановить содержимое по ОБОИМ факторам. Неверен любой из них —
/// [`BackupError::WrongSecrets`]: который именно, blob не знает и знать
/// не должен (одно плечо, один HMAC).
pub fn unwrap(
    blob: &[u8],
    passphrase: &str,
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let kek = wrap_kek(passphrase, mnemonic_entropy, p.salt)?;
    let plain = at_rest::unseal_importing_v1(p.arm, &kek, BACKUP_WRAP_DOMAIN, BACKUP_ARM_PLACE)
        .map_err(|_| BackupError::WrongSecrets)?;
    let cek: [u8; DEK_LEN] = plain
        .as_slice()
        .try_into()
        .map_err(|_| BackupError::WrongSecrets)?;
    let cek = Zeroizing::new(cek);
    at_rest::unseal_importing_v1(p.content, &cek, BACKUP_CONTENT_DOMAIN, BACKUP_CONTENT_PLACE)
        .map_err(|_| BackupError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 128-бит тест-entropy (12-слов identity).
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

    // ── рука = какой набор факторов предъявлен ───────────────────────

    #[test]
    fn opens_with_both_factors() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(unwrap(&blob, PASS, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn refuses_right_mnemonic_with_wrong_passphrase() {
        // Ровно сценарий, ради которого построен AND-gate: файл утёк
        // вместе со знанием мнемоники — без пароля он всё равно закрыт.
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(matches!(
            unwrap(&blob, "not-the-password", &entropy()).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    #[test]
    fn refuses_right_passphrase_with_wrong_mnemonic() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let mut bad = entropy();
        bad[0] ^= 0xFF;
        assert!(matches!(
            unwrap(&blob, PASS, &bad).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    #[test]
    fn refuses_empty_passphrase_even_with_right_mnemonic() {
        // Пустой пароль — не «нет второго фактора», а неверный пароль:
        // KDF всё равно считается от обоих, обхода нет.
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(matches!(
            unwrap(&blob, "", &entropy()).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    #[test]
    fn refuses_empty_mnemonic_even_with_right_passphrase() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(matches!(
            unwrap(&blob, PASS, &[]).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    // ── свойства конверта ────────────────────────────────────────────

    #[test]
    fn blob_shape_is_single_arm_v2() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(&blob[..4], b"MNB1");
        assert_eq!(blob[4], VERSION);
        let p = parse(&blob).unwrap();
        assert_eq!(&p.arm[..4], b"MNK1", "плечо — at_rest-конверт");
        assert_eq!(&p.content[..4], b"MNK1", "содержимое — at_rest-конверт");
    }

    #[test]
    fn backup_written_before_v2_still_opens() {
        // A backup lives off the device and cannot be resealed in place, so
        // both inner v1 envelopes must keep opening on import.
        let cek = [0x42u8; DEK_LEN];
        let mut salt = [0u8; SALT_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let kek = wrap_kek(PASS, &entropy(), &salt).unwrap();
        let arm = at_rest::seal_legacy_v1(&cek, &kek, BACKUP_WRAP_DOMAIN);
        let content = at_rest::seal_legacy_v1(CONTENT, &cek, BACKUP_CONTENT_DOMAIN);
        let mut blob = Vec::new();
        blob.extend_from_slice(&MAGIC);
        blob.push(VERSION);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&u16::try_from(arm.len()).unwrap().to_be_bytes());
        blob.extend_from_slice(&arm);
        blob.extend_from_slice(&content);
        assert_eq!(unwrap(&blob, PASS, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn swapped_arm_and_content_are_rejected() {
        // Place binding: the content envelope moved into the arm slot fails
        // even though both sit in the same file.
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let p = parse(&blob).unwrap();
        let kek = wrap_kek(PASS, &entropy(), p.salt).unwrap();
        let cek: [u8; DEK_LEN] = at_rest::unseal(p.arm, &kek, BACKUP_WRAP_DOMAIN, BACKUP_ARM_PLACE)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(at_rest::unseal(p.content, &cek, BACKUP_CONTENT_DOMAIN, BACKUP_ARM_PLACE).is_err());
    }

    #[test]
    fn pre_release_or_gate_version_is_refused_by_name() {
        // До-релизный V1 не читается, но и не падает загадочно.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len()] = 1;
        assert!(matches!(
            unwrap(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::UnsupportedVersion(1)
        ));
    }

    #[test]
    fn empty_content_roundtrips() {
        let blob = wrap(&[], PASS, &entropy()).unwrap();
        assert!(unwrap(&blob, PASS, &entropy()).unwrap().is_empty());
    }

    #[test]
    fn tampered_content_rejected() {
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            unwrap(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::Corrupt
        ));
    }

    #[test]
    fn tampered_salt_rejected() {
        // Соль входит И в Argon2id, И в HKDF ⇒ подмена ломает KEK целиком.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len() + 1] ^= 0xFF;
        assert!(matches!(
            unwrap(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    #[test]
    fn cross_blob_arm_paste_caught_by_content_hmac() {
        // Arm-swap-backstop: вставляем (salt_b, arm_b) из ДРУГОГО blob'а.
        // Плечо B распечатается под kek(PASS, entropy, salt_b) — HMAC
        // сойдётся → ВАЛИДНЫЙ, но ЧУЖОЙ CEK_b; содержимое A запечатано
        // CEK_a ⇒ его HMAC падает. Внешний MAC не нужен.
        let e = entropy();
        let blob_a = wrap(CONTENT, PASS, &e).unwrap();
        let blob_b = wrap(b"attacker-other-content", PASS, &e).unwrap();
        let arm_len = parse(&blob_a).unwrap().arm.len();
        let salt_off = MAGIC.len() + 1;

        let mut swapped = blob_a.clone();
        swapped[salt_off..salt_off + SALT_LEN]
            .copy_from_slice(&blob_b[salt_off..salt_off + SALT_LEN]);
        swapped[HEADER_LEN..HEADER_LEN + arm_len]
            .copy_from_slice(&blob_b[HEADER_LEN..HEADER_LEN + arm_len]);

        assert!(matches!(
            unwrap(&swapped, PASS, &e).unwrap_err(),
            BackupError::Corrupt
        ));
    }

    #[test]
    fn distinct_blob_per_wrap_both_valid() {
        let e = entropy();
        let b1 = wrap(CONTENT, PASS, &e).unwrap();
        let b2 = wrap(CONTENT, PASS, &e).unwrap();
        assert_ne!(b1, b2, "CEK+соль случайны на каждый wrap");
        assert_eq!(unwrap(&b1, PASS, &e).unwrap(), CONTENT);
        assert_eq!(unwrap(&b2, PASS, &e).unwrap(), CONTENT);
    }

    #[test]
    fn high_security_32byte_entropy_roundtrips() {
        let e = entropy_hs();
        let blob = wrap(CONTENT, PASS, &e).unwrap();
        assert_eq!(unwrap(&blob, PASS, &e).unwrap(), CONTENT);
    }

    #[test]
    fn mismatched_entropy_length_rejected() {
        let blob = wrap(CONTENT, PASS, &entropy_hs()).unwrap();
        assert!(matches!(
            unwrap(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    #[test]
    fn no_raw_leak() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(
            !blob.windows(CONTENT.len()).any(|w| w == CONTENT),
            "сырое содержимое не должно утечь в blob"
        );
        assert!(
            !blob.windows(16).any(|w| w == entropy()),
            "entropy не должна утечь в blob"
        );
    }

    #[test]
    fn not_backup_rejected() {
        assert!(matches!(
            unwrap(b"not-an-mnb1-blob-padding-x", "x", &entropy()).unwrap_err(),
            BackupError::NotBackup
        ));
    }
}
