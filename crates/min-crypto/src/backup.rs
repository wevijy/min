//! IDEXPORT трек **#3** — зашифрованный backup-конверт.
//!
//! **V2 (текущий формат) — AND-gate:** распаковка требует И backup-**пароль**,
//! И **мнемонику** identity. Решение автора 2026-08-12: утёкший файл обязан
//! быть бесполезен без пароля, который знает только владелец. Цена названа
//! явно: потеря пароля убивает копию даже при целой мнемонике, обратной двери
//! по замыслу нет.
//!
//! **V1 (legacy) — OR-gate:** хватало ЛИБО пароля, ЛИБО мнемоники. Читается
//! по-прежнему ([`unwrap_with_passphrase`] / [`unwrap_with_mnemonic`]), но
//! больше НЕ пишется: [`wrap`] всегда выпускает V2. Уже выпущенные V1-файлы
//! остаются OR-gate навсегда — это свойство файла, а не кода.
//!
//! **Чисто симметричный (ml-kem УБРАН 2026-05-19, advisor-чекпоинт):** обмена
//! ключами нет и в AND-gate, ML-KEM дал бы ноль дельты = PQ-театр по red-line
//! проекта. Шифр везде — проверенный [`crate::at_rest`]-Token (AES-256-CBC +
//! HMAC-SHA256, encrypt-then-MAC): DRY, без нового AEAD/PQ-крейта (red-line
//! `feedback_crypto_aes256_pq` цел — Argon2id/HKDF выводят ТОЛЬКО
//! key-encryption-key).
//!
//! Конструкция KEM-DEM в обеих версиях: случайный 32-байтовый **CEK**
//! запечатывает содержимое один раз; CEK обёрнут плечами:
//! - **V2, arm-A:** `at_rest::seal(CEK, HKDF(Argon2id(pass, salt) || entropy))`
//! - V1, arm-P: `at_rest::seal(CEK, Argon2id(passphrase, salt))`
//! - V1, arm-M: `at_rest::seal(CEK, HKDF(mnemonic_entropy))`
//!
//! **Почему KDF именно такой.** Пароль идёт через Argon2id (медленный
//! фактор), entropy подмешивается HKDF'ом. Атакующий, у которого есть И файл,
//! И мнемоника, платит ОДИН Argon2id за догадку пароля — это и есть вся
//! стойкость в том сценарии, ради которого сменён формат, поэтому политика
//! пароля выбрана замером, а не на глаз (`ensure_strong_backup_passphrase` в
//! `min-ffi`). Обратное направление (есть файл и пароль, нет мнемоники)
//! упирается в 2^128 и недостижимо.
//!
//! Формат blob'а:
//! ```text
//! MAGIC(4)=b"MNB1" || VERSION(1) || salt(16) || arm_len(u16 BE)
//!   || arm[arm_len] * N || sealed_content[rest]
//! ```
//! `N` = 2 для V1 (arm-P, затем arm-M) и 1 для V2 (arm-A). `arm_len` —
//! явное поле (все плечи равной длины, т.к. каждое запечатывает ровно
//! 32-байтовый CEK). Девиация vs ранней план-заметки «length-поля не нужны»:
//! 2 байта декаплят фрейминг от PKCS7-внутренностей `at_rest` (урок SEC-12:
//! явный фрейминг > вывод длины из формата шифра).
//!
//! **Целостность само-аутентифицирована HMAC'ом содержимого.** Arm-swap
//! (подмена плеча так, чтобы распечатался другой CEK) → HMAC `at_rest`
//! на содержимом не сойдётся ⇒ [`BackupError::Corrupt`]. Каждое плечо
//! само-валидируется trial-decrypt'ом своего HMAC — внешний MAC не нужен.
//!
//! Параметры Argon2id ОБЯЗАНЫ совпадать с [`crate::recovery`] (OWASP
//! Password Storage Cheat Sheet, mobile-минимум): `m=19456 KiB, t=2,
//! p=1`. Тюнинг ⇒ bump MAGIC `MNB1`→`MNB2` (param-agility); смена
//! КОНСТРУКЦИИ плеч ⇒ bump байта VERSION (как V1→V2 здесь).

use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::at_rest::{self, DEK_LEN};
use crate::hkdf_kdf;

/// Маркер backup-blob'а: `MNB1` (Min Backup). Несёт версию параметров
/// Argon2id (см. модуль-док); конструкция плеч версионируется байтом
/// `VERSION` следом.
const MAGIC: [u8; 4] = *b"MNB1";
/// Legacy OR-gate: два плеча, хватает любого. Только чтение.
const VERSION_V1_OR: u8 = 1;
/// Текущий AND-gate: одно плечо, ключ выведен из ОБОИХ факторов.
const VERSION_V2_AND: u8 = 2;
const SALT_LEN: usize = 16;
/// MAGIC(4) + VERSION(1) + salt(16) + arm_len(u16) = 23.
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + 2;

/// HKDF-домены внутренних `at_rest`-Token'ов. Изолируют содержимое и
/// оба плеча друг от друга и от identity/store/recovery-доменов.
const BACKUP_CONTENT_DOMAIN: &[u8] = b"min-backup-content-v1";
const BACKUP_WRAP_PASS_DOMAIN: &[u8] = b"min-backup-wrap-pass-v1";
const BACKUP_WRAP_MNEM_DOMAIN: &[u8] = b"min-backup-wrap-mnem-v1";
/// V2: домен единственного AND-плеча. Отличен от обоих V1-доменов ⇒
/// плечо одной версии не распечатается ключом другой даже случайно.
const BACKUP_WRAP_AND_DOMAIN: &[u8] = b"min-backup-wrap-and-v2";
/// HKDF-info, под которым Argon2id-выход смешивается с entropy в V2.
const AND_KEK_INFO: &[u8] = b"min-backup-and-kek-v2";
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
    #[error("это AND-gate копия (V2): нужны И пароль, И мнемоника")]
    NeedBothFactors,
    #[error("неверный пароль или мнемоника (AND-gate: который из двух — неизвестно)")]
    WrongFactors,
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

/// KEK V2: **оба** фактора обязательны. Пароль проходит Argon2id (соль
/// blob'а), его выход склеивается с entropy и сжимается HKDF'ом. Знание
/// одного фактора не сокращает работу по второму.
fn and_gate_kek(
    passphrase: &str,
    mnemonic_entropy: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; DEK_LEN]>, BackupError> {
    let pass_kek = argon2id_kek(passphrase.as_bytes(), salt)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(DEK_LEN + mnemonic_entropy.len()));
    ikm.extend_from_slice(&pass_kek[..]);
    ikm.extend_from_slice(mnemonic_entropy);
    let derived = hkdf_kdf::derive(&ikm, Some(salt), AND_KEK_INFO, DEK_LEN);
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    kek.copy_from_slice(&derived);
    Ok(kek)
}

/// Запечатать `content` под **AND-gate** (V2). Свежие криптослучайные CEK
/// и соль на КАЖДЫЙ вызов. SEC-17: `mnemonic_entropy` — slice (16 или 32
/// байт); HKDF-derive KEK работает с любой длиной IKM.
///
/// V1 (OR-gate) больше не выпускается: единственный писатель формата —
/// эта функция.
pub fn wrap(
    content: &[u8],
    passphrase: &str,
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let cek = Zeroizing::new({
        let mut k = [0u8; DEK_LEN];
        OsRng.fill_bytes(&mut k);
        k
    });
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let sealed_content = at_rest::seal(content, &cek, BACKUP_CONTENT_DOMAIN);

    let kek = and_gate_kek(passphrase, mnemonic_entropy, &salt)?;
    let arm = at_rest::seal(&cek[..], &kek, BACKUP_WRAP_AND_DOMAIN);
    let arm_len = u16::try_from(arm.len()).expect("arm-блоб 32B << u16::MAX");

    let mut out = Vec::with_capacity(HEADER_LEN + arm.len() + sealed_content.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION_V2_AND);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&arm_len.to_be_bytes());
    out.extend_from_slice(&arm);
    out.extend_from_slice(&sealed_content);
    Ok(out)
}

/// `true` — blob требует обоих факторов (V2). Нужен UI, чтобы спросить
/// ровно то, что откроет ИМЕННО этот файл, а не гадать.
pub fn is_and_gate(blob: &[u8]) -> Result<bool, BackupError> {
    Ok(parse(blob)?.and_gate())
}

/// Разобранный blob: соль + плечи (число зависит от версии) + содержимое.
enum Arms<'a> {
    /// V1: `arm_p` (пароль) и `arm_m` (мнемоника) — открывает любое.
    OrGate { arm_p: &'a [u8], arm_m: &'a [u8] },
    /// V2: единственное плечо под ключом от обоих факторов.
    AndGate { arm: &'a [u8] },
}

struct Parsed<'a> {
    salt: &'a [u8],
    arms: Arms<'a>,
    content: &'a [u8],
}

impl Parsed<'_> {
    fn and_gate(&self) -> bool {
        matches!(self.arms, Arms::AndGate { .. })
    }
}

fn parse(blob: &[u8]) -> Result<Parsed<'_>, BackupError> {
    if blob.len() < HEADER_LEN || blob[..MAGIC.len()] != MAGIC {
        return Err(BackupError::NotBackup);
    }
    let version = blob[MAGIC.len()];
    let arm_count = match version {
        VERSION_V1_OR => 2,
        VERSION_V2_AND => 1,
        other => return Err(BackupError::UnsupportedVersion(other)),
    };
    let salt_off = MAGIC.len() + 1;
    let salt = &blob[salt_off..salt_off + SALT_LEN];
    let arm_len =
        u16::from_be_bytes([blob[salt_off + SALT_LEN], blob[salt_off + SALT_LEN + 1]]) as usize;
    let content_off = HEADER_LEN
        .checked_add(
            arm_len
                .checked_mul(arm_count)
                .ok_or(BackupError::NotBackup)?,
        )
        .ok_or(BackupError::NotBackup)?;
    if blob.len() < content_off {
        return Err(BackupError::NotBackup);
    }
    let arms = if arm_count == 2 {
        Arms::OrGate {
            arm_p: &blob[HEADER_LEN..HEADER_LEN + arm_len],
            arm_m: &blob[HEADER_LEN + arm_len..content_off],
        }
    } else {
        Arms::AndGate {
            arm: &blob[HEADER_LEN..content_off],
        }
    };
    Ok(Parsed {
        salt,
        arms,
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

/// Плечи V1 из разобранного blob'а — либо ошибка «это V2, нужны оба».
fn or_gate_arms<'a>(p: &Parsed<'a>) -> Result<(&'a [u8], &'a [u8]), BackupError> {
    match p.arms {
        Arms::OrGate { arm_p, arm_m } => Ok((arm_p, arm_m)),
        Arms::AndGate { .. } => Err(BackupError::NeedBothFactors),
    }
}

/// **V1 only.** Восстановить содержимое одним лишь backup-**паролем**.
/// На V2-blob'е возвращает [`BackupError::NeedBothFactors`] — AND-gate
/// одним фактором не открывается по построению, а не по проверке.
pub fn unwrap_with_passphrase(blob: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let (arm_p, _) = or_gate_arms(&p)?;
    let kek = argon2id_kek(passphrase.as_bytes(), p.salt)?;
    let cek = cek_from_arm(arm_p, &kek, BACKUP_WRAP_PASS_DOMAIN)
        .map_err(|_| BackupError::WrongPassphrase)?;
    content_with_cek(p.content, &cek)
}

/// **V1 only.** Восстановить содержимое одной лишь **мнемоникой**. SEC-17:
/// slice (16 или 32 байт). На V2 — [`BackupError::NeedBothFactors`].
pub fn unwrap_with_mnemonic(blob: &[u8], mnemonic_entropy: &[u8]) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let (_, arm_m) = or_gate_arms(&p)?;
    let kek = mnemonic_kek(mnemonic_entropy);
    let cek = cek_from_arm(arm_m, &kek, BACKUP_WRAP_MNEM_DOMAIN)
        .map_err(|_| BackupError::WrongMnemonic)?;
    content_with_cek(p.content, &cek)
}

/// **V2 only.** Восстановить содержимое по ОБОИМ факторам. Неверен любой
/// из них — [`BackupError::WrongFactors`]: который именно, blob не знает
/// и знать не должен (одно плечо, один HMAC).
pub fn unwrap_and(
    blob: &[u8],
    passphrase: &str,
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let Arms::AndGate { arm } = p.arms else {
        return Err(BackupError::UnsupportedVersion(VERSION_V1_OR));
    };
    let kek = and_gate_kek(passphrase, mnemonic_entropy, p.salt)?;
    let cek =
        cek_from_arm(arm, &kek, BACKUP_WRAP_AND_DOMAIN).map_err(|_| BackupError::WrongFactors)?;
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

    /// **Замороженный V1 OR-gate blob**, выпущенный кодом ДО перехода на
    /// AND-gate (`content` = `LEGACY_V1_CONTENT`, пароль `PASS`, entropy
    /// `entropy()`). Non-circular: текущий [`wrap`] такого больше не
    /// производит, значит регрессия «старые копии читаются» проверяется
    /// настоящим старым файлом, а не пересказом формата. Байты —
    /// целочисленными литералами (урок `feedback_byte_constants_not_string_literals`).
    #[rustfmt::skip]
    const LEGACY_V1_BLOB: &[u8] = &[
    0x4d, 0x4e, 0x42, 0x31, 0x01, 0x5d, 0x68, 0xe7, 0x55, 0x4e, 0x24, 0xa5, 
    0x8c, 0x85, 0xba, 0x29, 0x1f, 0x5d, 0x74, 0x94, 0x94, 0x00, 0x65, 0x4d, 
    0x4e, 0x4b, 0x31, 0x01, 0xe9, 0x02, 0x56, 0x2a, 0xc6, 0xa4, 0x5b, 0x5c, 
    0xa3, 0xe9, 0xb2, 0xd7, 0xb1, 0x94, 0xc7, 0x71, 0x3a, 0x40, 0x58, 0xed, 
    0xbe, 0xef, 0x05, 0xb2, 0xd8, 0xc5, 0x37, 0xaf, 0x19, 0xe8, 0x35, 0x4c, 
    0xc5, 0xd1, 0x34, 0xbe, 0xcf, 0x62, 0xeb, 0x88, 0x4d, 0x72, 0x67, 0xc6, 
    0x57, 0x9e, 0x13, 0xd1, 0x25, 0xcd, 0xe7, 0x7e, 0x38, 0x5a, 0x87, 0x4a, 
    0xf3, 0x4f, 0x58, 0xc4, 0x2d, 0x47, 0x03, 0x82, 0xe1, 0x2b, 0x32, 0x75, 
    0x9b, 0xb4, 0x00, 0xbf, 0x62, 0xd5, 0xf5, 0xeb, 0xd1, 0xa0, 0xff, 0xff, 
    0x28, 0x56, 0x81, 0x83, 0x43, 0x82, 0x91, 0x4d, 0x0a, 0x59, 0x66, 0x40, 
    0xa1, 0xdd, 0xa1, 0x38, 0x4d, 0x4e, 0x4b, 0x31, 0x01, 0xc2, 0x6d, 0xc5, 
    0x08, 0xe0, 0xee, 0x59, 0x4e, 0xb5, 0x7b, 0x23, 0x3e, 0xc0, 0xd5, 0xbe, 
    0xb5, 0x0b, 0xb8, 0x5a, 0x34, 0xdb, 0x1c, 0x11, 0xdc, 0x56, 0x2b, 0xc6, 
    0x0d, 0x04, 0x6a, 0x3d, 0x43, 0x78, 0x73, 0x12, 0x1a, 0x08, 0x0e, 0x24, 
    0xe8, 0xf3, 0xad, 0xad, 0xcc, 0xe7, 0xf6, 0x75, 0x3a, 0x5d, 0x11, 0xe0, 
    0xac, 0x4a, 0x55, 0x22, 0x60, 0x11, 0xec, 0x27, 0x13, 0x3c, 0x38, 0xfb, 
    0xdf, 0x1f, 0x96, 0x6c, 0xaf, 0xbd, 0xc7, 0x51, 0x32, 0xe3, 0xd2, 0x6c, 
    0x19, 0xed, 0xa8, 0xa9, 0x37, 0x5f, 0x5b, 0x85, 0xce, 0x42, 0xe0, 0xa4, 
    0x6b, 0xe0, 0xd1, 0x01, 0x70, 0x03, 0xbf, 0x42, 0x6b, 0x4d, 0x4e, 0x4b, 
    0x31, 0x01, 0x34, 0x2b, 0xf0, 0xab, 0x0c, 0x55, 0xb0, 0xe7, 0x0f, 0x07, 
    0xed, 0xb4, 0xdb, 0x03, 0xea, 0x2e, 0x89, 0x71, 0x53, 0x01, 0xc8, 0xb5, 
    0x0f, 0x15, 0x2c, 0x9a, 0xa7, 0x71, 0xf2, 0x94, 0xb9, 0xc4, 0xcd, 0x50, 
    0x4f, 0xa9, 0xad, 0x8f, 0x97, 0x05, 0x7f, 0x0d, 0xe5, 0x86, 0xe6, 0x35, 
    0x61, 0x2c, 0xad, 0x8a, 0x6e, 0xf9, 0xa3, 0xa9, 0xa7, 0xdf, 0x2a, 0xb9, 
    0x57, 0x8a, 0x99, 0x11, 0xd3, 0x5d, 0x82, 0xc0, 0x84, 0x7b, 0x9f, 0xb2, 
    0xcd, 0x5a, 0xbe, 0xe9, 0x28, 0x42, 0xc3, 0xd6, 0x8a, 0xf6,
    ];
    const LEGACY_V1_CONTENT: &[u8] = b"legacy-or-gate-content-v1";

    // ── V2 AND-gate: рука = какой фактор предъявлен ──────────────────

    #[test]
    fn and_gate_opens_only_with_both_factors() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(unwrap_and(&blob, PASS, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn and_gate_refuses_right_passphrase_with_wrong_mnemonic() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let mut bad = entropy();
        bad[0] ^= 0xFF;
        assert!(matches!(
            unwrap_and(&blob, PASS, &bad).unwrap_err(),
            BackupError::WrongFactors
        ));
    }

    #[test]
    fn and_gate_refuses_right_mnemonic_with_wrong_passphrase() {
        // Ровно сценарий, ради которого сменён формат: файл утёк вместе
        // со знанием мнемоники — без пароля он всё равно закрыт.
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(matches!(
            unwrap_and(&blob, "not-the-password", &entropy()).unwrap_err(),
            BackupError::WrongFactors
        ));
    }

    #[test]
    fn and_gate_blob_has_no_single_factor_path() {
        // Одиночные API на V2 отказывают ДО криптографии: плеча, которое
        // они умеют открывать, в blob'е физически нет.
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert!(matches!(
            unwrap_with_passphrase(&blob, PASS).unwrap_err(),
            BackupError::NeedBothFactors
        ));
        assert!(matches!(
            unwrap_with_mnemonic(&blob, &entropy()).unwrap_err(),
            BackupError::NeedBothFactors
        ));
    }

    #[test]
    fn and_gate_is_the_only_thing_wrap_emits() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(&blob[..4], b"MNB1");
        assert_eq!(blob[4], VERSION_V2_AND);
        assert!(is_and_gate(&blob).unwrap());
        // Одно плечо, не два: длина ровно на arm_len короче V1-раскладки.
        let p = parse(&blob).unwrap();
        assert!(matches!(p.arms, Arms::AndGate { .. }));
        assert_eq!(&p.content[..4], b"MNK1");
    }

    // ── V1 legacy: старые копии обязаны читаться прежним путём ───────

    #[test]
    fn frozen_v1_blob_still_opens_by_passphrase_alone() {
        assert!(!is_and_gate(LEGACY_V1_BLOB).unwrap());
        assert_eq!(
            unwrap_with_passphrase(LEGACY_V1_BLOB, PASS).unwrap(),
            LEGACY_V1_CONTENT
        );
    }

    #[test]
    fn frozen_v1_blob_still_opens_by_mnemonic_alone() {
        assert_eq!(
            unwrap_with_mnemonic(LEGACY_V1_BLOB, &entropy()).unwrap(),
            LEGACY_V1_CONTENT
        );
    }

    #[test]
    fn and_path_refuses_legacy_v1_blob() {
        // Строгость крипто-слоя: одна функция — один формат. Разводит
        // версии вызывающий (FFI), а не эвристика внутри.
        assert!(matches!(
            unwrap_and(LEGACY_V1_BLOB, PASS, &entropy()).unwrap_err(),
            BackupError::UnsupportedVersion(1)
        ));
    }

    #[test]
    fn frozen_v1_blob_rejects_wrong_secrets() {
        // Контроль к двум тестам выше: они зелены потому, что секрет
        // ВЕРЕН, а не потому, что legacy-путь пропускает что угодно.
        assert!(matches!(
            unwrap_with_passphrase(LEGACY_V1_BLOB, "wrong-passphrase-1234").unwrap_err(),
            BackupError::WrongPassphrase
        ));
        let mut bad = entropy();
        bad[0] ^= 0xFF;
        assert!(matches!(
            unwrap_with_mnemonic(LEGACY_V1_BLOB, &bad).unwrap_err(),
            BackupError::WrongMnemonic
        ));
    }

    // ── свойства конверта, не зависящие от версии ────────────────────

    #[test]
    fn empty_content_roundtrips() {
        let blob = wrap(&[], PASS, &entropy()).unwrap();
        assert!(unwrap_and(&blob, PASS, &entropy()).unwrap().is_empty());
    }

    #[test]
    fn tampered_content_rejected() {
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            unwrap_and(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::Corrupt
        ));
    }

    #[test]
    fn tampered_salt_rejected() {
        // Соль входит И в Argon2id, И в HKDF ⇒ подмена ломает KEK целиком,
        // плечо не распечатывается. В V1 мнемоника-плечо солью не зависело
        // и файл всё равно открывался — в V2 обходного пути нет.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len() + 1] ^= 0xFF;
        assert!(matches!(
            unwrap_and(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::WrongFactors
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
        let arm_len = match parse(&blob_a).unwrap().arms {
            Arms::AndGate { arm } => arm.len(),
            Arms::OrGate { .. } => unreachable!("wrap выпускает только V2"),
        };
        let salt_off = MAGIC.len() + 1;

        let mut swapped = blob_a.clone();
        swapped[salt_off..salt_off + SALT_LEN]
            .copy_from_slice(&blob_b[salt_off..salt_off + SALT_LEN]);
        swapped[HEADER_LEN..HEADER_LEN + arm_len]
            .copy_from_slice(&blob_b[HEADER_LEN..HEADER_LEN + arm_len]);

        assert!(matches!(
            unwrap_and(&swapped, PASS, &e).unwrap_err(),
            BackupError::Corrupt
        ));
    }

    #[test]
    fn distinct_blob_per_wrap_both_valid() {
        let e = entropy();
        let b1 = wrap(CONTENT, PASS, &e).unwrap();
        let b2 = wrap(CONTENT, PASS, &e).unwrap();
        assert_ne!(b1, b2, "CEK+соль случайны на каждый wrap");
        assert_eq!(unwrap_and(&b1, PASS, &e).unwrap(), CONTENT);
        assert_eq!(unwrap_and(&b2, PASS, &e).unwrap(), CONTENT);
    }

    #[test]
    fn high_security_32byte_entropy_roundtrips() {
        // SEC-17: 24-слов plug — HKDF принимает любую длину IKM.
        let e = entropy_hs();
        let blob = wrap(CONTENT, PASS, &e).unwrap();
        assert_eq!(unwrap_and(&blob, PASS, &e).unwrap(), CONTENT);
    }

    #[test]
    fn mismatched_entropy_length_rejected() {
        // wrap 32-байт → unwrap 16-байт = другой IKM → другой KEK.
        let blob = wrap(CONTENT, PASS, &entropy_hs()).unwrap();
        assert!(matches!(
            unwrap_and(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::WrongFactors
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
    fn not_backup_and_bad_version() {
        assert!(matches!(
            unwrap_with_passphrase(b"not-an-mnb1-blob-padding-x", "x").unwrap_err(),
            BackupError::NotBackup
        ));
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len()] = 0xFF;
        assert!(matches!(
            unwrap_and(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::UnsupportedVersion(0xFF)
        ));
        assert!(matches!(
            is_and_gate(&blob).unwrap_err(),
            BackupError::UnsupportedVersion(0xFF)
        ));
    }
}
