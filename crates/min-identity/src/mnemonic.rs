//! BIP39 12-словная мнемоника ↔ 128-бит entropy и детерминированная
//! деривация identity-seed'ов (модель A, см. `project_idexport_recovery_scope`).
//!
//! Identity больше не чисто случайна — она выводится из 128-бит entropy,
//! кодируемой 12 словами BIP39 (English wordlist + checksum, spec-совместимо
//! с эталонными Trezor-векторами).
//!
//! Деривация **device-independent** (фиксированный salt, без данных
//! устройства) — иначе restore на новом устройстве не воспроизвёл бы ключи.
//!
//! `entropy(16B)` --HKDF-SHA256--> `sign_seed(32B)` (Ed25519) + `enc_seed(32B)` (X25519).
//! `salt = HKDF_SALT`; `info = INFO_SIGN | INFO_ENC` (domain-separated).
//! НЕ используем BIP39 PBKDF2-seed / опциональное 25-е слово
//! (M1: recovery-password #1 ≠ BIP39-passphrase — это разные механизмы) —
//! деривируем напрямую из 128-бит entropy.

use bip39::Mnemonic;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::PrivateIdentity;

/// 128 бит entropy = 12 слов BIP39.
pub const ENTROPY_LEN: usize = 16;

/// Фиксированный (НЕ device) HKDF-salt — обеспечивает портируемость restore.
const HKDF_SALT: &[u8] = b"min-identity-mnemonic-v1";
/// Domain-separation: Ed25519 sign-seed.
const INFO_SIGN: &[u8] = b"min-ed25519-seed-v1";
/// Domain-separation: X25519 enc-seed.
const INFO_ENC: &[u8] = b"min-x25519-seed-v1";

#[derive(Debug, Error)]
pub enum MnemonicError {
    #[error("неверная BIP39-мнемоника: {0}")]
    Invalid(String),
    #[error("ожидалось 12 слов (128 бит entropy), получено {0} байт entropy")]
    WrongLength(usize),
}

/// Сгенерировать новую 128-бит entropy из OS CSPRNG.
pub fn generate_entropy() -> [u8; ENTROPY_LEN] {
    let mut e = [0u8; ENTROPY_LEN];
    OsRng.fill_bytes(&mut e);
    e
}

/// entropy → 12-словная BIP39-фраза (English, с checksum).
pub fn entropy_to_phrase(entropy: &[u8; ENTROPY_LEN]) -> String {
    // 16-байт entropy всегда валиден для BIP39 (ровно 12 слов).
    Mnemonic::from_entropy(entropy)
        .expect("16-byte entropy всегда валиден для BIP39")
        .to_string()
}

/// 12-словная фраза → entropy. Проверяет BIP39-checksum и длину.
pub fn phrase_to_entropy(phrase: &str) -> Result<[u8; ENTROPY_LEN], MnemonicError> {
    let m =
        Mnemonic::parse_normalized(phrase).map_err(|e| MnemonicError::Invalid(e.to_string()))?;
    let ent = m.to_entropy();
    if ent.len() != ENTROPY_LEN {
        return Err(MnemonicError::WrongLength(ent.len()));
    }
    let mut out = [0u8; ENTROPY_LEN];
    out.copy_from_slice(&ent);
    Ok(out)
}

/// Детерминированно вывести `(sign_seed, enc_seed)` из entropy.
/// Device-independent: фиксированный salt + domain-separated info.
pub fn derive_seeds(entropy: &[u8; ENTROPY_LEN]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), entropy);
    let mut sign_seed = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    hk.expand(INFO_SIGN, &mut sign_seed)
        .expect("32 < 255*HashLen — expand не падает");
    hk.expand(INFO_ENC, &mut enc_seed)
        .expect("32 < 255*HashLen — expand не падает");
    (sign_seed, enc_seed)
}

impl PrivateIdentity {
    /// Восстановить identity из 12-словной BIP39-мнемоники (модель A).
    ///
    /// SEC-4: локальная entropy и derived seed'ы обёрнуты Zeroizing —
    /// зануляются по выходу. `from_seeds` сам зануляет свои аргументы
    /// (Copy-копии [u8;32]).
    pub fn from_mnemonic(phrase: &str) -> Result<Self, MnemonicError> {
        let entropy = Zeroizing::new(phrase_to_entropy(phrase)?);
        // SEC-4 follow-up: derive_seeds возвращает ([u8;32],[u8;32]) —
        // Copy-типы. `Zeroizing::new(s_raw)` КОПИРУЕТ в обёртку, не
        // забирает: оригинальные именованные `s_raw, e_raw` остаются
        // жить на стеке как отдельные слоты со своими экземплярами
        // секрета и при выходе НЕ зануляются (нет Drop у [u8;N]).
        // Поэтому помечаем mut и явно `.zeroize()` после копий —
        // тот же паттерн, что в `from_seeds`.
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        Ok(id)
    }

    /// Сгенерировать НОВУЮ seed-derived identity; вернуть её и мнемонику.
    /// Вызывающий ОБЯЗАН показать мнемонику пользователю (M4).
    ///
    /// SEC-4: entropy и seed'ы оборачиваем Zeroizing — зануляются по
    /// выходу. Возвращаемая `phrase` (String) — backup-плечо, caller
    /// должен обращаться с ней аккуратно (показал → отдал GC).
    pub fn generate_with_mnemonic() -> (Self, String) {
        let entropy = Zeroizing::new(generate_entropy());
        let phrase = entropy_to_phrase(&entropy);
        // SEC-4 follow-up — см. комментарий выше в from_mnemonic.
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        (id, phrase)
    }
}
