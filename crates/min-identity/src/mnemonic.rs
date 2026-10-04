// SPDX-License-Identifier: Apache-2.0
//! BIP39 мнемоника ↔ entropy и детерминированная деривация identity-
//! seed'ов (модель A: identity выводится из seed, а не генерируется случайно).
//!
//! Identity больше не чисто случайна — она выводится из entropy,
//! кодируемой словами BIP39 (English wordlist + checksum, spec-совместимо
//! с эталонными Trezor-векторами). Поддерживаются обе длины:
//! - **default 128-бит** (`ENTROPY_LEN = 16`, 12 слов) — curve-bound
//!   для Ed25519/X25519, backup-плечо arm-M' имеет 128-бит floor;
//! - **SEC-17 high-security 256-бит** (`ENTROPY_LEN_HS = 32`, 24 слова) —
//!   opt-in при создании identity; identity-seeds по curve остаются
//!   ≈128-бит (curve-bound), но backup-плечо `HKDF(mnemonic_entropy)`
//!   получает 256-бит floor (post-quantum harvest-resistance под
//!   Grover: 2⁶⁴ → 2¹²⁸). `derive_seeds` принимает slice → HKDF expand
//!   тот же; 12-слов путь байт-идентичен (regression-safe).
//!
//! Деривация **device-independent** (фиксированный salt, без данных
//! устройства) — иначе restore на новом устройстве не воспроизвёл бы ключи.
//!
//! `entropy(N B)` --HKDF-SHA256--> `sign_seed(32B)` (Ed25519) + `enc_seed(32B)` (X25519).
//! `salt = HKDF_SALT`; `info = INFO_SIGN | INFO_ENC` (domain-separated).
//! НЕ используем BIP39 PBKDF2-seed / опциональное 25-е слово
//! (M1: recovery-password #1 ≠ BIP39-passphrase — это разные механизмы) —
//! деривируем напрямую из entropy.

use bip39::Mnemonic;
use hkdf::Hkdf;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::PrivateIdentity;

/// 128 бит entropy = 12 слов BIP39 (default).
pub const ENTROPY_LEN: usize = 16;

/// SEC-17 high-security: 256 бит entropy = 24 слова BIP39 (opt-in).
pub const ENTROPY_LEN_HS: usize = 32;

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
    #[error("ожидалось 12 или 24 слова (16/32 байт entropy), получено {0} байт")]
    WrongLength(usize),
}

/// Сгенерировать новую 128-бит entropy из OS CSPRNG (12-слов default).
pub fn generate_entropy() -> [u8; ENTROPY_LEN] {
    let mut e = [0u8; ENTROPY_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut e);
    e
}

/// SEC-17: сгенерировать 256-бит entropy (24-слов high-security).
pub fn generate_entropy_hs() -> [u8; ENTROPY_LEN_HS] {
    let mut e = [0u8; ENTROPY_LEN_HS];
    UnwrapErr(SysRng).fill_bytes(&mut e);
    e
}

/// entropy (16 или 32 байт) → BIP39-фраза (12 или 24 слов с checksum).
/// Panics при длине, не равной 16/32 (BIP39 принимает только эти значения
/// для проектного word-set'а — non-issue: helpers выше выдают точные len).
pub fn entropy_to_phrase(entropy: &[u8]) -> String {
    debug_assert!(
        entropy.len() == ENTROPY_LEN || entropy.len() == ENTROPY_LEN_HS,
        "expected 16 or 32-byte entropy, got {}",
        entropy.len()
    );
    Mnemonic::from_entropy(entropy)
        .expect("16/32-байт entropy всегда валиден для BIP39")
        .to_string()
}

/// BIP39-фраза → entropy (Vec, длина 16 или 32). Проверяет checksum.
/// `Zeroizing` для defense-in-depth (heap-резидуальный entropy).
pub fn phrase_to_entropy(phrase: &str) -> Result<Zeroizing<Vec<u8>>, MnemonicError> {
    let m =
        Mnemonic::parse_normalized(phrase).map_err(|e| MnemonicError::Invalid(e.to_string()))?;
    let ent = m.to_entropy();
    if ent.len() != ENTROPY_LEN && ent.len() != ENTROPY_LEN_HS {
        return Err(MnemonicError::WrongLength(ent.len()));
    }
    Ok(Zeroizing::new(ent))
}

/// Детерминированно вывести `(sign_seed, enc_seed)` из entropy. SEC-17:
/// принимает slice → HKDF работает с любой длиной IKM (16/32). Разные
/// длины дают разные HKDF-выходы естественно — domain-separation между
/// V1/V2 не нужна (advisor: `_v2` info-string гратитусно сломал бы 16-байт
/// fallback). Device-independent: фиксированный salt + domain-separated info.
pub fn derive_seeds(entropy: &[u8]) -> ([u8; 32], [u8; 32]) {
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
    /// Восстановить identity из BIP39-мнемоники (12 или 24 слов; модель A).
    ///
    /// SEC-4: локальная entropy и derived seed'ы обёрнуты Zeroizing —
    /// зануляются по выходу. `from_seeds` сам зануляет свои аргументы
    /// (Copy-копии `[u8; 32]`).
    pub fn from_mnemonic(phrase: &str) -> Result<Self, MnemonicError> {
        let entropy = phrase_to_entropy(phrase)?;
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

    /// Сгенерировать НОВУЮ seed-derived identity (128-бит, 12 слов);
    /// вернуть её и мнемонику. Вызывающий ОБЯЗАН показать мнемонику
    /// пользователю (M4). SEC-17 high-security вариант → [`Self::
    /// generate_with_mnemonic_hs`].
    ///
    /// SEC-4: entropy и seed'ы оборачиваем Zeroizing — зануляются по
    /// выходу. Возвращаемая `phrase` (String) — backup-плечо, caller
    /// должен обращаться с ней аккуратно (показал → отдал GC).
    pub fn generate_with_mnemonic() -> (Self, String) {
        let entropy = Zeroizing::new(generate_entropy());
        let phrase = entropy_to_phrase(&entropy[..]);
        // SEC-4 follow-up — см. комментарий выше в from_mnemonic.
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy[..]);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        (id, phrase)
    }

    /// SEC-17: сгенерировать НОВУЮ 256-бит (24-слов) high-security
    /// identity. Curve-bound seeds остаются ≈128-бит — выигрыш в floor'е
    /// backup-плеча `HKDF(mnemonic_entropy)` под Grover (2⁶⁴ → 2¹²⁸).
    pub fn generate_with_mnemonic_hs() -> (Self, String) {
        let entropy = Zeroizing::new(generate_entropy_hs());
        let phrase = entropy_to_phrase(&entropy[..]);
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy[..]);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        (id, phrase)
    }
}
