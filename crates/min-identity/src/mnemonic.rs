// SPDX-License-Identifier: Apache-2.0
//! BIP39 mnemonic ↔ entropy and deterministic derivation of identity
//! seeds (model A: the identity is derived from the seed, not generated at random).
//!
//! The identity is no longer purely random — it is derived from the entropy,
//! encoded as BIP39 words (English wordlist + checksum, spec-compatible
//! with the reference Trezor vectors). TASK-390: one length only —
//! 256 bits of entropy, 24 words. Identity seeds per curve remain
//! ≈128-bit (curve-bound), but the backup arm `HKDF(mnemonic_entropy)` gets
//! a 256-bit floor (post-quantum harvest resistance under Grover:
//! 2⁶⁴ → 2¹²⁸). The 12-word (128-bit) path is gone from creation and
//! restore alike; a 12-word phrase is refused by its word count.
//!
//! Derivation is **device-independent** (fixed salt, no device data) —
//! otherwise a restore on a new device would not reproduce the keys.
//!
//! `entropy(N B)` --HKDF-SHA256--> `sign_seed(32B)` (Ed25519) + `enc_seed(32B)` (X25519).
//! `salt = HKDF_SALT`; `info = INFO_SIGN | INFO_ENC` (domain-separated).
//! We do NOT use the BIP39 PBKDF2 seed / the optional 25th word
//! (M1: recovery password #1 ≠ BIP39 passphrase — these are different mechanisms) —
//! we derive directly from the entropy.

use bip39::Mnemonic;
use hkdf::Hkdf;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::PrivateIdentity;

/// 256 bits of entropy behind a recovery phrase (TASK-390: the only length).
pub const PHRASE_ENTROPY_LEN: usize = 32;

/// Words in a recovery phrase: 256 bits of entropy + 8 bits of checksum.
pub const PHRASE_WORDS: usize = 24;

/// Fixed (NOT device) HKDF salt — ensures restore portability.
const HKDF_SALT: &[u8] = b"min-identity-mnemonic-v1";
/// Domain-separation: Ed25519 sign-seed.
const INFO_SIGN: &[u8] = b"min-ed25519-seed-v1";
/// Domain-separation: X25519 enc-seed.
const INFO_ENC: &[u8] = b"min-x25519-seed-v1";

/// Why a mnemonic is refused.
#[derive(Debug, Error)]
pub enum MnemonicError {
    /// Not a BIP39 phrase: unknown word or bad checksum.
    #[error("invalid BIP39 mnemonic: {0}")]
    Invalid(String),
    /// A phrase of any length other than 24 words, a valid 12-word one included.
    #[error("recovery phrase must be 24 words, got {0}; 12-word phrases are not supported")]
    WrongWordCount(usize),
}

/// Generate new 256-bit entropy from the OS CSPRNG.
pub fn generate_entropy() -> [u8; PHRASE_ENTROPY_LEN] {
    let mut e = [0u8; PHRASE_ENTROPY_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut e);
    e
}

/// entropy (32 bytes) → BIP39 phrase (24 words with checksum).
pub fn entropy_to_phrase(entropy: &[u8; PHRASE_ENTROPY_LEN]) -> String {
    Mnemonic::from_entropy(entropy)
        .expect("32-byte entropy is always valid for BIP39")
        .to_string()
}

/// BIP39 phrase → entropy. The word count is checked before the words,
/// so a valid 12-word phrase gets the length error, not a generic one.
/// Verifies the checksum. `Zeroizing` for defense-in-depth.
pub fn phrase_to_entropy(
    phrase: &str,
) -> Result<Zeroizing<[u8; PHRASE_ENTROPY_LEN]>, MnemonicError> {
    let words = phrase.split_whitespace().count();
    if words != PHRASE_WORDS {
        return Err(MnemonicError::WrongWordCount(words));
    }
    let m =
        Mnemonic::parse_normalized(phrase).map_err(|e| MnemonicError::Invalid(e.to_string()))?;
    let mut ent = Zeroizing::new(m.to_entropy());
    let mut out = Zeroizing::new([0u8; PHRASE_ENTROPY_LEN]);
    // 24 words that pass the checksum always carry 32 bytes.
    out.copy_from_slice(&ent[..]);
    ent.zeroize();
    Ok(out)
}

/// Deterministically derive `(sign_seed, enc_seed)` from the entropy.
/// Device-independent: fixed salt + domain-separated info.
pub fn derive_seeds(entropy: &[u8; PHRASE_ENTROPY_LEN]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), entropy);
    let mut sign_seed = [0u8; 32];
    let mut enc_seed = [0u8; 32];
    hk.expand(INFO_SIGN, &mut sign_seed)
        .expect("32 < 255*HashLen — expand does not fail");
    hk.expand(INFO_ENC, &mut enc_seed)
        .expect("32 < 255*HashLen — expand does not fail");
    (sign_seed, enc_seed)
}

impl PrivateIdentity {
    /// Restore an identity from a 24-word BIP39 mnemonic (model A).
    ///
    /// SEC-4: the local entropy and derived seeds are wrapped in Zeroizing —
    /// wiped on exit. `from_seeds` itself wipes its arguments
    /// (Copy copies of `[u8; 32]`).
    pub fn from_mnemonic(phrase: &str) -> Result<Self, MnemonicError> {
        let entropy = phrase_to_entropy(phrase)?;
        // SEC-4 follow-up: derive_seeds returns ([u8;32],[u8;32]) —
        // Copy types. `Zeroizing::new(s_raw)` COPIES into the wrapper, it does not
        // take: the original named `s_raw, e_raw` remain
        // alive on the stack as separate slots with their own instances
        // of the secret and are NOT wiped on exit (there is no Drop for [u8;N]).
        // Therefore we mark them mut and explicitly `.zeroize()` after the copies —
        // the same pattern as in `from_seeds`.
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        Ok(id)
    }

    /// Generate a NEW seed-derived identity (256-bit, 24 words);
    /// return it together with the mnemonic. The caller MUST show the mnemonic
    /// to the user (M4).
    ///
    /// SEC-4: the entropy and seeds are wrapped in Zeroizing — wiped on
    /// exit. The returned `phrase` (String) is the backup arm; the caller
    /// must handle it carefully (show it → hand it to the GC).
    pub fn generate_with_mnemonic() -> (Self, String) {
        let entropy = Zeroizing::new(generate_entropy());
        let phrase = entropy_to_phrase(&entropy);
        // SEC-4 follow-up — see the comment above in from_mnemonic.
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        (id, phrase)
    }
}
