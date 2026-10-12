// SPDX-License-Identifier: Apache-2.0
//! BIP39 mnemonic ↔ entropy and deterministic derivation of identity
//! seeds (model A: the identity is derived from the seed, not generated at random).
//!
//! The identity is no longer purely random — it is derived from the entropy,
//! encoded as BIP39 words (English wordlist + checksum, spec-compatible
//! with the reference Trezor vectors). Both lengths are supported:
//! - **default 128-bit** (`ENTROPY_LEN = 16`, 12 words) — curve-bound
//!   for Ed25519/X25519; the backup arm arm-M' has a 128-bit floor;
//! - **SEC-17 high-security 256-bit** (`ENTROPY_LEN_HS = 32`, 24 words) —
//!   opt-in at identity creation; identity seeds per curve remain
//!   ≈128-bit (curve-bound), but the backup arm `HKDF(mnemonic_entropy)`
//!   gets a 256-bit floor (post-quantum harvest resistance under
//!   Grover: 2⁶⁴ → 2¹²⁸). `derive_seeds` takes a slice → HKDF expand
//!   is the same; the 12-word path is byte-identical (regression-safe).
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

/// 128 bits of entropy = 12 BIP39 words (default).
pub const ENTROPY_LEN: usize = 16;

/// SEC-17 high-security: 256 bits of entropy = 24 BIP39 words (opt-in).
pub const ENTROPY_LEN_HS: usize = 32;

/// Fixed (NOT device) HKDF salt — ensures restore portability.
const HKDF_SALT: &[u8] = b"min-identity-mnemonic-v1";
/// Domain-separation: Ed25519 sign-seed.
const INFO_SIGN: &[u8] = b"min-ed25519-seed-v1";
/// Domain-separation: X25519 enc-seed.
const INFO_ENC: &[u8] = b"min-x25519-seed-v1";

/// Why a mnemonic or its entropy is refused.
#[derive(Debug, Error)]
pub enum MnemonicError {
    /// Not a BIP39 phrase: unknown word, bad checksum or word count.
    #[error("invalid BIP39 mnemonic: {0}")]
    Invalid(String),
    /// Entropy of a length other than 16 or 32 bytes.
    #[error("expected 12 or 24 words (16/32 bytes of entropy), got {0} bytes")]
    WrongLength(usize),
}

/// Generate new 128-bit entropy from the OS CSPRNG (12-word default).
pub fn generate_entropy() -> [u8; ENTROPY_LEN] {
    let mut e = [0u8; ENTROPY_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut e);
    e
}

/// SEC-17: generate 256-bit entropy (24-word high-security).
pub fn generate_entropy_hs() -> [u8; ENTROPY_LEN_HS] {
    let mut e = [0u8; ENTROPY_LEN_HS];
    UnwrapErr(SysRng).fill_bytes(&mut e);
    e
}

/// entropy (16 or 32 bytes) → BIP39 phrase (12 or 24 words with checksum).
/// Panics on a length other than 16/32 (BIP39 accepts only these values
/// for the project's word set — not an issue: the helpers above yield exact lengths).
pub fn entropy_to_phrase(entropy: &[u8]) -> String {
    debug_assert!(
        entropy.len() == ENTROPY_LEN || entropy.len() == ENTROPY_LEN_HS,
        "expected 16 or 32-byte entropy, got {}",
        entropy.len()
    );
    Mnemonic::from_entropy(entropy)
        .expect("16/32-byte entropy is always valid for BIP39")
        .to_string()
}

/// BIP39 phrase → entropy (Vec, length 16 or 32). Verifies the checksum.
/// `Zeroizing` for defense-in-depth (heap residue of the entropy).
pub fn phrase_to_entropy(phrase: &str) -> Result<Zeroizing<Vec<u8>>, MnemonicError> {
    let m =
        Mnemonic::parse_normalized(phrase).map_err(|e| MnemonicError::Invalid(e.to_string()))?;
    let ent = m.to_entropy();
    if ent.len() != ENTROPY_LEN && ent.len() != ENTROPY_LEN_HS {
        return Err(MnemonicError::WrongLength(ent.len()));
    }
    Ok(Zeroizing::new(ent))
}

/// Deterministically derive `(sign_seed, enc_seed)` from the entropy. SEC-17:
/// takes a slice → HKDF works with any IKM length (16/32). Different
/// lengths naturally give different HKDF outputs — domain separation between
/// V1/V2 is not needed (advisor: a `_v2` info string would have gratuitously broken the 16-byte
/// fallback). Device-independent: fixed salt + domain-separated info.
pub fn derive_seeds(entropy: &[u8]) -> ([u8; 32], [u8; 32]) {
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
    /// Restore an identity from a BIP39 mnemonic (12 or 24 words; model A).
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

    /// Generate a NEW seed-derived identity (128-bit, 12 words);
    /// return it together with the mnemonic. The caller MUST show the mnemonic
    /// to the user (M4). SEC-17 high-security variant → [`Self::
    /// generate_with_mnemonic_hs`].
    ///
    /// SEC-4: the entropy and seeds are wrapped in Zeroizing — wiped on
    /// exit. The returned `phrase` (String) is the backup arm; the caller
    /// must handle it carefully (show it → hand it to the GC).
    pub fn generate_with_mnemonic() -> (Self, String) {
        let entropy = Zeroizing::new(generate_entropy());
        let phrase = entropy_to_phrase(&entropy[..]);
        // SEC-4 follow-up — see the comment above in from_mnemonic.
        let (mut s_raw, mut e_raw) = derive_seeds(&entropy[..]);
        let s = Zeroizing::new(s_raw);
        let e = Zeroizing::new(e_raw);
        let id = Self::from_seeds(*s, *e);
        s_raw.zeroize();
        e_raw.zeroize();
        (id, phrase)
    }

    /// SEC-17: generate a NEW 256-bit (24-word) high-security
    /// identity. Curve-bound seeds remain ≈128-bit — the gain in the floor of the
    /// backup arm `HKDF(mnemonic_entropy)` under Grover (2⁶⁴ → 2¹²⁸).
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
