// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT track **#1** — recovery password. Seals the 32-byte
//! device DEK under a password, so that the user can **sign out of the account**
//! (the Keystore wrapper of the DEK is erased) and **sign back in with the password**.
//!
//! The cipher is `at_rest` (XChaCha20-Poly1305), **without PQ**: there is no key exchange.
//! Argon2id derives ONLY the KEK (key-encryption key) from the password. A blob
//! A blob written before envelope version 2 can still be opened, but without the password it
//! cannot be resealed.
//!
//! **#1 ≠ the BIP39 25th-word passphrase** — these are different things: #1 is local
//! re-authentication to the sealed account on this device; the mnemonic is
//! identity recovery. Users confuse them — this is recorded intentionally.
//!
//! Blob format:
//! ```text
//! MAGIC(4)=b"MNR1" || VERSION(1) || salt(16) || at_rest::seal(dek, kek, RECOVERY_DOMAIN, RECOVERY_PLACE)
//! ```
//!
//! The Argon2id parameters are pinned per the OWASP Password Storage Cheat Sheet
//! (mobile minimum, second-recommended): `m=19456 KiB, t=2, p=1`.
//! Tuning the parameters in the future ⇒ bump MAGIC `MNR1`→`MNR2` (parameter agility:
//! an old blob is recognised by its magic and decrypted with the old
//! parameters).

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::at_rest::{self, DEK_LEN};

/// Marker of the recovery blob: `MNR1` (Min Recovery, v1). Distinguishes it from
/// at-rest `MNK1` and carries the Argon2id parameter version.
const MAGIC: [u8; 4] = *b"MNR1";
const VERSION: u8 = 1;
use crate::pwkdf::SALT_LEN;
const HEADER_LEN: usize = 4 + 1 + SALT_LEN; // MAGIC(4) + VERSION(1) + salt(16)

/// HKDF domain of the internal `at_rest` envelope. Isolates the recovery-wrapped
/// DEK from the identity (`min-identity-at-rest-v1`) and the store (`min-store-blob-v1`).
const RECOVERY_DOMAIN: &[u8] = b"min-recovery-dek-v1";
/// Place of the sealed DEK inside a recovery blob.
const RECOVERY_PLACE: &[u8] = b"recovery.dek";

/// Why a recovery blob could not be produced or opened.
#[derive(Debug, Error)]
pub enum RecoveryError {
    /// No `MNR1` marker, or the blob is shorter than its header.
    #[error("not a recovery blob (no MNR1 marker) or truncated")]
    NotRecovery,
    /// The header names a version other than the supported one; carries
    /// that version byte.
    #[error("unsupported recovery-blob version: {0}")]
    UnsupportedVersion(u8),
    /// TASK-697: a newer Min wrote the blob: a later `MNR` marker, a
    /// version past the current one, or a sealed DEK of a newer `MNK1`
    /// version. Carries what was newer.
    #[error("recovery blob from a newer Min: {0}")]
    Newer(String),
    /// The sealed DEK did not open: a wrong password, corruption or tampering.
    #[error("wrong password or corrupted recovery blob")]
    WrongPassword,
    /// Argon2id refused its parameters or output buffer; carries its message.
    #[error("argon2 error (parameters/buffer): {0}")]
    Kdf(String),
    /// The password is under the policy [`ensure_recovery_password`] names.
    #[error("recovery password too weak: need >=8 characters and >=2 of {{lowercase, uppercase, digit, other}}")]
    WeakPassword,
}

/// Floor of the recovery-password policy, the second line (TASK-306
/// CRYPTO-B-2). The app asks more since TASK-569: the account password locks
/// the backup too, so Kotlin's `BackupPasswordPolicy` guards the product call.
pub const RECOVERY_PASS_MIN_LEN: usize = 8;
const RECOVERY_PASS_MIN_CLASSES: usize = 2;

/// The recovery-password policy: at least [`RECOVERY_PASS_MIN_LEN`]
/// characters, counted as Unicode scalars, and two of the classes ASCII
/// lowercase, ASCII uppercase, ASCII digit, anything else.
pub fn ensure_recovery_password(password: &str) -> Result<(), RecoveryError> {
    let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
    for c in password.chars() {
        match c {
            'a'..='z' => lower = true,
            'A'..='Z' => upper = true,
            '0'..='9' => digit = true,
            _ => other = true,
        }
    }
    let classes = [lower, upper, digit, other]
        .into_iter()
        .filter(|present| *present)
        .count();
    if password.chars().count() < RECOVERY_PASS_MIN_LEN || classes < RECOVERY_PASS_MIN_CLASSES {
        return Err(RecoveryError::WeakPassword);
    }
    Ok(())
}

/// Argon2id(password, salt) → 32-byte KEK. A thin delegate to
/// [`crate::pwkdf`] — the parameters and implementation are shared with [`crate::backup`].
/// The result is in [`Zeroizing`] (advisor #4: otherwise "zeroize DEK in memory" would be false).
fn derive_kek(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>, RecoveryError> {
    crate::pwkdf::argon2id_kek(password, salt).map_err(RecoveryError::Kdf)
}

/// Seal `dek` under `password`, which must pass [`ensure_recovery_password`].
/// A fresh cryptographic salt on EVERY call (one password → different blobs;
/// the KDF is not reused).
pub fn wrap(dek: &[u8; DEK_LEN], password: &str) -> Result<Vec<u8>, RecoveryError> {
    ensure_recovery_password(password)?;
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

/// Unseal a recovery blob. A wrong password / corruption / tampering →
/// [`RecoveryError::WrongPassword`] (NOT a panic and NOT a garbage key —
/// the `at_rest` envelope tag catches it before returning).
pub fn unwrap(blob: &[u8], password: &str) -> Result<[u8; DEK_LEN], RecoveryError> {
    if blob.len() >= HEADER_LEN && crate::pwkdf::is_later_marker(&MAGIC, blob) {
        return Err(RecoveryError::Newer(format!(
            "marker {}",
            String::from_utf8_lossy(&blob[..MAGIC.len()])
        )));
    }
    if blob.len() < HEADER_LEN || blob[..MAGIC.len()] != MAGIC {
        return Err(RecoveryError::NotRecovery);
    }
    let version = blob[MAGIC.len()];
    if version > VERSION {
        return Err(RecoveryError::Newer(format!("version {version}")));
    }
    if version != VERSION {
        return Err(RecoveryError::UnsupportedVersion(version));
    }
    let salt = &blob[MAGIC.len() + 1..HEADER_LEN];
    let kek = derive_kek(password.as_bytes(), salt)?;
    let plain = at_rest::unseal(&blob[HEADER_LEN..], &kek, RECOVERY_DOMAIN, RECOVERY_PLACE)
        .map_err(|e| match e {
            at_rest::AtRestError::NewerVersion(_) => RecoveryError::Newer(e.to_string()),
            _ => RecoveryError::WrongPassword,
        })?;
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

    /// TASK-306 CRYPTO-B-2: `wrap` refuses what the UI policy refuses.
    #[test]
    fn a_weak_password_is_refused() {
        for weak in ["short1A", "alllowercase", "ab\u{1F600}\u{1F600}\u{1F600}"] {
            assert!(
                matches!(wrap(&dek(), weak), Err(RecoveryError::WeakPassword)),
                "{weak:?} was sealed"
            );
        }
        // Control: two classes at the floor pass.
        assert!(wrap(&dek(), "abcdefg1").is_ok());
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
        blob[last] ^= 0x01; // corrupt ct/HMAC
        assert!(matches!(
            unwrap(&blob, "passw0rd-strong").unwrap_err(),
            RecoveryError::WrongPassword
        ));
    }

    #[test]
    fn tampered_salt_rejected() {
        // Salt substitution → a different KEK → the at_rest tag catches it (not garbage).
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
        blob[MAGIC.len()] = 0; // a version this build never wrote; past ours is `Newer`
        assert!(matches!(
            unwrap(&blob, "passw0rd-strong").unwrap_err(),
            RecoveryError::UnsupportedVersion(0)
        ));
    }

    #[test]
    fn distinct_salt_per_wrap_both_valid() {
        let k = dek();
        let b1 = wrap(&k, "same-password-123").unwrap();
        let b2 = wrap(&k, "same-password-123").unwrap();
        assert_ne!(b1, b2, "salt random per wrap → blobs differ");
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
        // the inner part begins with the at_rest marker MNK1.
        assert_eq!(&blob[HEADER_LEN..HEADER_LEN + 4], b"MNK1");
        assert!(
            !blob.windows(DEK_LEN).any(|w| w == k),
            "raw DEK must not leak into the blob"
        );
    }

    /// Non-circular golden: RFC 9106 §5.3 Argon2id KAT (an external
    /// authority, NOT from the crate). Proves that the `argon2` crate computes a
    /// spec-correct Argon2id (variant=id, version=0x13). The parameters of the
    /// KAT (secret+AD, m=32,t=3,p=4) DIFFER from the production ones — the KAT's task is
    /// "the library is correct"; the correctness of the production parameters comes from the
    /// round-trip tests.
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
