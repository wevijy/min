// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT track **#3** — an encrypted backup envelope with an **AND gate**:
//! unpacking requires BOTH the backup **password** AND the identity **mnemonic**.
//! Decision 2026-08-12: a leaked file must be useless without the password,
//! which only the owner knows. The cost is stated explicitly: losing the
//! password destroys the copy even when the mnemonic is intact; there is no back door
//! by design.
//!
//! **Purely symmetric (ml-kem REMOVED 2026-05-19, advisor checkpoint):**
//! there is no key exchange here; ML-KEM would give zero delta = PQ theatre under the
//! project's red line. The cipher is everywhere [`crate::at_rest`] (XChaCha20-Poly1305,
//! header and the slot under the tag); Argon2id/HKDF derive ONLY the
//! key-encryption key. A copy written before envelope version 2 (Token,
//! AES-256-CBC + HMAC-SHA256) is refused on import (TASK-174).
//!
//! KEM-DEM construction: a random 32-byte **CEK** seals the content once;
//! the CEK is wrapped by a single arm under the key
//! `HKDF(Argon2id(password, salt) || entropy)`.
//!
//! **Why this KDF.** The password goes through Argon2id (the slow factor),
//! the entropy is mixed in by HKDF. An attacker who has BOTH the file AND the
//! mnemonic pays ONE Argon2id per password guess — and that is the whole strength
//! in the scenario the AND gate is built for, so the password policy was chosen by
//! measurement, not by eye
//! (`ensure_strong_backup_passphrase` in `min-ffi`). The reverse direction
//! (file and password, no mnemonic) runs into 2^128 and is unreachable.
//!
//! Blob format:
//! ```text
//! MAGIC(4)=b"MNB1" || VERSION(1) || salt(16) || arm_len(u16 BE)
//!   || arm[arm_len] || sealed_content[rest]
//! ```
//! `arm_len` — an explicit field (the arm seals exactly a 32-byte CEK).
//! A deviation from the early plan note "length fields are not needed": 2 bytes
//! decouple the framing from the `at_rest` internals (lesson SEC-12:
//! explicit framing > deriving the length from the cipher format).
//!
//! **Integrity is self-authenticated by the content's HMAC.** Arm swap
//! (substituting the arm so that a different CEK unpacks) → the `at_rest` tag
//! on the content will not match ⇒ [`BackupError::Corrupt`]. The arm
//! self-validates by trial-decrypting its own tag — no external MAC is needed.
//!
//! **About the version.** Until 2026-08-18 an OR-gate format existed (`VERSION`=1,
//! two arms, either one sufficed). It **did not survive to release** — there are no
//! user copies in that format (decided 2026-08-18), so the V1 read path was removed
//! entirely, not kept "just in case". The `VERSION` byte is kept, though: it tells
//! future layouts apart and gives a stray pre-release file a clear refusal
//! [`BackupError::UnsupportedVersion`] instead of an obscure HMAC error. Tuning the
//! Argon2id parameters ⇒ bump MAGIC `MNB1`→`MNB2`; changing the arm construction ⇒ bump `VERSION`.
//!
//! The Argon2id parameters MUST match [`crate::recovery`] (OWASP
//! Password Storage Cheat Sheet, mobile minimum): `m=19456 KiB, t=2, p=1`.

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::at_rest::{self, DEK_LEN};
use crate::hkdf_kdf;

/// Marker of the backup blob: `MNB1` (Min Backup). Carries the parameter version of
/// Argon2id (see the module doc). Public so a container around the blob can
/// tell a bare one apart.
pub const MAGIC: [u8; 4] = *b"MNB1";
/// The only supported layout: one arm, the key derived from both
/// factors. `1` is permanently taken by the pre-release OR gate and is not reused.
const VERSION: u8 = 2;
use crate::pwkdf::SALT_LEN;
/// MAGIC(4) + VERSION(1) + salt(16) + arm_len(u16) = 23.
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + 2;

/// HKDF domains of the internal `at_rest` envelopes. They isolate the content and
/// the arm from each other and from the identity/store/recovery domains.
const BACKUP_CONTENT_DOMAIN: &[u8] = b"min-backup-content-v1";
const BACKUP_WRAP_DOMAIN: &[u8] = b"min-backup-wrap-and-v2";
/// Places of the two sealed parts inside a backup blob.
const BACKUP_CONTENT_PLACE: &[u8] = b"backup.content";
const BACKUP_ARM_PLACE: &[u8] = b"backup.arm";
/// HKDF info under which the Argon2id output is mixed with the entropy.
const AND_KEK_INFO: &[u8] = b"min-backup-and-kek-v2";

/// Why a backup blob could not be opened.
#[derive(Debug, Error)]
pub enum BackupError {
    /// No `MNB1` marker, or the blob ends before its header or its arm.
    #[error("not a backup blob (no MNB1 marker) or truncated")]
    NotBackup,
    /// The header names a layout version other than the supported one;
    /// carries that version byte.
    #[error("unsupported backup-blob version: {0}")]
    UnsupportedVersion(u8),
    /// TASK-683: a newer Min wrote the blob: a layout version past the
    /// current one, or a later marker ([`is_newer_magic`]).
    #[error("backup blob from a newer Min (marker {magic:?}, version {version})")]
    Newer {
        /// The blob's first four bytes.
        magic: [u8; 4],
        /// The version byte after them.
        version: u8,
    },
    /// The arm did not open: the password, the mnemonic or both are wrong.
    #[error("wrong password or mnemonic (which of the two — unknown)")]
    WrongSecrets,
    /// The arm opened, but the content did not: the blob is corrupted or
    /// its content was substituted.
    #[error("arm opened, but contents failed authentication (corruption/substitution)")]
    Corrupt,
    /// Argon2id refused its parameters or output buffer; carries its message.
    #[error("argon2 error (parameters/buffer): {0}")]
    Kdf(String),
}

/// Argon2id(password, salt) → 32-byte intermediate key. A thin delegate
/// to [`crate::pwkdf`] — the parameters and implementation are shared with [`crate::recovery`].
fn argon2id_kek(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>, BackupError> {
    crate::pwkdf::argon2id_kek(password, salt).map_err(BackupError::Kdf)
}

/// The arm's KEK: **both** factors are required. Knowing one does not reduce
/// the work for the other.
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

/// Seal `content` under the AND gate. A fresh cryptographic CEK and salt on
/// EVERY call. SEC-17: `mnemonic_entropy` is a slice (16 or 32 bytes);
/// HKDF works with any IKM length.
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
    let arm_len = u16::try_from(arm.len()).expect("arm blob 32B << u16::MAX");

    let mut out = Vec::with_capacity(HEADER_LEN + arm.len() + sealed_content.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&arm_len.to_be_bytes());
    out.extend_from_slice(&arm);
    out.extend_from_slice(&sealed_content);
    Ok(out)
}

/// A parsed blob: salt + arm + content.
struct Parsed<'a> {
    salt: &'a [u8],
    arm: &'a [u8],
    content: &'a [u8],
}

/// TASK-683: whether `magic` is a later backup marker than [`MAGIC`]:
/// `MNB` and a digit past `1` (`MNB2`, the bump the module doc names for new
/// Argon2id parameters). Any other marker is not a backup.
pub fn is_newer_magic(magic: &[u8]) -> bool {
    crate::pwkdf::is_later_marker(&MAGIC, magic)
}

/// TASK-697: [`BackupError::Newer`] when a newer Min wrote `blob`, read
/// from its header alone. The caller can refuse such a blob before it asks
/// for the password and the words; any other fault shows in [`unwrap`].
pub fn check_newer(blob: &[u8]) -> Result<(), BackupError> {
    match parse(blob) {
        Err(e @ BackupError::Newer { .. }) => Err(e),
        _ => Ok(()),
    }
}

fn parse(blob: &[u8]) -> Result<Parsed<'_>, BackupError> {
    if blob.len() > MAGIC.len() && is_newer_magic(blob) {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&blob[..MAGIC.len()]);
        return Err(BackupError::Newer {
            magic,
            version: blob[MAGIC.len()],
        });
    }
    if blob.len() < HEADER_LEN || blob[..MAGIC.len()] != MAGIC {
        return Err(BackupError::NotBackup);
    }
    let version = blob[MAGIC.len()];
    if version > VERSION {
        return Err(BackupError::Newer {
            magic: MAGIC,
            version,
        });
    }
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

/// Restore the content from BOTH factors. If any one of them is wrong —
/// [`BackupError::WrongSecrets`]: which one it is, the blob does not know and must not
/// know (one arm, one HMAC).
pub fn unwrap(
    blob: &[u8],
    passphrase: &str,
    mnemonic_entropy: &[u8],
) -> Result<Vec<u8>, BackupError> {
    let p = parse(blob)?;
    let kek = wrap_kek(passphrase, mnemonic_entropy, p.salt)?;
    let plain = at_rest::unseal(p.arm, &kek, BACKUP_WRAP_DOMAIN, BACKUP_ARM_PLACE)
        .map_err(|_| BackupError::WrongSecrets)?;
    let cek: [u8; DEK_LEN] = plain
        .as_slice()
        .try_into()
        .map_err(|_| BackupError::WrongSecrets)?;
    let cek = Zeroizing::new(cek);
    at_rest::unseal(p.content, &cek, BACKUP_CONTENT_DOMAIN, BACKUP_CONTENT_PLACE)
        .map_err(|_| BackupError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 128-bit test entropy (identity 12-word).
    fn entropy() -> [u8; 16] {
        let mut e = [0u8; 16];
        for (i, b) in e.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(7);
        }
        e
    }

    /// SEC-17: 256-bit test entropy (24-word high-security plug).
    fn entropy_hs() -> [u8; 32] {
        let mut e = [0u8; 32];
        for (i, b) in e.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        e
    }

    const PASS: &str = "correct-horse-battery-staple-14+";
    const CONTENT: &[u8] = b"sealed identity || DEK || messages.db bytes || meta";

    // ── arm = which set of factors is presented ───────────────────────

    #[test]
    fn opens_with_both_factors() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(unwrap(&blob, PASS, &entropy()).unwrap(), CONTENT);
    }

    #[test]
    fn refuses_right_mnemonic_with_wrong_passphrase() {
        // Exactly the scenario the AND gate is built for: the file leaked
        // together with knowledge of the mnemonic — without the password it is still locked.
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
        // An empty password — not "no second factor" but a wrong password:
        // the KDF is still computed from both, there is no bypass.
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

    // ── envelope properties ────────────────────────────────────────────

    #[test]
    fn blob_shape_is_single_arm_v2() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        assert_eq!(&blob[..4], b"MNB1");
        assert_eq!(blob[4], VERSION);
        let p = parse(&blob).unwrap();
        assert_eq!(&p.arm[..4], b"MNK1", "arm is an at_rest envelope");
        assert_eq!(&p.content[..4], b"MNK1", "contents are an at_rest envelope");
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
        // A pre-release V1 is not read, but it does not fail mysteriously either.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len()] = 1;
        assert!(matches!(
            unwrap(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::UnsupportedVersion(1)
        ));
    }

    /// TASK-683: the next version and the next marker are a newer Min's;
    /// a marker that is not `MNB` and a digit stays "not a backup".
    #[test]
    fn a_newer_version_or_marker_is_named_newer() {
        let blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        let mut next_version = blob.clone();
        next_version[MAGIC.len()] = VERSION + 1;
        let mut next_magic = blob.clone();
        next_magic[MAGIC.len() - 1] = b'2';
        for newer in [next_version, next_magic] {
            let err = unwrap(&newer, PASS, &entropy()).unwrap_err();
            assert!(matches!(err, BackupError::Newer { .. }), "{err:?}");
        }
        let mut foreign = blob;
        foreign[MAGIC.len() - 1] = b'F';
        let err = unwrap(&foreign, PASS, &entropy()).unwrap_err();
        assert!(matches!(err, BackupError::NotBackup), "{err:?}");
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
        // The salt goes into BOTH Argon2id and HKDF ⇒ substitution breaks the KEK entirely.
        let mut blob = wrap(CONTENT, PASS, &entropy()).unwrap();
        blob[MAGIC.len() + 1] ^= 0xFF;
        assert!(matches!(
            unwrap(&blob, PASS, &entropy()).unwrap_err(),
            BackupError::WrongSecrets
        ));
    }

    #[test]
    fn cross_blob_arm_paste_caught_by_content_hmac() {
        // Arm-swap backstop: insert (salt_b, arm_b) from ANOTHER blob.
        // Arm B unpacks under kek(PASS, entropy, salt_b) — the HMAC
        // matches → VALID, but a FOREIGN CEK_b; content A is sealed under
        // CEK_a ⇒ its HMAC fails. No external MAC is needed.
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
        assert_ne!(b1, b2, "CEK+salt random on every wrap");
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
            "raw contents must not leak into the blob"
        );
        assert!(
            !blob.windows(16).any(|w| w == entropy()),
            "entropy must not leak into the blob"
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
