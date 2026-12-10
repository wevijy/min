// SPDX-License-Identifier: Apache-2.0
//! At-rest envelope: seal an arbitrary secret under a 32-byte device DEK.
//!
//! Blob format, version 2:
//! ```text
//! MAGIC(4)=b"MNK1" || VERSION(1)=2 || aead::seal(key, AAD, plaintext)
//! key = HKDF-SHA256(ikm = dek, salt = domain, info = "min-at-rest-v2-key")
//! AAD = MAGIC || VERSION || len32(domain) || domain || len32(place) || place
//! ```
//! The AEAD is XChaCha20-Poly1305 from [`crate::aead`]. The header sits under
//! the tag, so a rewritten version byte fails the open. `place` names where
//! the blob lives (a table and column, a file role): a blob moved into another
//! place fails the open too. It does not tell two rows of one column apart —
//! the page HMAC of SQLCipher covers that for the database.
//!
//! Version 1 (the RNS `Token`, AES-256-CBC + HMAC-SHA256) had its header
//! outside the MAC and no place binding. Only development builds wrote it,
//! and nothing reads it any more (TASK-174): [`unseal`] rejects it.
//!
//! **Domain separation:** the HKDF salt is `domain`, so one device DEK keys
//! the identity file, the message store and the MLS state independently.
//!
//! Pure bytes in, bytes out: no identity types (min-crypto already depends on
//! min-identity, the other direction would be a cycle).

use thiserror::Error;

use crate::aead;
use crate::hkdf_kdf;
use crate::suite::CryptoSuite;

/// Sealed-blob marker; tells a sealed blob from legacy plaintext.
const MAGIC: [u8; 4] = *b"MNK1";
/// Current format.
const VERSION: u8 = 2;
/// Device DEK length (an AES-256 key in Android Keystore).
pub const DEK_LEN: usize = 32;
const HEADER_LEN: usize = 5; // MAGIC(4) + VERSION(1)
/// HKDF info of the version 2 key.
const V2_KEY_INFO: &[u8] = b"min-at-rest-v2-key";

/// Why a sealed blob could not be opened.
#[derive(Debug, Error)]
pub enum AtRestError {
    /// The blob lacks the `MNK1` marker or is shorter than the header.
    #[error("not sealed (no MNK1 marker)")]
    NotSealed,
    /// The header names a version the called opener does not read; carries
    /// that version byte.
    #[error("unsupported seal version: {0}")]
    UnsupportedVersion(u8),
    /// TASK-683: the header names a version past the current one: a newer
    /// Min sealed it. Carries that version byte.
    #[error("seal version {0} is newer than this build")]
    NewerVersion(u8),
    /// Authentication failed: wrong DEK, domain or place, or a corrupted blob.
    #[error("decryption failed (wrong DEK, domain, place or corruption)")]
    Decrypt,
}

fn key_v2(dek: &[u8; DEK_LEN], domain: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    hkdf_kdf::derive_array::<32>(dek, Some(domain), V2_KEY_INFO)
}

fn push_len_prefixed(out: &mut Vec<u8>, part: &[u8]) {
    let len = u32::try_from(part.len()).expect("domain and place are short labels");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(part);
}

fn aad_v2(domain: &[u8], place: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_LEN + 8 + domain.len() + place.len());
    aad.extend_from_slice(&MAGIC);
    aad.push(VERSION);
    push_len_prefixed(&mut aad, domain);
    push_len_prefixed(&mut aad, place);
    aad
}

/// `true` if the blob starts with the `MNK1` marker, whatever its version.
pub fn is_sealed(blob: &[u8]) -> bool {
    blob.len() >= MAGIC.len() && blob[..MAGIC.len()] == MAGIC
}

/// Seal `plaintext` under `dek` for `domain`, bound to `place`.
pub fn seal(plaintext: &[u8], dek: &[u8; DEK_LEN], domain: &[u8], place: &[u8]) -> Vec<u8> {
    let key = key_v2(dek, domain);
    let body = aead::seal(
        CryptoSuite::XChaChaPqHybrid,
        &key,
        &aad_v2(domain, place),
        plaintext,
    );
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&body);
    out
}

/// Open a version 2 blob. Fails, never returns garbage, on a wrong DEK,
/// domain or place, on tampering, on a missing marker and on any other
/// version.
pub fn unseal(
    blob: &[u8],
    dek: &[u8; DEK_LEN],
    domain: &[u8],
    place: &[u8],
) -> Result<Vec<u8>, AtRestError> {
    let version = header_version(blob)?;
    if version > VERSION {
        return Err(AtRestError::NewerVersion(version));
    }
    if version != VERSION {
        return Err(AtRestError::UnsupportedVersion(version));
    }
    aead::open(
        &key_v2(dek, domain),
        &aad_v2(domain, place),
        &blob[HEADER_LEN..],
    )
    .map_err(|_| AtRestError::Decrypt)
}

fn header_version(blob: &[u8]) -> Result<u8, AtRestError> {
    if !is_sealed(blob) || blob.len() < HEADER_LEN {
        return Err(AtRestError::NotSealed);
    }
    Ok(blob[MAGIC.len()])
}

/// HMAC-SHA256 of `data` under `HKDF(dek, info)`.
///
/// Names equal values to the holder of `dek` without confirming a guess
/// about them to anyone who reads the file: a plain hash next to a sealed
/// value would. `info` separates the uses of one DEK.
pub fn keyed_digest(dek: &[u8; DEK_LEN], info: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let key = hkdf_kdf::derive_array::<32>(dek, None, info);
    // expect: HMAC takes a key of any length.
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key[..]).expect("HMAC key of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOM_ID: &[u8] = b"min-identity-at-rest-v1";
    const DOM_DB: &[u8] = b"min-store-blob-v1";
    const PLACE_A: &[u8] = b"inbox.content";
    const PLACE_B: &[u8] = b"inbox.title";

    fn dek_a() -> [u8; DEK_LEN] {
        [0xA5; DEK_LEN]
    }
    fn dek_b() -> [u8; DEK_LEN] {
        [0x5A; DEK_LEN]
    }

    #[test]
    fn a_keyed_digest_names_equal_data_under_one_key_and_info_only() {
        let d = keyed_digest(&dek_a(), b"info-1", b"body");
        assert_eq!(d, keyed_digest(&dek_a(), b"info-1", b"body"));
        assert_ne!(d, keyed_digest(&dek_b(), b"info-1", b"body"), "other DEK");
        assert_ne!(d, keyed_digest(&dek_a(), b"info-2", b"body"), "other info");
        assert_ne!(d, keyed_digest(&dek_a(), b"info-1", b"bodY"), "other data");
        let plain: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(b"body").into();
        assert_ne!(d, plain, "not the plain hash");
    }

    #[test]
    fn seal_unseal_roundtrips_exact_bytes() {
        let secret = (0u8..64).collect::<Vec<u8>>();
        let blob = seal(&secret, &dek_a(), DOM_ID, PLACE_A);
        assert_eq!(unseal(&blob, &dek_a(), DOM_ID, PLACE_A).unwrap(), secret);
    }

    #[test]
    fn empty_plaintext_roundtrips() {
        let blob = seal(&[], &dek_a(), DOM_ID, PLACE_A);
        assert_eq!(
            unseal(&blob, &dek_a(), DOM_ID, PLACE_A).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn sealed_blob_is_not_plaintext() {
        let secret = vec![0x11u8; 64];
        let blob = seal(&secret, &dek_a(), DOM_ID, PLACE_A);
        assert_eq!(&blob[..4], b"MNK1");
        assert_eq!(blob[4], VERSION);
        assert!(blob.len() > secret.len());
        assert!(
            !blob.windows(secret.len()).any(|w| w == &secret[..]),
            "raw secret must not leak into the blob"
        );
        assert!(is_sealed(&blob));
        assert!(!is_sealed(&secret));
    }

    #[test]
    fn wrong_dek_errs_not_garbage() {
        let blob = seal(b"topsecret", &dek_a(), DOM_ID, PLACE_A);
        assert!(matches!(
            unseal(&blob, &dek_b(), DOM_ID, PLACE_A).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    #[test]
    fn domain_separation_same_dek_isolated() {
        let blob = seal(b"identity-key-material", &dek_a(), DOM_ID, PLACE_A);
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_DB, PLACE_A).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    #[test]
    fn blob_moved_to_another_place_is_rejected() {
        let blob = seal(b"message body", &dek_a(), DOM_DB, PLACE_A);
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_DB, PLACE_B).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    #[test]
    fn place_and_domain_boundary_is_unambiguous() {
        // Without length prefixes ("ab", "c") and ("a", "bc") would share an AAD.
        let blob = seal(b"x", &dek_a(), b"ab", b"c");
        assert_eq!(unseal(&blob, &dek_a(), b"ab", b"c").unwrap(), b"x");
        assert!(matches!(
            unseal(&blob, &dek_a(), b"ab", b"bc").unwrap_err(),
            AtRestError::Decrypt
        ));
        assert_ne!(aad_v2(b"ab", b"c"), aad_v2(b"a", b"bc"));
    }

    #[test]
    fn tampered_blob_errs() {
        let mut blob = seal(b"data", &dek_a(), DOM_ID, PLACE_A);
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_ID, PLACE_A).unwrap_err(),
            AtRestError::Decrypt
        ));
    }

    /// TASK-174: a version 1 header is rejected like any other version.
    #[test]
    fn version_1_is_rejected() {
        const RETIRED_V1: u8 = 1;
        let mut blob = seal(b"x", &dek_a(), DOM_ID, PLACE_A);
        assert!(unseal(&blob, &dek_a(), DOM_ID, PLACE_A).is_ok(), "control");
        blob[4] = RETIRED_V1;
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_ID, PLACE_A).unwrap_err(),
            AtRestError::UnsupportedVersion(RETIRED_V1)
        ));
    }

    #[test]
    fn not_sealed_and_bad_version() {
        assert!(matches!(
            unseal(b"plain-not-sealed", &dek_a(), DOM_ID, PLACE_A).unwrap_err(),
            AtRestError::NotSealed
        ));
        let mut blob = seal(b"x", &dek_a(), DOM_ID, PLACE_A);
        blob[4] = 0;
        assert!(matches!(
            unseal(&blob, &dek_a(), DOM_ID, PLACE_A).unwrap_err(),
            AtRestError::UnsupportedVersion(0)
        ));
    }

    /// TASK-683: a version past the current one is a newer Min's, not a
    /// broken blob; the version right after ours and the last byte both.
    #[test]
    fn a_newer_version_is_named_newer() {
        for newer in [VERSION + 1, 0xFF] {
            let mut blob = seal(b"x", &dek_a(), DOM_ID, PLACE_A);
            blob[4] = newer;
            let err = unseal(&blob, &dek_a(), DOM_ID, PLACE_A).unwrap_err();
            assert!(
                matches!(err, AtRestError::NewerVersion(v) if v == newer),
                "{err:?}"
            );
        }
    }
}
