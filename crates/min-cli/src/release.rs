// SPDX-License-Identifier: Apache-2.0
//! The post-quantum signature of a node release, checked by the program that is
//! installed already.
//!
//! `deploy/install.sh` asks for it on an update: `ssh-keygen` has no ML-DSA, and
//! OpenSSL has one only since 3.5, which most servers do not have yet. A first
//! installation has no program to trust and falls back to OpenSSL.

use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use min_identity::{mldsa_verify, ML_DSA_65_PUB_LEN, ML_DSA_65_SIG_LEN};

/// What precedes the 1952 key bytes in the DER form of an ML-DSA-65 public key
/// (`SubjectPublicKeyInfo`, OID 2.16.840.1.101.3.4.3.18), as `openssl pkey
/// -pubout -outform DER` writes it.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// `Ok` only when `signature` is the ML-DSA-65 signature of `file` by `key`
/// (DER), all three read from disk.
pub fn verify_files(key: &Path, signature: &Path, file: &Path) -> Result<()> {
    let read = |path: &Path| {
        std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))
    };
    verify(&read(key)?, &read(signature)?, &read(file)?)
}

fn verify(key: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    let key: &[u8; ML_DSA_65_PUB_LEN] = key
        .strip_prefix(&SPKI_PREFIX)
        .and_then(|bytes| bytes.try_into().ok())
        .context("not an ML-DSA-65 public key in DER")?;
    let Ok(signature) = <&[u8; ML_DSA_65_SIG_LEN]>::try_from(signature) else {
        bail!("not an ML-DSA-65 signature: {} bytes", signature.len());
    };
    ensure!(
        mldsa_verify(key, message, signature),
        "the signature is wrong"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    const SUMS: &[u8] = b"release 20261230000000\n";

    fn der(signer: &PrivateIdentity) -> Vec<u8> {
        [&SPKI_PREFIX[..], &signer.mldsa_public_bytes()[..]].concat()
    }

    #[test]
    fn a_release_is_taken_only_under_its_own_signature() {
        let signer = PrivateIdentity::generate();
        let signature = signer.mldsa_sign(SUMS);
        verify(&der(&signer), &signature, SUMS).expect("the right one");

        assert!(verify(&der(&signer), &signature, b"release 2\n").is_err());
        let stranger = PrivateIdentity::generate();
        assert!(verify(&der(&stranger), &signature, SUMS).is_err());
        let mut spoiled = signature;
        spoiled[100] ^= 1;
        assert!(verify(&der(&signer), &spoiled, SUMS).is_err());
    }

    #[test]
    fn a_key_or_a_signature_of_another_shape_is_refused() {
        let signer = PrivateIdentity::generate();
        let (key, signature) = (der(&signer), signer.mldsa_sign(SUMS));
        assert!(verify(&key[1..], &signature, SUMS).is_err());
        assert!(verify(&key[SPKI_PREFIX.len()..], &signature, SUMS).is_err());
        assert!(verify(&[], &signature, SUMS).is_err());
        assert!(verify(&key, &signature[1..], SUMS).is_err());
        assert!(verify(&key, &[], SUMS).is_err());
    }

    #[test]
    fn the_exit_is_an_error_when_a_file_is_missing() {
        let nowhere = Path::new("/nonexistent/min-release");
        assert!(verify_files(nowhere, nowhere, nowhere).is_err());
    }
}
