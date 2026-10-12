// SPDX-License-Identifier: Apache-2.0
//! Token: AES-256-CBC + HMAC-SHA256 envelope.
//!
//! Nothing writes it any more. It survives only to read at-rest blobs of
//! version 1 while they are resealed as version 2; encryption is kept for
//! the tests that need such a blob.
//!
//! The 64-byte derived key splits as signing_key = derived[..32],
//! encryption_key = derived[32..].
//!
//! Wire format of one Token (without ephemeral_pub):
//! ```text
//! iv (16) || aes-cbc_ciphertext (PKCS7-padded, multiple of 16) || hmac_sha256 (32)
//! ```
//! The HMAC covers `iv || ciphertext`.

#[cfg(test)]
use aes::cipher::BlockModeEncrypt;
use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
#[cfg(test)]
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::pkcs7;

#[cfg(test)]
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

type HmacSha256 = Hmac<Sha256>;

const HMAC_LEN: usize = 32;
const IV_LEN: usize = 16;
const BLOCK: usize = 16;

/// Why a key was refused or a Token did not decrypt.
#[derive(Debug, Error)]
pub enum TokenError {
    /// A key of the wrong length was given (`GroupSecret::from_bytes` takes
    /// exactly 64 bytes); carries the length received.
    #[error("invalid key length {0}: expected 64")]
    InvalidKeyLength(usize),
    /// The token is shorter than IV + one block + HMAC.
    #[error("token too short: {got} bytes (minimum {min})")]
    TooShort {
        /// Length of the token received, in bytes.
        got: usize,
        /// Smallest valid token length, in bytes.
        min: usize,
    },
    /// The HMAC does not match: tampering or a wrong key.
    #[error("HMAC tag mismatch (tampered/wrong key)")]
    BadHmac,
    /// The ciphertext is empty or not a whole number of AES blocks.
    #[error("AES-CBC ciphertext is not a multiple of 16 bytes")]
    BadCiphertextLen,
    /// The decrypted plaintext does not end in valid PKCS#7 padding.
    #[error("invalid PKCS#7 padding")]
    BadPadding,
}

pub struct Token {
    // SEC-4: key material is wiped on drop (the heap buffer does not survive
    // Token and does not leak into swap/crash dumps). Zeroizing<Vec<u8>> derefs into
    // &[u8] at all internal call sites (new_from_slice(s)).
    signing_key: Zeroizing<Vec<u8>>,
    encryption_key: Zeroizing<Vec<u8>>,
}

impl Token {
    /// The only constructor: the 64-byte array makes AES-256 a compile-time fact.
    pub fn from_derived_key_256(derived: &[u8; 64]) -> Self {
        Self {
            signing_key: Zeroizing::new(derived[..32].to_vec()),
            encryption_key: Zeroizing::new(derived[32..].to_vec()),
        }
    }

    /// Encrypt with an explicit IV. Returns `iv || ciphertext || hmac`.
    #[cfg(test)]
    pub(crate) fn encrypt_with_iv(&self, plaintext: &[u8], iv: [u8; IV_LEN]) -> Vec<u8> {
        let padded = pkcs7::pad(plaintext);
        let mut buf = padded.clone();
        let enc = Aes256CbcEnc::new_from_slices(&self.encryption_key, &iv)
            .expect("AES-256 key/iv length valid");
        let n = padded.len();
        enc.encrypt_padded::<NoPadding>(&mut buf, n)
            .expect("AES-256 encrypt no overflow");
        let mut signed_parts = Vec::with_capacity(IV_LEN + buf.len());
        signed_parts.extend_from_slice(&iv);
        signed_parts.extend_from_slice(&buf);
        let hmac = self.hmac_tag(&signed_parts);
        let mut out = signed_parts;
        out.extend_from_slice(&hmac);
        out
    }

    /// Encrypt with a random IV (the standard path for encrypt).
    #[cfg(test)]
    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut iv = [0u8; IV_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut iv);
        self.encrypt_with_iv(plaintext, iv)
    }

    /// Decrypt. Verifies the HMAC in constant time, then strips AES-CBC and PKCS#7.
    pub fn decrypt(&self, token: &[u8]) -> Result<Vec<u8>, TokenError> {
        let min = IV_LEN + BLOCK + HMAC_LEN;
        if token.len() < min {
            return Err(TokenError::TooShort {
                got: token.len(),
                min,
            });
        }

        let (signed_parts, received_hmac) = token.split_at(token.len() - HMAC_LEN);
        let expected_hmac = self.hmac_tag(signed_parts);
        if expected_hmac.ct_eq(received_hmac).unwrap_u8() == 0 {
            return Err(TokenError::BadHmac);
        }

        let (iv_slice, ciphertext) = signed_parts.split_at(IV_LEN);
        if ciphertext.is_empty() || ciphertext.len() % BLOCK != 0 {
            return Err(TokenError::BadCiphertextLen);
        }
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(iv_slice);

        let mut buf = ciphertext.to_vec();
        let n = buf.len();
        let dec = Aes256CbcDec::new_from_slices(&self.encryption_key, &iv)
            .expect("AES-256 key/iv length valid");
        let plain_padded = dec
            .decrypt_padded::<NoPadding>(&mut buf[..n])
            .map_err(|_| TokenError::BadCiphertextLen)?;
        pkcs7::unpad(plain_padded).ok_or(TokenError::BadPadding)
    }

    fn hmac_tag(&self, data: &[u8]) -> [u8; HMAC_LEN] {
        let mut mac = HmacSha256::new_from_slice(&self.signing_key)
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(data);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; HMAC_LEN];
        out.copy_from_slice(&result);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_roundtrip_random_plaintext() {
        let token = Token::from_derived_key_256(&[0xABu8; 64]);
        for n in [0usize, 1, 15, 16, 17, 31, 100, 1024] {
            let plain: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let ct = token.encrypt(&plain);
            let pt = token.decrypt(&ct).unwrap();
            assert_eq!(pt, plain, "n={n}");
        }
    }

    #[test]
    fn tampered_ciphertext_fails_hmac() {
        let token = Token::from_derived_key_256(&[0xABu8; 64]);
        let mut ct = token.encrypt(b"secret message");
        ct[20] ^= 0x01;
        assert!(matches!(token.decrypt(&ct), Err(TokenError::BadHmac)));
    }

    #[test]
    fn tampered_hmac_fails() {
        let token = Token::from_derived_key_256(&[0xABu8; 64]);
        let mut ct = token.encrypt(b"secret message");
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(matches!(token.decrypt(&ct), Err(TokenError::BadHmac)));
    }

    #[test]
    fn wrong_key_fails_hmac() {
        let a = Token::from_derived_key_256(&[0x11u8; 64]);
        let b = Token::from_derived_key_256(&[0x22u8; 64]);
        let ct = a.encrypt(b"hello");
        assert!(matches!(b.decrypt(&ct), Err(TokenError::BadHmac)));
    }

    #[test]
    fn too_short_token_rejected() {
        let token = Token::from_derived_key_256(&[0u8; 64]);
        let short = vec![0u8; 30];
        assert!(matches!(
            token.decrypt(&short),
            Err(TokenError::TooShort { .. })
        ));
    }

    #[test]
    fn fixed_iv_gives_deterministic_output() {
        let token = Token::from_derived_key_256(&[0xABu8; 64]);
        let iv = [0x5Au8; 16];
        let a = token.encrypt_with_iv(b"deterministic", iv);
        let b = token.encrypt_with_iv(b"deterministic", iv);
        assert_eq!(a, b);
    }
}
