// SPDX-License-Identifier: Apache-2.0
//! Token: AES-CBC + HMAC-SHA256 envelope.
//!
//! Длина derived key определяет режим:
//! - 32 байта → AES-128: signing_key = derived[..16], encryption_key = derived[16..].
//! - 64 байта → AES-256: signing_key = derived[..32], encryption_key = derived[32..].
//!
//! Wire-format одного Token'а (без ephemeral_pub):
//! ```text
//! iv (16) || aes-cbc_ciphertext (PKCS7-padded, multiple of 16) || hmac_sha256 (32)
//! ```
//! HMAC покрывает `iv || ciphertext`.

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::pkcs7;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

type HmacSha256 = Hmac<Sha256>;

const HMAC_LEN: usize = 32;
const IV_LEN: usize = 16;
const BLOCK: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AesMode {
    Aes128Cbc,
    Aes256Cbc,
}

#[derive(Debug, Error)]
pub enum TokenError {
    #[error("invalid derived key length {0}: expected 32 (AES-128) или 64 (AES-256)")]
    InvalidKeyLength(usize),
    #[error("token слишком короткий: {got} байт (минимум {min})")]
    TooShort { got: usize, min: usize },
    #[error("HMAC tag не совпадает (tampered/wrong key)")]
    BadHmac,
    #[error("AES-CBC ciphertext не кратен 16 байтам")]
    BadCiphertextLen,
    #[error("PKCS#7 padding невалидный")]
    BadPadding,
}

pub struct Token {
    mode: AesMode,
    // SEC-4: ключевой материал зануляется при drop (heap-буфер не переживает
    // Token, не утекает в swap/crash-dump). Zeroizing<Vec<u8>> деref'ится в
    // &[u8] на всех внутренних call-site (new_from_slice(s)).
    signing_key: Zeroizing<Vec<u8>>,
    encryption_key: Zeroizing<Vec<u8>>,
}

impl Token {
    /// Type-enforced AES-256 конструктор. **Все encrypt-call-сайты обязаны
    /// использовать его** — 64-байтовый литерал гарантирует AES-256 mode на
    /// compile-time (red-line: encrypt всегда AES-256-CBC, AES-128 — только
    /// decrypt-fallback при interop'е с legacy-узлами).
    pub fn from_derived_key_256(derived: &[u8; 64]) -> Self {
        Self {
            mode: AesMode::Aes256Cbc,
            signing_key: Zeroizing::new(derived[..32].to_vec()),
            encryption_key: Zeroizing::new(derived[32..].to_vec()),
        }
    }

    /// **Decrypt-fallback only.** Дуальная длина (32→AES-128, 64→AES-256)
    /// сохранена для wire-interop с legacy/RNS-12.5 узлами и golden-tests
    /// (python-rns AES-128 ветка). Encrypt-сайты должны использовать
    /// [`Self::from_derived_key_256`], иначе 32-байт input молча даёт AES-128
    /// encrypt = footgun против red-line.
    ///
    /// SEC-11: имя кодирует intent — новый код, попавший в encrypt-путь
    /// через эту функцию, провалит code-review по grep'у `decrypt_fallback`.
    pub fn from_derived_key_decrypt_fallback(derived: &[u8]) -> Result<Self, TokenError> {
        match derived.len() {
            32 => Ok(Self {
                mode: AesMode::Aes128Cbc,
                signing_key: Zeroizing::new(derived[..16].to_vec()),
                encryption_key: Zeroizing::new(derived[16..].to_vec()),
            }),
            64 => Ok(Self {
                mode: AesMode::Aes256Cbc,
                signing_key: Zeroizing::new(derived[..32].to_vec()),
                encryption_key: Zeroizing::new(derived[32..].to_vec()),
            }),
            n => Err(TokenError::InvalidKeyLength(n)),
        }
    }

    pub fn mode(&self) -> AesMode {
        self.mode
    }

    /// Зашифровать с явным IV. Возвращает `iv || ciphertext || hmac`.
    pub fn encrypt_with_iv(&self, plaintext: &[u8], iv: [u8; IV_LEN]) -> Vec<u8> {
        let padded = pkcs7::pad(plaintext);
        let mut buf = padded.clone();
        match self.mode {
            AesMode::Aes128Cbc => {
                let enc = Aes128CbcEnc::new_from_slices(&self.encryption_key, &iv)
                    .expect("AES-128 key/iv length valid");
                let n = padded.len();
                enc.encrypt_padded_mut::<NoPadding>(&mut buf, n)
                    .expect("AES-128 encrypt no overflow");
            }
            AesMode::Aes256Cbc => {
                let enc = Aes256CbcEnc::new_from_slices(&self.encryption_key, &iv)
                    .expect("AES-256 key/iv length valid");
                let n = padded.len();
                enc.encrypt_padded_mut::<NoPadding>(&mut buf, n)
                    .expect("AES-256 encrypt no overflow");
            }
        }
        let mut signed_parts = Vec::with_capacity(IV_LEN + buf.len());
        signed_parts.extend_from_slice(&iv);
        signed_parts.extend_from_slice(&buf);
        let hmac = self.hmac_tag(&signed_parts);
        let mut out = signed_parts;
        out.extend_from_slice(&hmac);
        out
    }

    /// Зашифровать со случайным IV (стандартный путь для encrypt).
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut iv = [0u8; IV_LEN];
        OsRng.fill_bytes(&mut iv);
        self.encrypt_with_iv(plaintext, iv)
    }

    /// Расшифровать. Проверяет HMAC constant-time, потом снимает AES-CBC и PKCS#7.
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
        let plain_padded = match self.mode {
            AesMode::Aes128Cbc => {
                let dec = Aes128CbcDec::new_from_slices(&self.encryption_key, &iv)
                    .expect("AES-128 key/iv length valid");
                dec.decrypt_padded_mut::<NoPadding>(&mut buf[..n])
                    .map_err(|_| TokenError::BadCiphertextLen)?
            }
            AesMode::Aes256Cbc => {
                let dec = Aes256CbcDec::new_from_slices(&self.encryption_key, &iv)
                    .expect("AES-256 key/iv length valid");
                dec.decrypt_padded_mut::<NoPadding>(&mut buf[..n])
                    .map_err(|_| TokenError::BadCiphertextLen)?
            }
        };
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
        let derived = vec![0xABu8; 64];
        let token = Token::from_derived_key_decrypt_fallback(&derived).unwrap();
        for n in [0usize, 1, 15, 16, 17, 31, 100, 1024] {
            let plain: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let ct = token.encrypt(&plain);
            let pt = token.decrypt(&ct).unwrap();
            assert_eq!(pt, plain, "n={n}");
        }
    }

    #[test]
    fn aes128_roundtrip_random_plaintext() {
        let derived = vec![0xCDu8; 32];
        let token = Token::from_derived_key_decrypt_fallback(&derived).unwrap();
        for n in [0usize, 1, 16, 17, 100] {
            let plain: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let ct = token.encrypt(&plain);
            let pt = token.decrypt(&ct).unwrap();
            assert_eq!(pt, plain);
        }
    }

    #[test]
    fn mode_from_key_length() {
        assert_eq!(
            Token::from_derived_key_decrypt_fallback(&[0u8; 32])
                .unwrap()
                .mode(),
            AesMode::Aes128Cbc
        );
        assert_eq!(
            Token::from_derived_key_decrypt_fallback(&[0u8; 64])
                .unwrap()
                .mode(),
            AesMode::Aes256Cbc
        );
        assert!(matches!(
            Token::from_derived_key_decrypt_fallback(&[0u8; 33]),
            Err(TokenError::InvalidKeyLength(33))
        ));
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
