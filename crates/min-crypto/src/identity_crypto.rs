//! Identity-уровень encrypt/decrypt: оборачивает Token в ephemeral X25519 ECDH envelope.
//!
//! Output layout (Reticulum-compat):
//! ```text
//! ephemeral_pub_x25519 (32) || iv (16) || ciphertext (multiple of 16) || hmac (32)
//! ```
//!
//! Decrypt пробует AES-256 (canonical RNS 1.2.5+), при HMAC-fail — AES-128 fallback
//! (defensive код для legacy RNS ≤ 0.9.4 peer'ов).

use min_identity::{PrivateIdentity, PublicIdentity};
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};
use zeroize::Zeroize;

use crate::hkdf_kdf::derive;
use crate::token::{Token, TokenError};

const EPHEMERAL_PUB_LEN: usize = 32;
const IV_LEN: usize = 16;
const HMAC_LEN: usize = 32;
const MIN_ENVELOPE_LEN: usize = EPHEMERAL_PUB_LEN + IV_LEN + 16 + HMAC_LEN;

#[derive(Debug, Error)]
pub enum IdentityCryptoError {
    #[error("envelope слишком короткий: {got} байт (минимум {min})")]
    EnvelopeTooShort { got: usize, min: usize },
    #[error("token decrypt failed: {0}")]
    TokenError(#[from] TokenError),
}

/// Зашифровать `plaintext` для получателя `recipient`. Возвращает envelope-bytes
/// (`ephemeral_pub || iv || ciphertext || hmac`). Использует AES-256-CBC.
pub fn encrypt(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    // SEC-zeroize: StaticSecret::from копирует Copy-массив; local seed-копия
    // зануляется после consume. Output не меняется.
    let ephemeral_priv = StaticSecret::from(seed);
    seed.zeroize();
    let ephemeral_pub = X25519Pub::from(&ephemeral_priv);

    let recipient_pub_bytes = recipient.encryption_pub_bytes();
    let peer_pub = X25519Pub::from(recipient_pub_bytes);
    let shared = ephemeral_priv.diffie_hellman(&peer_pub);

    let salt = recipient.hash();
    let derived = derive(shared.as_bytes(), Some(&salt), b"", 64);

    // SEC-11: type-enforced AES-256 для encrypt-пути (red-line). 64-байт
    // выход derive(...) известен на этом сайте (последний аргумент=64).
    let derived_arr: &[u8; 64] = derived.as_slice().try_into()
        .expect("derive(...,64) возвращает 64 байта");
    let token = Token::from_derived_key_256(derived_arr);
    let envelope_inner = token.encrypt(plaintext);

    let mut out = Vec::with_capacity(EPHEMERAL_PUB_LEN + envelope_inner.len());
    out.extend_from_slice(ephemeral_pub.as_bytes());
    out.extend_from_slice(&envelope_inner);
    out
}

/// Расшифровать envelope `my_identity`'ом. Сначала пробует AES-256 (canonical),
/// при HMAC-fail — AES-128 fallback для legacy peer'ов.
pub fn decrypt(my_identity: &PrivateIdentity, envelope: &[u8]) -> Result<Vec<u8>, IdentityCryptoError> {
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(IdentityCryptoError::EnvelopeTooShort {
            got: envelope.len(),
            min: MIN_ENVELOPE_LEN,
        });
    }
    let mut peer_pub = [0u8; 32];
    peer_pub.copy_from_slice(&envelope[..EPHEMERAL_PUB_LEN]);
    let inner = &envelope[EPHEMERAL_PUB_LEN..];

    let shared = my_identity.diffie_hellman(&peer_pub);
    let salt = my_identity.hash();

    // Try AES-256 (DERIVED_KEY_LENGTH=64) — стандартный путь RNS 1.2.5+.
    let derived64 = derive(&shared, Some(&salt), b"", 64);
    let d64_arr: &[u8; 64] = derived64.as_slice().try_into()
        .expect("derive(...,64) возвращает 64 байта");
    let token256 = Token::from_derived_key_256(d64_arr);
    if let Ok(plain) = token256.decrypt(inner) {
        return Ok(plain);
    }

    // Defensive fallback: AES-128 (DERIVED_KEY_LENGTH_LEGACY=32) для очень старых peer'ов.
    // SEC-11: имя `_decrypt_fallback` кодирует intent — это единственная
    // legit'ная позиция для дуального конструктора, защищает от case'а
    // «новый код случайно вызовет 32-байт encrypt».
    let derived32 = derive(&shared, Some(&salt), b"", 32);
    let token128 = Token::from_derived_key_decrypt_fallback(&derived32)
        .expect("32 → AES-128");
    Ok(token128.decrypt(inner)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_aes256() {
        let recipient = PrivateIdentity::generate();
        for plain in [b"".as_ref(), b"a".as_ref(), b"Hello, mesh!".as_ref(), &[0xABu8; 200]] {
            let envelope = encrypt(&recipient.public(), plain);
            let out = decrypt(&recipient, &envelope).unwrap();
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn decrypt_wrong_recipient_fails() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let envelope = encrypt(&alice.public(), b"hello alice");
        let err = decrypt(&bob, &envelope).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::TokenError(TokenError::BadHmac)));
    }

    #[test]
    fn tampered_envelope_fails() {
        let alice = PrivateIdentity::generate();
        let mut envelope = encrypt(&alice.public(), b"original");
        envelope[40] ^= 0x01;
        let err = decrypt(&alice, &envelope).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::TokenError(TokenError::BadHmac)));
    }

    #[test]
    fn short_envelope_rejected() {
        let alice = PrivateIdentity::generate();
        let err = decrypt(&alice, &[0u8; 30]).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::EnvelopeTooShort { .. }));
    }
}
