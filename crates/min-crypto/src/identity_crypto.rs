//! Identity-уровень encrypt/decrypt: ephemeral X25519 ECDH + XChaCha20-Poly1305
//! AEAD (WIRE-CRYPTO-2 S3, hard cutover — RNS-compat НЕ держим).
//!
//! Output layout (cutover):
//! ```text
//! ephemeral_pub_x25519 (32) || suite_tag(1) || nonce(24) || ciphertext || poly1305_tag(16)
//! ```
//! где хвост (от `suite_tag`) — выход [`crate::aead::seal`]. AAD связывает
//! `suite_tag || eph_pub || nonce` (anti-downgrade + binding эфемерного ключа).
//!
//! Эфемерный X25519 per-msg ⇒ derived-key уникален per-msg ⇒ random 192-бит
//! nonce безопасен by construction. Прежний AES-256-CBC+HMAC и AES-128
//! decrypt-fallback УДАЛЕНЫ (P2-carry-b: oracle-окно закрыто жёстким cutover'ом).

use min_identity::{PrivateIdentity, PublicIdentity};
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, AeadError, AEAD_MIN_WIRE_LEN};
use crate::hkdf_kdf::derive;
use crate::suite::CryptoSuite;

const EPHEMERAL_PUB_LEN: usize = 32;
const MIN_ENVELOPE_LEN: usize = EPHEMERAL_PUB_LEN + AEAD_MIN_WIRE_LEN;
/// Domain-separation info для HKDF: отделяет AEAD-ключ от прежнего CBC-ключа
/// (был `info=b""`, L=64) и от propagation/at_rest доменов.
const KDF_INFO: &[u8] = b"min-identity-envelope-aead-v2";
/// suite этого конверта (max-security cutover).
const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;

#[derive(Debug, Error)]
pub enum IdentityCryptoError {
    #[error("envelope слишком короткий: {got} байт (минимум {min})")]
    EnvelopeTooShort { got: usize, min: usize },
    #[error("aead open failed: {0}")]
    Aead(#[from] AeadError),
}

/// Зашифровать `plaintext` для получателя `recipient`. Возвращает
/// `eph_pub(32) || aead::seal(...)`. XChaCha20-Poly1305 под per-msg ephemeral
/// derived-key (random nonce безопасен — ключ уникален).
pub fn encrypt(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    // SEC-zeroize: StaticSecret::from копирует Copy-массив; local seed-копия
    // зануляется после consume.
    let ephemeral_priv = StaticSecret::from(seed);
    seed.zeroize();
    let ephemeral_pub = X25519Pub::from(&ephemeral_priv);

    let recipient_pub_bytes = recipient.encryption_pub_bytes();
    let peer_pub = X25519Pub::from(recipient_pub_bytes);
    let shared = ephemeral_priv.diffie_hellman(&peer_pub);
    let mut shared_bytes = Zeroizing::new(*shared.as_bytes());

    let salt = recipient.hash();
    let key = derive_key32(shared_bytes.as_slice(), &salt);
    shared_bytes.zeroize();

    let eph = *ephemeral_pub.as_bytes();
    let wire = aead::seal(SUITE, &key, &eph, plaintext);

    let mut out = Vec::with_capacity(EPHEMERAL_PUB_LEN + wire.len());
    out.extend_from_slice(&eph);
    out.extend_from_slice(&wire);
    out
}

/// Расшифровать envelope `my_identity`'ом. Fail-closed по suite_tag и AEAD-тегу
/// (без legacy-fallback'а).
pub fn decrypt(
    my_identity: &PrivateIdentity,
    envelope: &[u8],
) -> Result<Vec<u8>, IdentityCryptoError> {
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(IdentityCryptoError::EnvelopeTooShort {
            got: envelope.len(),
            min: MIN_ENVELOPE_LEN,
        });
    }
    let mut peer_pub = [0u8; 32];
    peer_pub.copy_from_slice(&envelope[..EPHEMERAL_PUB_LEN]);
    let wire = &envelope[EPHEMERAL_PUB_LEN..];

    let mut shared = Zeroizing::new(my_identity.diffie_hellman(&peer_pub));
    let salt = my_identity.hash();
    let key = derive_key32(shared.as_slice(), &salt);
    shared.zeroize();

    Ok(aead::open(&key, &peer_pub, wire)?)
}

/// HKDF-SHA256 → 32-байтный AEAD-ключ. 32 (не 64 как в прежнем CBC+HMAC):
/// AEAD не нуждается в отдельном HMAC-ключе.
fn derive_key32(shared: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let d = Zeroizing::new(derive(shared, Some(salt), KDF_INFO, 32));
    let arr: [u8; 32] = d.as_slice().try_into().expect("derive(...,32) → 32 байта");
    Zeroizing::new(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let recipient = PrivateIdentity::generate();
        for plain in [
            b"".as_ref(),
            b"a".as_ref(),
            b"Hello, mesh!".as_ref(),
            &[0xABu8; 200],
        ] {
            let envelope = encrypt(&recipient.public(), plain);
            let out = decrypt(&recipient, &envelope).unwrap();
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn envelope_layout_and_suite_tag() {
        let recipient = PrivateIdentity::generate();
        let envelope = encrypt(&recipient.public(), b"layout");
        assert!(envelope.len() >= MIN_ENVELOPE_LEN);
        // suite_tag-байт идёт сразу после eph_pub(32).
        assert_eq!(envelope[EPHEMERAL_PUB_LEN], SUITE.tag());
    }

    #[test]
    fn decrypt_wrong_recipient_fails() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let envelope = encrypt(&alice.public(), b"hello alice");
        let err = decrypt(&bob, &envelope).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::Aead(AeadError::Decrypt)));
    }

    #[test]
    fn tampered_envelope_fails() {
        let alice = PrivateIdentity::generate();
        let mut envelope = encrypt(&alice.public(), b"original");
        // Offset 40 попадает в nonce-регион (входит в AAD) ⇒ тег не сойдётся.
        envelope[40] ^= 0x01;
        let err = decrypt(&alice, &envelope).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::Aead(AeadError::Decrypt)));
    }

    #[test]
    fn short_envelope_rejected() {
        let alice = PrivateIdentity::generate();
        let err = decrypt(&alice, &[0u8; 30]).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::EnvelopeTooShort { .. }));
    }
}
