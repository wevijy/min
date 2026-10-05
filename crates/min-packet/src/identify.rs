// SPDX-License-Identifier: Apache-2.0
//! G7 LINK_IDENTIFY payload-codec (RNS Шаг 6.5).
//!
//! Reference: `python-rns/RNS/Link.py:459-475` — `Link.identify(identity)`:
//! ```text
//! signed_data = self.link_id + identity.get_public_key()
//! signature   = identity.sign(signed_data)
//! proof_data  = identity.get_public_key() + signature
//! proof = RNS.Packet(self, proof_data, context=RNS.Packet.LINKIDENTIFY)
//! ```
//! т.е. wire-payload = `pubkey64 ‖ ed25519_sig` = 128 байт plaintext,
//! which the Link seals with its AEAD (`min_crypto::link::seal_link`).
//! Контекст-байт пакета = `LINKIDENTIFY = 0xFB` (`Packet.py:88`).
//!
//! `identity.get_public_key()` = `X25519_pub(32) ‖ Ed25519_pub(32)` = 64 байта
//! (`Identity.py:730-734`). Подпись — Ed25519 над `link_id(16) ‖ pubkey64`.
//!
//! Cross-тест byte-exact: `tests/interop/identify_vectors.json` (golden
//! из РЕАЛЬНОГО python-rns 1.2.5; проектный wire red-line).
//!
//! Этот модуль — чистый codec/verify; интеграция в Link-receiver-side
//! (`packet.context == LINKIDENTIFY` → identify-callback) делается в
//! `min-node` (отдельный слайс; здесь wire-honest).

use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

/// `Packet.LINKIDENTIFY` (`Packet.py:88`) — контекст-байт IDENTIFY-пакета
/// (DataPacket-over-Link, plaintext-payload = [`IdentifyProof`]).
pub const LINKIDENTIFY_CONTEXT: u8 = 0xFB;

/// Длина `pubkey64` = X25519_pub(32) + Ed25519_pub(32).
pub const PUBKEY_LEN: usize = min_identity::CORE_PUBLIC_LEN;

/// Длина Ed25519-подписи.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;

/// Длина wire-payload = pubkey64 ‖ signature.
pub const PROOF_DATA_LEN: usize = PUBKEY_LEN + SIGNATURE_LEN;

/// Длина `link_id` (`Link.py`; truncated SHA-256 над эфемералями).
///
/// Реэкспорт канонической [`crate::link::LINK_ID_LEN`] — раньше здесь лежал
/// независимый литерал `16`, и расхождение двух определений при изменении
/// ширины прошло бы молча.
pub use crate::link::LINK_ID_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentifyError {
    #[error("IDENTIFY payload length {got}, expected {PROOF_DATA_LEN}")]
    Length { got: usize },
    #[error("Ed25519 verify failed (signature не совпадает с link_id‖pubkey)")]
    BadSignature,
    #[error("Ed25519 verifying-key parse failed: {0}")]
    BadKey(String),
}

/// Plaintext-payload IDENTIFY-пакета. `pubkey64 = X25519_pub ‖ Ed25519_pub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifyProof {
    pub pubkey64: [u8; PUBKEY_LEN],
    pub signature: [u8; SIGNATURE_LEN],
}

impl IdentifyProof {
    /// Закодировать в 128-байтовый payload (mirror `Link.py:471`):
    /// `proof_data = pubkey64 ‖ signature`.
    pub fn pack(&self) -> [u8; PROOF_DATA_LEN] {
        let mut out = [0u8; PROOF_DATA_LEN];
        out[..PUBKEY_LEN].copy_from_slice(&self.pubkey64);
        out[PUBKEY_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Распаковать 128-байтовый payload. Strict-length: receiver
    /// (`Link.py:1015-1020`) валидирует длину перед verify.
    pub fn unpack(buf: &[u8]) -> Result<Self, IdentifyError> {
        if buf.len() != PROOF_DATA_LEN {
            return Err(IdentifyError::Length { got: buf.len() });
        }
        let mut pubkey64 = [0u8; PUBKEY_LEN];
        pubkey64.copy_from_slice(&buf[..PUBKEY_LEN]);
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(&buf[PUBKEY_LEN..]);
        Ok(Self {
            pubkey64,
            signature,
        })
    }

    /// Сформировать `signed_data = link_id(16) ‖ pubkey64(64)` — то,
    /// над чем подписывает initiator (`Link.py:469`) и валидирует
    /// receiver (`Link.py:1015`).
    pub fn signed_data(&self, link_id: &[u8; LINK_ID_LEN]) -> [u8; LINK_ID_LEN + PUBKEY_LEN] {
        let mut out = [0u8; LINK_ID_LEN + PUBKEY_LEN];
        out[..LINK_ID_LEN].copy_from_slice(link_id);
        out[LINK_ID_LEN..].copy_from_slice(&self.pubkey64);
        out
    }

    /// Извлечь Ed25519-pub из `pubkey64` (вторая половина, mirror
    /// `Identity.py:730-734` где `pubkey = X25519_pub ‖ Ed25519_pub`).
    pub fn ed25519_pub(&self) -> [u8; min_identity::ED25519_PUB_LEN] {
        min_identity::split_core_public(&self.pubkey64).1
    }

    /// Проверить Ed25519-подпись над `link_id ‖ pubkey64` (mirror
    /// `Link.py:1020`). `Ok(())` — подпись валидна.
    pub fn verify(&self, link_id: &[u8; LINK_ID_LEN]) -> Result<(), IdentifyError> {
        let vk = VerifyingKey::from_bytes(&self.ed25519_pub())
            .map_err(|e| IdentifyError::BadKey(e.to_string()))?;
        let sig = Signature::from_bytes(&self.signature);
        let signed = self.signed_data(link_id);
        // AUDIT-4: strict, as `min_identity` verifies — the cofactored check
        // lets a small-order key "sign" any message.
        vk.verify_strict(&signed, &sig)
            .map_err(|_| IdentifyError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn pack_unpack_roundtrip() {
        let proof = IdentifyProof {
            pubkey64: [7u8; PUBKEY_LEN],
            signature: [11u8; SIGNATURE_LEN],
        };
        let packed = proof.pack();
        assert_eq!(packed.len(), PROOF_DATA_LEN);
        assert_eq!(&packed[..PUBKEY_LEN], &proof.pubkey64);
        assert_eq!(&packed[PUBKEY_LEN..], &proof.signature);

        let unpacked = IdentifyProof::unpack(&packed).expect("unpack");
        assert_eq!(unpacked, proof);
    }

    #[test]
    fn unpack_wrong_length_rejected() {
        assert!(matches!(
            IdentifyProof::unpack(&[0u8; PROOF_DATA_LEN - 1]),
            Err(IdentifyError::Length { got }) if got == PROOF_DATA_LEN - 1
        ));
        assert!(matches!(
            IdentifyProof::unpack(&[0u8; PROOF_DATA_LEN + 1]),
            Err(IdentifyError::Length { got }) if got == PROOF_DATA_LEN + 1
        ));
    }

    #[test]
    fn verify_accepts_good_signature() {
        // Сгенерим Ed25519-пару и подпишем link_id ‖ pubkey64.
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let ed_pub = sk.verifying_key().to_bytes();
        // X25519-half оставляем нулями — verify его не трогает,
        // ed25519_pub берётся из второй половины.
        let pubkey64 = min_identity::join_core_public(&[0u8; 32], &ed_pub);

        let link_id = [0xABu8; LINK_ID_LEN];
        let mut signed = Vec::with_capacity(LINK_ID_LEN + PUBKEY_LEN);
        signed.extend_from_slice(&link_id);
        signed.extend_from_slice(&pubkey64);
        let sig = sk.sign(&signed).to_bytes();

        let proof = IdentifyProof {
            pubkey64,
            signature: sig,
        };
        proof.verify(&link_id).expect("good sig must verify");
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let ed_pub = sk.verifying_key().to_bytes();
        let pubkey64 = min_identity::join_core_public(&[0u8; 32], &ed_pub);
        let link_id = [0xABu8; LINK_ID_LEN];

        let mut signed = Vec::with_capacity(LINK_ID_LEN + PUBKEY_LEN);
        signed.extend_from_slice(&link_id);
        signed.extend_from_slice(&pubkey64);
        let mut sig = sk.sign(&signed).to_bytes();
        sig[0] ^= 0x01;

        let proof = IdentifyProof {
            pubkey64,
            signature: sig,
        };
        assert_eq!(proof.verify(&link_id), Err(IdentifyError::BadSignature));
    }

    /// AUDIT-4: the identity point as the key and `R = identity, s = 0` as
    /// the signature satisfy the cofactored equation for any message; only
    /// `verify_strict` turns the weak key away. `min_identity` already
    /// verifies strictly — the Link identify proof was the one place that did
    /// not.
    #[test]
    fn verify_rejects_a_small_order_key_that_signs_anything() {
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let pubkey64 = min_identity::join_core_public(&[0u8; 32], &identity_point);
        let mut signature = [0u8; SIGNATURE_LEN];
        signature[0] = 1;
        let proof = IdentifyProof {
            pubkey64,
            signature,
        };
        assert_eq!(
            proof.verify(&[0xABu8; LINK_ID_LEN]),
            Err(IdentifyError::BadSignature)
        );
    }

    #[test]
    fn verify_rejects_wrong_link_id() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let ed_pub = sk.verifying_key().to_bytes();
        let pubkey64 = min_identity::join_core_public(&[0u8; 32], &ed_pub);
        let link_id = [0xABu8; LINK_ID_LEN];

        let mut signed = Vec::with_capacity(LINK_ID_LEN + PUBKEY_LEN);
        signed.extend_from_slice(&link_id);
        signed.extend_from_slice(&pubkey64);
        let sig = sk.sign(&signed).to_bytes();

        let proof = IdentifyProof {
            pubkey64,
            signature: sig,
        };
        // Чужой link_id → не сходится.
        let other_link_id = [0xCDu8; LINK_ID_LEN];
        assert_eq!(
            proof.verify(&other_link_id),
            Err(IdentifyError::BadSignature)
        );
    }

    #[test]
    fn linkidentify_context_locked() {
        assert_eq!(LINKIDENTIFY_CONTEXT, 0xFB);
    }
}
