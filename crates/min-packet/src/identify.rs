// SPDX-License-Identifier: Apache-2.0
//! G7 LINK_IDENTIFY payload codec (RNS step 6.5).
//!
//! Reference: `python-rns/RNS/Link.py:459-475` — `Link.identify(identity)`:
//! ```text
//! signed_data = self.link_id + identity.get_public_key()
//! signature   = identity.sign(signed_data)
//! proof_data  = identity.get_public_key() + signature
//! proof = RNS.Packet(self, proof_data, context=RNS.Packet.LINKIDENTIFY)
//! ```
//! i.e. wire payload = `pubkey64 ‖ ed25519_sig` = 128 bytes of plaintext,
//! which the Link seals with its AEAD (`min_crypto::link::seal_link`).
//! Packet context byte = `LINKIDENTIFY = 0xFB` (`Packet.py:88`).
//!
//! `identity.get_public_key()` = `X25519_pub(32) ‖ Ed25519_pub(32)` = 64 bytes
//! (`Identity.py:730-734`). The signature is Ed25519 over `link_id(16) ‖ pubkey64`.
//!
//! Byte-exact cross test: `tests/interop/identify_vectors.json` (golden vectors
//! from a REAL python-rns 1.2.5; project wire red line).
//!
//! This module is a pure codec/verify; the integration on the Link receiver side
//! (`packet.context == LINKIDENTIFY` → identify callback) is done in
//! `min-node` (a separate slice; here it is wire-honest).

use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

/// `Packet.LINKIDENTIFY` (`Packet.py:88`) — context byte of the IDENTIFY packet
/// (DataPacket over Link, plaintext payload = [`IdentifyProof`]).
pub const LINKIDENTIFY_CONTEXT: u8 = 0xFB;

/// Length of `pubkey64` = X25519_pub(32) + Ed25519_pub(32).
pub const PUBKEY_LEN: usize = min_identity::CORE_PUBLIC_LEN;

/// Length of the Ed25519 signature.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;

/// Length of the wire payload = pubkey64 ‖ signature.
pub const PROOF_DATA_LEN: usize = PUBKEY_LEN + SIGNATURE_LEN;

/// Length of `link_id` (`Link.py`; truncated SHA-256 over the ephemeral keys).
///
/// Re-export of the canonical [`crate::link::LINK_ID_LEN`]. There used to be an
/// independent literal `16` here, and a divergence of the two definitions on a
/// width change would have passed silently.
pub use crate::link::LINK_ID_LEN;

/// Why an IDENTIFY payload was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentifyError {
    /// The payload is not exactly [`PROOF_DATA_LEN`] bytes.
    #[error("IDENTIFY payload length {got}, expected {PROOF_DATA_LEN}")]
    Length {
        /// Length of the payload received, in bytes.
        got: usize,
    },
    /// The signature does not verify, strictly, over `link_id ‖ pubkey64`.
    #[error("Ed25519 verify failed (signature does not match link_id‖pubkey)")]
    BadSignature,
    /// The Ed25519 half of `pubkey64` is not a valid verifying key; carries
    /// the parser's message.
    #[error("Ed25519 verifying-key parse failed: {0}")]
    BadKey(String),
}

/// Plaintext payload of the IDENTIFY packet. `pubkey64 = X25519_pub ‖ Ed25519_pub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifyProof {
    /// The identifying peer's core public key, `X25519_pub ‖ Ed25519_pub`.
    pub pubkey64: [u8; PUBKEY_LEN],
    /// Ed25519 signature over `link_id ‖ pubkey64`, see
    /// [`IdentifyProof::signed_data`].
    pub signature: [u8; SIGNATURE_LEN],
}

impl IdentifyProof {
    /// Encode into the 128-byte payload (mirror `Link.py:471`):
    /// `proof_data = pubkey64 ‖ signature`.
    pub fn pack(&self) -> [u8; PROOF_DATA_LEN] {
        let mut out = [0u8; PROOF_DATA_LEN];
        out[..PUBKEY_LEN].copy_from_slice(&self.pubkey64);
        out[PUBKEY_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Unpack the 128-byte payload. Strict length: the receiver
    /// (`Link.py:1015-1020`) validates the length before verify.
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

    /// Build `signed_data = link_id(16) ‖ pubkey64(64)` — what
    /// the initiator signs (`Link.py:469`) and the receiver validates
    /// (`Link.py:1015`).
    pub fn signed_data(&self, link_id: &[u8; LINK_ID_LEN]) -> [u8; LINK_ID_LEN + PUBKEY_LEN] {
        let mut out = [0u8; LINK_ID_LEN + PUBKEY_LEN];
        out[..LINK_ID_LEN].copy_from_slice(link_id);
        out[LINK_ID_LEN..].copy_from_slice(&self.pubkey64);
        out
    }

    /// Extract the Ed25519 pub from `pubkey64` (the second half, mirror
    /// `Identity.py:730-734` where `pubkey = X25519_pub ‖ Ed25519_pub`).
    pub fn ed25519_pub(&self) -> [u8; min_identity::ED25519_PUB_LEN] {
        min_identity::split_core_public(&self.pubkey64).1
    }

    /// Verify the Ed25519 signature over `link_id ‖ pubkey64` (mirror
    /// `Link.py:1020`). `Ok(())` means the signature is valid.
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
        // Generate an Ed25519 pair and sign link_id ‖ pubkey64.
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let ed_pub = sk.verifying_key().to_bytes();
        // The X25519 half is left as zeros — verify does not touch it,
        // ed25519_pub is taken from the second half.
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
        // A foreign link_id → does not match.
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
