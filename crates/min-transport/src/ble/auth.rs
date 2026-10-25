// SPDX-License-Identifier: Apache-2.0
//! The signatures of the GATT handshake: what is signed, the one-off signing
//! pair, and the check.
//!
//! TASK-459: moved here from `min-ffi/src/ble_auth.rs` byte for byte, so that
//! the desktop radio (`ble::bluez`, no FFI) and the Android radio (through the
//! thin FFI wrappers of the same names) sign and check one way. Before the
//! move the PC could not reach this code: `min-cli` does not depend on
//! `min-ffi`.

use min_identity::{PrivateIdentity, PublicIdentity};
use thiserror::Error;

/// SEC-BLE: domain separator for the challenge-response signature.
/// Binds the sig to the min/BLE/v1 context, so that a signature from this channel cannot be
/// replayed as valid in any other protocol where the Ed25519 key of the same identity
/// signs something else (announce, MLS, …).
pub const SIG_DOMAIN: &[u8] = b"min-ble-auth-v1";

/// Width of a challenge nonce, both the central's and the peripheral's counter nonce.
pub const NONCE_LEN: usize = 32;
/// Width of an Ed25519 signature.
pub const SIG_LEN: usize = 64;
/// Width of one public key (Ed25519 or X25519).
pub const PUB_LEN: usize = 32;
/// A proof of possession: `sig(64) ‖ ed_pub(32) ‖ x25519_pub(32)`. The central
/// writes it to AUTH_PEER_RESPONSE as is.
pub const PROOF_LEN: usize = SIG_LEN + PUB_LEN + PUB_LEN;
/// `SEC-BLE-SYMMETRIC-AUTH`: the peripheral's AUTH_RESPONSE notify — its own
/// proof followed by a counter nonce for the central.
pub const COMBINED_RESPONSE_LEN: usize = PROOF_LEN + NONCE_LEN;

/// Signature payload: `domain || ed_pub(32) || x25519_pub(32) || nonce(32)`.
/// Binds the keys inside, so an attacker cannot move the sig into a scenario with another
/// claimed identity (relay-style). The length is fixed: dom_len + 32+32+nonce_len.
pub fn sig_payload(ed_pub: &[u8; PUB_LEN], x25519_pub: &[u8; PUB_LEN], nonce: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIG_DOMAIN.len() + PUB_LEN + PUB_LEN + nonce.len());
    out.extend_from_slice(SIG_DOMAIN);
    out.extend_from_slice(ed_pub);
    out.extend_from_slice(x25519_pub);
    out.extend_from_slice(nonce);
    out
}

/// The pub part of a one-off pair and its signature, made in one call of
/// [`ephemeral_sign`].
///
/// Atomicity is not style: separate calls (generating the pair separately from
/// signing) would give a DIFFERENT pair on each call under the same nonce, and the sig would
/// stop matching ed_pub/x25519_pub in one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralSignature {
    /// Raw Ed25519 verifying key of the one-time pair.
    pub ed_pub: [u8; PUB_LEN],
    /// Raw X25519 public key of the one-time pair.
    pub x25519_pub: [u8; PUB_LEN],
    /// Signature over [`sig_payload`]`(ed_pub, x25519_pub, nonce)`.
    pub sig: [u8; SIG_LEN],
}

impl EphemeralSignature {
    /// The wire layout of a proof: `sig ‖ ed_pub ‖ x25519_pub`.
    pub fn to_proof(&self) -> [u8; PROOF_LEN] {
        let mut out = [0u8; PROOF_LEN];
        out[..SIG_LEN].copy_from_slice(&self.sig);
        out[SIG_LEN..SIG_LEN + PUB_LEN].copy_from_slice(&self.ed_pub);
        out[SIG_LEN + PUB_LEN..].copy_from_slice(&self.x25519_pub);
        out
    }

    /// Parse the first [`PROOF_LEN`] bytes of `bytes`; `None` if there are fewer.
    pub fn from_proof(bytes: &[u8]) -> Option<Self> {
        let proof = bytes.get(..PROOF_LEN)?;
        let mut sig = [0u8; SIG_LEN];
        let mut ed_pub = [0u8; PUB_LEN];
        let mut x25519_pub = [0u8; PUB_LEN];
        sig.copy_from_slice(&proof[..SIG_LEN]);
        ed_pub.copy_from_slice(&proof[SIG_LEN..SIG_LEN + PUB_LEN]);
        x25519_pub.copy_from_slice(&proof[SIG_LEN + PUB_LEN..]);
        Some(Self {
            ed_pub,
            x25519_pub,
            sig,
        })
    }
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` arm (b): sign the BLE-auth
/// challenge/peer-nonce with a ONE-TIME, ephemeral key pair made for this handshake —
/// instead of the long-lived identity.
///
/// Stateless: it generates a fresh Ed25519+X25519 pair and signs the same
/// bound payload as the long-lived identity ([`sig_payload`]), and returns the
/// pub part and the signature — the private key is never stored and is
/// discarded together with the return from the function.
///
/// The stateless form is fit precisely because each side signs
/// EXACTLY once per GATT connection (the peripheral, answering the
/// `AUTH_CHALLENGE`; the central, answering the peer's `peer_nonce`).
pub fn ephemeral_sign(nonce: &[u8; NONCE_LEN]) -> EphemeralSignature {
    let id = PrivateIdentity::generate();
    let pub_id = id.public();
    let ed_pub = pub_id.sign_pub_bytes();
    let x25519_pub = pub_id.encryption_pub_bytes();
    let payload = sig_payload(&ed_pub, &x25519_pub, nonce);
    let sig = id.sign(&payload);
    EphemeralSignature {
        ed_pub,
        x25519_pub,
        sig,
    }
}

/// Why the inputs of [`verify`] are not a question about a signature at all.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthInputError {
    /// A field has the wrong width.
    #[error("{what} must be {expected} bytes (got {got})")]
    BadLength {
        /// Which field.
        what: &'static str,
        /// Its required width.
        expected: usize,
        /// What came.
        got: usize,
    },
    /// The key bytes do not make a public identity.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
}

fn fixed<const N: usize>(what: &'static str, bytes: &[u8]) -> Result<[u8; N], AuthInputError> {
    <[u8; N]>::try_from(bytes).map_err(|_| AuthInputError::BadLength {
        what,
        expected: N,
        got: bytes.len(),
    })
}

/// SEC-BLE: stateless Ed25519 verify for the challenge-response handshake.
///
/// `Ok(true)` if `signature` is valid over [`sig_payload`]`(ed, x25519, nonce)`.
///
/// **Answers exactly "the peer owns this key pair" and nothing more.**
/// Binding the pair to an address is a separate question: with one-off pairs
/// there is nothing to bind it to (`BLE-IDENTITY-CHAR-WORLD-READABLE`).
///
/// `Err` — the widths did not match or the key bytes are not a key;
/// **`Ok(false)` =** valid input, but a bad signature (= drop the peer).
pub fn verify(
    peer_ed25519_pub: &[u8],
    peer_x25519_pub: &[u8],
    nonce: &[u8],
    signature: &[u8],
) -> Result<bool, AuthInputError> {
    let ed = fixed::<PUB_LEN>("peer_ed25519_pub", peer_ed25519_pub)?;
    let xk = fixed::<PUB_LEN>("peer_x25519_pub", peer_x25519_pub)?;
    let _ = fixed::<NONCE_LEN>("nonce", nonce)?;
    let sig = fixed::<SIG_LEN>("signature", signature)?;

    // Recover the PublicIdentity from (X25519 || Ed25519) — the only
    // path to Ed25519 verify through the crate API (PublicIdentity::verify
    // builds verify_strict under the hood). Any parse error = invalid input.
    let pub_bytes = min_identity::join_core_public(&xk, &ed);
    let public = PublicIdentity::from_bytes(&pub_bytes)
        .map_err(|e| AuthInputError::InvalidPublicKey(e.to_string()))?;

    let payload = sig_payload(&ed, &xk, nonce);
    Ok(public.verify(&payload, &sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_signature_verifies_and_a_flipped_bit_does_not() {
        let nonce = [7u8; NONCE_LEN];
        let s = ephemeral_sign(&nonce);
        assert_eq!(verify(&s.ed_pub, &s.x25519_pub, &nonce, &s.sig), Ok(true));
        let mut bad = s.sig;
        bad[0] ^= 1;
        assert_eq!(verify(&s.ed_pub, &s.x25519_pub, &nonce, &bad), Ok(false));
        let other = [8u8; NONCE_LEN];
        assert_eq!(verify(&s.ed_pub, &s.x25519_pub, &other, &s.sig), Ok(false));
    }

    #[test]
    fn the_proof_layout_round_trips() {
        let s = ephemeral_sign(&[1u8; NONCE_LEN]);
        let proof = s.to_proof();
        assert_eq!(&proof[..SIG_LEN], &s.sig);
        assert_eq!(EphemeralSignature::from_proof(&proof), Some(s));
        assert_eq!(
            EphemeralSignature::from_proof(&proof[..PROOF_LEN - 1]),
            None
        );
    }

    #[test]
    fn wrong_widths_are_input_errors_not_false() {
        let n = [0u8; NONCE_LEN];
        let k = [0u8; PUB_LEN];
        let sig = [0u8; SIG_LEN];
        assert!(matches!(
            verify(&k[..31], &k, &n, &sig),
            Err(AuthInputError::BadLength {
                what: "peer_ed25519_pub",
                ..
            })
        ));
        assert!(matches!(
            verify(&k, &k, &n[..31], &sig),
            Err(AuthInputError::BadLength { what: "nonce", .. })
        ));
        assert!(matches!(
            verify(&k, &k, &n, &sig[..63]),
            Err(AuthInputError::BadLength {
                what: "signature",
                ..
            })
        ));
    }
}
