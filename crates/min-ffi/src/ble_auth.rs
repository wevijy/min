// SPDX-License-Identifier: Apache-2.0
//! BLE authentication: the signed payload binding a BLE session to an identity, its verification and the ephemeral signature exports.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.
//! TASK-459: the bodies moved on to `min_transport::ble::auth`, where the desktop
//! radio reaches them too; the exports here are thin wrappers with the old names.

use super::*;

/// Signature payload: `domain || ed_pub(32) || x25519_pub(32) || nonce(32)`.
/// TASK-459: the owner is [`min_transport::ble::auth::sig_payload`]; this name stays
/// for the long-lived [`NodeApi::identity_sign_ble_auth`].
pub(super) fn ble_auth_sig_payload(
    ed_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
    nonce: &[u8],
) -> Vec<u8> {
    min_transport::ble::auth::sig_payload(ed_pub, x25519_pub, nonce)
}

/// SEC-BLE: stateless Ed25519 verify for the challenge-response handshake.
///
/// The central side of the BLE radio passes in here:
/// - `peer_ed25519_pub` (32B) from AUTH_RESPONSE,
/// - `peer_x25519_pub`  (32B) from AUTH_RESPONSE (for the bound payload + sub-check),
/// - `nonce` (32B), which it generated itself and wrote into AUTH_CHALLENGE,
/// - `signature` (64B) from AUTH_RESPONSE.
///
/// Returns `true` if the signature is valid over
/// `BLE_AUTH_SIG_DOMAIN || ed_pub || x25519_pub || nonce` (see
/// [`ble_auth_sig_payload`]).
///
/// **Answers exactly "the peer owns this key pair" and nothing more.**
/// Binding the pair to the declared address is a separate question and a separate call,
/// [`NodeApi::ble_identity_binding`]: it requires the store, and this function is
/// stateless. Earlier this doc promised that Kotlin does the second step via
/// `SHA256(x25519 || ed)[:16]` — **both halves were false** (after `S8c` the hash also includes
/// ML-DSA, and the width is 24), and it was exactly this comment that kept
/// `BLE-AUTH-HASH-PQ-MISMATCH` alive: it looked like a specification.
///
/// `InvalidArgument` errors — if the key/sig/nonce lengths did not match;
/// **a successful return of `false` =** valid input, but a bad signature
/// (= drop the peer on the Kotlin side).
#[uniffi::export]
pub fn identity_verify_ble_auth(
    peer_ed25519_pub: Vec<u8>,
    peer_x25519_pub: Vec<u8>,
    nonce: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, FfiError> {
    min_transport::ble::auth::verify(&peer_ed25519_pub, &peer_x25519_pub, &nonce, &signature)
        .map_err(|e| FfiError::InvalidArgument(e.to_string()))
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` arm (b): the pub part of the ephemeral pair +
/// signature, returned atomically in one call of [`ble_ephemeral_sign`].
///
/// Atomicity is not style: separate calls (generating the pair separately from
/// signing) would give a DIFFERENT pair on each call under the same nonce, and the sig would
/// stop matching ed_pub/x25519_pub in one message.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleEphemeralSignature {
    /// 32 bytes of raw Ed25519 verifying key of the one-time pair.
    pub ed_pub: Vec<u8>,
    /// 32 bytes of raw X25519 public key of the one-time pair.
    pub x25519_pub: Vec<u8>,
    /// 64-byte signature over `ble_auth_sig_payload(ed_pub, x25519_pub, nonce)`.
    pub sig: Vec<u8>,
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` arm (b): sign the BLE-auth
/// challenge/peer-nonce with a ONE-TIME, ephemeral key pair made for this handshake —
/// instead of the long-lived identity ([`NodeApi::identity_sign_ble_auth`]).
///
/// Stateless: it generates a fresh Ed25519+X25519 pair and signs the same
/// bound payload as the long-lived identity
/// (`BLE_AUTH_SIG_DOMAIN || ed_pub || x25519_pub || nonce`, see
/// [`ble_auth_sig_payload`]), and returns the pub part and the signature — the private
/// key is never stored and is discarded together with the return from the function.
///
/// The stateless form is fit precisely because each side signs
/// EXACTLY once per GATT connection (the peripheral, answering the
/// `AUTH_CHALLENGE`; the central, answering the peer's `peer_nonce`): there is no point in
/// storing the pair between calls, and nothing is left to bind it to the old long-lived
/// identity hash — the binding to the declared address
/// ([`NodeApi::ble_identity_binding`]) on ephemeral keys is identically
/// `UnknownPeer` and is never called on the Kotlin side at all.
#[uniffi::export]
pub fn ble_ephemeral_sign(nonce: Vec<u8>) -> Result<BleEphemeralSignature, FfiError> {
    let nonce = <[u8; 32]>::try_from(nonce.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!("nonce must be 32 bytes (got {})", nonce.len()))
    })?;
    let signed = min_transport::ble::auth::ephemeral_sign(&nonce);
    Ok(BleEphemeralSignature {
        ed_pub: signed.ed_pub.to_vec(),
        x25519_pub: signed.x25519_pub.to_vec(),
        sig: signed.sig.to_vec(),
    })
}

/// Result of comparing the address declared over BLE with the key pair from `AUTH_RESPONSE`
/// ([`NodeApi::ble_identity_binding`]).
///
/// **There are three outcomes, not two, and this is part of the contract.** A boolean answer
/// would let the caller collapse "nothing to compare against" into "the comparison passed" —
/// exactly the error that gave rise to `BLE-AUTH-HASH-PQ-MISMATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BleIdentityBinding {
    /// The peer's ML-DSA key is known to us, and `SHA-256(x‖ed‖mldsa)[:ADDRESS_LEN]`
    /// matched the declared address. The peer is who it claims to be.
    Verified,
    /// We have no verified (PQ-bound) identity for this address ⇒ **nothing to compare
    /// against**. Not "ok": the peer stays unverified, with the same rights as an
    /// unknown intro card (a link exists, the path gets written, the bundle closes the identity).
    UnknownPeer,
    /// The peer is known, and the presented key pair does NOT match the address ⇒
    /// substitution of a known peer. The only outcome that obliges tearing the link down.
    Mismatch,
}
