// SPDX-License-Identifier: Apache-2.0
//! BLE authentication: the signed payload binding a BLE session to an identity, its verification and the ephemeral signature exports.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// SEC-BLE: domain separator for the challenge-response signature.
/// Binds the sig to the min/BLE/v1 context, so that a signature from this channel cannot be
/// replayed as valid in any other protocol where the Ed25519 key of the same identity
/// signs something else (announce, MLS, …).
pub(super) const BLE_AUTH_SIG_DOMAIN: &[u8] = b"min-ble-auth-v1";

/// Signature payload: `domain || ed_pub(32) || x25519_pub(32) || nonce(32)`.
/// Binds the keys inside, so an attacker cannot move the sig into a scenario with another
/// claimed identity (relay-style). The length is fixed: dom_len + 32+32+nonce_len.
pub(super) fn ble_auth_sig_payload(
    ed_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
    nonce: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLE_AUTH_SIG_DOMAIN.len() + 32 + 32 + nonce.len());
    out.extend_from_slice(BLE_AUTH_SIG_DOMAIN);
    out.extend_from_slice(ed_pub);
    out.extend_from_slice(x25519_pub);
    out.extend_from_slice(nonce);
    out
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
    let ed = <[u8; 32]>::try_from(peer_ed25519_pub.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "peer_ed25519_pub must be 32 bytes (got {})",
            peer_ed25519_pub.len()
        ))
    })?;
    let xk = <[u8; 32]>::try_from(peer_x25519_pub.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "peer_x25519_pub must be 32 bytes (got {})",
            peer_x25519_pub.len()
        ))
    })?;
    if nonce.len() != 32 {
        return Err(FfiError::InvalidArgument(format!(
            "nonce must be 32 bytes (got {})",
            nonce.len()
        )));
    }
    let sig = <[u8; 64]>::try_from(signature.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "signature must be 64 bytes (got {})",
            signature.len()
        ))
    })?;

    // Recover the PublicIdentity from (X25519 || Ed25519) — the only
    // path to Ed25519 verify through the crate API (PublicIdentity::verify
    // builds verify_strict under the hood). Any parse error = invalid input.
    let pub_bytes = min_identity::join_core_public(&xk, &ed);
    let public = PublicIdentity::from_bytes(&pub_bytes)
        .map_err(|e| FfiError::InvalidArgument(format!("invalid public key: {e}")))?;

    let payload = ble_auth_sig_payload(&ed, &xk, &nonce);
    Ok(public.verify(&payload, &sig))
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
    if nonce.len() != 32 {
        return Err(FfiError::InvalidArgument(format!(
            "nonce must be 32 bytes (got {})",
            nonce.len()
        )));
    }
    let id = PrivateIdentity::generate();
    let pub_id = id.public();
    let ed_pub = pub_id.sign_pub_bytes();
    let x25519_pub = pub_id.encryption_pub_bytes();
    let payload = ble_auth_sig_payload(&ed_pub, &x25519_pub, &nonce);
    let sig = id.sign(&payload);
    Ok(BleEphemeralSignature {
        ed_pub: ed_pub.to_vec(),
        x25519_pub: x25519_pub.to_vec(),
        sig: sig.to_vec(),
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
