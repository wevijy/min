// SPDX-License-Identifier: Apache-2.0
//! Link payload flags.
//!
//! The flags byte rides in clear in front of a sealed Link payload
//! ([`crate::seal_link`]) and is bound into its AAD, so the receiver can
//! dispatch before opening and a flipped flag fails to open. The HMAC
//! wrapper that once carried these bits around a Token is gone: the Link
//! AEAD authenticates version and flags itself.

/// Bit masks of the `flags` byte. Reserved for future options.
pub mod flags {
    /// Reserved for B-S3: identity stamp in the wrapper body (packing
    /// the stamp on the wire is delegated to the external wrapper flag after the C1 clean break).
    pub const F_HAS_IDENTITY_STAMP: u8 = 0b0000_0001;
    /// A-S1 (RATCHET-1): the payload — a serialized MLS
    /// `PrivateMessage` (see `min-ratchet`). The outer link AEAD encrypts under the link key,
    /// the inner MLS encrypts with the ratchet under a per-message key.
    pub const F_MLS_APP_MESSAGE: u8 = 0b0000_0010;
    /// A-S3/A-S4: an MLS handshake message (KeyPackage, Welcome, Commit).
    /// The wiring in `min-node` is done — the flag is set and parsed in
    /// `ratchet_session` (see `wrap_for_ratchet` / parsing of incoming).
    pub const F_MLS_HANDSHAKE: u8 = 0b0000_0100;
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): a marker "the next Resource on this
    /// Link is a handshake", sent with an empty `plain` directly
    /// before the ADV. Needed ONLY for BUNDLE_REQUEST — the only stage
    /// addressed to a side that does not yet have `dest_for_link` (see
    /// `ratchet_session::accepts_resource_handshake`); RESPONSE_AND_KP and
    /// WELCOME already find it via the standard `dest_for_link`.
    pub const F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE: u8 = 0b0000_1000;
    /// TASK-352: delivery ACKs of 1:1 secure messages — the payload is a list
    /// of 16-byte message hashes, sealed by the Link AEAD only, without MLS
    /// or LXMF. Rides only a Link that carries an established session, which
    /// binds only to a PQ-upgraded Link.
    pub const F_DELIVERY_ACK: u8 = 0b0001_0000;
    // Future: F_PADDED, F_FRAGMENTED, F_COMPRESSED, ...
}
