// SPDX-License-Identifier: Apache-2.0
//! Min crypto primitives. WIRE-CRYPTO-2 cutover: wire envelopes (identity /
//! propagation / …) — XChaCha20-Poly1305 AEAD ([`aead`]) under the suite tag ([`suite`]);
//! HKDF-SHA256 for derived keys. RNS compatibility on the wire is NOT maintained (hard
//! cutover). At-rest sealing ([`at_rest`]) uses the same AEAD; the RNS `Token`
//! (AES-256-CBC+HMAC) is gone.
//!
//! The single-packet envelope on the wire is [`pair_envelope`] (TASK-170 §8):
//! ```text
//! ephemeral_pub_x25519 (32) || hint (8) || suite_tag (1) || nonce (24) || ciphertext || poly1305_tag (16)
//! ```
//! The classic identity envelope left the wire in step 6d; its module is gone.
//!
//! HKDF semantics follow `RNS/Cryptography/HKDF.py`; the code is not copied — the implementation
//! is based on its description.

#![warn(missing_docs)]

pub mod aead;
pub mod at_rest;
pub mod backup;
pub mod cookie;
pub mod file_hold;
pub mod file_seal;
pub(crate) mod group;
pub mod hkdf_kdf;
pub mod link;
pub mod obfs;
pub mod pair_envelope;
pub mod propagation;
mod pwkdf;
pub mod recovery;
pub mod rendezvous;
pub mod suite;
pub mod wrapper;

pub use at_rest::{is_sealed, seal, unseal, AtRestError};
pub use group::{
    open_channel_message, open_group_message, seal_channel_message, seal_group_message,
    ChannelMsgError, GroupMessage, GroupSecret, InvalidKeyLength, GROUP_SECRET_LEN,
};
pub use link::xor_resource_stream;
pub use link::{
    derive_pair_session_key, derive_session_key, link_nonce_of, open_link, seal_link,
    LINK_DIR_INITIATOR, LINK_DIR_RESPONDER, LINK_SESSION_BASE_LEN,
};

/// Compare two byte strings in time that depends only on their lengths, for
/// a value a peer could otherwise learn byte by byte (a proof, a tag).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}
