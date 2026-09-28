// SPDX-License-Identifier: Apache-2.0
//! Крипто-примитивы Min. WIRE-CRYPTO-2 cutover: wire-конверты (identity /
//! propagation / …) — XChaCha20-Poly1305 AEAD ([`aead`]) под suite-tag ([`suite`]);
//! HKDF-SHA256 для derived keys. RNS-совместимость на wire НЕ держится (hard
//! cutover). `Token` (AES-256-CBC+HMAC) остаётся только для at-rest/Link-слоёв.
//!
//! Wire-format identity_crypto.encrypt output (S3 cutover):
//! ```text
//! ephemeral_pub_x25519 (32) || suite_tag (1) || nonce (24) || ciphertext || poly1305_tag (16)
//! ```
//!
//! HKDF-семантика по `RNS/Cryptography/HKDF.py`; код не копируется — реализация
//! по описанию.

pub mod aead;
pub mod at_rest;
pub mod backup;
pub mod cookie;
pub(crate) mod group;
pub mod hkdf_kdf;
pub mod identity_crypto;
pub mod link;
pub mod obfs;
pub(crate) mod pkcs7;
pub mod propagation;
mod pwkdf;
pub mod recovery;
pub mod suite;
pub(crate) mod token;
pub mod wrapper;

pub use at_rest::{is_sealed, seal, unseal, AtRestError};
pub use group::{
    open_channel_message, open_group_message, seal_channel_message, seal_group_message,
    ChannelMsgError, GroupMessage, GroupSecret, GROUP_SECRET_LEN,
};
pub use identity_crypto::{decrypt, encrypt, single_nonce_of, IdentityCryptoError};
pub use link::xor_resource_stream;
pub use link::{
    derive_session_key, link_nonce_of, open_link, seal_link, LINK_DIR_INITIATOR,
    LINK_DIR_RESPONDER, SESSION_KEY_LEN_AES256,
};
pub use token::{Token, TokenError};
pub use wrapper::{WireToken, WrapperError, WRAPPER_HEADER_LEN, WRAPPER_VERSION_V1};
