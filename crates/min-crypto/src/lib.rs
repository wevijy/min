//! Token-шифрование Reticulum для Min: AES-256-CBC encrypt, AES-256+AES-128 decrypt
//! (forward-compat), HKDF-SHA256 для derived keys, ConstantTime HMAC compare.
//!
//! Wire-format Identity.encrypt output (как в reference RNS 1.2.5):
//! ```text
//! ephemeral_pub_x25519 (32) || iv (16) || aes-cbc_ciphertext || hmac_sha256 (32)
//! ```
//!
//! Reference: `RNS/Identity.py:909-936`, `RNS/Cryptography/Token.py:40-115`,
//! `RNS/Cryptography/HKDF.py`. Код не копируется — реализация по описанию.

pub mod aead;
pub mod at_rest;
pub mod backup;
pub mod group;
pub mod hkdf_kdf;
pub mod identity_crypto;
pub mod link;
pub mod pkcs7;
pub mod propagation;
pub mod recovery;
pub mod suite;
pub mod token;
pub mod wrapper;

pub use at_rest::{is_sealed, seal, unseal, AtRestError};
pub use group::{
    open_channel_message, open_group_message, seal_channel_message, seal_group_message,
    ChannelMsgError, GroupMessage, GroupSecret, GROUP_SECRET_LEN,
};
pub use identity_crypto::{decrypt, encrypt, IdentityCryptoError};
pub use link::{derive_session_key, SESSION_KEY_LEN_AES256};
pub use token::{Token, TokenError};
pub use wrapper::{WireToken, WrapperError, WRAPPER_HEADER_LEN, WRAPPER_VERSION_V1};
