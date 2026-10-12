// SPDX-License-Identifier: Apache-2.0
//! GROUP/channel symmetric secret (PSK) — the AEAD key for the GROUP destination.
//!
//! WIRE-CRYPTO-2 S5 (2026-06-23): the channel/group payload is encrypted with
//! **XChaCha20-Poly1305 AEAD** ([`crate::aead`]) under a key derived by HKDF from 64B
//! PSK. Hard cutover from the former `Token(psk)` (AES-256-CBC+HMAC, byte-exact
//! python-rns GROUP) — cryptographic strength > RNS compatibility
//! (a deliberate trade-off: the network is still small). A random 192-bit nonce is safe under a
//! reused PSK with MANY independent senders (collision ~2^96,
//! without coordination) — that is the reason for XChaCha in GROUP. AAD binds
//! `suite_tag‖group_dest_hash‖nonce`: anti-downgrade + anti-cross-channel
//! replay at the AEAD layer itself. Sender binding is provided by the built-in Ed25519
//! signature (unavailable before decryption ⇒ not in AAD, redundant there).

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::aead::{self, AeadError};
use crate::hkdf_kdf::derive_array;
use crate::suite::CryptoSuite;

/// Length of a channel/group PSK — 64 bytes (the project's storage red line).
pub const GROUP_SECRET_LEN: usize = 64;

/// [`GroupSecret::from_bytes`] got a key of the wrong length; carries the
/// length received.
#[derive(Debug, Error)]
#[error("invalid key length {0}: expected {GROUP_SECRET_LEN}")]
pub struct InvalidKeyLength(pub usize);

/// Domain separator for deriving the 32-byte XChaCha key of the GROUP layer from the 64B PSK.
const GROUP_AEAD_INFO: &[u8] = b"min-group-aead-v2";

/// Symmetric secret of a channel/group (RNS GROUP PSK).
///
/// The raw material is zeroed on `Drop` (`Zeroizing`) — secret-at-rest hygiene
/// (SEC-4: raw material used to be left unzeroed — architecture review rec. #1). It does not
/// apply to the destination address: the GROUP address is computed as SINGLE
/// (`min-identity::Destination::group_input`); the PSK only encrypts the payload.
pub struct GroupSecret(Zeroizing<[u8; GROUP_SECRET_LEN]>);

impl GroupSecret {
    /// Accepts exactly 64 bytes. Any other length → error.
    pub fn from_bytes(psk: &[u8]) -> Result<Self, InvalidKeyLength> {
        if psk.len() != GROUP_SECRET_LEN {
            return Err(InvalidKeyLength(psk.len()));
        }
        let mut buf = Zeroizing::new([0u8; GROUP_SECRET_LEN]);
        buf.copy_from_slice(psk);
        Ok(Self(buf))
    }

    /// WIRE-CRYPTO-2 S5: derive a 32-byte XChaCha20 key from the 64B PSK (HKDF,
    /// domain separator [`GROUP_AEAD_INFO`]). No salt needed — the PSK is already a secret.
    /// Zeroing is a property of the type ([`Zeroizing`]); the caller has to do nothing.
    fn aead_key(&self) -> Zeroizing<[u8; 32]> {
        derive_array::<32>(&self.0[..], None, GROUP_AEAD_INFO)
    }
}

impl core::fmt::Debug for GroupSecret {
    /// The secret is not printed (as `PrivateIdentity` in `min-identity`).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GroupSecret(<redacted 64B>)")
    }
}

/// Domain separator of the channel author's signature. A byte string (`&[u8]`, without
/// whitespace: a trailing space in a string literal got corrupted when written) —
/// the separator is NOT a plain `&str`, and it is checked non-circularly in tests.
const CHANNEL_AUTHOR_SIG_DOMAIN: &[u8] = b"min:chan:authsig:v1";

/// Length of the author's Ed25519 signature (prefix of the inner blob).
const AUTHOR_SIG_LEN: usize = min_identity::ED25519_SIG_LEN;

/// Error opening a channel author's message.
#[derive(Debug, Error)]
pub enum ChannelMsgError {
    /// AEAD layer: foreign/corrupt ciphertext, wrong PSK, tampered AAD/suite/nonce.
    #[error("aead: {0}")]
    Aead(#[from] AeadError),
    /// Decryption succeeded, but the inner part is shorter than the 64-byte signature prefix.
    #[error("inner shorter than signature: {0} < {AUTHOR_SIG_LEN}")]
    TooShort(usize),
    /// The signature does not verify: the sender does not hold the channel's private key
    /// (knowledge of the PSK is NOT enough for authorship), or the message was
    /// tampered with / replayed from another channel (dest_hash binding).
    #[error("author signature invalid")]
    BadAuthorSignature,
    /// The embedded `sender_pub` of a group message does not parse into a
    /// valid `PublicIdentity` (broken or tampered blob).
    #[error("sender identity invalid")]
    BadSenderIdentity,
}

/// Material the author signs: `domain ‖ channel_dest_hash ‖
/// payload`. Binding to `dest_hash` blocks cross-channel replay.
fn author_signed_material(channel_dest_hash: &[u8; ADDRESS_LEN], payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CHANNEL_AUTHOR_SIG_DOMAIN.len() + 16 + payload.len());
    m.extend_from_slice(CHANNEL_AUTHOR_SIG_DOMAIN);
    m.extend_from_slice(channel_dest_hash);
    m.extend_from_slice(payload);
    m
}

/// Seal the author's broadcast message of a channel (Variant B, app-level,
/// NOT wire): the author signs `domain‖dest_hash‖payload`, then
/// `Token(psk)`-encrypts `sig(64)‖payload`. The signature sits inside the already
/// golden-verified Token payload ⇒ zero new wire surface.
pub fn seal_channel_message(
    secret: &GroupSecret,
    author: &PrivateIdentity,
    channel_dest_hash: &[u8; ADDRESS_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let sig = author.sign(&author_signed_material(channel_dest_hash, payload));
    let mut inner = Vec::with_capacity(AUTHOR_SIG_LEN + payload.len());
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(payload);
    let key = secret.aead_key();
    aead::seal(
        CryptoSuite::XChaChaPqHybrid,
        &key,
        channel_dest_hash,
        &inner,
    )
}

/// Open and verify a channel author's message: `Token(psk)` decrypt,
/// then verify the signature against the known channel `PublicIdentity`
/// (the subscriber knows the pubkey from the destination/announce out-of-band).
///
/// Error if: PSK/HMAC/padding do not match (`Token`), the inner part is shorter than
/// the signature, OR the signature is invalid (a foreign author without the channel
/// private key / tampering / cross-channel replay).
pub fn open_channel_message(
    secret: &GroupSecret,
    author_pub: &PublicIdentity,
    channel_dest_hash: &[u8; ADDRESS_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ChannelMsgError> {
    let key = secret.aead_key();
    let res = aead::open(&key, channel_dest_hash, ciphertext);
    let inner = res?;
    if inner.len() < AUTHOR_SIG_LEN {
        return Err(ChannelMsgError::TooShort(inner.len()));
    }
    let (sig_slice, payload) = inner.split_at(AUTHOR_SIG_LEN);
    let mut sig = [0u8; AUTHOR_SIG_LEN];
    sig.copy_from_slice(sig_slice);
    if !author_pub.verify(&author_signed_material(channel_dest_hash, payload), &sig) {
        return Err(ChannelMsgError::BadAuthorSignature);
    }
    Ok(payload.to_vec())
}

/// Domain separator of the sender's signature in a MULTI-AUTHOR group.
/// Different from the channel one (`CHANNEL_AUTHOR_SIG_DOMAIN`): a different
/// construction (sender_pub embedded) ⇒ domain isolation against
/// cross-construction confusion. `&[u8]`, non-circular in tests.
const GROUP_MSG_SIG_DOMAIN: &[u8] = b"min:group:authsig:v1";

/// Length of the embedded sender `PublicIdentity` (X25519‖Ed25519).
const SENDER_PUB_LEN: usize = min_identity::CORE_PUBLIC_LEN;

/// Open group message: a verified sender + payload.
/// RORO — the recipient does not know the sender in advance, gets it on
/// output (for the contact book / "stranger" label — a later UX slice).
#[derive(Debug)]
pub struct GroupMessage {
    /// Whose Ed25519 verified the signature (identity hash → contact resolution).
    pub sender: PublicIdentity,
    /// The application bytes the sender signed, after decryption.
    pub payload: Vec<u8>,
}

/// Signature material of a group message: `domain ‖ dest_hash ‖
/// sender_pub ‖ payload`. sender_pub in the signature ⇒ one cannot re-attach
/// someone else's message to another member; dest_hash ⇒ no cross-group replay.
/// replay.
fn group_signed_material(
    group_dest_hash: &[u8; ADDRESS_LEN],
    sender_pub: &[u8; SENDER_PUB_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let mut m =
        Vec::with_capacity(GROUP_MSG_SIG_DOMAIN.len() + 16 + SENDER_PUB_LEN + payload.len());
    m.extend_from_slice(GROUP_MSG_SIG_DOMAIN);
    m.extend_from_slice(group_dest_hash);
    m.extend_from_slice(sender_pub);
    m.extend_from_slice(payload);
    m
}

/// Seal a MULTI-AUTHOR group message (cheap path: static
/// PSK + per-sender signature, WITHOUT forward secrecy).
///
/// **Production does not use this**: real groups go through MLS
/// (`min-ratchet`), which has FS; outside `min-crypto` there are no calls,
/// only the crate's own tests use it. The former note "FS = a separate
/// milestone" is obsolete: the milestone was closed by another mechanism, not here.
///
/// Any member (who knows the PSK) can send; every
/// message is cryptographically attributed to its identity. App-level,
/// NOT wire (inside the already golden-verified `Token(psk)`). A generalization of
/// the single-author `seal_channel_message` (there the author is the channel owner,
/// pubkey known; here it is embedded).
pub fn seal_group_message(
    secret: &GroupSecret,
    sender: &PrivateIdentity,
    group_dest_hash: &[u8; ADDRESS_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let sender_pub = sender.public().to_bytes();
    let sig = sender.sign(&group_signed_material(
        group_dest_hash,
        &sender_pub,
        payload,
    ));
    let mut inner = Vec::with_capacity(SENDER_PUB_LEN + AUTHOR_SIG_LEN + payload.len());
    inner.extend_from_slice(&sender_pub);
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(payload);
    let key = secret.aead_key();
    aead::seal(CryptoSuite::XChaChaPqHybrid, &key, group_dest_hash, &inner)
}

/// Open and verify a group message: `Token(psk)` decrypt →
/// parse `sender_pub ‖ sig ‖ payload` → restore the sender's identity
/// → verify its signature. Returns the verified sender
/// (for resolving "who is it" / the "stranger" label).
///
/// Error: PSK/HMAC (`Token`); shorter than the 128-byte prefix (`TooShort`);
/// `sender_pub` does not parse (`BadSenderIdentity`); signature does not verify
/// (`BadAuthorSignature`) — tampering / cross-group replay.
pub fn open_group_message(
    secret: &GroupSecret,
    group_dest_hash: &[u8; ADDRESS_LEN],
    ciphertext: &[u8],
) -> Result<GroupMessage, ChannelMsgError> {
    let key = secret.aead_key();
    let res = aead::open(&key, group_dest_hash, ciphertext);
    let inner = res?;
    if inner.len() < SENDER_PUB_LEN + AUTHOR_SIG_LEN {
        return Err(ChannelMsgError::TooShort(inner.len()));
    }
    let (sender_slice, rest) = inner.split_at(SENDER_PUB_LEN);
    let (sig_slice, payload) = rest.split_at(AUTHOR_SIG_LEN);

    let mut sender_pub = [0u8; SENDER_PUB_LEN];
    sender_pub.copy_from_slice(sender_slice);
    let sender =
        PublicIdentity::from_bytes(&sender_pub).map_err(|_| ChannelMsgError::BadSenderIdentity)?;

    let mut sig = [0u8; AUTHOR_SIG_LEN];
    sig.copy_from_slice(sig_slice);
    if !sender.verify(
        &group_signed_material(group_dest_hash, &sender_pub, payload),
        &sig,
    ) {
        return Err(ChannelMsgError::BadAuthorSignature);
    }
    Ok(GroupMessage {
        sender,
        payload: payload.to_vec(),
    })
}

#[cfg(test)]
mod domain_tests {
    use super::{CHANNEL_AUTHOR_SIG_DOMAIN, GROUP_MSG_SIG_DOMAIN};

    /// Non-circular: exact separator bytes (catches
    /// whitespace/NUL corruption by the Write tool). Plus an invariant:
    /// the channel and group domains are DIFFERENT (domain isolation).
    #[test]
    fn sig_domains_exact_bytes_and_distinct() {
        assert_eq!(
            CHANNEL_AUTHOR_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x63, 0x68, 0x61, 0x6e, 0x3a, 0x61, 0x75, 0x74, 0x68, 0x73,
                0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(CHANNEL_AUTHOR_SIG_DOMAIN.len(), 19);
        assert_eq!(
            GROUP_MSG_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x67, 0x72, 0x6f, 0x75, 0x70, 0x3a, 0x61, 0x75, 0x74, 0x68,
                0x73, 0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(GROUP_MSG_SIG_DOMAIN.len(), 20);
        assert_ne!(CHANNEL_AUTHOR_SIG_DOMAIN, GROUP_MSG_SIG_DOMAIN);
    }
}

#[cfg(test)]
mod aead_forge_tests {
    //! White-box forgeries: they require a raw AEAD seal under the group key (via the
    //! private `aead_key`), which integration tests cannot reach after the S4/S5
    //! collapse of the public `token()`. They check that a valid AEAD envelope
    //! is still rejected at the auth layer (signature / length).
    use super::*;

    const PSK: [u8; GROUP_SECRET_LEN] = [0x7C; GROUP_SECRET_LEN];
    const DH: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];

    /// `GroupSecret::from_bytes` takes exactly 64 bytes; any other length is an
    /// error, not a silent truncation or a panic, and `Debug` hides the secret.
    #[test]
    fn group_secret_rejects_wrong_length() {
        assert!(GroupSecret::from_bytes(&PSK).is_ok());
        assert!(matches!(
            GroupSecret::from_bytes(&[0u8; 32]),
            Err(InvalidKeyLength(32))
        ));
        assert!(matches!(
            GroupSecret::from_bytes(&[0u8; 63]),
            Err(InvalidKeyLength(63))
        ));
        let secret = GroupSecret::from_bytes(&[0xABu8; GROUP_SECRET_LEN]).unwrap();
        assert_eq!(format!("{secret:?}"), "GroupSecret(<redacted 64B>)");
    }

    /// Knowing the PSK does NOT grant authorship: a valid AEAD envelope with Bob's pubkey and
    /// a garbage signature → `BadAuthorSignature` (Bob gave no signature).
    #[test]
    fn cannot_impersonate_another_member() {
        let secret = GroupSecret::from_bytes(&PSK).unwrap();
        let bob = PrivateIdentity::generate();
        let mut inner = Vec::new();
        inner.extend_from_slice(&bob.public().to_bytes()); // sender_pub = Bob
        inner.extend_from_slice(&[0u8; AUTHOR_SIG_LEN]); // signature Bob never gave
        inner.extend_from_slice(b"i am totally bob");
        let key = secret.aead_key();
        let forged = aead::seal(CryptoSuite::XChaChaPqHybrid, &key, &DH, &inner);
        assert!(matches!(
            open_group_message(&secret, &DH, &forged),
            Err(ChannelMsgError::BadAuthorSignature)
        ));
    }

    /// Inner blob shorter than the 128-byte prefix (`sender_pub64 ‖ sig64`) →
    /// `TooShort` after successful AEAD decryption.
    #[test]
    fn truncated_inner_rejected() {
        let secret = GroupSecret::from_bytes(&PSK).unwrap();
        let key = secret.aead_key();
        let short = aead::seal(CryptoSuite::XChaChaPqHybrid, &key, &DH, &[0u8; 100]);
        assert!(matches!(
            open_group_message(&secret, &DH, &short),
            Err(ChannelMsgError::TooShort(100))
        ));
    }
}
