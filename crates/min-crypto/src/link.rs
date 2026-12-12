// SPDX-License-Identifier: Apache-2.0
//! Link layer session key derivation.
//!
//! Reference: `RNS/Link.py::handshake` (lines 353-368).
//!
//! After the X25519 ECDH between the ephemeral X25519 keys of both sides of the Link,
//! shared_key (32 bytes) is passed through HKDF-SHA256 with
//! `salt = link_id` (16 bytes) and an empty `info`. The derived base is 64 bytes,
//! the length RNS takes for its `MODE_AES256_CBC` key (HMAC half + AES half).
//!
//! In RNS that key drives `Token` (`RNS/Link.py::encrypt`); here the Link AEAD
//! key is derived from it ([`seal_link`]).

use crate::aead::{self, AeadError};
use crate::hkdf_kdf::derive_array;
use crate::suite::CryptoSuite;
use zeroize::Zeroizing;

/// Length of the Link session base, the HKDF output the Link AEAD key and the
/// Resource stream key are derived from.
pub const LINK_SESSION_BASE_LEN: usize = 64;

/// `dir` byte of the AAD: the packet was sent by the Link session's Initiator.
pub const LINK_DIR_INITIATOR: u8 = 0;
/// `dir` byte of the AAD: the packet was sent by the Link session's Responder.
pub const LINK_DIR_RESPONDER: u8 = 1;

/// Domain separation for deriving the 32-byte XChaCha key of the Link layer from the 64-byte base.
const LINK_AEAD_INFO: &[u8] = b"min-link-aead-v2";
/// Domain-sep for the Resource stream key, see [`xor_resource_stream`].
const RESOURCE_STREAM_INFO: &[u8] = b"min-resource-stream-v1";
/// Width of the Link AAD body: `link_id(16) ‖ dir(1) ‖ flags(1) ‖ context(1)`.
const LINK_AAD_LEN: usize = 16 + 1 + 1 + 1;

/// Derive the 32-byte XChaCha20 key of the Link layer from the 64-byte session base (HKDF, domain
/// [`LINK_AEAD_INFO`]). The 64-byte base in the registry and signatures is NOT changed — this is a
/// surgical derivation of a sub-key (as the wrapper derived its mac key), orthogonal to the
/// wire layout. `base` is already link-bound (HKDF over `shared‖link_id`), so
/// no salt is needed.
fn derive_link_aead_key(base: &[u8; LINK_SESSION_BASE_LEN]) -> Zeroizing<[u8; 32]> {
    derive_array::<32>(base, None, LINK_AEAD_INFO)
}

/// Build the Link AAD: `link_id(16) ‖ dir(1) ‖ flags(1) ‖ context(1)`.
/// `dir` = the SENDER's role (anti-reflection): a packet reflected back carries
/// the sender's `dir`, while the opener expects the OPPOSITE → the Poly1305 tag will not match.
/// `flags` are authenticated here, while remaining a cleartext byte on the wire (ratchet
/// dispatch).
/// `context` = the packet's context byte (TASK-679): it travels in clear in the packet
/// header, and binding it here stops an on-path relabel of a sealed packet from one
/// context to another.
fn link_aad(link_id: &[u8; 16], dir: u8, flags: u8, context: u8) -> [u8; LINK_AAD_LEN] {
    let mut aad = [0u8; LINK_AAD_LEN];
    aad[..16].copy_from_slice(link_id);
    aad[16] = dir;
    aad[17] = flags;
    aad[18] = context;
    aad
}

/// Encrypt a Link payload with XChaCha20-Poly1305 (WIRE-CRYPTO-2 S4).
///
/// Collapses `WireToken`: `suite_tag` = anti-downgrade (instead of version),
/// Poly1305 = MAC (instead of wrapper_hmac), `dir`+`flags`+`context` bound by the AAD.
///
/// ```text
/// wire = flags(1) ‖ aead::seal(suite, key32, aad, plain)
///      = flags(1) ‖ suite_tag(1) ‖ nonce(24) ‖ ct ‖ tag(16)
/// AAD  = suite_tag(1) ‖ [link_id(16) ‖ dir(1) ‖ flags(1) ‖ context(1)] ‖ nonce(24)
/// ```
///
/// `dir` = `LINK_DIR_INITIATOR`/`LINK_DIR_RESPONDER`, the SENDER's role.
/// `context` = the context byte of the packet that carries the wire (`min_packet`
/// context constants); it is not written into the wire, the packet header holds it.
/// `flags` = wrapper flags (0 for keepalive/identify/linkclose; MLS flags for
/// ratchet) — they remain cleartext on the wire for dispatch, but are authenticated by the AAD.
pub fn seal_link(
    base: &[u8; LINK_SESSION_BASE_LEN],
    link_id: &[u8; 16],
    dir: u8,
    context: u8,
    flags: u8,
    plain: &[u8],
) -> Vec<u8> {
    let key = derive_link_aead_key(base);
    let aad = link_aad(link_id, dir, flags, context);
    let sealed = aead::seal(CryptoSuite::XChaChaPqHybrid, &key, &aad, plain);

    let mut wire = Vec::with_capacity(1 + sealed.len());
    wire.push(flags);
    wire.extend_from_slice(&sealed);
    wire
}

/// Decrypt a Link payload produced by [`seal_link`]. Returns `(flags, plain)`.
///
/// `dir` = the EXPECTED sender role (= the OPPOSITE of our role in the session).
/// `context` = the context byte of the received packet; a relabelled context fails the tag.
/// `flags` are read from the wire's cleartext byte and checked via the AAD (tampering →
/// `AeadError::Decrypt`). Fail-closed on suite_tag (legacy/unknown ⇒ `Err`).
pub fn open_link(
    base: &[u8; LINK_SESSION_BASE_LEN],
    link_id: &[u8; 16],
    dir: u8,
    context: u8,
    wire: &[u8],
) -> Result<(u8, Vec<u8>), AeadError> {
    if wire.is_empty() {
        return Err(AeadError::TooShort {
            got: 0,
            min: 1 + aead::AEAD_MIN_WIRE_LEN,
        });
    }
    let flags = wire[0];
    let aad = link_aad(link_id, dir, flags, context);
    let key = derive_link_aead_key(base);
    let res = aead::open(&key, &aad, &wire[1..]);
    Ok((flags, res?))
}

/// Encrypt or decrypt a Resource stream in place: XOR with an XChaCha20
/// keystream. The operation is its own inverse.
///
/// ```text
/// key   = HKDF-SHA256(base, info = "min-resource-stream-v1")   32 B
/// nonce = resource_hash[..24]
/// ```
///
/// Two jobs, no bytes on the wire. It whitens the stream, so equal chunks of
/// the payload still give distinct part hashes, which is how the receiver
/// places parts. And it keeps the stream secret should a Resource packet ever
/// leave without the Link AEAD (`seal_link`). It adds no strength against a
/// broken Link key or cipher: the key and the cipher are the Link's own.
///
/// There is no MAC: integrity is the Link AEAD on every packet plus the
/// resource hash the receiver checks after assembly. The nonce comes from
/// the hash of the plaintext, so one keystream only ever covers one
/// plaintext; a repeated transfer leaks that it repeats, nothing more.
pub fn xor_resource_stream(
    base: &[u8; LINK_SESSION_BASE_LEN],
    resource_hash: &[u8; 32],
    stream: &mut [u8],
) {
    use chacha20poly1305::aead::AeadInOut;
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
    let key = derive_array::<32>(base, None, RESOURCE_STREAM_INFO);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let nonce = XNonce::try_from(&resource_hash[..aead::AEAD_NONCE_LEN])
        .expect("the slice is AEAD_NONCE_LEN long");
    // The AEAD's in-place encryption is the XChaCha20 keystream XOR; its tag
    // is dropped. It fails only past the cipher's length limit (256 GiB),
    // far above any Resource.
    cipher
        .encrypt_inout_detached(&nonce, b"", stream.into())
        .expect("a Resource stream is far below the XChaCha20 length limit");
}

/// Extract the 24-byte AEAD nonce from the Link wire (`flags ‖ suite_tag ‖ nonce ‖ …`) without
/// decrypting — the source of the replay-cache nonce_id (it replaces the trailing HMAC after
/// the cutover). `None` if the buffer is shorter than `flags + suite_tag + nonce`.
pub fn link_nonce_of(wire: &[u8]) -> Option<[u8; aead::AEAD_NONCE_LEN]> {
    if wire.is_empty() {
        return None;
    }
    aead::nonce_of(&wire[1..])
}

/// Derive the Link session key from the X25519 shared secret and the link_id (HKDF salt).
///
/// ```text
/// derived_key = HKDF-SHA256(
///     ikm    = shared_x25519 (32 bytes),
///     salt   = link_id (16 bytes),
///     info   = b"",
///     length = 64,
/// )
/// ```
///
/// `link_id` is computed from the LinkRequest (`min_packet::link::compute_link_id`),
/// identically by both sides. The 64 bytes are the session base the Link
/// keys are derived from ([`LINK_SESSION_BASE_LEN`]).
pub fn derive_session_key(
    shared_x25519: &[u8; 32],
    link_id: &[u8; 16],
) -> [u8; LINK_SESSION_BASE_LEN] {
    // The public signature stays a raw array (8 external call sites);
    // the intermediate is zeroed by the Zeroizing type inside derive_array.
    *derive_array::<LINK_SESSION_BASE_LEN>(shared_x25519, Some(link_id), b"")
}

/// Domain of [`derive_pair_session_key`].
const PAIR_SESSION_INFO: &[u8] = b"min/link/pair-session/v1";

/// TASK-604: [`derive_session_key`] of a Link opened on a contact pair's
/// rendezvous address. `psk` comes from the pair's secret
/// (`rendezvous::rendezvous_link_psk`), so the key holds while either the
/// X25519 share or the pair's secret does: what such a Link carries before
/// its post-quantum upgrade is not opened by breaking X25519 alone.
///
/// ```text
/// derived_key = HKDF-SHA256(
///     ikm    = shared_x25519 (32 bytes) ‖ psk (32 bytes),
///     salt   = link_id (16 bytes),
///     info   = "min/link/pair-session/v1",
///     length = 64,
/// )
/// ```
pub fn derive_pair_session_key(
    shared_x25519: &[u8; 32],
    link_id: &[u8; 16],
    psk: &[u8; 32],
) -> [u8; LINK_SESSION_BASE_LEN] {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(shared_x25519);
    ikm[32..].copy_from_slice(psk);
    *derive_array::<LINK_SESSION_BASE_LEN>(&ikm[..], Some(link_id), PAIR_SESSION_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-604. The pair key needs both inputs: the X25519 share alone
    /// gives the classical key, not this one.
    #[test]
    fn the_pair_session_key_needs_the_psk() {
        let shared = [0x42u8; 32];
        let link_id = [0xAAu8; 16];
        let key = derive_pair_session_key(&shared, &link_id, &[7u8; 32]);
        assert_eq!(key, derive_pair_session_key(&shared, &link_id, &[7u8; 32]));
        assert_ne!(key, derive_pair_session_key(&shared, &link_id, &[8u8; 32]));
        assert_ne!(
            key,
            derive_pair_session_key(&[0x43u8; 32], &link_id, &[7u8; 32])
        );
        assert_ne!(key, derive_session_key(&shared, &link_id));
    }

    #[test]
    fn deterministic() {
        let shared = [0x42u8; 32];
        let link_id = [0xAAu8; 16];
        let a = derive_session_key(&shared, &link_id);
        let b = derive_session_key(&shared, &link_id);
        assert_eq!(a, b);
    }

    #[test]
    fn different_link_id_changes_key() {
        let shared = [0x11u8; 32];
        let a = derive_session_key(&shared, &[0x01u8; 16]);
        let b = derive_session_key(&shared, &[0x02u8; 16]);
        assert_ne!(a, b);
    }

    #[test]
    fn different_shared_changes_key() {
        let link_id = [0xFFu8; 16];
        let a = derive_session_key(&[0x01u8; 32], &link_id);
        let b = derive_session_key(&[0x02u8; 32], &link_id);
        assert_ne!(a, b);
    }

    #[test]
    fn length_is_64_for_aes256_mode() {
        let key = derive_session_key(&[0u8; 32], &[0u8; 16]);
        assert_eq!(key.len(), 64);
    }

    const BASE: [u8; LINK_SESSION_BASE_LEN] = [0x5A; LINK_SESSION_BASE_LEN];
    const LID: [u8; 16] = [0x11; 16];
    /// A packet context byte; min-crypto does not know the `min_packet` table.
    const CTX: u8 = 0x0E;
    /// A second, different context byte for the relabel test.
    const OTHER_CTX: u8 = 0x00;

    #[test]
    fn resource_stream_xor_is_its_own_inverse() {
        let plain: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let mut stream = plain.clone();
        xor_resource_stream(&BASE, &[0x42; 32], &mut stream);
        assert_ne!(stream, plain);
        xor_resource_stream(&BASE, &[0x42; 32], &mut stream);
        assert_eq!(stream, plain);
    }

    /// The job the part hashes need: a payload of identical chunks comes out
    /// with every chunk distinct.
    #[test]
    fn resource_stream_whitens_repeated_chunks() {
        const CHUNK: usize = 414;
        let mut stream = vec![0xA5u8; CHUNK * 64];
        xor_resource_stream(&BASE, &[0x42; 32], &mut stream);
        let chunks: std::collections::HashSet<&[u8]> = stream.chunks(CHUNK).collect();
        assert_eq!(chunks.len(), 64);
    }

    #[test]
    fn resource_stream_depends_on_key_and_hash() {
        let run = |base: &[u8; LINK_SESSION_BASE_LEN], hash: &[u8; 32]| {
            let mut stream = vec![0u8; 64];
            xor_resource_stream(base, hash, &mut stream);
            stream
        };
        let reference = run(&BASE, &[0x42; 32]);
        assert_ne!(run(&[0x5B; LINK_SESSION_BASE_LEN], &[0x42; 32]), reference);
        assert_ne!(run(&BASE, &[0x43; 32]), reference);
        // Only the first 24 bytes of the hash are the nonce.
        let mut tail = [0x42; 32];
        tail[31] = 0;
        assert_eq!(run(&BASE, &tail), reference);
    }

    #[test]
    fn seal_open_link_roundtrip() {
        for flags in [0u8, 0x01, 0x80] {
            let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, flags, b"hello-link");
            let (got_flags, plain) =
                open_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, &wire).expect("open ok");
            assert_eq!(got_flags, flags);
            assert_eq!(plain, b"hello-link");
            // the flags byte is visible in cleartext on the wire (ratchet dispatch).
            assert_eq!(wire[0], flags);
        }
    }

    #[test]
    fn wrong_dir_rejected_anti_reflection() {
        // The sender = Initiator; an opener waiting for dir=Initiator is OK.
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"secret");
        // A reflected packet: the opener waits for dir=Responder → the AAD will not match.
        assert_eq!(
            open_link(&BASE, &LID, LINK_DIR_RESPONDER, CTX, &wire),
            Err(AeadError::Decrypt)
        );
    }

    #[test]
    fn tampered_flags_byte_rejected() {
        let mut wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0x01, b"secret");
        wire[0] ^= 0x01; // tampering with the cleartext flags → the AAD will not match
        assert_eq!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, &wire),
            Err(AeadError::Decrypt)
        );
    }

    #[test]
    fn wrong_link_id_rejected() {
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"secret");
        let other = [0x22u8; 16];
        assert_eq!(
            open_link(&BASE, &other, LINK_DIR_INITIATOR, CTX, &wire),
            Err(AeadError::Decrypt)
        );
    }

    /// TASK-679: the packet context is in the AAD, so a relabel fails the tag.
    #[test]
    fn wrong_context_rejected() {
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"secret");
        assert_eq!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, OTHER_CTX, &wire),
            Err(AeadError::Decrypt)
        );
    }

    #[test]
    fn legacy_suite_tag_rejected_fail_closed() {
        let mut wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"x");
        // suite_tag lives right after the flags byte.
        wire[1] = crate::suite::SUITE_TAG_CLASSIC_RNS_CBC;
        assert!(matches!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, &wire),
            Err(AeadError::Suite(_))
        ));
    }

    #[test]
    fn empty_wire_too_short() {
        assert!(matches!(
            open_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, &[]),
            Err(AeadError::TooShort { .. })
        ));
    }

    #[test]
    fn link_nonce_of_matches_aead_nonce() {
        let wire = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"payload");
        let n = link_nonce_of(&wire).expect("nonce present");
        // the nonce lives after flags(1)+suite_tag(1).
        assert_eq!(&n[..], &wire[2..2 + aead::AEAD_NONCE_LEN]);
        assert_eq!(link_nonce_of(&[]), None);
    }

    #[test]
    fn nonce_random_per_seal() {
        let a = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"same");
        let b = seal_link(&BASE, &LID, LINK_DIR_INITIATOR, CTX, 0, b"same");
        assert_ne!(a, b, "nonce must be random per seal");
    }
}
