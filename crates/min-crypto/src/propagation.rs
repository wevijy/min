// SPDX-License-Identifier: Apache-2.0
//! SEC-3 propagation envelope — **outer layer (routing), no cryptography**.
//!
//! Wire format (the only live one is the PQ envelope `ver=3`, PQ-BODY-1 P3):
//! ```text
//! 0xC0 || ver(3) || dest_hash(ADDRESS_LEN) || eph_pub(32) || opaque…
//! ```
//! Everything after `eph_pub` is opaque to the propagation node
//! ([`PropagationEnvelopeOuter::token_bytes`]): the inner layout (ML-KEM ct +
//! AEAD wire) is recipient-side; it is known to `min_ratchet::offline_envelope`,
//! which is also the only one that seals and opens the envelope.
//!
//! **Privacy invariant (advisor-discriminator):** a propagation node without
//! the recipient's private key PHYSICALLY cannot decrypt — this closes SEC-3 (previously
//! Min ARCH-2 re-wrapped the plaintext on the node).
//!
//! **The classic X25519 envelope `ver=2` is removed (`PKT-F18`).** It was not
//! a "legacy that someone still sends" — it was unreachable from BOTH sides:
//! a 1-1 send is intercepted by secure MLS before the fallback, and a delivered
//! `ver=2` Resource the recipient did not open at all (the delivery path opens
//! only `ver=3`). Only the routing remained here, because it was the only thing
//! that actually ran.

use thiserror::Error;

/// Wire prefix of the propagation envelope (the historical "`0xC0`-batch" marker,
/// see `handlers.rs::handle_propagation_data`).
pub const PROPAGATION_ENVELOPE_PREFIX: u8 = 0xC0;
/// Version of the live envelope: PQ offline (X25519∧ML-KEM hybrid, body in
/// `min_ratchet::offline_envelope`). The node routes it by `dest_hash` and
/// does not look inside. Numbers `1` (legacy batch) and `2` (classic X25519) are
/// **burned and not reused**: `1` was retired under CC-1, `2` under `PKT-F18`.
pub const PROPAGATION_ENVELOPE_VER_PQ: u8 = 3;
/// The same body, but with a 32-byte **PoW stamp at the tail** (`PKT-F10b`).
/// A separate version rather than a flag: the tail length changes, and an envelope
/// cannot be parsed without knowing about the stamp. Both versions are live — `3` is sent to
/// whoever admits us without payment, `4` to an unknown node (see `propagation.upload_auth`).
pub const PROPAGATION_ENVELOPE_VER_PQ_STAMPED: u8 = 4;
/// TASK-594: the body of `ver=3` filed under a **mailbox address** of a
/// contact pair (`crate::rendezvous::mailbox_addr`) in place of the
/// recipient's address. A version of its own because the node treats the
/// field differently: it lists a prefix of it to any visitor and hands the
/// envelope to whoever names it whole, where an addressed envelope goes only
/// to the address's proved owner.
///
/// TASK-618: the tail ends with a [`MAILBOX_DELETE_COMMIT_LEN`]-byte delete
/// commitment (before the stamp, if any), and the node erases the envelope
/// only for the key behind it. Numbers `5` and `6`, the same envelope without
/// the commitment, are **burned and not reused**: erased on a download proof
/// from anyone who named the mailbox.
pub const PROPAGATION_ENVELOPE_VER_MAILBOX: u8 = 7;
/// [`PROPAGATION_ENVELOPE_VER_MAILBOX`] with the PoW stamp of `ver=4` at the tail.
pub const PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED: u8 = 8;
/// TASK-618: width of the key that has a mailbox envelope erased. Derived by
/// [`mailbox_delete_key`] from the envelope's KEM secret, so only the sender
/// and the recipient know it.
pub const MAILBOX_DELETE_KEY_LEN: usize = 16;
/// TASK-618: width of the commitment to the delete key a mailbox envelope
/// carries ([`mailbox_delete_commit`]).
pub const MAILBOX_DELETE_COMMIT_LEN: usize = 16;
/// HKDF info of [`mailbox_delete_key`].
const MAILBOX_DELETE_KEY_INFO: &[u8] = b"min-mailbox-delete-key-v1";
/// HKDF info of [`mailbox_delete_commit`].
const MAILBOX_DELETE_COMMIT_INFO: &[u8] = b"min-mailbox-delete-commit-v1";

/// TASK-824: width of the access mark a storage node's card carries.
pub const ADMISSION_MARK_LEN: usize = 8;
/// HKDF info of the key of [`admission_mark`]: a MAC key of its own, never
/// the identity's signing or encryption key itself.
const ADMISSION_MARK_KEY_INFO: &[u8] = b"min-pn-admission-mark-key-v1";

/// TASK-824 (decided 2026-12-18): a mark of a storage node's access policy
/// for its card. It changes exactly when `policy` (the access mode and the
/// sorted list of admitted key-core hashes) changes, so a client the node
/// refused for good learns that the list was edited and comes back; and it
/// tells nothing of who is on the list: it is an HMAC under a key derived
/// from `identity_secret`, the node's private identity bytes, which no
/// one else holds, so nobody can try a guessed list against it.
pub fn admission_mark(identity_secret: &[u8], policy: &[u8]) -> [u8; ADMISSION_MARK_LEN] {
    use hmac::{Hmac, KeyInit, Mac};
    let key = crate::hkdf_kdf::derive_array::<32>(identity_secret, None, ADMISSION_MARK_KEY_INFO);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key[..]).expect("HMAC key of any length");
    mac.update(policy);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; ADMISSION_MARK_LEN];
    out.copy_from_slice(&full[..ADMISSION_MARK_LEN]);
    out
}

/// TASK-618: the delete key of a mailbox envelope sealed under `envelope_key`
/// (the envelope's hybrid KEM secret). A storage node that sees the key
/// learns nothing of `envelope_key`: the derivation is one-way.
pub fn mailbox_delete_key(envelope_key: &[u8]) -> [u8; MAILBOX_DELETE_KEY_LEN] {
    *crate::hkdf_kdf::derive_array::<MAILBOX_DELETE_KEY_LEN>(
        envelope_key,
        None,
        MAILBOX_DELETE_KEY_INFO,
    )
}

/// TASK-618: the commitment to `key` the envelope carries; the node erases
/// the envelope for whoever shows a key with this commitment.
pub fn mailbox_delete_commit(
    key: &[u8; MAILBOX_DELETE_KEY_LEN],
) -> [u8; MAILBOX_DELETE_COMMIT_LEN] {
    *crate::hkdf_kdf::derive_array::<MAILBOX_DELETE_COMMIT_LEN>(
        key,
        None,
        MAILBOX_DELETE_COMMIT_INFO,
    )
}
/// Stamp width = SHA-256 width (`LXStamper.STAMP_SIZE`).
pub const ENVELOPE_STAMP_LEN: usize = 32;

/// Width of `dest_hash` in the propagation envelope = the address width
/// ([`min_identity::ADDRESS_LEN`]); kept as a local constant so that the
/// wire layout can be read without a jump to another crate.
const DEST_HASH_LEN: usize = min_identity::ADDRESS_LEN;
const EPH_PUB_LEN: usize = min_identity::X25519_PUB_LEN;
/// Minimum length of the wire header: prefix(1) + ver(1) + dest_hash + eph_pub(32).
/// After it comes an opaque tail; only the recipient side knows its length.
pub const PROPAGATION_ENVELOPE_HEADER_LEN: usize = 1 + 1 + DEST_HASH_LEN + EPH_PUB_LEN;

/// Why [`parse_envelope_outer`] rejected the bytes.
#[derive(Debug, Error)]
pub enum PropagationEnvelopeError {
    /// The bytes end before the header, or, for a stamped envelope, before
    /// the header plus the stamp.
    #[error("envelope shorter than minimum: {got} < {min}")]
    TooShort {
        /// Length of the bytes received.
        got: usize,
        /// Smallest valid length for this envelope version.
        min: usize,
    },
    /// The first byte is not [`PROPAGATION_ENVELOPE_PREFIX`].
    #[error("unknown prefix byte: 0x{got:02X}")]
    WrongPrefix {
        /// The first byte received.
        got: u8,
    },
    /// The version byte is neither of the live envelope versions.
    #[error("unsupported version: {got} (expected {expected})")]
    WrongVersion {
        /// The version byte received.
        got: u8,
        /// Always [`PROPAGATION_ENVELOPE_VER_PQ`], the unstamped live version.
        expected: u8,
    },
}

/// Decoded outer layer (node side: what routing needs, WITHOUT access to the inner part).
#[derive(Debug, Clone, Copy)]
pub struct PropagationEnvelopeOuter<'a> {
    /// Envelope version: [`PROPAGATION_ENVELOPE_VER_PQ`] or
    /// [`PROPAGATION_ENVELOPE_VER_PQ_STAMPED`].
    pub version: u8,
    /// Address of the recipient the node routes the envelope to; a mailbox
    /// address when [`Self::mailbox`].
    pub dest_hash: [u8; DEST_HASH_LEN],
    /// TASK-594: `dest_hash` is a pair's mailbox address, not a person's.
    pub mailbox: bool,
    /// TASK-618: the delete commitment of a mailbox envelope; `None` for an
    /// addressed one.
    pub delete_commit: Option<[u8; MAILBOX_DELETE_COMMIT_LEN]>,
    /// The sender's ephemeral X25519 public key, read by the recipient side.
    pub eph_pub: [u8; EPH_PUB_LEN],
    /// The envelope tail (for `ver=3` — `mlkem_ct ‖ aead_wire`) WITHOUT the
    /// stamp and without a mailbox envelope's delete commitment.
    /// The node stores it as opaque; the recipient side parses it. Borrows from the source
    /// wire bytes.
    pub token_bytes: &'a [u8],
    /// `ver=4`: the 32-byte PoW stamp from the tail. `None` for `ver=3`.
    pub stamp: Option<&'a [u8]>,
    /// The bytes over which the stamp is computed: the whole envelope WITHOUT the trailing 32.
    /// For `ver=3` — the whole envelope (there is no stamp, but the material is defined
    /// the same way, so that the verifier does not assemble it piece by piece itself).
    pub stamp_material: &'a [u8],
}

/// Parse the outer layer WITHOUT cryptography. Node side: everything needed for
/// `propagation_queue` routing. Privacy: the node physically has no key
/// to decrypt `token_bytes`.
pub fn parse_envelope_outer(
    bytes: &[u8],
) -> Result<PropagationEnvelopeOuter<'_>, PropagationEnvelopeError> {
    if bytes.len() < PROPAGATION_ENVELOPE_HEADER_LEN {
        return Err(PropagationEnvelopeError::TooShort {
            got: bytes.len(),
            min: PROPAGATION_ENVELOPE_HEADER_LEN,
        });
    }
    if bytes[0] != PROPAGATION_ENVELOPE_PREFIX {
        return Err(PropagationEnvelopeError::WrongPrefix { got: bytes[0] });
    }
    let version = bytes[1];
    let (stamped, mailbox) = match version {
        PROPAGATION_ENVELOPE_VER_PQ => (false, false),
        PROPAGATION_ENVELOPE_VER_PQ_STAMPED => (true, false),
        PROPAGATION_ENVELOPE_VER_MAILBOX => (false, true),
        PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED => (true, true),
        got => {
            return Err(PropagationEnvelopeError::WrongVersion {
                got,
                expected: PROPAGATION_ENVELOPE_VER_PQ,
            })
        }
    };
    // A stamped envelope must be longer than the header BY the stamp: otherwise
    // `stamp_material` would spill into the header and the wrong work would be checked.
    if stamped && bytes.len() < PROPAGATION_ENVELOPE_HEADER_LEN + ENVELOPE_STAMP_LEN {
        return Err(PropagationEnvelopeError::TooShort {
            got: bytes.len(),
            min: PROPAGATION_ENVELOPE_HEADER_LEN + ENVELOPE_STAMP_LEN,
        });
    }
    let commit_len = if mailbox {
        MAILBOX_DELETE_COMMIT_LEN
    } else {
        0
    };
    if mailbox && bytes.len() < PROPAGATION_ENVELOPE_HEADER_LEN + commit_len + stamp_len(stamped) {
        return Err(PropagationEnvelopeError::TooShort {
            got: bytes.len(),
            min: PROPAGATION_ENVELOPE_HEADER_LEN + commit_len + stamp_len(stamped),
        });
    }
    let mut dest_hash = [0u8; DEST_HASH_LEN];
    dest_hash.copy_from_slice(&bytes[2..2 + DEST_HASH_LEN]);
    let mut eph_pub = [0u8; EPH_PUB_LEN];
    eph_pub.copy_from_slice(&bytes[2 + DEST_HASH_LEN..2 + DEST_HASH_LEN + EPH_PUB_LEN]);
    let split = bytes.len() - stamp_len(stamped);
    let token_end = split - commit_len;
    let delete_commit = mailbox.then(|| {
        let mut commit = [0u8; MAILBOX_DELETE_COMMIT_LEN];
        commit.copy_from_slice(&bytes[token_end..split]);
        commit
    });
    Ok(PropagationEnvelopeOuter {
        version,
        dest_hash,
        mailbox,
        delete_commit,
        eph_pub,
        token_bytes: &bytes[PROPAGATION_ENVELOPE_HEADER_LEN..token_end],
        stamp: stamped.then(|| &bytes[split..]),
        stamp_material: &bytes[..split],
    })
}

fn stamp_len(stamped: bool) -> usize {
    if stamped {
        ENVELOPE_STAMP_LEN
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::ADDRESS_LEN;

    /// TASK-824: the mark follows the policy and the node's secret, and
    /// nothing else: the same pair gives the same mark, another policy or
    /// another node another one.
    #[test]
    fn the_admission_mark_follows_the_policy_and_the_node() {
        let mark = admission_mark(&[1; 64], b"policy");
        assert_eq!(mark, admission_mark(&[1; 64], b"policy"));
        assert_ne!(mark, admission_mark(&[1; 64], b"policz"));
        assert_ne!(mark, admission_mark(&[2; 64], b"policy"));
    }

    fn dest_hash(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
    }

    /// A synthetic envelope: only the outer header + an arbitrary tail.
    /// A real `ver=3` is built by `min_ratchet::offline_envelope` (where the crypto
    /// tests are too) — routing does not care about the content of the tail.
    fn outer_bytes(ver: u8, dh: [u8; ADDRESS_LEN], tail: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + tail];
        bytes[0] = PROPAGATION_ENVELOPE_PREFIX;
        bytes[1] = ver;
        bytes[2..2 + ADDRESS_LEN].copy_from_slice(&dh);
        bytes
    }

    #[test]
    fn parse_outer_exposes_routing_only() {
        let dh = dest_hash(0xBB);
        let bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ, dh, 48);
        let outer = parse_envelope_outer(&bytes).unwrap();
        assert_eq!(outer.version, PROPAGATION_ENVELOPE_VER_PQ);
        assert_eq!(outer.dest_hash, dh);
        assert_eq!(outer.eph_pub.len(), 32);
        // Token bytes stay opaque — the outer parser does not interpret them.
        assert_eq!(outer.token_bytes.len(), 48);
    }

    #[test]
    fn wrong_prefix_rejected() {
        let mut bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ, dest_hash(0x01), 48);
        bytes[0] = 0xAA;
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::WrongPrefix { got: 0xAA }
        ));
    }

    /// `PKT-F10b`: for `ver=4` the trailing 32 bytes are the stamp, and the work material =
    /// everything before it. The parser, not each caller, cuts the boundary.
    #[test]
    fn stamped_version_splits_tail_from_material() {
        let dh = dest_hash(0xC4);
        let mut bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, dh, 48 + 32);
        let n = bytes.len();
        bytes[n - ENVELOPE_STAMP_LEN..].copy_from_slice(&[0xEE; ENVELOPE_STAMP_LEN]);

        let outer = parse_envelope_outer(&bytes).unwrap();
        assert_eq!(outer.version, PROPAGATION_ENVELOPE_VER_PQ_STAMPED);
        assert_eq!(outer.dest_hash, dh);
        assert_eq!(outer.stamp, Some(&[0xEE; ENVELOPE_STAMP_LEN][..]));
        assert_eq!(outer.token_bytes.len(), 48, "tail without stamp");
        assert_eq!(outer.stamp_material, &bytes[..n - ENVELOPE_STAMP_LEN]);
        // The material covers the prefix, the version and dest_hash ⇒ the stamp cannot be
        // moved to another envelope.
        assert_eq!(outer.stamp_material[1], PROPAGATION_ENVELOPE_VER_PQ_STAMPED);
    }

    /// TASK-594: the mailbox versions parse as their addressed twins and say
    /// that the field is a mailbox address.
    #[test]
    fn mailbox_versions_are_marked_and_split_like_their_twins() {
        let dh = dest_hash(0x5A);
        let commit = MAILBOX_DELETE_COMMIT_LEN;
        let mut plain = outer_bytes(PROPAGATION_ENVELOPE_VER_MAILBOX, dh, 48 + commit);
        let n = plain.len();
        plain[n - commit..].copy_from_slice(&[0xDC; MAILBOX_DELETE_COMMIT_LEN]);
        let outer = parse_envelope_outer(&plain).unwrap();
        assert!(outer.mailbox);
        assert_eq!(outer.dest_hash, dh);
        assert!(outer.stamp.is_none());
        assert_eq!(outer.token_bytes.len(), 48);
        assert_eq!(outer.delete_commit, Some([0xDC; MAILBOX_DELETE_COMMIT_LEN]));

        let mut stamped = outer_bytes(
            PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED,
            dh,
            48 + commit + 32,
        );
        let n = stamped.len();
        stamped[n - 32 - commit..n - 32].copy_from_slice(&[0xDD; MAILBOX_DELETE_COMMIT_LEN]);
        let outer = parse_envelope_outer(&stamped).unwrap();
        assert!(outer.mailbox);
        assert_eq!(outer.stamp.map(<[u8]>::len), Some(ENVELOPE_STAMP_LEN));
        assert_eq!(outer.token_bytes.len(), 48);
        assert_eq!(outer.delete_commit, Some([0xDD; MAILBOX_DELETE_COMMIT_LEN]));
        assert_eq!(
            outer.stamp_material,
            &stamped[..n - 32],
            "the stamp pays for the commitment too"
        );

        for ver in [
            PROPAGATION_ENVELOPE_VER_PQ,
            PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
        ] {
            let bytes = outer_bytes(ver, dh, 48 + 32);
            let outer = parse_envelope_outer(&bytes).unwrap();
            assert!(!outer.mailbox);
            assert!(outer.delete_commit.is_none());
        }
    }

    #[test]
    fn unstamped_version_has_no_stamp_and_full_material() {
        let bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ, dest_hash(0x03), 48);
        let outer = parse_envelope_outer(&bytes).unwrap();
        assert!(outer.stamp.is_none());
        assert_eq!(outer.stamp_material, &bytes[..]);
    }

    /// An envelope that declares itself stamped but is shorter than header + stamp
    /// is rejected by length: otherwise `stamp_material` would reach into the header.
    #[test]
    fn stamped_shorter_than_header_plus_stamp_rejected() {
        let bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, dest_hash(0x04), 8);
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::TooShort { .. }));
    }

    /// `PKT-F18`: a burned `ver=2` is routed on a par with garbage — accepting it
    /// would mean promising again a leg that does not exist.
    #[test]
    fn burned_and_unknown_versions_rejected() {
        // `5` and `6`: TASK-618, mailbox envelopes without the delete commitment.
        for ver in [1u8, 2, 5, 6, 9] {
            let bytes = outer_bytes(ver, dest_hash(0x02), 48);
            let err = parse_envelope_outer(&bytes).unwrap_err();
            assert!(
                matches!(err, PropagationEnvelopeError::WrongVersion { got, expected: 3 } if got == ver),
                "ver={ver} must be rejected by version"
            );
        }
    }

    /// TASK-618: the key only the KEM secret gives, and its commitment, are
    /// fixed functions: the same secret gives the same key, another secret
    /// another one, and the commitment is not the key.
    #[test]
    fn delete_key_and_commitment_follow_the_secret() {
        let key = mailbox_delete_key(&[0x11; 32]);
        assert_eq!(key, mailbox_delete_key(&[0x11; 32]));
        assert_ne!(key, mailbox_delete_key(&[0x12; 32]));
        let commit = mailbox_delete_commit(&key);
        assert_eq!(commit, mailbox_delete_commit(&key));
        assert_ne!(commit[..], key[..]);
    }

    /// A mailbox envelope too short for its commitment is refused.
    #[test]
    fn mailbox_shorter_than_header_plus_commitment_rejected() {
        let bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_MAILBOX, dest_hash(0x06), 8);
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::TooShort { .. }));
    }

    #[test]
    fn too_short_rejected() {
        let err = parse_envelope_outer(&[PROPAGATION_ENVELOPE_PREFIX, 3]).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::TooShort { .. }));
    }
}
