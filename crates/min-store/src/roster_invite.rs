// SPDX-License-Identifier: Apache-2.0
//! ROSTER R-S2: invite codec for growing a roster (the roster's share string).
//!
//! Binary wire (the caller chooses the text representation: hex/base32/base64, for a
//! QR or a text share). pack/parse are deterministic; sign/verify go through the
//! Ed25519 half of `PublicIdentity`.
//!
//! Layout (BE, no alignment):
//! ```text
//!  0..4   magic "MRI1"
//!  4..5   policy_byte (1=group; 0 was the owner-only channel, since retired)
//!  5..13  created_at_ms i64
//! 13..77  owner_identity 64B (X25519 pub || Ed25519 pub)
//! 77..79  name_len u16
//! 79..79+name_len  name (UTF-8, ≤ MAX_NAME_LEN bytes)
//! +64    Ed25519 sig of the owner over everything preceding it (header+payload)
//! ```
//!
//! Design invariants:
//! - The magic separates it from other min formats; the version byte in the magic (MRI**1**)
//!   will allow a future MRI2 without overloading the sig.
//! - `roster_id` is NOT on the wire: it is derived deterministically from (owner||created)
//!   on the recipient's side, and the equivalence recompute==invite-id serves as a
//!   non-circular consistency check (one sig alone is not enough against derive_* failures).
//! - The name is ≤ 256B (UI limit; a sanity cap, not security).

use min_identity::{PrivateIdentity, PublicIdentity};
use thiserror::Error;

use crate::roster::{derive_roster_id, RosterPolicy};

/// Magic + version of the invite codec.
pub const INVITE_MAGIC: &[u8; 4] = b"MRI1";
/// Sanity cap on the group/channel name (UI limit; not security).
pub const MAX_NAME_LEN: usize = 256;

const POLICY_GROUP: u8 = 1;
/// Owner's Ed25519 signature in the tail of the blob. `pub` because `ONBOARD-3`
/// sends exactly it back to the owner as proof of possession of the link.
pub const INVITE_SIG_LEN: usize = 64;
const SIG_LEN: usize = INVITE_SIG_LEN;
/// S8c: owner_identity = hybrid (2016B = core 64 + ML-DSA-65 pub 1952).
const OWNER_ID_LEN: usize = 64 + min_identity::ML_DSA_65_PUB_LEN;
/// magic+policy+ts+owner+name_len. S8c: owner grew 64→2016 ⇒ HEADER shifted.
const HEADER_LEN: usize = 4 + 1 + 8 + OWNER_ID_LEN + 2;

/// Why [`sign_invite`] or [`parse_invite`] refused an invite.
#[derive(Debug, Error)]
pub enum InviteError {
    /// The blob is shorter than the fixed header plus signature; carries its
    /// length in bytes.
    #[error("invite too short ({0}B), minimum {min}B", min = HEADER_LEN + SIG_LEN)]
    TooShort(usize),
    /// The first four bytes are not [`INVITE_MAGIC`]; carries them.
    #[error("wrong magic: expected MRI1, got {0:02x?}")]
    BadMagic([u8; 4]),
    /// The policy byte names no known [`RosterPolicy`]; carries it.
    #[error("unknown policy byte: {0}")]
    UnknownPolicy(u8),
    /// The name is longer than [`MAX_NAME_LEN`], on signing or as declared
    /// in a parsed blob.
    #[error("name_len={got} > MAX_NAME_LEN={max}", max = MAX_NAME_LEN)]
    NameTooLong {
        /// Name length in bytes.
        got: usize,
    },
    /// The declared name length runs past the end of the blob.
    #[error("name_len={declared} does not match the actual payload (available {available}B)")]
    NameLenMismatch {
        /// Name length the blob declares, in bytes.
        declared: usize,
        /// Bytes actually present between the header and the signature.
        available: usize,
    },
    /// The name bytes are not valid UTF-8; carries the decoder's message.
    #[error("name is invalid UTF-8: {0}")]
    NameNotUtf8(String),
    /// The owner identity bytes do not parse as a hybrid public identity;
    /// carries the parser's message.
    #[error("owner_identity invalid: {0}")]
    InvalidOwnerIdentity(String),
    /// The owner's signature does not verify over the blob.
    #[error("owner's Ed25519 signature did not pass")]
    BadSignature,
}

/// Parsed and sig-verified invite (trusted at this point).
/// Used by the caller for `Store::roster_join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterInvite {
    /// Roster id recomputed from `owner_identity` and `created_at_ms`, see
    /// [`derive_roster_id`].
    pub roster_id: [u8; 16],
    /// S8c: hybrid (2016B). The joiner stores it to address the owner by its binding hash.
    pub owner_identity: Vec<u8>,
    /// Roster name, at most [`MAX_NAME_LEN`] bytes.
    pub name: String,
    /// What the roster allows.
    pub policy: RosterPolicy,
    /// Unix milliseconds the owner created the roster.
    pub created_at_ms: i64,
    /// `ONBOARD-3`: the owner's signature from the blob's tail. The joiner who used the link
    /// returns it to the owner with its join request; it cannot be reproduced without the
    /// owner's private key, so it serves as proof that the sender really has the link.
    pub invite_sig: [u8; INVITE_SIG_LEN],
}

/// Sign and pack an invite. The owner is supplied as a `PrivateIdentity`; only the
/// Ed25519 half is used for the sig (the X25519 half goes into the payload as the
/// publicly shared part of the identity).
///
/// Returns `Err` if the name exceeds `MAX_NAME_LEN` (the same limit as in
/// parse: a symmetric guard, not a surprise parse-time failure on decode).
pub fn sign_invite(
    owner: &PrivateIdentity,
    name: &str,
    policy: RosterPolicy,
    created_at_ms: i64,
) -> Result<Vec<u8>, InviteError> {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > MAX_NAME_LEN {
        return Err(InviteError::NameTooLong {
            got: name_bytes.len(),
        });
    }
    let mut buf = pack_invite_payload(
        &owner.public_hybrid_bytes(), // S8c: 2016B hybrid
        name_bytes,
        policy,
        created_at_ms,
    );
    let sig = owner.sign(&buf);
    buf.extend_from_slice(&sig);
    Ok(buf)
}

/// The signed part of the invite (header+payload, without the trailing sig).
/// Factored out because it has two consumers: [`sign_invite`] and the
/// `ONBOARD-3` check [`verify_invite_sig`], which rebuilds the very same
/// thing from the owner's roster row.
fn pack_invite_payload(
    owner_id: &[u8],
    name_bytes: &[u8],
    policy: RosterPolicy,
    created_at_ms: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HEADER_LEN + name_bytes.len() + SIG_LEN);
    buf.extend_from_slice(INVITE_MAGIC);
    buf.push(policy_to_byte(policy));
    buf.extend_from_slice(&created_at_ms.to_be_bytes());
    buf.extend_from_slice(owner_id);
    buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(name_bytes);
    buf
}

/// `ONBOARD-3`: verify a signature returned by the joiner against the
/// owner's own roster row. The owner does not keep the issued blob; it
/// rebuilds the signed payload from `(name, policy, created_at_ms)` and
/// checks the signature with its public key.
///
/// Rebuild + `verify`, not a byte comparison against a fresh signature:
/// Ed25519 determinism is an implementation property, and there is no need to rely
/// on it when an honest `verify` is at hand.
///
/// `false` also for a name longer than [`MAX_NAME_LEN`]: such a roster could not have
/// been created via [`sign_invite`], so no signature for it exists either.
pub fn verify_invite_sig(
    owner: &PrivateIdentity,
    name: &str,
    policy: RosterPolicy,
    created_at_ms: i64,
    sig: &[u8; INVITE_SIG_LEN],
) -> bool {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > MAX_NAME_LEN {
        return false;
    }
    let payload = pack_invite_payload(
        &owner.public_hybrid_bytes(),
        name_bytes,
        policy,
        created_at_ms,
    );
    owner.public().verify(&payload, sig)
}

/// Unpack and verify the sig. Returns a `RosterInvite` with a recomputed
/// `roster_id` (a consistency check between the sig and derive_).
pub fn parse_invite(bytes: &[u8]) -> Result<RosterInvite, InviteError> {
    if bytes.len() < HEADER_LEN + SIG_LEN {
        return Err(InviteError::TooShort(bytes.len()));
    }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&bytes[0..4]);
    if &magic != INVITE_MAGIC {
        return Err(InviteError::BadMagic(magic));
    }
    let policy = policy_from_byte(bytes[4])?;
    let mut ts_arr = [0u8; 8];
    ts_arr.copy_from_slice(&bytes[5..13]);
    let created_at_ms = i64::from_be_bytes(ts_arr);
    // S8c: owner_identity = hybrid (2016B) at offset 13..13+OWNER_ID_LEN.
    let owner_id = bytes[13..13 + OWNER_ID_LEN].to_vec();
    let name_len_off = 13 + OWNER_ID_LEN;
    let mut name_len_arr = [0u8; 2];
    name_len_arr.copy_from_slice(&bytes[name_len_off..name_len_off + 2]);
    let name_len = u16::from_be_bytes(name_len_arr) as usize;
    if name_len > MAX_NAME_LEN {
        return Err(InviteError::NameTooLong { got: name_len });
    }
    let payload_end = HEADER_LEN + name_len;
    if bytes.len() < payload_end + SIG_LEN {
        return Err(InviteError::NameLenMismatch {
            declared: name_len,
            available: bytes.len().saturating_sub(HEADER_LEN + SIG_LEN),
        });
    }
    let name_bytes = &bytes[HEADER_LEN..payload_end];
    let name = std::str::from_utf8(name_bytes)
        .map_err(|e| InviteError::NameNotUtf8(format!("{e}")))?
        .to_string();

    // Verify the sig over everything preceding it.
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes[payload_end..payload_end + SIG_LEN]);
    let signed = &bytes[..payload_end];
    let pub_id = PublicIdentity::from_hybrid_bytes(&owner_id)
        .map_err(|e| InviteError::InvalidOwnerIdentity(format!("{e}")))?;
    if !pub_id.verify(signed, &sig) {
        return Err(InviteError::BadSignature);
    }

    let roster_id = derive_roster_id(&owner_id, created_at_ms);
    Ok(RosterInvite {
        roster_id,
        owner_identity: owner_id,
        name,
        policy,
        created_at_ms,
        invite_sig: sig,
    })
}

fn policy_to_byte(p: RosterPolicy) -> u8 {
    match p {
        RosterPolicy::Group => POLICY_GROUP,
    }
}
fn policy_from_byte(b: u8) -> Result<RosterPolicy, InviteError> {
    match b {
        POLICY_GROUP => Ok(RosterPolicy::Group),
        other => Err(InviteError::UnknownPolicy(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    fn fake_priv(seed_byte: u8) -> PrivateIdentity {
        PrivateIdentity::from_seeds([seed_byte; 32], [seed_byte ^ 0x77; 32])
    }

    #[test]
    fn sign_then_parse_roundtrips_channel() {
        let owner = fake_priv(0x11);
        let blob = sign_invite(&owner, "общий-канал", RosterPolicy::Group, 1_700_000_000).unwrap();
        let parsed = parse_invite(&blob).unwrap();
        assert_eq!(parsed.owner_identity, owner.public_hybrid_bytes());
        assert_eq!(parsed.name, "общий-канал");
        assert_eq!(parsed.policy, RosterPolicy::Group);
        assert_eq!(parsed.created_at_ms, 1_700_000_000);
        // Consistency: roster_id from parse == derive_roster_id (catches sig+derive
        // divergence: both must come from one source of truth).
        assert_eq!(
            parsed.roster_id,
            derive_roster_id(&parsed.owner_identity, parsed.created_at_ms)
        );
    }

    #[test]
    fn sign_then_parse_roundtrips_group() {
        let owner = fake_priv(0x22);
        let blob = sign_invite(&owner, "грп", RosterPolicy::Group, 42).unwrap();
        let parsed = parse_invite(&blob).unwrap();
        assert_eq!(parsed.policy, RosterPolicy::Group);
        assert_eq!(parsed.created_at_ms, 42);
    }

    #[test]
    fn flipped_bit_anywhere_breaks_sig() {
        let owner = fake_priv(0x33);
        let blob = sign_invite(&owner, "x", RosterPolicy::Group, 9).unwrap();
        // Flip a byte in name (the middle of the payload).
        let mut tamper = blob.clone();
        let name_idx = HEADER_LEN; // first byte of name
        tamper[name_idx] ^= 0x01;
        let err = parse_invite(&tamper).unwrap_err();
        assert!(matches!(err, InviteError::BadSignature));
    }

    #[test]
    fn flipped_owner_pubkey_breaks_sig() {
        let owner = fake_priv(0x44);
        let blob = sign_invite(&owner, "x", RosterPolicy::Group, 9).unwrap();
        let mut tamper = blob.clone();
        tamper[20] ^= 0x10; // in the middle of owner_identity (the X25519 half)
        let err = parse_invite(&tamper).unwrap_err();
        // Swapped pub bytes give a DIFFERENT validator: either the sig does not verify,
        // or PublicIdentity::from_bytes fails (Ed25519 invalid encoding). Both branches
        // are an honest reject.
        assert!(
            matches!(
                err,
                InviteError::BadSignature | InviteError::InvalidOwnerIdentity(_)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn truncated_below_min_rejected() {
        let owner = fake_priv(0x55);
        let blob = sign_invite(&owner, "x", RosterPolicy::Group, 1).unwrap();
        let half = &blob[..blob.len() / 2];
        let err = parse_invite(half).unwrap_err();
        assert!(matches!(
            err,
            InviteError::TooShort(_) | InviteError::NameLenMismatch { .. }
        ));
    }

    #[test]
    fn bad_magic_rejected_before_anything_else() {
        let bytes = vec![0u8; HEADER_LEN + SIG_LEN + 8];
        let err = parse_invite(&bytes).unwrap_err();
        assert!(matches!(err, InviteError::BadMagic(_)));
    }

    #[test]
    fn unknown_policy_byte_rejected() {
        let owner = fake_priv(0x66);
        let mut blob = sign_invite(&owner, "x", RosterPolicy::Group, 1).unwrap();
        blob[4] = 0x99; // unknown policy
        let err = parse_invite(&blob).unwrap_err();
        // Either UnknownPolicy (parsing rejects early), or BadSig (if the flow
        // got further) — both are honest. The current code checks policy before the sig.
        assert!(matches!(err, InviteError::UnknownPolicy(0x99)));
    }

    /// Byte 0 was the owner-only channel; the policy is retired, so
    /// an old channel invite is refused rather than read as some other roster.
    #[test]
    fn retired_channel_policy_byte_rejected() {
        let owner = fake_priv(0x67);
        let mut blob = sign_invite(&owner, "x", RosterPolicy::Group, 1).unwrap();
        blob[4] = 0;
        let err = parse_invite(&blob).unwrap_err();
        assert!(matches!(err, InviteError::UnknownPolicy(0)));
    }

    #[test]
    fn excessive_name_len_in_header_rejected() {
        let owner = fake_priv(0x77);
        let mut blob = sign_invite(&owner, "x", RosterPolicy::Group, 1).unwrap();
        // Overwrite the name_len bytes (offset 13+OWNER_ID_LEN..+2) with a huge value.
        blob[13 + OWNER_ID_LEN] = 0xFF;
        blob[13 + OWNER_ID_LEN + 1] = 0xFF;
        let err = parse_invite(&blob).unwrap_err();
        assert!(matches!(err, InviteError::NameTooLong { .. }));
    }

    #[test]
    fn sign_rejects_oversized_name_symmetrically() {
        let owner = fake_priv(0x88);
        let name = "ы".repeat(MAX_NAME_LEN); // 2B per char × MAX = 2*MAX > MAX
        let err = sign_invite(&owner, &name, RosterPolicy::Group, 1).unwrap_err();
        assert!(matches!(err, InviteError::NameTooLong { .. }));
    }

    /// `ONBOARD-3`: a signature cut out of the issued blob is verified by the
    /// owner WITHOUT the blob itself: only against its own roster row.
    #[test]
    fn owner_verifies_returned_sig_from_own_row() {
        let owner = fake_priv(0xA1);
        let blob = sign_invite(&owner, "открытый", RosterPolicy::Group, 777).unwrap();
        let parsed = parse_invite(&blob).unwrap();
        assert_eq!(
            parsed.invite_sig[..],
            blob[blob.len() - INVITE_SIG_LEN..],
            "invite_sig — exactly the tail of the blob",
        );
        assert!(verify_invite_sig(
            &owner,
            "открытый",
            RosterPolicy::Group,
            777,
            &parsed.invite_sig,
        ));
    }

    /// Control: the sig is rejected for EACH field it binds, and for the sig itself.
    /// Without this, "passes" below would be indistinguishable from a
    /// check that always returns true.
    #[test]
    fn owner_rejects_sig_that_does_not_bind_its_row() {
        let owner = fake_priv(0xA2);
        let other = fake_priv(0xA3);
        let blob = sign_invite(&owner, "открытый", RosterPolicy::Group, 777).unwrap();
        let good = parse_invite(&blob).unwrap().invite_sig;

        let mut flipped = good;
        flipped[0] ^= 0x01;
        assert!(
            !verify_invite_sig(&owner, "открытый", RosterPolicy::Group, 777, &flipped),
            "broken signature",
        );
        assert!(
            !verify_invite_sig(&owner, "другой", RosterPolicy::Group, 777, &good),
            "the signature binds the name",
        );
        assert!(
            !verify_invite_sig(&owner, "открытый", RosterPolicy::Group, 778, &good),
            "the signature binds created_at_ms",
        );
        assert!(
            !verify_invite_sig(&other, "открытый", RosterPolicy::Group, 777, &good),
            "the signature binds the owner",
        );
    }

    #[test]
    fn two_distinct_owners_produce_distinct_roster_ids_same_name() {
        let o1 = fake_priv(0x91);
        let o2 = fake_priv(0x92);
        let b1 = sign_invite(&o1, "общая", RosterPolicy::Group, 100).unwrap();
        let b2 = sign_invite(&o2, "общая", RosterPolicy::Group, 100).unwrap();
        let p1 = parse_invite(&b1).unwrap();
        let p2 = parse_invite(&b2).unwrap();
        assert_ne!(p1.roster_id, p2.roster_id);
        assert_eq!(p1.name, p2.name);
    }

    /// TASK-199: an invite that reuses the owner's X25519 half and
    /// `created_at` under the forger's own signing keys is a valid invite of
    /// the forger's roster — never of the owner's.
    #[test]
    fn a_forger_with_the_owners_x25519_gets_a_different_roster_id() {
        let owner = fake_priv(0xA1);
        let forger = fake_priv(0xA2);
        let mut spliced = forger.public_hybrid_bytes();
        spliced[..32].copy_from_slice(&owner.public_hybrid_bytes()[..32]);
        let mut blob = pack_invite_payload(&spliced, b"g", RosterPolicy::Group, 500);
        let sig = forger.sign(&blob);
        blob.extend_from_slice(&sig);

        let forged = parse_invite(&blob).expect("execution proof: the forgery verifies");
        assert_ne!(
            forged.roster_id,
            derive_roster_id(&owner.public_hybrid_bytes(), 500),
            "the forger does not land on the owner's roster"
        );
    }
}
