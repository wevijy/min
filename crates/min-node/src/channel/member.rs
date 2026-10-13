// SPDX-License-Identifier: Apache-2.0
//! Private channel membership (design `CHANNEL-DISCOVERY`, slice S5):
//! a named invite, the join that redeems it, the grant of the
//! channel's content keys, and their rotation.
//!
//! A private card carries no content key. The host keeps the keys, newest
//! first, and a member list; posts are sealed under the newest key and a
//! reader tries the keys it holds. Removing a member rotates: posts after it
//! are sealed under a key the removed member never gets. What the member read
//! before stays read — access is closed, not a leak undone. The host also
//! rotates every [`KEY_ROTATION_SECS`] (D3); there is no per-post forward
//! secrecy.
//!
//! # Invite (integers big-endian)
//!
//! ```text
//! "MCI1"     magic, 4
//! channel    min.channel address, ADDRESS_LEN
//! invitee    lxmf.delivery address of the person invited, ADDRESS_LEN
//! expires    u64, unix seconds
//! signer     identity hash of the channel key or a listed publisher
//! signature  Ed25519 ‖ ML-DSA-65 over LABEL_INVITE ‖ SHA-256(every byte above)
//! ```
//!
//! A forwarded invite is worthless: the host admits only the requester whose
//! `lxmf.delivery` address, computed from the identity the join proves, is
//! `invitee`. An invite admits once (TASK-191): the host remembers the
//! invites redeemed until they expire, so a removed member cannot come back
//! with the one he joined by.
//!
//! # Join (a Resource on a Link to the channel)
//!
//! ```text
//! "MCJ1"     magic, 4
//! channel    ADDRESS_LEN
//! invite     u32 length + invite; length 0: a member asks for the keys again
//! requester  hybrid public identity, HYBRID_PUBLIC_LEN
//! mlkem_ek   ML-KEM-1024 encapsulation key of the requester, MLKEM1024_EK_LEN
//! signature  of the requester over LABEL_MEMBER ‖ SHA-256(every byte above)
//! ```
//!
//! # Answer (the Resource back)
//!
//! `"MCG1"` + an offline envelope (hybrid X25519 ∧ ML-KEM-1024) to the
//! requester holding `"MCK1" ‖ channel ‖ u8 count ‖ count × key`, newest
//! first; or `"MCN1"` + `u8` [`JoinRefusal`] code.

use std::collections::HashMap;

use min_identity::{
    Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, HYBRID_PUBLIC_LEN, HYBRID_SIG_LEN,
};
use min_ratchet::link_upgrade::{SIGNED_LABEL_LEN as LABEL_LEN, SIGNED_MESSAGE_LEN as SIGNED_LEN};
use min_ratchet::offline_envelope::{open_offline_envelope, seal_offline_envelope};
use min_ratchet::pqxdh::{derive_static_mlkem_from_seed, MLKEM1024_EK_LEN};
use rand::Rng;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::channel::card::{verify_hybrid, ChannelCard, ChannelKind, CONTENT_KEY_LEN};

const INVITE_MAGIC: &[u8; 4] = b"MCI1";
const JOIN_MAGIC: &[u8; 4] = b"MCJ1";
const GRANT_MAGIC: &[u8; 4] = b"MCG1";
const KEYS_MAGIC: &[u8; 4] = b"MCK1";
const REFUSAL_MAGIC: &[u8; 4] = b"MCN1";

/// Domain of an invite's signature (format 19 when a publisher signs).
pub const LABEL_INVITE: &[u8; LABEL_LEN] = b"min-channel-member-v1/invite-sig";
/// Domain of a join's signature by the requester (format 20).
pub const LABEL_MEMBER: &[u8; LABEL_LEN] = b"min-channel-member-v1/member-sig";

const INVITE_LEN: usize = INVITE_MAGIC.len() + 3 * ADDRESS_LEN + 8 + HYBRID_SIG_LEN;

/// Planned rotation of a private channel's key (D3): once a week.
pub const KEY_ROTATION_SECS: u64 = 7 * 24 * 60 * 60;
/// Keys a host keeps and a grant carries at most; older posts go unreadable
/// to members who join later.
pub const MAX_CONTENT_KEYS: usize = 64;
/// Members of one private channel at most.
pub const MAX_MEMBERS: usize = 1024;
/// Redeemed invites a host remembers at most, until they expire; room for
/// the whole member list turning over several times within an invite term.
pub const MAX_REDEEMED_INVITES: usize = 4 * MAX_MEMBERS;

/// A content key of a private channel.
pub type ContentKey = [u8; CONTENT_KEY_LEN];

/// Why an invite was not built.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InviteError {
    /// The card is of a public channel, which has no invites.
    #[error("the channel is not private")]
    NotPrivate,
    /// The signer is neither the channel key nor a publisher the card lists.
    #[error("the signer is neither the channel key nor a listed publisher")]
    NotAPublisher,
}

/// Why a host did not admit a join; the code travels back to the requester.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum JoinRefusal {
    /// The join or its invite does not parse, or the requester key does not decode.
    #[error("the join is malformed")]
    Malformed,
    /// The join or its invite names another channel than this host's.
    #[error("the join is for another channel")]
    WrongChannel,
    /// The host's channel is public; it takes no joins.
    #[error("the channel is not private")]
    NotPrivate,
    /// The requester's signature over the join does not verify.
    #[error("the join signature does not verify")]
    BadSignature,
    /// The invite's signer is not on the card, or its signature does not verify.
    #[error("the invite is not signed by the channel or a publisher")]
    BadInvite,
    /// The invite's `expires` is not after the host's clock.
    #[error("the invite has expired")]
    InviteExpired,
    /// The requester's `lxmf.delivery` address is not the invite's invitee.
    #[error("the invite was issued to someone else")]
    NotTheInvitee,
    /// A join without an invite came from someone not on the member list.
    #[error("the requester is not a member")]
    NotAMember,
    /// The member list is at [`MAX_MEMBERS`], or the host remembers
    /// [`MAX_REDEEMED_INVITES`] already.
    #[error("the channel has as many members as it takes")]
    Full,
    /// The host failed to seal the keys to the requester.
    #[error("the host failed to seal the keys")]
    HostFault,
    /// A non-member presented an invite the host has already redeemed.
    #[error("the invite was already redeemed")]
    InviteUsed,
}

impl JoinRefusal {
    const ALL: [JoinRefusal; 11] = [
        JoinRefusal::Malformed,
        JoinRefusal::WrongChannel,
        JoinRefusal::NotPrivate,
        JoinRefusal::BadSignature,
        JoinRefusal::BadInvite,
        JoinRefusal::InviteExpired,
        JoinRefusal::NotTheInvitee,
        JoinRefusal::NotAMember,
        JoinRefusal::Full,
        JoinRefusal::HostFault,
        JoinRefusal::InviteUsed,
    ];

    fn code(self) -> u8 {
        Self::ALL
            .iter()
            .position(|r| *r == self)
            .expect("every refusal is listed") as u8
    }

    fn from_code(code: u8) -> Option<Self> {
        Self::ALL.get(usize::from(code)).copied()
    }
}

/// Why a reader got no keys from an answer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GrantError {
    /// The host answered with a refusal; carries its reason.
    #[error("the host refused: {0}")]
    Refused(JoinRefusal),
    /// The answer, or the key set inside its envelope, does not parse.
    #[error("the answer is malformed")]
    Malformed,
    /// The envelope does not open with this node's keys.
    #[error("the keys are not sealed to this node")]
    NotForMe,
    /// The opened key set names another channel than the one asked.
    #[error("the keys are of another channel")]
    WrongChannel,
}

/// An invite whose signature verified against the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// The `min.channel` address the invite admits to.
    pub channel: [u8; ADDRESS_LEN],
    /// `lxmf.delivery` address of the only person the invite admits.
    pub invitee: [u8; ADDRESS_LEN],
    /// End of validity, unix seconds; the host refuses the invite from then on.
    pub expires: u64,
    /// Identity hash of the channel key or the listed publisher that signed.
    pub signer: [u8; ADDRESS_LEN],
}

/// Sign an invite of `card`'s private channel for the person whose
/// `lxmf.delivery` address is `invitee`, valid until `expires`.
pub fn sign_invite(
    signer: &PrivateIdentity,
    card: &ChannelCard,
    invitee: &[u8; ADDRESS_LEN],
    expires: u64,
) -> Result<Vec<u8>, InviteError> {
    if card.kind != ChannelKind::Private {
        return Err(InviteError::NotPrivate);
    }
    let signer_hash = signer.hash();
    if card.publisher(&signer_hash).is_none() {
        return Err(InviteError::NotAPublisher);
    }
    let mut invite = Vec::with_capacity(INVITE_LEN);
    invite.extend_from_slice(INVITE_MAGIC);
    invite.extend_from_slice(&card.destination().hash);
    invite.extend_from_slice(invitee);
    invite.extend_from_slice(&expires.to_be_bytes());
    invite.extend_from_slice(&signer_hash);
    let signature = sign_as_inviter(signer, &invite);
    invite.extend_from_slice(&signature);
    Ok(invite)
}

/// Parse an invite and verify its signer against `card`. Expiry and the
/// invitee are the host's to check against the join.
pub fn verify_invite(bytes: &[u8], card: &ChannelCard) -> Result<Invite, JoinRefusal> {
    if bytes.len() != INVITE_LEN || !bytes.starts_with(INVITE_MAGIC) {
        return Err(JoinRefusal::Malformed);
    }
    let (signed_part, signature) = bytes.split_at(INVITE_LEN - HYBRID_SIG_LEN);
    let mut reader = Reader(&signed_part[INVITE_MAGIC.len()..]);
    let channel = reader.address().ok_or(JoinRefusal::Malformed)?;
    let invitee = reader.address().ok_or(JoinRefusal::Malformed)?;
    let expires = reader.u64().ok_or(JoinRefusal::Malformed)?;
    let signer = reader.address().ok_or(JoinRefusal::Malformed)?;
    if channel != card.destination().hash {
        return Err(JoinRefusal::WrongChannel);
    }
    let signer_public = card.publisher(&signer).ok_or(JoinRefusal::BadInvite)?;
    if !verify_hybrid(signer_public, &signed(LABEL_INVITE, signed_part), signature) {
        return Err(JoinRefusal::BadInvite);
    }
    Ok(Invite {
        channel,
        invitee,
        expires,
        signer,
    })
}

/// What identifies an invite for redemption: the digest of its signed part.
/// The signature is left out, so a second signature over the same fields is
/// the same invite.
fn invite_id(invite: &[u8]) -> [u8; 32] {
    Sha256::digest(&invite[..INVITE_LEN - HYBRID_SIG_LEN]).into()
}

/// Build a join of `channel` as `me`: with an invite to become a member, or
/// without one to fetch the keys again.
pub fn build_join(
    me: &PrivateIdentity,
    channel: &[u8; ADDRESS_LEN],
    invite: Option<&[u8]>,
) -> Vec<u8> {
    let invite = invite.unwrap_or_default();
    let (_, mlkem_ek) = derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
    let mut join = Vec::with_capacity(
        JOIN_MAGIC.len()
            + ADDRESS_LEN
            + 4
            + invite.len()
            + HYBRID_PUBLIC_LEN
            + MLKEM1024_EK_LEN
            + HYBRID_SIG_LEN,
    );
    join.extend_from_slice(JOIN_MAGIC);
    join.extend_from_slice(channel);
    join.extend_from_slice(&(invite.len() as u32).to_be_bytes());
    join.extend_from_slice(invite);
    join.extend_from_slice(&me.public_hybrid_bytes());
    join.extend_from_slice(&mlkem_ek);
    let signature = sign_as_member(me, &join);
    join.extend_from_slice(&signature);
    join
}

/// `true` when a Resource on a channel Link is a join.
pub fn is_join(raw: &[u8]) -> bool {
    raw.starts_with(JOIN_MAGIC)
}

/// A join whose signature verified.
struct Join {
    channel: [u8; ADDRESS_LEN],
    invite: Option<Vec<u8>>,
    requester: PublicIdentity,
    mlkem_ek: Box<[u8; MLKEM1024_EK_LEN]>,
}

fn parse_join(raw: &[u8]) -> Result<Join, JoinRefusal> {
    let signed_len = raw
        .len()
        .checked_sub(HYBRID_SIG_LEN)
        .ok_or(JoinRefusal::Malformed)?;
    let (signed_part, signature) = raw.split_at(signed_len);
    let body = signed_part
        .strip_prefix(JOIN_MAGIC.as_slice())
        .ok_or(JoinRefusal::Malformed)?;
    let mut reader = Reader(body);
    let channel = reader.address().ok_or(JoinRefusal::Malformed)?;
    let invite_len = reader.u32().ok_or(JoinRefusal::Malformed)? as usize;
    let invite = reader.take(invite_len).ok_or(JoinRefusal::Malformed)?;
    let requester = reader
        .take(HYBRID_PUBLIC_LEN)
        .ok_or(JoinRefusal::Malformed)?;
    let mlkem_ek = reader
        .take(MLKEM1024_EK_LEN)
        .ok_or(JoinRefusal::Malformed)?;
    if !reader.0.is_empty() {
        return Err(JoinRefusal::Malformed);
    }
    let requester =
        PublicIdentity::from_hybrid_bytes(requester).map_err(|_| JoinRefusal::Malformed)?;
    if !verify_hybrid(&requester, &signed(LABEL_MEMBER, signed_part), signature) {
        return Err(JoinRefusal::BadSignature);
    }
    Ok(Join {
        channel,
        invite: (!invite.is_empty()).then(|| invite.to_vec()),
        requester,
        mlkem_ek: Box::new(mlkem_ek.try_into().expect("MLKEM1024_EK_LEN bytes")),
    })
}

/// What the host needs to seal keys to a member again.
struct Member {
    x25519: [u8; 32],
    mlkem_ek: Box<[u8; MLKEM1024_EK_LEN]>,
}

/// A host's side of a private channel: the keys, newest first, who may
/// have them, and the invites already redeemed.
pub struct Membership {
    keys: Vec<Zeroizing<ContentKey>>,
    members: HashMap<[u8; ADDRESS_LEN], Member>,
    rotated_at: u64,
    /// [`invite_id`] → the invite's `expires`.
    redeemed: HashMap<[u8; 32], u64>,
}

impl Membership {
    /// A fresh channel: one random key, no members.
    pub fn new(now_s: u64) -> Self {
        let mut membership = Membership {
            keys: Vec::new(),
            members: HashMap::new(),
            rotated_at: now_s,
            redeemed: HashMap::new(),
        };
        membership.rotate(now_s);
        membership
    }

    /// The key new posts are sealed under.
    pub fn current_key(&self) -> &ContentKey {
        &self.keys[0]
    }

    /// Every key held, newest first.
    pub fn keys(&self) -> Vec<ContentKey> {
        self.keys.iter().map(|k| **k).collect()
    }

    /// `true` when the person with `lxmf.delivery` address `lxmf` is a member.
    pub fn is_member(&self, lxmf: &[u8; ADDRESS_LEN]) -> bool {
        self.members.contains_key(lxmf)
    }

    /// Number of members on the list.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    #[cfg(test)]
    fn redeemed_count(&self) -> usize {
        self.redeemed.len()
    }

    /// Start a new key; the oldest beyond [`MAX_CONTENT_KEYS`] goes.
    pub fn rotate(&mut self, now_s: u64) {
        let mut key = Zeroizing::new([0u8; CONTENT_KEY_LEN]);
        rand::rng().fill_bytes(key.as_mut());
        self.keys.insert(0, key);
        self.keys.truncate(MAX_CONTENT_KEYS);
        self.rotated_at = now_s;
    }

    /// The planned rotation is due.
    pub fn rotation_due(&self, now_s: u64) -> bool {
        now_s.saturating_sub(self.rotated_at) >= KEY_ROTATION_SECS
    }

    /// Remove a member and rotate. `false`: not a member, nothing changed.
    pub fn remove(&mut self, lxmf: &[u8; ADDRESS_LEN], now_s: u64) -> bool {
        if self.members.remove(lxmf).is_none() {
            return false;
        }
        self.rotate(now_s);
        true
    }

    /// Answer a join of `card`'s channel: admit an invited requester, or
    /// hand a member the keys again. The answer is what goes back.
    pub fn answer(&mut self, raw: &[u8], card: &ChannelCard, now_s: u64) -> Vec<u8> {
        match self.admit(raw, card, now_s) {
            Ok(grant) => grant,
            Err(refusal) => encode_refusal(refusal),
        }
    }

    fn admit(
        &mut self,
        raw: &[u8],
        card: &ChannelCard,
        now_s: u64,
    ) -> Result<Vec<u8>, JoinRefusal> {
        if card.kind != ChannelKind::Private {
            return Err(JoinRefusal::NotPrivate);
        }
        let join = parse_join(raw)?;
        let channel = card.destination().hash;
        if join.channel != channel {
            return Err(JoinRefusal::WrongChannel);
        }
        let lxmf = Destination::single_input(&join.requester, "lxmf", &["delivery"])
            .map_err(|_| JoinRefusal::Malformed)?
            .hash;
        let mut redeems = None;
        match &join.invite {
            Some(invite_bytes) => {
                let invite = verify_invite(invite_bytes, card)?;
                if invite.expires <= now_s {
                    return Err(JoinRefusal::InviteExpired);
                }
                if invite.invitee != lxmf {
                    return Err(JoinRefusal::NotTheInvitee);
                }
                self.redeemed.retain(|_, expires| *expires > now_s);
                let id = invite_id(invite_bytes);
                let known = self.redeemed.contains_key(&id);
                if !self.is_member(&lxmf) {
                    if known {
                        return Err(JoinRefusal::InviteUsed);
                    }
                    if self.members.len() >= MAX_MEMBERS {
                        return Err(JoinRefusal::Full);
                    }
                }
                if !known && self.redeemed.len() >= MAX_REDEEMED_INVITES {
                    return Err(JoinRefusal::Full);
                }
                redeems = Some((id, invite.expires));
            }
            None if !self.is_member(&lxmf) => return Err(JoinRefusal::NotAMember),
            None => {}
        }
        let member = Member {
            x25519: join.requester.encryption_pub_bytes(),
            mlkem_ek: join.mlkem_ek,
        };
        let grant = self.seal_keys(&channel, &lxmf, &member)?;
        self.members.insert(lxmf, member);
        if let Some((id, expires)) = redeems {
            self.redeemed.insert(id, expires);
        }
        Ok(grant)
    }

    fn seal_keys(
        &self,
        channel: &[u8; ADDRESS_LEN],
        lxmf: &[u8; ADDRESS_LEN],
        member: &Member,
    ) -> Result<Vec<u8>, JoinRefusal> {
        let mut body = Zeroizing::new(Vec::with_capacity(
            KEYS_MAGIC.len() + ADDRESS_LEN + 1 + self.keys.len() * CONTENT_KEY_LEN,
        ));
        body.extend_from_slice(KEYS_MAGIC);
        body.extend_from_slice(channel);
        body.push(self.keys.len() as u8);
        for key in &self.keys {
            body.extend_from_slice(key.as_ref());
        }
        let sealed = seal_offline_envelope(lxmf, &member.x25519, &member.mlkem_ek, &body)
            .map_err(|_| JoinRefusal::HostFault)?;
        let mut grant = GRANT_MAGIC.to_vec();
        grant.extend_from_slice(&sealed);
        Ok(grant)
    }

    /// The host's snapshot for its store: `rotated_at` u64, key
    /// count u8, keys, member count u16, then each member's `lxmf.delivery`
    /// address, X25519 key and ML-KEM key, in address order; then the
    /// redeemed invite count u16 and each invite's id and `expires` u64, in
    /// id order.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            8 + 1
                + self.keys.len() * CONTENT_KEY_LEN
                + 2
                + self.members.len() * (ADDRESS_LEN + 32 + MLKEM1024_EK_LEN)
                + 2
                + self.redeemed.len() * (32 + 8),
        ));
        out.extend_from_slice(&self.rotated_at.to_be_bytes());
        out.push(self.keys.len() as u8);
        for key in &self.keys {
            out.extend_from_slice(key.as_ref());
        }
        out.extend_from_slice(&(self.members.len() as u16).to_be_bytes());
        let mut members: Vec<_> = self.members.iter().collect();
        members.sort_by_key(|(lxmf, _)| **lxmf);
        for (lxmf, member) in members {
            out.extend_from_slice(lxmf);
            out.extend_from_slice(&member.x25519);
            out.extend_from_slice(member.mlkem_ek.as_ref());
        }
        out.extend_from_slice(&(self.redeemed.len() as u16).to_be_bytes());
        let mut redeemed: Vec<_> = self.redeemed.iter().collect();
        redeemed.sort_by_key(|(id, _)| **id);
        for (id, expires) in redeemed {
            out.extend_from_slice(id);
            out.extend_from_slice(&expires.to_be_bytes());
        }
        out
    }

    /// A snapshot from [`Membership::encode`]; `None` for anything else,
    /// including one without a key or over the limits.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader(bytes);
        let rotated_at = reader.u64()?;
        let key_count = usize::from(reader.take(1)?[0]);
        if key_count == 0 || key_count > MAX_CONTENT_KEYS {
            return None;
        }
        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            keys.push(Zeroizing::new(
                reader.take(CONTENT_KEY_LEN)?.try_into().ok()?,
            ));
        }
        let member_count = usize::from(u16::from_be_bytes(reader.take(2)?.try_into().ok()?));
        if member_count > MAX_MEMBERS {
            return None;
        }
        let mut members = HashMap::with_capacity(member_count);
        for _ in 0..member_count {
            let lxmf = reader.address()?;
            let member = Member {
                x25519: reader.take(32)?.try_into().ok()?,
                mlkem_ek: Box::new(reader.take(MLKEM1024_EK_LEN)?.try_into().ok()?),
            };
            members.insert(lxmf, member);
        }
        let redeemed_count = usize::from(u16::from_be_bytes(reader.take(2)?.try_into().ok()?));
        if redeemed_count > MAX_REDEEMED_INVITES {
            return None;
        }
        let mut redeemed = HashMap::with_capacity(redeemed_count);
        for _ in 0..redeemed_count {
            let id: [u8; 32] = reader.take(32)?.try_into().ok()?;
            redeemed.insert(id, reader.u64()?);
        }
        if !reader.0.is_empty() || members.len() != member_count || redeemed.len() != redeemed_count
        {
            return None;
        }
        Some(Membership {
            keys,
            members,
            rotated_at,
            redeemed,
        })
    }
}

fn encode_refusal(refusal: JoinRefusal) -> Vec<u8> {
    let mut out = REFUSAL_MAGIC.to_vec();
    out.push(refusal.code());
    out
}

/// Reader side: the keys of `channel` from the host's answer, newest first.
pub fn open_grant(
    me: &PrivateIdentity,
    channel: &[u8; ADDRESS_LEN],
    raw: &[u8],
) -> Result<Vec<ContentKey>, GrantError> {
    if let Some(code) = raw.strip_prefix(REFUSAL_MAGIC.as_slice()) {
        let [code] = code else {
            return Err(GrantError::Malformed);
        };
        let refusal = JoinRefusal::from_code(*code).ok_or(GrantError::Malformed)?;
        return Err(GrantError::Refused(refusal));
    }
    let sealed = raw
        .strip_prefix(GRANT_MAGIC.as_slice())
        .ok_or(GrantError::Malformed)?;
    let (mlkem_dk, _) = derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
    let (_, body) =
        open_offline_envelope(me, &mlkem_dk, sealed).map_err(|_| GrantError::NotForMe)?;
    let body = Zeroizing::new(body);
    let mut reader = Reader(
        body.strip_prefix(KEYS_MAGIC.as_slice())
            .ok_or(GrantError::Malformed)?,
    );
    if reader.address().ok_or(GrantError::Malformed)? != *channel {
        return Err(GrantError::WrongChannel);
    }
    let count = usize::from(
        *reader
            .take(1)
            .ok_or(GrantError::Malformed)?
            .first()
            .expect("1 byte"),
    );
    let keys = (0..count)
        .map(|_| {
            reader
                .take(CONTENT_KEY_LEN)
                .map(|k| k.try_into().expect("CONTENT_KEY_LEN bytes"))
        })
        .collect::<Option<Vec<ContentKey>>>()
        .ok_or(GrantError::Malformed)?;
    if keys.is_empty() || !reader.0.is_empty() {
        return Err(GrantError::Malformed);
    }
    Ok(keys)
}

// One signing site per format: U15 pins them
// (`crates/min-ratchet/tests/link_upgrade_signature_domains.rs`).

/// The channel key or a publisher's personal identity signs an invite.
fn sign_as_inviter(signer: &PrivateIdentity, invite: &[u8]) -> Vec<u8> {
    let msg = signed(LABEL_INVITE, invite);
    let mut sig = Vec::with_capacity(HYBRID_SIG_LEN);
    sig.extend_from_slice(&signer.sign(&msg));
    sig.extend_from_slice(&signer.mldsa_sign(&msg));
    sig
}

/// The requester's personal identity signs its join.
fn sign_as_member(me: &PrivateIdentity, join: &[u8]) -> Vec<u8> {
    let msg = signed(LABEL_MEMBER, join);
    let mut sig = Vec::with_capacity(HYBRID_SIG_LEN);
    sig.extend_from_slice(&me.sign(&msg));
    sig.extend_from_slice(&me.mldsa_sign(&msg));
    sig
}

fn signed(label: &[u8; LABEL_LEN], content: &[u8]) -> [u8; SIGNED_LEN] {
    let mut msg = [0u8; SIGNED_LEN];
    msg[..LABEL_LEN].copy_from_slice(label);
    msg[LABEL_LEN..].copy_from_slice(&Sha256::digest(content));
    msg
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn address(&mut self) -> Option<[u8; ADDRESS_LEN]> {
        self.take(ADDRESS_LEN)?.try_into().ok()
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
}

#[cfg(test)]
mod tests;
