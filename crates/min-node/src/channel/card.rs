// SPDX-License-Identifier: Apache-2.0
//! Channel card and its announce pointer (design `CHANNEL-DISCOVERY`,
//! slice S1).
//!
//! A channel lives on its own hybrid key and its own address `min.channel`.
//! The **card** describes it and carries a hybrid signature of the channel key;
//! optionally the owner's personal identity co-signs the channel key, which
//! makes the link between the two public and checkable. A hybrid signature
//! does not fit into an announce (`ML_DSA_65_PUB_LEN` alone exceeds
//! `MAX_APP_DATA_LEN`), so the announce carries a **pointer**: tag `0x04`, the
//! channel kind, the hash of the full card and the name. The full card is
//! fetched separately and only a verified card makes the channel "checked".
//!
//! # Card format (integers big-endian)
//!
//! ```text
//! "MCC1"                 magic, 4
//! kind                   u8: 0 public, 1 private
//! issued_at              u64, unix seconds
//! channel                hybrid public key, HYBRID_PUBLIC_LEN
//! name                   u16 length + UTF-8, ≤ MAX_NAME_BYTES
//! description            u16 length + UTF-8, ≤ MAX_DESCRIPTION_BYTES
//! content key flag       u8: 0 none (private), 1 present (public)
//!   content key          K_ch, CONTENT_KEY_LEN                     (flag 1)
//! publishers version     u32
//! publisher count        u8, ≤ MAX_PUBLISHERS
//!   publisher            hybrid public key, HYBRID_PUBLIC_LEN, each
//! owner flag             u8: 0 none, 1 bound
//!   owner                hybrid public key, HYBRID_PUBLIC_LEN      (flag 1)
//!   owner signature      Ed25519 ‖ ML-DSA-65 over
//!                        LABEL_OWNER ‖ SHA-256(channel)            (flag 1)
//! stamp                  CARD_STAMP_LEN, see "Card stamp"
//! channel signature      Ed25519 ‖ ML-DSA-65 over
//!                        LABEL_CARD ‖ SHA-256(every byte above)
//! ```
//!
//! Both signed messages are 64 bytes, `label(32) ‖ hash(32)`, under the prefix
//! `min-channel-card-v1/`, which no other format of the identity key starts
//! with (format 17 for the owner half, pinned by
//! `min-ratchet/tests/link_upgrade_signature_domains.rs`).
//!
//! # Card stamp (`CHANNEL-S7`)
//!
//! Proof of work over the channel address, not over the card bytes: paid
//! once when the channel is made, it survives every new publisher version.
//! Material `SHA-256(STAMP_DOMAIN ‖ address)`, the workblock and the check
//! are those of an envelope stamp ([`crate::stamp`]). A reader checks it at
//! its own `[channels] card_stamp_cost` before a channel enters its found
//! list; the signature only binds the stamp to the card.
//!
//! # Pointer format (announce `app_data`)
//!
//! ```text
//! [0]      0x04       tag (0x01/0x02 profile, 0x03 PN card)
//! [1]      kind
//! [2..34]  SHA-256 of the full card
//! [34..66] card stamp, the same as in the card
//! [66..68] u16 name length
//! [68..]   name, UTF-8, ≤ MAX_NAME_BYTES
//! ```

use min_identity::{
    mldsa_verify, Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, ED25519_SIG_LEN,
    HYBRID_PUBLIC_LEN, HYBRID_SIG_LEN, ML_DSA_65_SIG_LEN,
};
use min_ratchet::link_upgrade::{SIGNED_LABEL_LEN as LABEL_LEN, SIGNED_MESSAGE_LEN as SIGNED_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Announce `app_data` tag of a channel pointer; continues
/// [`crate::profile`] (`0x01`, `0x02`) and [`crate::pn_announce`] (`0x03`).
pub const CHANNEL_APP_DATA_TAG: u8 = 0x04;

/// Application name and aspect of the channel address `min.channel`.
pub const CHANNEL_APP_NAME: &str = "min";
/// Aspect of the channel address; with [`CHANNEL_APP_NAME`] it makes `min.channel`.
pub const CHANNEL_ASPECT: &str = "channel";

/// Magic of card format v1.
const CARD_MAGIC: &[u8; 4] = b"MCC1";

/// Domain of the channel key's signature over the card body.
pub const LABEL_CARD: &[u8; LABEL_LEN] = b"min-channel-card-v1/channel-sign";
/// Domain of the owner's signature over the channel key.
pub const LABEL_OWNER: &[u8; LABEL_LEN] = b"min-channel-card-v1/owner-signed";

/// Name ceiling in bytes, the same as a profile name.
pub const MAX_NAME_BYTES: usize = 128;
/// Description ceiling in bytes.
pub const MAX_DESCRIPTION_BYTES: usize = 512;
/// Publishers a card lists besides the channel key, which always publishes
/// (design `CHANNEL-DISCOVERY`).
pub const MAX_PUBLISHERS: usize = 16;
/// Length of the channel content key `K_ch`.
pub const CONTENT_KEY_LEN: usize = 32;
/// Length of a card stamp.
pub const CARD_STAMP_LEN: usize = crate::stamp::STAMP_SIZE;

/// Domain of the card stamp's work material.
const STAMP_DOMAIN: &[u8] = b"min-channel-card-stamp-v1";
const HASH_LEN: usize = 32;
const POINTER_MIN_LEN: usize = 1 + 1 + HASH_LEN + CARD_STAMP_LEN + 2;

const KIND_PUBLIC: u8 = 0;
const KIND_PRIVATE: u8 = 1;
const OWNER_NONE: u8 = 0;
const OWNER_BOUND: u8 = 1;
const CONTENT_KEY_NONE: u8 = 0;
const CONTENT_KEY_PRESENT: u8 = 1;

/// Who may read the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    /// Anyone holding the card reads: the card carries the content key.
    Public,
    /// Only members read: the card carries no content key, each member is handed it.
    Private,
}

impl ChannelKind {
    /// The kind byte of the card format.
    pub fn to_byte(self) -> u8 {
        match self {
            ChannelKind::Public => KIND_PUBLIC,
            ChannelKind::Private => KIND_PRIVATE,
        }
    }

    /// The kind of a card-format byte; `None` for an unknown one.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            KIND_PUBLIC => Some(ChannelKind::Public),
            KIND_PRIVATE => Some(ChannelKind::Private),
            _ => None,
        }
    }
}

/// Why a card was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CardError {
    /// The name is longer than [`MAX_NAME_BYTES`]; carries its length in bytes.
    #[error("channel name is {0} bytes, the ceiling is {MAX_NAME_BYTES}")]
    NameTooLong(usize),
    /// The description is longer than [`MAX_DESCRIPTION_BYTES`]; carries its
    /// length in bytes.
    #[error("channel description is {0} bytes, the ceiling is {MAX_DESCRIPTION_BYTES}")]
    DescriptionTooLong(usize),
    /// The card lists more than [`MAX_PUBLISHERS`]; carries the count.
    #[error("card lists {0} publishers, the ceiling is {MAX_PUBLISHERS}")]
    TooManyPublishers(usize),
    /// Signing: a listed publisher key has no hybrid (ML-DSA) half.
    #[error("a publisher key has no ML-DSA half")]
    ClassicPublisher,
    /// A public card lacks its content key, or a private one carries one.
    #[error("a public channel carries its content key in the card, a private one does not")]
    ContentKeyMismatch,
    /// The bytes do not parse as a card, or a key in it does not decode.
    #[error("card is malformed")]
    Malformed,
    /// The owner's hybrid signature over the channel key does not verify.
    #[error("owner signature does not verify")]
    BadOwnerSignature,
    /// The channel key's hybrid signature over the card body does not verify.
    #[error("channel signature does not verify")]
    BadChannelSignature,
}

/// A card whose signatures verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelCard {
    /// Public or private; decides whether the card carries the content key.
    pub kind: ChannelKind,
    /// When the author signed the card, unix seconds.
    pub issued_at: u64,
    /// The channel's hybrid key; it signs the card and its hash is the
    /// channel address.
    pub channel: PublicIdentity,
    /// Display name, at most [`MAX_NAME_BYTES`] of UTF-8.
    pub name: String,
    /// Description, at most [`MAX_DESCRIPTION_BYTES`] of UTF-8.
    pub description: String,
    /// `K_ch` of a public channel; a private one hands it to each member.
    pub content_key: Option<[u8; CONTENT_KEY_LEN]>,
    /// Version of the publisher list; a reader keeps the newest it saw.
    pub publishers_version: u32,
    /// Publishers besides the channel key.
    pub publishers: Vec<PublicIdentity>,
    /// The owner's personal identity, when the author published under it.
    pub owner: Option<PublicIdentity>,
    /// Proof of work for the channel address; checked by
    /// [`card_stamp_valid`], not by [`verify_card`].
    pub stamp: [u8; CARD_STAMP_LEN],
}

impl ChannelCard {
    /// Address `min.channel` of this channel.
    pub fn destination(&self) -> Destination {
        channel_destination(&self.channel)
    }

    /// The publisher whose identity hash is `hash`: the channel key or one
    /// of the listed publishers.
    pub fn publisher(&self, hash: &[u8; ADDRESS_LEN]) -> Option<&PublicIdentity> {
        std::iter::once(&self.channel)
            .chain(&self.publishers)
            .find(|p| &p.hash() == hash)
    }
}

/// Address `min.channel` of a channel key.
pub fn channel_destination(channel: &PublicIdentity) -> Destination {
    Destination::single_input(channel, CHANNEL_APP_NAME, &[CHANNEL_ASPECT])
        .expect("constant app name and aspect carry no dot")
}

/// What a channel author puts into a card.
pub struct CardDraft<'a> {
    /// Public or private; must agree with `content_key`.
    pub kind: ChannelKind,
    /// Signing time, unix seconds.
    pub issued_at: u64,
    /// Display name, at most [`MAX_NAME_BYTES`] of UTF-8.
    pub name: &'a str,
    /// Description, at most [`MAX_DESCRIPTION_BYTES`] of UTF-8.
    pub description: &'a str,
    /// `K_ch`: required for a public channel, absent for a private one.
    pub content_key: Option<[u8; CONTENT_KEY_LEN]>,
    /// Version of the publisher list, as [`ChannelCard::publishers_version`].
    pub publishers_version: u32,
    /// Publishers besides the channel key, hybrid keys only, at most
    /// [`MAX_PUBLISHERS`].
    pub publishers: &'a [PublicIdentity],
    /// Personal identity that co-signs the channel key; `None` keeps the
    /// channel unlinked from its author.
    pub owner: Option<&'a PrivateIdentity>,
    /// From [`generate_card_stamp`], once per channel.
    pub stamp: [u8; CARD_STAMP_LEN],
}

/// Build and sign a card with the channel key.
pub fn sign_card(
    channel_key: &PrivateIdentity,
    draft: &CardDraft<'_>,
) -> Result<Vec<u8>, CardError> {
    if draft.name.len() > MAX_NAME_BYTES {
        return Err(CardError::NameTooLong(draft.name.len()));
    }
    if draft.description.len() > MAX_DESCRIPTION_BYTES {
        return Err(CardError::DescriptionTooLong(draft.description.len()));
    }
    if draft.publishers.len() > MAX_PUBLISHERS {
        return Err(CardError::TooManyPublishers(draft.publishers.len()));
    }
    if draft.content_key.is_some() != (draft.kind == ChannelKind::Public) {
        return Err(CardError::ContentKeyMismatch);
    }
    let publishers = draft
        .publishers
        .iter()
        .map(|p| p.hybrid_bytes().ok_or(CardError::ClassicPublisher))
        .collect::<Result<Vec<_>, _>>()?;
    let channel_public = channel_key.public_hybrid_bytes();
    let mut card = Vec::with_capacity(card_capacity(draft));
    card.extend_from_slice(CARD_MAGIC);
    card.push(draft.kind.to_byte());
    card.extend_from_slice(&draft.issued_at.to_be_bytes());
    card.extend_from_slice(&channel_public);
    put_text(&mut card, draft.name);
    put_text(&mut card, draft.description);
    match draft.content_key {
        None => card.push(CONTENT_KEY_NONE),
        Some(key) => {
            card.push(CONTENT_KEY_PRESENT);
            card.extend_from_slice(&key);
        }
    }
    card.extend_from_slice(&draft.publishers_version.to_be_bytes());
    card.push(draft.publishers.len() as u8);
    for publisher in &publishers {
        card.extend_from_slice(publisher);
    }
    match draft.owner {
        None => card.push(OWNER_NONE),
        Some(owner) => {
            card.push(OWNER_BOUND);
            card.extend_from_slice(&owner.public_hybrid_bytes());
            card.extend_from_slice(&sign_as_owner(owner, &channel_public));
        }
    }
    card.extend_from_slice(&draft.stamp);
    let signature = sign_as_channel(channel_key, &card);
    card.extend_from_slice(&signature);
    Ok(card)
}

/// Parse a card and verify both hybrid signatures. Never panics: the bytes
/// come from the network.
pub fn verify_card(bytes: &[u8]) -> Result<ChannelCard, CardError> {
    let body_len = bytes
        .len()
        .checked_sub(HYBRID_SIG_LEN)
        .ok_or(CardError::Malformed)?;
    let (body, channel_sig) = bytes.split_at(body_len);
    let mut reader = Reader(body);
    if reader.take(CARD_MAGIC.len())? != CARD_MAGIC {
        return Err(CardError::Malformed);
    }
    let kind = ChannelKind::from_byte(reader.byte()?).ok_or(CardError::Malformed)?;
    let issued_at = u64::from_be_bytes(reader.array()?);
    let channel_bytes = reader.take(HYBRID_PUBLIC_LEN)?;
    let channel =
        PublicIdentity::from_hybrid_bytes(channel_bytes).map_err(|_| CardError::Malformed)?;
    let name = reader.text(MAX_NAME_BYTES)?;
    let description = reader.text(MAX_DESCRIPTION_BYTES)?;
    let content_key = match reader.byte()? {
        CONTENT_KEY_NONE => None,
        CONTENT_KEY_PRESENT => Some(reader.array()?),
        _ => return Err(CardError::Malformed),
    };
    if content_key.is_some() != (kind == ChannelKind::Public) {
        return Err(CardError::ContentKeyMismatch);
    }
    let publishers_version = u32::from_be_bytes(reader.array()?);
    let count = usize::from(reader.byte()?);
    if count > MAX_PUBLISHERS {
        return Err(CardError::TooManyPublishers(count));
    }
    let publishers = (0..count)
        .map(|_| {
            PublicIdentity::from_hybrid_bytes(reader.take(HYBRID_PUBLIC_LEN)?)
                .map_err(|_| CardError::Malformed)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let owner = match reader.byte()? {
        OWNER_NONE => None,
        OWNER_BOUND => {
            let owner = PublicIdentity::from_hybrid_bytes(reader.take(HYBRID_PUBLIC_LEN)?)
                .map_err(|_| CardError::Malformed)?;
            let owner_sig = reader.take(HYBRID_SIG_LEN)?;
            if !verify_hybrid(&owner, &signed(LABEL_OWNER, channel_bytes), owner_sig) {
                return Err(CardError::BadOwnerSignature);
            }
            Some(owner)
        }
        _ => return Err(CardError::Malformed),
    };
    let stamp = reader.array()?;
    if !reader.0.is_empty() {
        return Err(CardError::Malformed);
    }
    if !verify_hybrid(&channel, &signed(LABEL_CARD, body), channel_sig) {
        return Err(CardError::BadChannelSignature);
    }
    Ok(ChannelCard {
        kind,
        issued_at,
        channel,
        name,
        description,
        content_key,
        publishers_version,
        publishers,
        owner,
        stamp,
    })
}

fn stamp_material(channel: &[u8; ADDRESS_LEN]) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(STAMP_DOMAIN);
    hasher.update(channel);
    hasher.finalize().into()
}

/// The stamp of the channel at `channel` (its `min.channel` address) worth
/// `cost`: about `2^cost` attempts. Blocking and long — seconds on a phone —
/// so never on the async runtime; paid once per channel.
pub fn generate_card_stamp(channel: &[u8; ADDRESS_LEN], cost: u32) -> [u8; CARD_STAMP_LEN] {
    crate::stamp::generate_envelope_stamp(&stamp_material(channel), cost)
}

/// Whether `stamp` pays `cost` for the channel at `channel`. One workblock,
/// milliseconds; a cost of 0 accepts anything without it.
pub fn card_stamp_valid(
    channel: &[u8; ADDRESS_LEN],
    stamp: &[u8; CARD_STAMP_LEN],
    cost: u32,
) -> bool {
    if cost == 0 {
        return true;
    }
    let workblock = crate::stamp::stamp_workblock(&stamp_material(channel));
    crate::stamp::stamp_valid(stamp, cost, &workblock)
}

/// Hash of the full card, as the announce pointer names it.
pub fn card_hash(card: &[u8]) -> [u8; HASH_LEN] {
    Sha256::digest(card).into()
}

/// Announce pointer to a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPointer {
    /// The kind the pointer claims; unchecked until the card is fetched.
    pub kind: ChannelKind,
    /// SHA-256 of the full card ([`card_hash`]); a fetched card must match it.
    pub card_hash: [u8; HASH_LEN],
    /// The card's stamp; the announcing address is what it must pay for.
    pub stamp: [u8; CARD_STAMP_LEN],
    /// Unchecked until the card is fetched and verified.
    pub name: String,
}

/// Announce `app_data` pointing at `card_bytes`, a card that [`verify_card`]
/// accepted as `card`.
pub fn encode_pointer(card: &ChannelCard, card_bytes: &[u8]) -> Vec<u8> {
    let name = card.name.as_bytes();
    let mut out = Vec::with_capacity(POINTER_MIN_LEN + name.len());
    out.push(CHANNEL_APP_DATA_TAG);
    out.push(card.kind.to_byte());
    out.extend_from_slice(&card_hash(card_bytes));
    out.extend_from_slice(&card.stamp);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out
}

/// Parse a pointer; bytes after the name are skipped. `None`: not a channel
/// pointer.
pub fn decode_pointer(app_data: &[u8]) -> Option<CardPointer> {
    let mut reader = Reader(app_data);
    if reader.byte().ok()? != CHANNEL_APP_DATA_TAG {
        return None;
    }
    let kind = ChannelKind::from_byte(reader.byte().ok()?)?;
    let card_hash = reader.array().ok()?;
    let stamp = reader.array().ok()?;
    let name = reader.text(MAX_NAME_BYTES).ok()?;
    // TASK-685 (M3): bytes after the name are a newer build's fields, skipped.
    Some(CardPointer {
        kind,
        card_hash,
        stamp,
        name,
    })
}

/// Cheap tag check, for decoders that must not read a pointer as their own
/// format ([`crate::profile::decode`]).
pub fn is_channel_app_data(app_data: &[u8]) -> bool {
    app_data.first() == Some(&CHANNEL_APP_DATA_TAG)
}

/// Why a fetched card was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FetchError {
    /// The fetched bytes do not hash to the pointer's `card_hash`.
    #[error("card hash differs from the announce pointer")]
    HashMismatch,
    /// The fetched bytes are not a valid card.
    #[error(transparent)]
    Card(#[from] CardError),
    /// The card's channel key is not the key that signed the Link proof.
    #[error("card key is not the key that answered the Link")]
    WrongKey,
    /// The card's channel key does not hash to the address the Link was opened to.
    #[error("card key does not hash to the fetched address")]
    WrongAddress,
}

/// What a card fetched over a Link must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchExpectation {
    /// The `min.channel` address the Link was opened to.
    pub channel_hash: [u8; ADDRESS_LEN],
    /// Core public key (X25519 ‖ Ed25519) that signed the Link proof, taken
    /// from the announce.
    pub link_key: [u8; 64],
    /// `card_hash` of the announce pointer.
    pub card_hash: [u8; HASH_LEN],
}

/// Accept a card fetched over a Link.
///
/// An announce carries only the core half of a key, so it proves neither the
/// address nor the card. The card does: its hybrid key must be the one that
/// answered the Link and must hash to the address the Link went to, and the
/// bytes must be the ones the pointer named.
pub fn accept_fetched(bytes: &[u8], expect: &FetchExpectation) -> Result<ChannelCard, FetchError> {
    if card_hash(bytes) != expect.card_hash {
        return Err(FetchError::HashMismatch);
    }
    let card = verify_card(bytes)?;
    if card.channel.to_bytes() != expect.link_key {
        return Err(FetchError::WrongKey);
    }
    if card.destination().hash != expect.channel_hash {
        return Err(FetchError::WrongAddress);
    }
    Ok(card)
}

// One signing site per format: U15 pins them
// (`crates/min-ratchet/tests/link_upgrade_signature_domains.rs`).

/// The channel key signs the card body; not a format of the personal identity.
fn sign_as_channel(channel_key: &PrivateIdentity, body: &[u8]) -> Vec<u8> {
    let msg = signed(LABEL_CARD, body);
    let mut sig = Vec::with_capacity(HYBRID_SIG_LEN);
    sig.extend_from_slice(&channel_key.sign(&msg));
    sig.extend_from_slice(&channel_key.mldsa_sign(&msg));
    sig
}

/// The owner's personal identity signs the channel key (format 17).
fn sign_as_owner(owner: &PrivateIdentity, channel_public: &[u8]) -> Vec<u8> {
    let msg = signed(LABEL_OWNER, channel_public);
    let mut sig = Vec::with_capacity(HYBRID_SIG_LEN);
    sig.extend_from_slice(&owner.sign(&msg));
    sig.extend_from_slice(&owner.mldsa_sign(&msg));
    sig
}

fn signed(label: &[u8; LABEL_LEN], content: &[u8]) -> [u8; SIGNED_LEN] {
    let mut msg = [0u8; SIGNED_LEN];
    msg[..LABEL_LEN].copy_from_slice(label);
    msg[LABEL_LEN..].copy_from_slice(&Sha256::digest(content));
    msg
}

/// Both halves must verify.
pub(crate) fn verify_hybrid(signer: &PublicIdentity, msg: &[u8; SIGNED_LEN], sig: &[u8]) -> bool {
    let Some(mldsa_public) = signer.mldsa_public() else {
        return false;
    };
    let Some((ed, mldsa)) = sig.split_at_checked(ED25519_SIG_LEN) else {
        return false;
    };
    let (Ok(ed), Ok(mldsa)) = (
        <&[u8; ED25519_SIG_LEN]>::try_from(ed),
        <&[u8; ML_DSA_65_SIG_LEN]>::try_from(mldsa),
    ) else {
        return false;
    };
    signer.verify(msg, ed) && mldsa_verify(mldsa_public, msg, mldsa)
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn card_capacity(draft: &CardDraft<'_>) -> usize {
    let owner = if draft.owner.is_some() {
        HYBRID_PUBLIC_LEN + HYBRID_SIG_LEN
    } else {
        0
    };
    CARD_MAGIC.len()
        + 1
        + 8
        + HYBRID_PUBLIC_LEN
        + 2
        + draft.name.len()
        + 2
        + draft.description.len()
        + 1
        + draft.content_key.map_or(0, |k| k.len())
        + 4
        + 1
        + draft.publishers.len() * HYBRID_PUBLIC_LEN
        + 1
        + owner
        + CARD_STAMP_LEN
        + HYBRID_SIG_LEN
}

/// Bounds-checked cursor over foreign bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], CardError> {
        if self.0.len() < len {
            return Err(CardError::Malformed);
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, CardError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CardError> {
        self.take(N)?.try_into().map_err(|_| CardError::Malformed)
    }

    fn text(&mut self, max: usize) -> Result<String, CardError> {
        let len = u16::from_be_bytes(self.array()?) as usize;
        if len > max {
            return Err(CardError::Malformed);
        }
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| CardError::Malformed)
    }
}

#[cfg(test)]
mod tests;
