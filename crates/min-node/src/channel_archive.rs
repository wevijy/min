// SPDX-License-Identifier: Apache-2.0
//! Channel archive on a propagation node (design `CHANNEL-DISCOVERY`,
//! slice S3).
//!
//! A host uploads a post of its channel to a PN over a Link to
//! `lxmf.propagation`; the PN keeps it after serving, so a reader pulls the
//! channel when its host is offline. The PN checks the card and the post
//! signature and never decrypts: a private channel's card carries no content
//! key at all. Upload work is the envelope stamp of the queue, over the
//! upload's own bytes, at the node's price.
//!
//! # Upload (a Resource on the Link, integers big-endian)
//!
//! ```text
//! "MCA1"   magic, 4
//! card     u32 length + signed card (`channel_card`)
//! post     u32 length + post (`channel_post`)
//! stamp    32, PoW over SHA-256 of every byte above
//! ```
//!
//! # Verdict (the Resource answering it)
//!
//! `"MCV1"`, `u8` [`Verdict`] code.

use min_identity::ADDRESS_LEN;
use min_store::channel_archive::{ArchiveLimits, ArchivedPost};
use min_store::Store;
use thiserror::Error;

use crate::channel_card;
use crate::channel_post;
use crate::propagation::{IngestPolicy, StampWorkBudget};
use crate::stamp::{self, STAMP_SIZE};

const UPLOAD_MAGIC: &[u8; 4] = b"MCA1";
const VERDICT_MAGIC: &[u8; 4] = b"MCV1";

/// Why an archive did not take a post.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum ArchiveRefusal {
    /// The upload does not parse as magic, card, post and stamp.
    #[error("the upload is malformed")]
    Malformed,
    /// The node's ingest policy does not admit this uploader.
    #[error("this node does not admit the uploader")]
    NotAdmitted,
    /// The stamp-checking work budget is spent for now; nothing was checked.
    #[error("the node is checking too many stamps")]
    Throttled,
    /// The upload's stamp does not meet the node's stamp cost.
    #[error("the upload stamp is not valid")]
    InvalidStamp,
    /// The channel card's signature or encoding does not verify.
    #[error("the card does not verify")]
    BadCard,
    /// The post's signature does not verify against the card.
    #[error("the post does not verify against the card")]
    BadPost,
    /// The post was not kept: the channel's byte quota pushed it out.
    #[error("the post is larger than the channel quota")]
    OverQuota,
    /// The store failed while writing the post.
    #[error("the node failed to store the post")]
    NodeFault,
    /// The card's own stamp is short of the node's card stamp cost.
    #[error("the channel card's stamp is short of the cost")]
    CardStamp,
    /// The archive's channel or total-byte cap refused the post; nothing was written.
    #[error("the archive is full")]
    ArchiveFull,
}

/// The node's answer to an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The node archived the post.
    Accepted,
    /// The node has this post already.
    Duplicate,
    /// The node did not archive the post, for the given reason.
    Refused(ArchiveRefusal),
}

impl Verdict {
    fn code(self) -> u8 {
        match self {
            Verdict::Accepted => 0,
            Verdict::Duplicate => 1,
            Verdict::Refused(r) => match r {
                ArchiveRefusal::Malformed => 2,
                ArchiveRefusal::NotAdmitted => 3,
                ArchiveRefusal::Throttled => 4,
                ArchiveRefusal::InvalidStamp => 5,
                ArchiveRefusal::BadCard => 6,
                ArchiveRefusal::BadPost => 7,
                ArchiveRefusal::OverQuota => 8,
                ArchiveRefusal::NodeFault => 9,
                ArchiveRefusal::CardStamp => 10,
                ArchiveRefusal::ArchiveFull => 11,
            },
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        let refused = |r| Some(Verdict::Refused(r));
        match code {
            0 => Some(Verdict::Accepted),
            1 => Some(Verdict::Duplicate),
            2 => refused(ArchiveRefusal::Malformed),
            3 => refused(ArchiveRefusal::NotAdmitted),
            4 => refused(ArchiveRefusal::Throttled),
            5 => refused(ArchiveRefusal::InvalidStamp),
            6 => refused(ArchiveRefusal::BadCard),
            7 => refused(ArchiveRefusal::BadPost),
            8 => refused(ArchiveRefusal::OverQuota),
            9 => refused(ArchiveRefusal::NodeFault),
            10 => refused(ArchiveRefusal::CardStamp),
            11 => refused(ArchiveRefusal::ArchiveFull),
            _ => None,
        }
    }
}

/// Encode the node's answer: `"MCV1"` and the verdict's code byte.
pub fn encode_verdict(verdict: Verdict) -> Vec<u8> {
    let mut out = VERDICT_MAGIC.to_vec();
    out.push(verdict.code());
    out
}

/// Decode an answer made by [`encode_verdict`]; `None` on a wrong magic,
/// length or unknown code.
pub fn decode_verdict(bytes: &[u8]) -> Option<Verdict> {
    match bytes.strip_prefix(VERDICT_MAGIC.as_slice())? {
        [code] => Verdict::from_code(*code),
        _ => None,
    }
}

/// The upload without its stamp: the bytes the stamp pays for.
pub fn upload_body(card: &[u8], post: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(UPLOAD_MAGIC.len() + 8 + card.len() + post.len() + STAMP_SIZE);
    out.extend_from_slice(UPLOAD_MAGIC);
    out.extend_from_slice(&(card.len() as u32).to_be_bytes());
    out.extend_from_slice(card);
    out.extend_from_slice(&(post.len() as u32).to_be_bytes());
    out.extend_from_slice(post);
    out
}

/// `true` when a Resource is an archive upload and not a queue envelope.
pub fn is_upload(raw: &[u8]) -> bool {
    raw.starts_with(UPLOAD_MAGIC)
}

struct Upload<'a> {
    card: &'a [u8],
    post: &'a [u8],
    body: &'a [u8],
    stamp: &'a [u8],
}

fn parse_upload(raw: &[u8]) -> Option<Upload<'_>> {
    let body_len = raw.len().checked_sub(STAMP_SIZE)?;
    let (body, stamp) = raw.split_at(body_len);
    let rest = body.strip_prefix(UPLOAD_MAGIC.as_slice())?;
    let (card, rest) = length_prefixed(rest)?;
    let (post, rest) = length_prefixed(rest)?;
    rest.is_empty().then_some(Upload {
        card,
        post,
        body,
        stamp,
    })
}

fn length_prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.len() < 4 {
        return None;
    }
    let (len, rest) = bytes.split_at(4);
    let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// Node side: check an upload and archive it. Admission, then the stamp
/// (the cheap refusals before the work), then the signatures and the card's
/// own stamp at `card_stamp_cost` (`CHANNEL-S7`, as for a found channel),
/// then the store under `limits`.
pub fn ingest_upload(
    store: &Store,
    raw: &[u8],
    now_ms: i64,
    policy: IngestPolicy,
    limits: ArchiveLimits,
    card_stamp_cost: u32,
    work: &mut StampWorkBudget,
) -> Verdict {
    let refused = Verdict::Refused;
    let Some(upload) = parse_upload(raw) else {
        return refused(ArchiveRefusal::Malformed);
    };
    if !policy.admitted {
        return refused(ArchiveRefusal::NotAdmitted);
    }
    if policy.enforce_stamps && !policy.uploader_allowed_unstamped {
        if !work.try_spend(now_ms) {
            return refused(ArchiveRefusal::Throttled);
        }
        let material = stamp::envelope_stamp_material(upload.body);
        let workblock = stamp::stamp_workblock(&material);
        if !stamp::stamp_valid(upload.stamp, policy.stamp_cost, &workblock) {
            return refused(ArchiveRefusal::InvalidStamp);
        }
    }
    let Ok(card) = channel_card::verify_card(upload.card) else {
        return refused(ArchiveRefusal::BadCard);
    };
    let Ok((publisher, seq)) = channel_post::verify_post(upload.post, &card) else {
        return refused(ArchiveRefusal::BadPost);
    };
    let channel: [u8; ADDRESS_LEN] = card.destination().hash;
    if !channel_card::card_stamp_valid(&channel, &card.stamp, card_stamp_cost) {
        return refused(ArchiveRefusal::CardStamp);
    }
    let put = store.channel_archive_put(
        &ArchivedPost {
            channel: &channel,
            card: upload.card,
            card_issued_at: card.issued_at,
            publisher: &publisher,
            seq,
            post: upload.post,
        },
        now_ms,
        limits,
    );
    match put {
        Err(e) => {
            tracing::warn!(error = %e, "CHANNEL-S3: archive put failed");
            refused(ArchiveRefusal::NodeFault)
        }
        Ok(put) if put.full => refused(ArchiveRefusal::ArchiveFull),
        Ok(put) if !put.kept => refused(ArchiveRefusal::OverQuota),
        Ok(put) if !put.inserted => Verdict::Duplicate,
        Ok(_) => Verdict::Accepted,
    }
}

#[cfg(test)]
mod tests;
