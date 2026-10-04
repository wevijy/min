// SPDX-License-Identifier: Apache-2.0
//! A group message a member could not open in MLS is not lost in silence
//! (TASK-220). The delivery proof leaves before MLS, so its sender believes
//! it delivered; the receiver names the loss back with `min:group_nack`,
//! and the sender resends what it still keeps as a `min:group_catchup`
//! over the PQ pair.
//!
//! Two halves, both memory only:
//! - [`SentKeep`], at the sender: the plaintext of its own recent group
//!   messages, named by the hash of their ciphertext, with the members they
//!   went to. A message is resent once per member, only to a member it went
//!   to (a later joiner gets no history), and the caller also checks that
//!   member is still a leaf. A restart loses it, and with it the resend.
//! - [`NackQueue`], at the receiver: the messages it gave up on, by the
//!   member that carried them, until the node sends the NACKs.
//!
//! Axes: a NACK is one small unicast, sent only on a loss; the resend rides
//! the hybrid pair; no message is lost without a word.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use min_identity::ADDRESS_LEN;
use min_lxmf::{GroupNack, GROUP_MSG_HASH_LEN, MAX_GROUP_NACK_HASHES};

type Address = [u8; ADDRESS_LEN];
type MsgHash = [u8; GROUP_MSG_HASH_LEN];

/// How long a sent message is kept for a NACK. A copy held at a propagation
/// node can reach a member a day late; a catch-up is taken younger than
/// `GROUP_CATCHUP_MAX_AGE_MS` (49 h), so the resend still opens.
pub const SENT_KEEP_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// Messages kept per group; the oldest gives way.
pub const SENT_KEEP_PER_GROUP: usize = 64;

/// Body bytes kept, all groups together; the oldest gives way.
pub const SENT_KEEP_BYTES_MAX: usize = 1024 * 1024;

/// Messages waiting to be named in a NACK, all carriers together; a new
/// loss past it is dropped and counted.
pub const NACK_QUEUE_MAX: usize = 256;

/// What the metrics count of a lost group message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NackCounter {
    /// At B: named in a NACK that left (`group_nack_named`).
    Named,
    /// At B: left unnamed (`group_nack_unnamed`).
    Unnamed,
    /// At A: resent as a catch-up (`group_nack_resent`).
    Resent,
    /// At A: named but not resent (`group_nack_refused`).
    Refused,
}

/// Ciphertexts this node opened lately. A second copy of one does not open
/// in MLS again and is no loss; past this many, an old copy costs one
/// needless NACK and a resend the dedup drops.
pub const OPENED_MEMORY: usize = 4096;

/// The receiver's memory of the ciphertexts it opened, oldest first out.
#[derive(Default)]
pub(crate) struct Opened {
    order: VecDeque<MsgHash>,
    set: HashSet<MsgHash>,
}

impl Opened {
    /// Remember `hash` as opened.
    pub(crate) fn note(&mut self, hash: MsgHash) {
        if !self.set.insert(hash) {
            return;
        }
        self.order.push_back(hash);
        if self.order.len() > OPENED_MEMORY {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }

    /// Whether `hash` was opened lately.
    pub(crate) fn contains(&self, hash: &MsgHash) -> bool {
        self.set.contains(hash)
    }
}

/// One message this node sent to its group.
struct Kept {
    group_id: Arc<[u8]>,
    hash: MsgHash,
    msg_ts_ms: i64,
    body: Arc<[u8]>,
    /// The MLS credentials it went to.
    recipients: Vec<Vec<u8>>,
    /// The credentials it was resent to.
    resent_to: Vec<Vec<u8>>,
    kept_at_ms: i64,
}

/// Why a named message is not resent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotResent {
    /// Not kept: never sent here, given way, or past [`SENT_KEEP_TTL_MS`].
    Unknown,
    /// Kept, but it did not go to the member that names it.
    NotRecipient,
    /// Already resent to that member once.
    Repeat,
}

/// A message to resend: its stamp and body.
#[derive(Debug, Clone)]
pub(crate) struct Resend {
    pub(crate) msg_ts_ms: i64,
    pub(crate) body: Arc<[u8]>,
}

/// The sender's keep of its recent group messages.
#[derive(Default)]
pub(crate) struct SentKeep {
    entries: VecDeque<Kept>,
    bytes: usize,
}

impl SentKeep {
    /// Keep a message sent to `recipients`, named by `hash`.
    pub(crate) fn keep(
        &mut self,
        group_id: Arc<[u8]>,
        hash: MsgHash,
        msg_ts_ms: i64,
        body: Arc<[u8]>,
        recipients: Vec<Vec<u8>>,
        now_ms: i64,
    ) {
        self.expire(now_ms);
        let in_group = self
            .entries
            .iter()
            .filter(|k| k.group_id == group_id)
            .count();
        if in_group >= SENT_KEEP_PER_GROUP {
            let oldest = self
                .entries
                .iter()
                .position(|k| k.group_id == group_id)
                .expect("counted above");
            self.remove(oldest);
        }
        while !self.entries.is_empty() && self.bytes + body.len() > SENT_KEEP_BYTES_MAX {
            self.remove(0);
        }
        self.bytes += body.len();
        self.entries.push_back(Kept {
            group_id,
            hash,
            msg_ts_ms,
            body,
            recipients,
            resent_to: Vec::new(),
            kept_at_ms: now_ms,
        });
    }

    /// The message `hash` of `group_id` for the member `cred` that named it,
    /// marked resent to it; or why not.
    pub(crate) fn take_for(
        &mut self,
        group_id: &[u8],
        hash: &MsgHash,
        cred: &[u8],
        now_ms: i64,
    ) -> Result<Resend, NotResent> {
        self.expire(now_ms);
        let kept = self
            .entries
            .iter_mut()
            .find(|k| &*k.group_id == group_id && k.hash == *hash)
            .ok_or(NotResent::Unknown)?;
        if !kept.recipients.iter().any(|r| r == cred) {
            return Err(NotResent::NotRecipient);
        }
        if kept.resent_to.iter().any(|r| r == cred) {
            return Err(NotResent::Repeat);
        }
        kept.resent_to.push(cred.to_vec());
        Ok(Resend {
            msg_ts_ms: kept.msg_ts_ms,
            body: Arc::clone(&kept.body),
        })
    }

    /// Drop what is older than [`SENT_KEEP_TTL_MS`]; entries are in the
    /// order they were kept.
    pub(crate) fn expire(&mut self, now_ms: i64) {
        while self
            .entries
            .front()
            .is_some_and(|k| now_ms.saturating_sub(k.kept_at_ms) >= SENT_KEEP_TTL_MS)
        {
            self.remove(0);
        }
    }

    /// Messages kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn remove(&mut self, index: usize) {
        if let Some(k) = self.entries.remove(index) {
            self.bytes -= k.body.len();
        }
    }
}

/// The receiver's messages to name, by the member that carried them.
#[derive(Default)]
pub(crate) struct NackQueue {
    pending: Vec<(Address, Vec<u8>, MsgHash)>,
    /// Losses refused by the cap since the last [`Self::take`].
    dropped: usize,
}

impl NackQueue {
    /// Name `hash` of `group_id` to `carrier`. `false` when the queue is
    /// full and the loss stays unnamed; a hash already waiting is not added
    /// twice.
    pub(crate) fn push(&mut self, carrier: Address, group_id: &[u8], hash: MsgHash) -> bool {
        if self
            .pending
            .iter()
            .any(|(c, g, h)| *c == carrier && g == group_id && *h == hash)
        {
            return true;
        }
        if self.pending.len() >= NACK_QUEUE_MAX {
            self.dropped += 1;
            return false;
        }
        self.pending.push((carrier, group_id.to_vec(), hash));
        true
    }

    /// Everything waiting, as NACKs of at most [`MAX_GROUP_NACK_HASHES`]
    /// each, one carrier and one group per NACK, in the order of the losses;
    /// and how many losses the cap refused since the last take.
    pub(crate) fn take(&mut self) -> (Vec<(Address, GroupNack)>, usize) {
        let mut out: Vec<(Address, GroupNack)> = Vec::new();
        for (carrier, group_id, hash) in self.pending.drain(..) {
            match out.iter_mut().find(|(c, n)| {
                *c == carrier && n.group_id == group_id && n.hashes.len() < MAX_GROUP_NACK_HASHES
            }) {
                Some((_, nack)) => nack.hashes.push(hash),
                None => out.push((
                    carrier,
                    GroupNack {
                        group_id,
                        hashes: vec![hash],
                    },
                )),
            }
        }
        (out, std::mem::take(&mut self.dropped))
    }

    /// Messages waiting.
    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000_000;
    const ALICE: &[u8] = &[0xA1; 32];
    const BOB: &[u8] = &[0xB0; 32];
    const CAROL: &[u8] = &[0xC0; 32];

    fn gid(tag: u8) -> Arc<[u8]> {
        Arc::from(&[tag; 32][..])
    }

    fn keep_one(keep: &mut SentKeep, group: u8, hash: u8, len: usize, now: i64) {
        keep.keep(
            gid(group),
            [hash; GROUP_MSG_HASH_LEN],
            now - 1,
            Arc::from(vec![hash; len]),
            vec![ALICE.to_vec(), BOB.to_vec()],
            now,
        );
    }

    #[test]
    fn a_message_is_resent_once_and_only_to_a_recipient() {
        let mut keep = SentKeep::default();
        keep_one(&mut keep, 1, 7, 3, NOW);
        let hash = [7; GROUP_MSG_HASH_LEN];
        let resend = keep.take_for(&gid(1), &hash, BOB, NOW).expect("bob got it");
        assert_eq!(
            (resend.msg_ts_ms, &resend.body[..]),
            (NOW - 1, &[7u8; 3][..])
        );
        assert_eq!(
            keep.take_for(&gid(1), &hash, BOB, NOW).unwrap_err(),
            NotResent::Repeat
        );
        assert_eq!(
            keep.take_for(&gid(1), &hash, CAROL, NOW).unwrap_err(),
            NotResent::NotRecipient,
            "a later joiner gets no history"
        );
        assert_eq!(
            keep.take_for(&gid(2), &hash, BOB, NOW).unwrap_err(),
            NotResent::Unknown,
            "the hash is named per group"
        );
        assert!(keep.take_for(&gid(1), &hash, ALICE, NOW).is_ok());
    }

    #[test]
    fn a_kept_message_lives_its_ttl_and_no_longer() {
        let mut keep = SentKeep::default();
        keep_one(&mut keep, 1, 7, 3, NOW);
        let hash = [7; GROUP_MSG_HASH_LEN];
        let last = NOW + SENT_KEEP_TTL_MS - 1;
        assert!(keep.take_for(&gid(1), &hash, BOB, last).is_ok());
        assert_eq!(
            keep.take_for(&gid(1), &hash, ALICE, NOW + SENT_KEEP_TTL_MS)
                .unwrap_err(),
            NotResent::Unknown
        );
        assert_eq!((keep.len(), keep.bytes), (0, 0));
    }

    #[test]
    fn a_group_keeps_its_cap_and_the_oldest_gives_way() {
        let mut keep = SentKeep::default();
        for i in 0..=SENT_KEEP_PER_GROUP {
            keep_one(&mut keep, 1, i as u8, 1, NOW);
        }
        keep_one(&mut keep, 2, 0xFF, 1, NOW);
        assert_eq!(keep.len(), SENT_KEEP_PER_GROUP + 1);
        let first = [0; GROUP_MSG_HASH_LEN];
        assert_eq!(
            keep.take_for(&gid(1), &first, BOB, NOW).unwrap_err(),
            NotResent::Unknown
        );
        assert!(keep
            .take_for(&gid(1), &[1; GROUP_MSG_HASH_LEN], BOB, NOW)
            .is_ok());
        assert!(keep
            .take_for(&gid(2), &[0xFF; GROUP_MSG_HASH_LEN], BOB, NOW)
            .is_ok());
    }

    #[test]
    fn the_byte_cap_holds_across_groups() {
        let mut keep = SentKeep::default();
        let len = SENT_KEEP_BYTES_MAX / 4;
        for i in 0..5u8 {
            keep_one(&mut keep, i, i, len, NOW);
        }
        assert_eq!(keep.len(), 4);
        assert!(keep.bytes <= SENT_KEEP_BYTES_MAX);
        assert_eq!(
            keep.take_for(&gid(0), &[0; GROUP_MSG_HASH_LEN], BOB, NOW)
                .unwrap_err(),
            NotResent::Unknown,
            "the oldest gave way"
        );
    }

    #[test]
    fn the_opened_memory_forgets_the_oldest_past_its_cap() {
        let mut opened = Opened::default();
        let hash = |i: usize| {
            let mut h = [0; GROUP_MSG_HASH_LEN];
            h[..8].copy_from_slice(&(i as u64).to_be_bytes());
            h
        };
        for i in 0..=OPENED_MEMORY {
            opened.note(hash(i));
        }
        opened.note(hash(OPENED_MEMORY));
        assert!(!opened.contains(&hash(0)), "the oldest is forgotten");
        assert!(opened.contains(&hash(1)) && opened.contains(&hash(OPENED_MEMORY)));
        assert_eq!(opened.order.len(), OPENED_MEMORY, "a repeat takes no room");
    }

    #[test]
    fn the_queue_batches_by_carrier_and_group_and_caps() {
        let mut queue = NackQueue::default();
        let a = [0xAA; ADDRESS_LEN];
        let b = [0xBB; ADDRESS_LEN];
        for i in 0..=MAX_GROUP_NACK_HASHES as u8 {
            assert!(queue.push(a, &[1; 32], [i; GROUP_MSG_HASH_LEN]));
        }
        assert!(queue.push(a, &[1; 32], [0; GROUP_MSG_HASH_LEN]), "a repeat");
        assert!(queue.push(a, &[2; 32], [0; GROUP_MSG_HASH_LEN]));
        assert!(queue.push(b, &[1; 32], [0; GROUP_MSG_HASH_LEN]));
        assert_eq!(queue.len(), MAX_GROUP_NACK_HASHES + 3);
        let (nacks, dropped) = queue.take();
        assert_eq!(dropped, 0);
        let shape: Vec<(Address, u8, usize)> = nacks
            .iter()
            .map(|(c, n)| (*c, n.group_id[0], n.hashes.len()))
            .collect();
        assert_eq!(
            shape,
            [
                (a, 1, MAX_GROUP_NACK_HASHES),
                (a, 1, 1),
                (a, 2, 1),
                (b, 1, 1)
            ]
        );
        assert_eq!(queue.len(), 0);
        for i in 0..NACK_QUEUE_MAX {
            let mut hash = [0; GROUP_MSG_HASH_LEN];
            hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(queue.push(a, &[1; 32], hash));
        }
        assert!(!queue.push(b, &[1; 32], [0; GROUP_MSG_HASH_LEN]), "full");
        assert_eq!(queue.take().1, 1, "the refused loss is counted");
    }
}
