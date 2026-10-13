// SPDX-License-Identifier: Apache-2.0
//! Hold buffer for group catch-ups at X (`plans/pq-pair-envelope.md` §5,
//! step 5): a catch-up from a sender that is not yet a leaf of a group held
//! here waits for the Commit that makes it one.
//!
//! The caller holds only for a group this node has; a group it lacks opens
//! nothing here. The buffer is bounded per node, per group and per sender.
//! Over a bound the victim is chosen lexicographically within the bound's
//! scope: the least trusted sender, then the sender with the largest share,
//! then the oldest message. Entries expire [`GROUP_CATCHUP_HOLD_TTL_MS`]
//! after they were held. The buffer lives in memory only: a restart loses
//! it, as it loses the MLS buffer of messages ahead of a Commit.

use min_identity::ADDRESS_LEN;
use min_ratchet::pair_registry::SenderTrust;

use crate::group::session::OUTSTANDING_EXPIRE_MS;

/// Bytes held per node. An assumption, not a derivation (§11).
pub const GROUP_CATCHUP_HOLD_BYTES_MAX: usize = 4 * 1024 * 1024;
/// Bytes held per group.
pub const GROUP_CATCHUP_HOLD_PER_GROUP: usize = 512 * 1024;
/// Bytes held per sender.
pub const GROUP_CATCHUP_HOLD_PER_SENDER: usize = 128 * 1024;
/// Life of a held entry: the Commit it waits for is retried no longer.
pub const GROUP_CATCHUP_HOLD_TTL_MS: i64 = OUTSTANDING_EXPIRE_MS;

/// One held message of a catch-up.
pub(crate) struct HeldCatchup {
    pub(crate) group_id: Vec<u8>,
    /// The sender's Ed25519 key: its leaf is what the release waits for.
    pub(crate) sender_key: Vec<u8>,
    /// Dest that carried the catch-up; the author shown falls back to it.
    pub(crate) source: [u8; ADDRESS_LEN],
    pub(crate) msg_ts_ms: i64,
    pub(crate) body: Vec<u8>,
    trust: SenderTrust,
    held_at_ms: i64,
    seq: u64,
}

impl HeldCatchup {
    pub(crate) fn new(
        group_id: &[u8],
        sender_key: &[u8],
        source: [u8; ADDRESS_LEN],
        trust: SenderTrust,
        msg_ts_ms: i64,
        body: Vec<u8>,
    ) -> Self {
        Self {
            group_id: group_id.to_vec(),
            sender_key: sender_key.to_vec(),
            source,
            msg_ts_ms,
            body,
            trust,
            held_at_ms: 0,
            seq: 0,
        }
    }

    /// Memory the entry charges against the bounds.
    fn charge(&self) -> usize {
        self.group_id.len() + self.sender_key.len() + ADDRESS_LEN + 8 + self.body.len()
    }
}

/// Entries pushed out by [`CatchupHold::hold`], by what decided the victim.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HoldEvictions {
    /// A stranger's entry.
    pub(crate) stranger: u64,
    /// A known sender's entry, other than the new entry's sender.
    pub(crate) share: u64,
    /// An older entry of the new entry's own sender, or the new entry.
    pub(crate) age: u64,
}

/// Where a bound is over.
#[derive(Clone, Copy)]
enum Scope<'a> {
    Sender(&'a [u8]),
    Group(&'a [u8]),
    Node,
}

impl Scope<'_> {
    fn covers(&self, entry: &HeldCatchup) -> bool {
        match self {
            Scope::Sender(key) => entry.sender_key == *key,
            Scope::Group(group_id) => entry.group_id == *group_id,
            Scope::Node => true,
        }
    }
}

/// The held catch-ups of this node, in the order they were held.
#[derive(Default)]
pub(crate) struct CatchupHold {
    held: Vec<HeldCatchup>,
    next_seq: u64,
}

fn trust_rank(trust: SenderTrust) -> u8 {
    match trust {
        SenderTrust::Stranger => 0,
        SenderTrust::CoMember => 1,
        SenderTrust::Contact => 2,
    }
}

impl CatchupHold {
    /// Hold `entry` at `now_ms`, then push out entries until every bound
    /// holds again. The new entry itself can be the one pushed out.
    pub(crate) fn hold(&mut self, mut entry: HeldCatchup, now_ms: i64) -> HoldEvictions {
        entry.held_at_ms = now_ms;
        entry.seq = self.next_seq;
        self.next_seq += 1;
        let sender_key = entry.sender_key.clone();
        let group_id = entry.group_id.clone();
        self.held.push(entry);
        let mut evictions = HoldEvictions::default();
        while let Some(scope) = self.over(&sender_key, &group_id) {
            let Some(victim) = self.victim(scope) else {
                break;
            };
            let gone = self.held.remove(victim);
            if gone.trust == SenderTrust::Stranger {
                evictions.stranger += 1;
            } else if gone.sender_key != sender_key {
                evictions.share += 1;
            } else {
                evictions.age += 1;
            }
        }
        evictions
    }

    /// The first bound the last hold broke, narrowest first.
    fn over<'a>(&self, sender_key: &'a [u8], group_id: &'a [u8]) -> Option<Scope<'a>> {
        [
            (Scope::Sender(sender_key), GROUP_CATCHUP_HOLD_PER_SENDER),
            (Scope::Group(group_id), GROUP_CATCHUP_HOLD_PER_GROUP),
            (Scope::Node, GROUP_CATCHUP_HOLD_BYTES_MAX),
        ]
        .into_iter()
        .find(|(scope, cap)| self.bytes_in(*scope) > *cap)
        .map(|(scope, _)| scope)
    }

    fn bytes_in(&self, scope: Scope<'_>) -> usize {
        self.held
            .iter()
            .filter(|entry| scope.covers(entry))
            .map(HeldCatchup::charge)
            .sum()
    }

    /// Index of the entry to push out of `scope`: least trusted sender,
    /// then largest share of the scope, then oldest.
    fn victim(&self, scope: Scope<'_>) -> Option<usize> {
        let share = |key: &[u8]| -> usize {
            self.held
                .iter()
                .filter(|entry| scope.covers(entry) && entry.sender_key == key)
                .map(HeldCatchup::charge)
                .sum()
        };
        self.held
            .iter()
            .enumerate()
            .filter(|(_, entry)| scope.covers(entry))
            .min_by_key(|(_, entry)| {
                (
                    trust_rank(entry.trust),
                    std::cmp::Reverse(share(&entry.sender_key)),
                    entry.seq,
                )
            })
            .map(|(index, _)| index)
    }

    /// Take the entries of `group_id` whose sender `is_member` now admits;
    /// the rest keep waiting.
    pub(crate) fn release(
        &mut self,
        group_id: &[u8],
        mut is_member: impl FnMut(&[u8]) -> bool,
    ) -> Vec<HeldCatchup> {
        let (released, kept) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|entry| entry.group_id == group_id && is_member(&entry.sender_key));
        self.held = kept;
        released
    }

    /// Drop the entries held longer than [`GROUP_CATCHUP_HOLD_TTL_MS`];
    /// returns how many.
    pub(crate) fn expire(&mut self, now_ms: i64) -> usize {
        let before = self.held.len();
        self.held
            .retain(|entry| now_ms.saturating_sub(entry.held_at_ms) < GROUP_CATCHUP_HOLD_TTL_MS);
        before - self.held.len()
    }

    /// Drop the entries of a group this node left; returns how many.
    pub(crate) fn drop_group(&mut self, group_id: &[u8]) -> usize {
        let before = self.held.len();
        self.held.retain(|entry| entry.group_id != group_id);
        before - self.held.len()
    }

    /// Bytes held for `group_id`.
    pub(crate) fn group_bytes(&self, group_id: &[u8]) -> usize {
        self.bytes_in(Scope::Group(group_id))
    }

    /// Bytes held in all.
    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.bytes_in(Scope::Node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &[u8] = &[0xE1; 32];
    const KIB: usize = 1024;

    fn key(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    fn entry(group_id: &[u8], sender: u8, trust: SenderTrust, len: usize) -> HeldCatchup {
        HeldCatchup::new(
            group_id,
            &key(sender),
            [sender; ADDRESS_LEN],
            trust,
            1,
            vec![0; len],
        )
    }

    fn senders(hold: &CatchupHold) -> Vec<u8> {
        hold.held.iter().map(|entry| entry.sender_key[0]).collect()
    }

    /// A body whose entry charges exactly `bytes`.
    fn body_for(bytes: usize) -> usize {
        bytes - (32 + 32 + ADDRESS_LEN + 8)
    }

    #[test]
    fn a_stranger_goes_before_a_contact_with_a_larger_share() {
        let mut hold = CatchupHold::default();
        hold.hold(entry(G, 1, SenderTrust::Contact, body_for(100 * KIB)), 0);
        for sender in 2..=5 {
            hold.hold(
                entry(G, sender, SenderTrust::Stranger, body_for(100 * KIB)),
                0,
            );
        }
        let evictions = hold.hold(entry(G, 6, SenderTrust::Stranger, body_for(100 * KIB)), 0);
        assert_eq!(evictions.stranger, 1);
        assert_eq!(senders(&hold), vec![1, 3, 4, 5, 6], "the oldest stranger");
        assert!(hold.group_bytes(G) <= GROUP_CATCHUP_HOLD_PER_GROUP);
    }

    #[test]
    fn within_a_class_the_largest_share_goes_first() {
        let mut hold = CatchupHold::default();
        hold.hold(entry(G, 1, SenderTrust::Contact, body_for(8 * KIB)), 0);
        for _ in 0..4 {
            hold.hold(entry(G, 2, SenderTrust::Contact, body_for(120 * KIB)), 0);
        }
        // Sender 2 is over its own bound after the second entry.
        assert_eq!(senders(&hold), vec![1, 2]);
        for sender in 3..=5 {
            hold.hold(
                entry(G, sender, SenderTrust::Contact, body_for(120 * KIB)),
                0,
            );
        }
        let evictions = hold.hold(entry(G, 6, SenderTrust::Contact, body_for(120 * KIB)), 0);
        assert_eq!(
            evictions,
            HoldEvictions {
                stranger: 0,
                share: 1,
                age: 0
            }
        );
        assert_eq!(senders(&hold), vec![1, 3, 4, 5, 6], "sender 2 was oldest");
    }

    #[test]
    fn a_sender_over_its_bound_loses_its_oldest() {
        let mut hold = CatchupHold::default();
        let mut first = entry(G, 1, SenderTrust::Contact, body_for(64 * KIB));
        first.msg_ts_ms = 10;
        hold.hold(first, 0);
        hold.hold(entry(G, 1, SenderTrust::Contact, body_for(64 * KIB)), 0);
        let evictions = hold.hold(entry(G, 1, SenderTrust::Contact, body_for(KIB)), 0);
        assert_eq!(evictions.age, 1);
        assert!(hold.held.iter().all(|entry| entry.msg_ts_ms != 10));
    }

    #[test]
    fn the_node_bound_spans_groups() {
        let mut hold = CatchupHold::default();
        for group in 0..9u8 {
            for sender in 0..4u8 {
                hold.hold(
                    entry(
                        &[group; 32],
                        group * 4 + sender,
                        SenderTrust::Contact,
                        body_for(120 * KIB),
                    ),
                    0,
                );
            }
        }
        assert!(hold.total_bytes() <= GROUP_CATCHUP_HOLD_BYTES_MAX);
        assert!(hold.group_bytes(&[8; 32]) > 0, "the newest group kept");
    }

    #[test]
    fn release_takes_members_of_the_group_only() {
        let mut hold = CatchupHold::default();
        hold.hold(entry(G, 1, SenderTrust::Contact, 10), 0);
        hold.hold(entry(G, 2, SenderTrust::Contact, 10), 0);
        hold.hold(entry(&[0xE2; 32], 1, SenderTrust::Contact, 10), 0);
        let released = hold.release(G, |sender_key| sender_key == key(1));
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].group_id, G);
        assert_eq!(senders(&hold), vec![2, 1]);
    }

    #[test]
    fn entries_expire_after_the_ttl_and_with_their_group() {
        let mut hold = CatchupHold::default();
        hold.hold(entry(G, 1, SenderTrust::Contact, 10), 0);
        hold.hold(entry(G, 2, SenderTrust::Contact, 10), 1);
        hold.hold(entry(&[0xE2; 32], 3, SenderTrust::Contact, 10), 1);
        assert_eq!(hold.expire(GROUP_CATCHUP_HOLD_TTL_MS - 1), 0);
        assert_eq!(hold.expire(GROUP_CATCHUP_HOLD_TTL_MS), 1);
        assert_eq!(hold.drop_group(G), 1);
        assert_eq!(senders(&hold), vec![3]);
    }
}
