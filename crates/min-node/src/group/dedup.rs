// SPDX-License-Identifier: Apache-2.0
//! First layer of group message dedup (`plans/pq-pair-envelope.md` §5,
//! step 5): the messages this process has delivered, checked before the
//! store's UNIQUE on every path that emits `GroupMessageReceived`.
//!
//! It holds in both store states. A locked store refuses the insert, so the
//! UNIQUE sees nothing, and a lock can come and go while the node runs
//! (APPLOCK): a message taken on one side of it and repeated on the other
//! would otherwise surface twice. The UNIQUE is the second layer, for a
//! restart.
//!
//! An entry is a keyed digest of `(group_id, sender_key, msg_ts_ms, body)`
//! under a key drawn per process, so the set names no plaintext. The sender is
//! named by its signature key, not by the author dest shown: that dest can be
//! the carrier's, and two copies of one message can come by two carriers.

use std::collections::{HashSet, VecDeque};

use zeroize::Zeroizing;

use crate::group::app::GROUP_CATCHUP_MAX_AGE_MS;

/// Entries kept. A copy is taken at most `GROUP_CATCHUP_MAX_AGE_MS` after
/// its stamp, so an entry needs to live that long: 65 536 entries hold 49 h
/// of incoming group traffic up to 0.37 messages a second.
pub const GROUP_DEDUP_MEM_MAX: usize = 65_536;

/// HKDF info of the per-process key.
const DEDUP_MEM_INFO: &[u8] = b"min-node-group-dedup-mem-v1";

/// Digest bytes kept per entry: collisions among 2^16 entries are 2^-96.
const ENTRY_LEN: usize = 16;

type Entry = [u8; ENTRY_LEN];

/// What [`GroupDedup::sight`] saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sighting {
    /// Not seen before; now remembered. `evicted_young`: making room pushed
    /// out an entry younger than `GROUP_CATCHUP_MAX_AGE_MS`, so a late copy
    /// of that message would pass this layer.
    New {
        /// Making room evicted an entry younger than the catch-up age.
        evicted_young: bool,
    },
    /// Seen before: no row, no event.
    Repeat,
}

/// The set of delivered group messages, oldest pushed out first.
pub struct GroupDedup {
    key: Zeroizing<[u8; 32]>,
    seen: HashSet<Entry>,
    /// `(entry, remembered_at_ms)` in insertion order.
    order: VecDeque<(Entry, i64)>,
    cap: usize,
}

impl Default for GroupDedup {
    fn default() -> Self {
        Self::with_capacity(GROUP_DEDUP_MEM_MAX)
    }
}

impl GroupDedup {
    /// A set of `cap` entries under a fresh random key.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            key: Zeroizing::new(rand::random()),
            seen: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Remember the message unless it is already remembered.
    pub fn sight(
        &mut self,
        group_id: &[u8],
        sender_key: &[u8],
        msg_ts_ms: i64,
        body: &[u8],
        now_ms: i64,
    ) -> Sighting {
        let entry = self.entry(group_id, sender_key, msg_ts_ms, body);
        if self.seen.contains(&entry) {
            return Sighting::Repeat;
        }
        let mut evicted_young = false;
        while self.order.len() >= self.cap.max(1) {
            let Some((old, at_ms)) = self.order.pop_front() else {
                break;
            };
            self.seen.remove(&old);
            evicted_young |= now_ms.saturating_sub(at_ms) < GROUP_CATCHUP_MAX_AGE_MS;
        }
        self.seen.insert(entry);
        self.order.push_back((entry, now_ms));
        Sighting::New { evicted_young }
    }

    fn entry(&self, group_id: &[u8], sender_key: &[u8], msg_ts_ms: i64, body: &[u8]) -> Entry {
        // Length-prefixed group_id and sender_key: the fields cannot slide
        // into each other.
        let mut data = Vec::with_capacity(8 + group_id.len() + sender_key.len() + 8 + body.len());
        data.extend_from_slice(&(group_id.len() as u32).to_be_bytes());
        data.extend_from_slice(group_id);
        data.extend_from_slice(&(sender_key.len() as u32).to_be_bytes());
        data.extend_from_slice(sender_key);
        data.extend_from_slice(&msg_ts_ms.to_be_bytes());
        data.extend_from_slice(body);
        let digest = min_crypto::at_rest::keyed_digest(&self.key, DEDUP_MEM_INFO, &data);
        let mut entry = [0; ENTRY_LEN];
        entry.copy_from_slice(&digest[..ENTRY_LEN]);
        entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &[u8] = &[0xE1; 32];
    const A: &[u8] = &[0xA1; 32];
    const HOUR_MS: i64 = 60 * 60 * 1000;

    #[test]
    fn a_message_is_new_once() {
        let mut dedup = GroupDedup::default();
        let new = Sighting::New {
            evicted_young: false,
        };
        assert_eq!(dedup.sight(G, A, 5, b"hi", 0), new);
        assert_eq!(dedup.sight(G, A, 5, b"hi", 1), Sighting::Repeat);
        assert_eq!(dedup.sight(G, A, 5, b"hi!", 1), new, "body");
        assert_eq!(dedup.sight(G, A, 6, b"hi", 1), new, "stamp");
        assert_eq!(dedup.sight(G, &[0xB0; 32], 5, b"hi", 1), new, "sender");
        assert_eq!(dedup.sight(&[0xE2; 32], A, 5, b"hi", 1), new, "group");
        // One byte moved from the key into the group id.
        assert_eq!(dedup.sight(&[0xE1; 33], &[0xA1; 31], 5, b"hi", 1), new);
    }

    #[test]
    fn the_oldest_goes_first_and_a_young_one_is_counted() {
        let mut dedup = GroupDedup::with_capacity(2);
        dedup.sight(G, A, 1, b"one", 0);
        dedup.sight(G, A, 2, b"two", HOUR_MS);
        assert_eq!(
            dedup.sight(G, A, 3, b"three", 2 * HOUR_MS),
            Sighting::New {
                evicted_young: true
            },
            "\"one\" was 2 h old"
        );
        assert_eq!(dedup.sight(G, A, 2, b"two", 2 * HOUR_MS), Sighting::Repeat);
        assert_eq!(
            dedup.sight(G, A, 4, b"four", 60 * HOUR_MS),
            Sighting::New {
                evicted_young: false
            },
            "\"two\" was 59 h old"
        );
        assert_eq!(
            dedup.sight(G, A, 1, b"one", 60 * HOUR_MS),
            Sighting::New {
                evicted_young: false
            },
            "pushed out, so new again; \"three\" was 58 h old"
        );
    }
}
