// SPDX-License-Identifier: Apache-2.0
//! TASK-770 (decision 2026-12-15, option B): the pulls of file
//! references that arrived while the store was locked.
//!
//! Under the lock the store cannot write a reference: `files` seals the
//! key, the name and the type under the DEK. The message goes into the
//! inbound spool sealed to the node's own identity, reference and all, and
//! that row is the only copy on the disk. The node reads the references out
//! of the spool ([`LockedRefs::scanned_to`] says how far it read) and pulls
//! them from what it holds here, in memory: the sender, the size, the key.
//! A restart under the lock reads the spool again; the progress is the
//! partial file's length ([`super::segments_held`]). The unlock drops all of
//! it: the drain writes the usual rows, which take up the pulled segments.

use std::collections::{HashMap, HashSet};

use min_crypto::file_seal::{FILE_ID_LEN, FILE_KEY_LEN};
use min_identity::ADDRESS_LEN;
use min_store::files::{FileTransfer, TransferState};
use zeroize::Zeroizing;

/// One pull whose reference waits in the spool.
pub struct LockedPull {
    /// The pull, as a store row would hold it.
    pub transfer: FileTransfer,
    /// The file key from the reference.
    pub key: Zeroizing<[u8; FILE_KEY_LEN]>,
}

/// The pulls of references read out of the spool under the lock.
#[derive(Default)]
pub struct LockedRefs {
    pulls: HashMap<[u8; FILE_ID_LEN], LockedPull>,
    /// Senders whose card was adopted under the lock (TASK-620): the drain
    /// may make them requests, so their files wait for a tap (TASK-581).
    requests: HashSet<[u8; ADDRESS_LEN]>,
    /// The last spool row read.
    scanned_to: i64,
}

impl LockedRefs {
    /// The last spool row read; the next read starts after it.
    pub fn scanned_to(&self) -> i64 {
        self.scanned_to
    }

    /// The spool row `id` is read.
    pub fn note_scanned(&mut self, id: i64) {
        self.scanned_to = self.scanned_to.max(id);
    }

    /// A card from `peer` was adopted under the lock.
    pub fn note_request(&mut self, peer: [u8; ADDRESS_LEN]) {
        self.requests.insert(peer);
    }

    /// Whether `peer`'s card was adopted under the lock.
    pub fn is_request(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.requests.contains(peer)
    }

    /// Hold `pull`, unless one of its file is held already (a copy of the
    /// message, or a second message naming the file).
    pub fn insert(&mut self, pull: LockedPull) -> bool {
        let file_id = pull.transfer.file_id;
        if self.pulls.contains_key(&file_id) {
            return false;
        }
        self.pulls.insert(file_id, pull);
        true
    }

    /// Whether the pull of `file_id` is held here.
    pub fn contains(&self, file_id: &[u8; FILE_ID_LEN]) -> bool {
        self.pulls.contains_key(file_id)
    }

    /// The pull of `file_id`, as a store row would give it.
    pub fn transfer(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<FileTransfer> {
        self.pulls.get(file_id).map(|p| p.transfer.clone())
    }

    /// The file key of `file_id`.
    pub fn key(&self, file_id: &[u8; FILE_ID_LEN]) -> Option<Zeroizing<[u8; FILE_KEY_LEN]>> {
        self.pulls.get(file_id).map(|p| p.key.clone())
    }

    /// The pulls with work left, oldest reference first.
    pub fn pending(&self) -> Vec<FileTransfer> {
        let mut out: Vec<_> = self
            .pulls
            .values()
            .map(|p| p.transfer.clone())
            .filter(|t| matches!(t.state, TransferState::Offered | TransferState::Downloading))
            .collect();
        out.sort_by_key(|t| t.file_id);
        out
    }

    /// Move the pull of `file_id` to `state`; a finished pull stays
    /// finished, as in the store. `false` when it is not held here.
    pub fn set_state(&mut self, file_id: &[u8; FILE_ID_LEN], state: TransferState) -> bool {
        let Some(pull) = self.pulls.get_mut(file_id) else {
            return false;
        };
        if pull.transfer.state != TransferState::Done {
            pull.transfer.state = state;
        }
        true
    }

    /// The pull of `file_id` wrote up to `next_segment`. `false` when it is
    /// not held here.
    pub fn advance(&mut self, file_id: &[u8; FILE_ID_LEN], next_segment: u64) -> bool {
        let Some(pull) = self.pulls.get_mut(file_id) else {
            return false;
        };
        pull.transfer.next_segment = pull.transfer.next_segment.max(next_segment);
        true
    }

    /// The partial file of `file_id` was lost: the pull starts over.
    /// `false` when it is not held here.
    pub fn restart(&mut self, file_id: &[u8; FILE_ID_LEN]) -> bool {
        let Some(pull) = self.pulls.get_mut(file_id) else {
            return false;
        };
        pull.transfer.next_segment = 0;
        true
    }

    /// Drop everything: the store is unlocked (its drain records the
    /// references), or no download runs under the lock.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}
