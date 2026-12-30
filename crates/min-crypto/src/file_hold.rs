// SPDX-License-Identifier: Apache-2.0
//! TASK-935: the keys that stand for the two correspondents of a file held
//! by a storage node, so the node is told neither of their addresses.
//!
//! - **Pull key** ([`pull_key`]): derived from the file key, which travels
//!   sealed in the message. Whoever got the message can show it; the node
//!   cannot turn it back into the file key.
//! - **Put key**: random, made by the sender for one upload; whoever shows
//!   it resumes that upload.
//!
//! The node keeps a commitment to each ([`pull_commit`], [`put_commit`]) and
//! compares what it is shown with it ([`crate::ct_eq`]).

use crate::file_seal::{FILE_ID_LEN, FILE_KEY_LEN};
use crate::hkdf_kdf;

/// Length of a pull key and of a put key.
pub const HOLD_KEY_LEN: usize = 32;
/// Length of a commitment to either key.
pub const HOLD_COMMIT_LEN: usize = 32;

/// HKDF info of [`pull_key`].
const PULL_KEY_INFO: &[u8] = b"min-file-hold-pull-key-v1";
/// HKDF info of [`pull_commit`].
const PULL_COMMIT_INFO: &[u8] = b"min-file-hold-pull-commit-v1";
/// HKDF info of [`put_commit`].
const PUT_COMMIT_INFO: &[u8] = b"min-file-hold-put-commit-v1";

/// The key that pulls the file `file_id`, sealed under `file_key`, from the
/// node that holds it.
pub fn pull_key(file_key: &[u8; FILE_KEY_LEN], file_id: &[u8; FILE_ID_LEN]) -> [u8; HOLD_KEY_LEN] {
    *hkdf_kdf::derive_array(file_key, Some(file_id), PULL_KEY_INFO)
}

/// The commitment to a pull `key`, given to the node with the upload.
pub fn pull_commit(key: &[u8; HOLD_KEY_LEN]) -> [u8; HOLD_COMMIT_LEN] {
    *hkdf_kdf::derive_array(key, None, PULL_COMMIT_INFO)
}

/// The commitment to a put `key`, kept by the node in its place.
pub fn put_commit(key: &[u8; HOLD_KEY_LEN]) -> [u8; HOLD_COMMIT_LEN] {
    *hkdf_kdf::derive_array(key, None, PUT_COMMIT_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; FILE_KEY_LEN] = [0x11; FILE_KEY_LEN];
    const ID: [u8; FILE_ID_LEN] = [0x22; FILE_ID_LEN];

    /// The pull key is bound to the file key and to the file, and is not
    /// the file key itself.
    #[test]
    fn a_pull_key_belongs_to_one_file_and_is_not_its_key() {
        let key = pull_key(&KEY, &ID);
        assert_eq!(key, pull_key(&KEY, &ID));
        assert_ne!(key, pull_key(&[0x12; FILE_KEY_LEN], &ID));
        assert_ne!(key, pull_key(&KEY, &[0x23; FILE_ID_LEN]));
        assert_ne!(key, KEY);
    }

    /// One key gives different commitments in its two roles, and neither is
    /// the key: a commitment read off the node opens nothing.
    #[test]
    fn commitments_differ_by_role_and_are_not_the_key() {
        let key = [0x33; HOLD_KEY_LEN];
        assert_ne!(pull_commit(&key), put_commit(&key));
        assert_ne!(pull_commit(&key), key);
        assert_ne!(put_commit(&key), key);
        assert_ne!(pull_commit(&key), pull_commit(&[0x34; HOLD_KEY_LEN]));
    }
}
