// SPDX-License-Identifier: Apache-2.0
//! TASK-336: files this device
//! uploads to a propagation node for a recipient who is away, one row per
//! file in `file_uploads`. The node keeps where the upload stands
//! (`pn_files`) and tells it on every question, so this row keeps only
//! whether the upload still has work.
//!
//! The row is written with the reference that names the node, and it is
//! what names the node again when a queued message is rebuilt: the wire
//! keeps its bytes. It waits until the message goes through the node or
//! the user taps upload.

use min_crypto::file_hold::{HOLD_COMMIT_LEN, HOLD_KEY_LEN};
use min_crypto::file_seal::FILE_ID_LEN;
use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use super::corrupt;
use crate::{Result, Store};

/// Where an upload stands (`file_uploads.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    /// Named in the reference; not started: the message has not gone
    /// through the node, or the user uploads by hand.
    Waiting,
    /// Uploading, or waiting for the node to be reachable.
    Pending,
    /// The node holds the whole file.
    OnNode,
    /// The node would not take it: off, too big, full, or the id taken.
    Refused,
    /// No longer wanted: the recipient pulled the file directly, or the
    /// user stopped it.
    Cancelled,
}

impl UploadState {
    pub(crate) fn code(self) -> i64 {
        match self {
            Self::Pending => 0,
            Self::OnNode => 1,
            Self::Refused => 2,
            Self::Cancelled => 3,
            Self::Waiting => 4,
        }
    }

    fn of(code: i64) -> Option<Self> {
        Some(match code {
            0 => Self::Pending,
            1 => Self::OnNode,
            2 => Self::Refused,
            3 => Self::Cancelled,
            4 => Self::Waiting,
            _ => return None,
        })
    }
}

/// TASK-935: what an upload shows its node in place of the two addresses
/// (`min_crypto::file_hold`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadClaim {
    /// The random key that resumes the upload.
    pub put_key: [u8; HOLD_KEY_LEN],
    /// Commitment to the key that pulls the file.
    pub pull_commit: [u8; HOLD_COMMIT_LEN],
}

impl std::fmt::Debug for UploadClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UploadClaim(..)")
    }
}

/// One upload, with the size and chunk length of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUpload {
    /// The file uploaded.
    pub file_id: [u8; FILE_ID_LEN],
    /// The `lxmf.delivery` address the file went to.
    pub recipient: [u8; ADDRESS_LEN],
    /// The propagation node, by its propagation address.
    pub node: [u8; ADDRESS_LEN],
    /// Where the upload stands.
    pub state: UploadState,
    /// Plaintext size of the file.
    pub size: u64,
    /// Plaintext chunk length of the file.
    pub chunk_len: u32,
    /// What it shows the node; `None` for an upload recorded before
    /// TASK-935, which no node takes.
    pub claim: Option<UploadClaim>,
}

const UPLOAD_COLS: &str = "u.file_id, u.recipient, u.node, u.state, f.size, f.chunk_len, \
     u.put_key, u.pull_commit FROM file_uploads u JOIN files f ON f.file_id = u.file_id";

type UploadRow = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    u32,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn upload_of(r: &rusqlite::Row) -> rusqlite::Result<UploadRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
    ))
}

fn decode(row: UploadRow) -> Result<FileUpload> {
    let (file_id, recipient, node, state, size, chunk_len, put_key, pull_commit) = row;
    let claim = match (put_key, pull_commit) {
        (Some(put_key), Some(pull_commit)) => Some(UploadClaim {
            put_key: put_key
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_uploads.put_key width"))?,
            pull_commit: pull_commit
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_uploads.pull_commit width"))?,
        }),
        _ => None,
    };
    Ok(FileUpload {
        file_id: file_id
            .as_slice()
            .try_into()
            .map_err(|_| corrupt("file_uploads.file_id width"))?,
        recipient: recipient
            .as_slice()
            .try_into()
            .map_err(|_| corrupt("file_uploads.recipient width"))?,
        node: node
            .as_slice()
            .try_into()
            .map_err(|_| corrupt("file_uploads.node width"))?,
        state: UploadState::of(state).ok_or_else(|| corrupt("file_uploads.state"))?,
        size: size as u64,
        chunk_len,
        claim,
    })
}

impl Store {
    /// Record that `file_id`, sent to `recipient`, names `node` as its
    /// holder, with the `claim` it shows that node; the upload waits for [`Store::file_upload_start`].
    /// `Ok(false)` when an upload of the file is already recorded: one node
    /// per file. The file's row must exist.
    pub fn file_upload_add(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        recipient: &[u8; ADDRESS_LEN],
        node: &[u8; ADDRESS_LEN],
        claim: &UploadClaim,
        now_ms: i64,
    ) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO file_uploads \
             (file_id, recipient, node, state, updated_at_ms, put_key, pull_commit) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &file_id[..],
                &recipient[..],
                &node[..],
                UploadState::Waiting.code(),
                now_ms,
                &claim.put_key[..],
                &claim.pull_commit[..]
            ],
        )?;
        Ok(inserted == 1)
    }

    /// The node named as the holder of `file_id` sent to `recipient`;
    /// `Ok(None)` when the file names none for that recipient.
    pub fn file_upload_holder(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        recipient: &[u8; ADDRESS_LEN],
    ) -> Result<Option<[u8; ADDRESS_LEN]>> {
        Ok(self
            .file_upload(file_id)?
            .filter(|u| u.recipient == *recipient)
            .map(|u| u.node))
    }

    /// Start the waiting upload of `file_id`. `Ok(false)` when there is no
    /// such upload or it is not waiting.
    pub fn file_upload_start(&self, file_id: &[u8; FILE_ID_LEN], now_ms: i64) -> Result<bool> {
        self.move_upload(
            file_id,
            &[UploadState::Waiting],
            UploadState::Pending,
            now_ms,
        )
    }

    /// Cancel the upload of `file_id` while it has not ended. `Ok(false)`
    /// when there is no such upload or it has ended.
    pub fn file_upload_cancel(&self, file_id: &[u8; FILE_ID_LEN], now_ms: i64) -> Result<bool> {
        self.move_upload(
            file_id,
            &[UploadState::Waiting, UploadState::Pending],
            UploadState::Cancelled,
            now_ms,
        )
    }

    fn move_upload(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        from: &[UploadState],
        to: UploadState,
        now_ms: i64,
    ) -> Result<bool> {
        let mut changed = 0;
        for state in from {
            changed += self.conn.execute(
                "UPDATE file_uploads SET state = ?2, updated_at_ms = ?3 \
                 WHERE file_id = ?1 AND state = ?4",
                params![&file_id[..], to.code(), now_ms, state.code()],
            )?;
        }
        Ok(changed == 1)
    }

    /// The upload of `file_id`; `Ok(None)` when there is none.
    pub fn file_upload(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<Option<FileUpload>> {
        self.conn
            .query_row(
                &format!("SELECT {UPLOAD_COLS} WHERE u.file_id = ?1"),
                params![&file_id[..]],
                upload_of,
            )
            .optional()?
            .map(decode)
            .transpose()
    }

    /// The uploads with work left, oldest first.
    pub fn file_uploads_pending(&self) -> Result<Vec<FileUpload>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {UPLOAD_COLS} WHERE u.state = ?1 ORDER BY u.updated_at_ms, u.file_id"
        ))?;
        let rows = stmt
            .query_map(params![UploadState::Pending.code()], upload_of)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(decode).collect()
    }

    /// Move the upload of `file_id` to `state`; only a pending one moves.
    /// `Ok(false)` when there is no such upload or it is not pending.
    pub fn file_upload_set(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        state: UploadState,
        now_ms: i64,
    ) -> Result<bool> {
        self.move_upload(file_id, &[UploadState::Pending], state, now_ms)
    }
}

#[cfg(test)]
mod tests;
