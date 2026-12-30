// SPDX-License-Identifier: Apache-2.0
//! TASK-333: files this device pulls, one row per
//! file in `file_transfers`. The node decides; the row only remembers where
//! the pull stands, so a restart or a broken Link resumes at
//! `next_segment`.
//!
//! The content arrives into `<file_id hex>.pull` beside the sealed files and
//! is renamed to `.mnf` when the last segment is verified; until then
//! [`Store::file_read`] finds no file. Writing the partial file is the
//! caller's (file I/O off the node loop); the paths come from here.

use std::path::{Path, PathBuf};

use min_crypto::file_hold::HOLD_KEY_LEN;
use min_crypto::file_seal::FILE_ID_LEN;
use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use super::{corrupt, hex_id, sealed_path, PULLING_EXT};
use crate::{Result, Store};

/// Where a pull stands (`file_transfers.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferState {
    /// Recorded with its message; the download policy has not decided.
    Offered,
    /// Over the auto-download threshold: waits for the user's tap.
    AskToDownload,
    /// Being pulled, segment by segment.
    Downloading,
    /// The measured rate makes it slow: waits for the user's "continue".
    AskSlow,
    /// Every segment verified; the file reads.
    Done,
    /// Over this device's limit, or the sender would not serve it.
    Refused,
}

impl TransferState {
    pub(super) fn code(self) -> i64 {
        match self {
            Self::Offered => 0,
            Self::AskToDownload => 1,
            Self::Downloading => 2,
            Self::AskSlow => 3,
            Self::Done => 4,
            Self::Refused => 5,
        }
    }

    fn of(code: i64) -> Option<Self> {
        Some(match code {
            0 => Self::Offered,
            1 => Self::AskToDownload,
            2 => Self::Downloading,
            3 => Self::AskSlow,
            4 => Self::Done,
            5 => Self::Refused,
            _ => return None,
        })
    }
}

/// One pull, with the size and chunk length of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransfer {
    /// The file pulled.
    pub file_id: [u8; FILE_ID_LEN],
    /// The `lxmf.delivery` address whose message referred to it: the one
    /// that serves it.
    pub peer: [u8; ADDRESS_LEN],
    /// Where the pull stands.
    pub state: TransferState,
    /// The first segment not yet written and verified.
    pub next_segment: u64,
    /// The user said to continue a slow download.
    pub slow_accepted: bool,
    /// Plaintext size of the file.
    pub size: u64,
    /// Plaintext chunk length of the file.
    pub chunk_len: u32,
    /// TASK-336: the propagation node the sender named to hold the file; a
    /// pull the sender cannot answer goes there.
    pub holder: Option<TransferHolder>,
}

/// TASK-336: the node that holds the file of a pull.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransferHolder {
    /// The node, by its propagation address.
    pub node: [u8; ADDRESS_LEN],
    /// TASK-935: what the node serves the file for.
    pub pull_key: [u8; HOLD_KEY_LEN],
}

/// The key stays out of logs.
impl std::fmt::Debug for TransferHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferHolder")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

/// The sealed file `file_id` in `dir`, once complete.
pub fn sealed_file_path(dir: &Path, file_id: &[u8; FILE_ID_LEN]) -> PathBuf {
    sealed_path(dir, file_id)
}

/// The partial file of a pull of `file_id` in `dir`.
pub fn pulling_file_path(dir: &Path, file_id: &[u8; FILE_ID_LEN]) -> PathBuf {
    dir.join(format!("{}.{PULLING_EXT}", hex_id(file_id)))
}

const TRANSFER_COLS: &str = "t.file_id, t.peer, t.state, t.next_segment, t.slow_accepted, \
     f.size, f.chunk_len, t.holder, t.pull_key \
     FROM file_transfers t JOIN files f ON f.file_id = t.file_id";

/// A `file_transfers` row as SQLite gives it, before [`decode`] checks it.
type TransferRow = (
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    bool,
    i64,
    u32,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn transfer_of(r: &rusqlite::Row) -> rusqlite::Result<TransferRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
    ))
}

fn decode(row: TransferRow) -> Result<FileTransfer> {
    let (file_id, peer, state, next_segment, slow_accepted, size, chunk_len, node, pull_key) = row;
    let holder = match (node, pull_key) {
        (Some(node), Some(pull_key)) => Some(TransferHolder {
            node: node
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_transfers.holder width"))?,
            pull_key: pull_key
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_transfers.pull_key width"))?,
        }),
        _ => None,
    };
    Ok(FileTransfer {
        file_id: file_id
            .as_slice()
            .try_into()
            .map_err(|_| corrupt("file_transfers.file_id width"))?,
        peer: peer
            .as_slice()
            .try_into()
            .map_err(|_| corrupt("file_transfers.peer width"))?,
        state: TransferState::of(state).ok_or_else(|| corrupt("file_transfers.state"))?,
        next_segment: next_segment as u64,
        slow_accepted,
        size: size as u64,
        chunk_len,
        holder,
    })
}

impl Store {
    /// Record that `peer` offered `file_id` (its message referred to it),
    /// naming `holder` as the node that keeps it while `peer` is away.
    /// `Ok(true)` when recorded now; `Ok(false)` when a pull of the file is
    /// already recorded, whoever offered it, or the file is already held
    /// whole (this device sealed it, or pulled it before). The file's row
    /// must exist.
    pub fn file_transfer_offer(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        peer: &[u8; ADDRESS_LEN],
        holder: Option<&TransferHolder>,
        now_ms: i64,
    ) -> Result<bool> {
        if let Ok(dir) = self.files_dir() {
            if sealed_path(&dir, file_id).exists() {
                return Ok(false);
            }
        }
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO file_transfers \
             (file_id, peer, state, updated_at_ms, holder, pull_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &file_id[..],
                &peer[..],
                TransferState::Offered.code(),
                now_ms,
                holder.map(|h| &h.node[..]),
                holder.map(|h| &h.pull_key[..])
            ],
        )?;
        if inserted == 1 {
            self.file_offered.set(true);
        }
        Ok(inserted == 1)
    }

    /// TASK-770: a file reference went into the spool under the lock; the
    /// node reads it from there at its next step, as it starts an offered
    /// pull ([`Self::take_file_offered`]).
    pub fn note_file_offered(&self) {
        self.file_offered.set(true);
    }

    /// TASK-770: the pull of `file_id` ended under the lock, before the
    /// store had its row: record it done, `segments` written, as a pull
    /// that ended unlocked leaves it. `Ok(false)` when a pull of the file is
    /// already recorded. The file's row must exist.
    pub fn file_transfer_record_done(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        peer: &[u8; ADDRESS_LEN],
        holder: Option<&TransferHolder>,
        segments: u64,
        now_ms: i64,
    ) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO file_transfers \
             (file_id, peer, state, next_segment, updated_at_ms, holder, pull_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &file_id[..],
                &peer[..],
                TransferState::Done.code(),
                segments as i64,
                now_ms,
                holder.map(|h| &h.node[..]),
                holder.map(|h| &h.pull_key[..])
            ],
        )?;
        Ok(inserted == 1)
    }

    /// TASK-355: whether a pull was offered since the last call. The node
    /// asks after each step, so a file under the auto-download threshold
    /// starts when its reference arrives rather than at the next outbox tick.
    pub fn take_file_offered(&self) -> bool {
        self.file_offered.take()
    }

    /// The pull of `file_id`; `Ok(None)` when there is none.
    pub fn file_transfer(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<Option<FileTransfer>> {
        self.conn
            .query_row(
                &format!("SELECT {TRANSFER_COLS} WHERE t.file_id = ?1"),
                params![&file_id[..]],
                transfer_of,
            )
            .optional()?
            .map(decode)
            .transpose()
    }

    /// The pulls the node has work on: offered (the policy decides) and
    /// downloading (the next segment is asked for), oldest first.
    pub fn file_transfers_pending(&self) -> Result<Vec<FileTransfer>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {TRANSFER_COLS} WHERE t.state IN (?1, ?2) ORDER BY t.updated_at_ms, t.file_id"
        ))?;
        let rows = stmt
            .query_map(
                params![
                    TransferState::Offered.code(),
                    TransferState::Downloading.code()
                ],
                transfer_of,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(decode).collect()
    }

    /// Move the pull of `file_id` to `state`. A finished pull stays
    /// finished. `Ok(false)` when there is no such pull or it is done.
    /// Done makes a dropped file held again (TASK-338). Any state but
    /// offered or downloading erases the pull's key copy (TASK-484): done
    /// or refused pulls nothing more, and a pull that waits for the user's
    /// word does not run under the lock.
    pub fn file_transfer_set(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        state: TransferState,
        now_ms: i64,
    ) -> Result<bool> {
        if state == TransferState::Done {
            self.conn.execute(
                "UPDATE files SET dropped_at_ms = NULL WHERE file_id = ?1",
                params![&file_id[..]],
            )?;
        }
        let runs = matches!(state, TransferState::Offered | TransferState::Downloading);
        let changed = self.conn.execute(
            "UPDATE file_transfers SET state = ?2, updated_at_ms = ?3, \
             key_copy = CASE WHEN ?5 THEN key_copy ELSE NULL END \
             WHERE file_id = ?1 AND state != ?4",
            params![
                &file_id[..],
                state.code(),
                now_ms,
                TransferState::Done.code(),
                runs
            ],
        )?;
        Ok(changed == 1)
    }

    /// The user asked for `file_id` (a tap, or "continue" when `slow`): the
    /// pull goes on. A finished pull stays finished.
    pub fn file_transfer_accept(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        slow: bool,
        now_ms: i64,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE file_transfers SET state = ?2, slow_accepted = (slow_accepted OR ?3), \
             updated_at_ms = ?4 WHERE file_id = ?1 AND state != ?5",
            params![
                &file_id[..],
                TransferState::Downloading.code(),
                slow,
                now_ms,
                TransferState::Done.code()
            ],
        )?;
        Ok(changed == 1)
    }

    /// TASK-334: the user paused the pull of `file_id`. A pull that runs or
    /// waits for the policy goes back to waiting for the tap, its progress
    /// kept; [`Self::file_transfer_accept`] resumes it. `Ok(false)` when
    /// there is no such pull, or it already waits for the tap, or it ended.
    /// Its key copy goes (TASK-484): a paused pull does not run locked.
    pub fn file_transfer_pause(&self, file_id: &[u8; FILE_ID_LEN], now_ms: i64) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE file_transfers SET state = ?2, updated_at_ms = ?3, key_copy = NULL \
             WHERE file_id = ?1 AND state IN (?4, ?5, ?6)",
            params![
                &file_id[..],
                TransferState::AskToDownload.code(),
                now_ms,
                TransferState::Offered.code(),
                TransferState::Downloading.code(),
                TransferState::AskSlow.code()
            ],
        )?;
        Ok(changed == 1)
    }

    /// Segments before `next_segment` are written and verified. Never moves
    /// back: a late duplicate answer cannot undo progress.
    pub fn file_transfer_advance(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        next_segment: u64,
        now_ms: i64,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE file_transfers SET next_segment = ?2, updated_at_ms = ?3 \
             WHERE file_id = ?1 AND next_segment < ?2",
            params![&file_id[..], next_segment as i64, now_ms],
        )?;
        Ok(changed == 1)
    }

    /// The partial file of `file_id` is shorter than its verified progress
    /// (lost under the pull): the pull starts over.
    pub fn file_transfer_restart(&self, file_id: &[u8; FILE_ID_LEN], now_ms: i64) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE file_transfers SET next_segment = 0, updated_at_ms = ?2 WHERE file_id = ?1",
            params![&file_id[..], now_ms],
        )?;
        Ok(changed == 1)
    }

    /// TASK-484: keep `sealed`, the pull's file key sealed to the node's own
    /// identity, so the pull goes on while the store is locked. Opaque to
    /// the store and written without the DEK, so it works locked too.
    /// `Ok(false)` when there is no such pull, or it does not run on its own
    /// (it waits for the user, or it ended).
    pub fn file_transfer_key_copy_set(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        sealed: &[u8],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE file_transfers SET key_copy = ?2 WHERE file_id = ?1 AND state IN (?3, ?4)",
            params![
                &file_id[..],
                sealed,
                TransferState::Offered.code(),
                TransferState::Downloading.code()
            ],
        )?;
        Ok(changed == 1)
    }

    /// TASK-484: the copy [`Self::file_transfer_key_copy_set`] kept for
    /// `file_id`; `Ok(None)` when there is none. Works locked.
    pub fn file_transfer_key_copy(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT key_copy FROM file_transfers WHERE file_id = ?1",
                params![&file_id[..]],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten())
    }

    /// TASK-484: whether any pull keeps a key copy; a read, so the node can
    /// ask on every tick without writing.
    pub fn file_transfer_key_copies_held(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM file_transfers WHERE key_copy IS NOT NULL LIMIT 1",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// TASK-484: the store is unlocked, so the DEK opens every file key
    /// again: every copy goes. The number cleared.
    pub fn file_transfer_key_copies_clear(&self) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE file_transfers SET key_copy = NULL WHERE key_copy IS NOT NULL",
            [],
        )?)
    }

    /// Whether this device sent `file_id` to `dest` in a message that is
    /// not deleted: the right to pull it.
    pub fn file_sent_to(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        dest: &[u8; ADDRESS_LEN],
    ) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM outbox WHERE file_id = ?1 AND dest_hash = ?2 \
                 AND deleted_at_ms IS NULL LIMIT 1",
                params![&file_id[..], &dest[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }
}
