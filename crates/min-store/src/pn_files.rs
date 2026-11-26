// SPDX-License-Identifier: Apache-2.0
//! TASK-336 (plan `large-files.md` §6.1, stage S7): sealed files a
//! propagation node holds for offline recipients.
//!
//! The node has no key to these files and no message names them, so they
//! live apart from this device's own `files`: rows in `pn_files`, content
//! in `<db file name>-pn-files/`. An upload arrives into `<file_id hex>.part`
//! segment by segment and is renamed to `.mnf` when the last one is written;
//! only then is the file served. Writing is the caller's (file I/O off the
//! node loop); the paths come from here.
//!
//! **The quota refuses, it never evicts** (decision 2026-10-14): a file
//! that would grow the held bytes past the cap is refused at
//! [`Store::pn_file_reserve`], and the sender keeps its copy and serves it
//! itself. The bytes counted are the sealed length the upload declared, so
//! a half-done upload holds its whole place.
//!
//! A file goes ([`Store::pn_files_gc`]) when it has been held for the TTL, or an
//! hour after the recipient fetched its last segment: a pull that broke or a
//! file that will not open can still come back for it.

use std::path::{Path, PathBuf};

use min_crypto::file_seal::FILE_ID_LEN;
use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store, StoreError};

/// Suffix appended to the database file name to name the directory of
/// files held for recipients.
pub const PN_FILES_DIR_SUFFIX: &str = "-pn-files";
/// Extension of a whole held file.
const PN_FILE_EXT: &str = "mnf";
/// Extension of a file still uploading.
const UPLOADING_EXT: &str = "part";

/// The directory of files held for recipients, for the database file at `db`.
pub fn pn_files_dir_for(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(PN_FILES_DIR_SUFFIX);
    PathBuf::from(name)
}

fn hex_id(file_id: &[u8; FILE_ID_LEN]) -> String {
    file_id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Path of the whole held file `file_id` in `dir`.
pub fn pn_file_path(dir: &Path, file_id: &[u8; FILE_ID_LEN]) -> PathBuf {
    dir.join(format!("{}.{PN_FILE_EXT}", hex_id(file_id)))
}

/// Path of `file_id` while it uploads into `dir`.
pub fn uploading_file_path(dir: &Path, file_id: &[u8; FILE_ID_LEN]) -> PathBuf {
    dir.join(format!("{}.{UPLOADING_EXT}", hex_id(file_id)))
}

/// What an upload declares before its first segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnFileRequest {
    /// The file.
    pub file_id: [u8; FILE_ID_LEN],
    /// The `lxmf.delivery` address allowed to pull it.
    pub recipient: [u8; ADDRESS_LEN],
    /// The address uploading it.
    pub uploader: [u8; ADDRESS_LEN],
    /// Plaintext size.
    pub size: u64,
    /// Plaintext bytes per sealed chunk.
    pub chunk_len: u32,
    /// Bytes on disk once whole; what the quota counts.
    pub sealed_len: u64,
}

/// The answer to [`Store::pn_file_reserve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PnReservation {
    /// Upload from `next_segment`: a new file, or a resumed one.
    Upload {
        /// The first segment not yet written.
        next_segment: u64,
    },
    /// The file is already held whole.
    Complete,
    /// Another uploader holds this id, or this one declared other sizes.
    Taken,
    /// The quota has no room for it.
    Full,
}

/// A held file's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnFile {
    /// The file.
    pub file_id: [u8; FILE_ID_LEN],
    /// Who may pull it.
    pub recipient: [u8; ADDRESS_LEN],
    /// Who uploaded it.
    pub uploader: [u8; ADDRESS_LEN],
    /// Plaintext size.
    pub size: u64,
    /// Plaintext bytes per sealed chunk.
    pub chunk_len: u32,
    /// Bytes on disk once whole.
    pub sealed_len: u64,
    /// The first segment not yet written.
    pub next_segment: u64,
    /// The upload finished; the file is served.
    pub complete: bool,
    /// When the recipient fetched the last segment.
    pub served_at_ms: Option<i64>,
}

fn corrupt(detail: &str) -> StoreError {
    StoreError::CorruptRow {
        table: "pn_files",
        detail: detail.into(),
    }
}

fn fixed<const N: usize>(blob: Vec<u8>, what: &str) -> Result<[u8; N]> {
    <[u8; N]>::try_from(blob.as_slice()).map_err(|_| corrupt(what))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

impl Store {
    /// The directory of files held for recipients; `Err(NoFilesDir)` for an
    /// in-memory one.
    pub fn pn_files_dir(&self) -> Result<PathBuf> {
        match self.conn.path() {
            Some(db) if !db.is_empty() => Ok(pn_files_dir_for(Path::new(db))),
            _ => Err(StoreError::NoFilesDir),
        }
    }

    /// Reserve the place of an upload, or find where it stands. A new file
    /// is recorded only when the held bytes plus its sealed length stay
    /// within `quota_bytes`; an existing one resumes only for its own
    /// uploader with the same sizes.
    ///
    /// TASK-583: and only when the uploader's unfinished claims, this one
    /// added, stay within `uploader_claims_bytes` — unless it has none: one
    /// upload at a time is always let through, so a file of any admitted
    /// size can go. Claims cost the claimant nothing, and without this one
    /// identity took the whole quota with them.
    pub fn pn_file_reserve(
        &self,
        req: &PnFileRequest,
        quota_bytes: u64,
        uploader_claims_bytes: u64,
        now_ms: i64,
    ) -> Result<PnReservation> {
        let tx = self.conn.unchecked_transaction()?;
        if let Some(held) = self.pn_file(&req.file_id)? {
            let same = held.uploader == req.uploader
                && held.recipient == req.recipient
                && held.size == req.size
                && held.chunk_len == req.chunk_len
                && held.sealed_len == req.sealed_len;
            return Ok(match (same, held.complete) {
                (false, _) => PnReservation::Taken,
                (true, true) => PnReservation::Complete,
                (true, false) => PnReservation::Upload {
                    next_segment: held.next_segment,
                },
            });
        }
        let pn_files_bytes = self.pn_files_bytes()?;
        if pn_files_bytes.saturating_add(req.sealed_len) > quota_bytes {
            return Ok(PnReservation::Full);
        }
        let claimed = self.pn_files_unfinished_bytes(&req.uploader)?;
        if claimed > 0 && claimed.saturating_add(req.sealed_len) > uploader_claims_bytes {
            return Ok(PnReservation::Full);
        }
        self.conn.execute(
            "INSERT INTO pn_files (file_id, recipient, uploader, size, chunk_len, \
             sealed_len, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &req.file_id[..],
                &req.recipient[..],
                &req.uploader[..],
                req.size as i64,
                req.chunk_len,
                req.sealed_len as i64,
                now_ms
            ],
        )?;
        tx.commit()?;
        Ok(PnReservation::Upload { next_segment: 0 })
    }

    /// The row of `file_id`.
    pub fn pn_file(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<Option<PnFile>> {
        let row = self
            .conn
            .query_row(
                "SELECT recipient, uploader, size, chunk_len, sealed_len, next_segment, \
                 complete_at_ms IS NOT NULL, served_at_ms FROM pn_files WHERE file_id = ?1",
                params![&file_id[..]],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((recipient, uploader, size, chunk_len, sealed_len, next, complete, served)) = row
        else {
            return Ok(None);
        };
        Ok(Some(PnFile {
            file_id: *file_id,
            recipient: fixed(recipient, "recipient width")?,
            uploader: fixed(uploader, "uploader width")?,
            size: size as u64,
            chunk_len,
            sealed_len: sealed_len as u64,
            next_segment: next as u64,
            complete,
            served_at_ms: served,
        }))
    }

    /// The upload of `file_id` has written every segment before
    /// `next_segment`, at `now_ms` (TASK-583: the progress the stall window
    /// is counted from).
    pub fn pn_file_advance(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        next_segment: u64,
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE pn_files SET next_segment = ?2, progress_at_ms = ?3 WHERE file_id = ?1",
            params![&file_id[..], next_segment as i64, now_ms],
        )?;
        Ok(())
    }

    /// The upload of `file_id` is whole and renamed: it is served from now.
    pub fn pn_file_complete(&self, file_id: &[u8; FILE_ID_LEN], now_ms: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE pn_files SET complete_at_ms = ?2 WHERE file_id = ?1",
            params![&file_id[..], now_ms],
        )?;
        Ok(())
    }

    /// The recipient fetched the last segment of `file_id`. The first time
    /// counts: a pull again within the hour does not push the end away.
    pub fn pn_file_mark_served(&self, file_id: &[u8; FILE_ID_LEN], now_ms: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE pn_files SET served_at_ms = ?2 WHERE file_id = ?1 AND served_at_ms IS NULL",
            params![&file_id[..], now_ms],
        )?;
        Ok(())
    }

    /// TASK-583: sealed bytes of `uploader`'s unfinished uploads.
    fn pn_files_unfinished_bytes(&self, uploader: &[u8; ADDRESS_LEN]) -> Result<u64> {
        let total: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(sealed_len), 0) FROM pn_files \
             WHERE uploader = ?1 AND complete_at_ms IS NULL",
            params![&uploader[..]],
            |r| r.get(0),
        )?;
        Ok(total as u64)
    }

    /// Sealed bytes every held row counts against the quota, whole or not.
    pub fn pn_files_bytes(&self) -> Result<u64> {
        let total: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(sealed_len), 0) FROM pn_files",
            [],
            |r| r.get(0),
        )?;
        Ok(total as u64)
    }

    /// Delete the files held since `now_ms - ttl_ms` or before, those
    /// served at `now_ms - after_served_ms` or before, and (TASK-583) the
    /// unfinished uploads with no progress since `now_ms - stalled_ms`,
    /// with their content; then sweep directory entries no row names.
    /// Returns the rows deleted.
    pub fn pn_files_gc(
        &self,
        now_ms: i64,
        ttl_ms: i64,
        after_served_ms: i64,
        stalled_ms: i64,
    ) -> Result<usize> {
        let mut stmt = self.conn.prepare(
            "DELETE FROM pn_files WHERE created_at_ms <= ?1 OR served_at_ms <= ?2 \
             OR (complete_at_ms IS NULL AND COALESCE(progress_at_ms, created_at_ms) <= ?3) \
             RETURNING file_id",
        )?;
        let gone = stmt
            .query_map(
                params![
                    now_ms - ttl_ms,
                    now_ms - after_served_ms,
                    now_ms - stalled_ms
                ],
                |r| r.get::<_, Vec<u8>>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let Ok(dir) = self.pn_files_dir() else {
            return Ok(gone.len());
        };
        for id in gone.iter().cloned() {
            let id: [u8; FILE_ID_LEN] = fixed(id, "file_id width")?;
            remove_if_present(&pn_file_path(&dir, &id))?;
            remove_if_present(&uploading_file_path(&dir, &id))?;
        }
        self.pn_files_sweep_rowless(&dir)?;
        Ok(gone.len())
    }

    /// Remove directory entries no row names: a crash between the
    /// delete and the unlink.
    fn pn_files_sweep_rowless(&self, dir: &Path) -> Result<()> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let path = entry?.path();
            let ext = path.extension().and_then(|e| e.to_str());
            if ext != Some(PN_FILE_EXT) && ext != Some(UPLOADING_EXT) {
                continue;
            }
            let named = match path.file_stem().and_then(|s| s.to_str()) {
                Some(stem) => self
                    .conn
                    .query_row(
                        "SELECT 1 FROM pn_files WHERE hex(file_id) = upper(?1)",
                        params![stem],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some(),
                None => false,
            };
            if !named {
                remove_if_present(&path)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
