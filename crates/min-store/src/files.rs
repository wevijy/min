// SPDX-License-Identifier: Apache-2.0
//! TASK-331: large files beside the database.
//!
//! A file is sealed once, in `MNF1` chunks (`min_crypto::file_seal`), into
//! `<db>-files/<file_id hex>.mnf`; the same bytes go on the wire. The `files`
//! row holds what opens it: the per-file key, the name and the type, each
//! sealed under the DEK, plus size, chunk length and the plaintext hash.
//!
//! **A message is the reference.** `inbox.file_id` and `outbox.file_id` name
//! the file, and a file lives while a message that is not deleted names it.
//! No counter is stored, so none can drift: [`Store::files_gc`] asks the
//! message tables, and every way a message goes (retention, expiry, delete,
//! a local note removed) frees its file without a hook of its own. A file
//! sealed but not yet attached is kept for [`UNREFERENCED_GRACE_MS`], the
//! time a compose may take.
//!
//! Sealing runs without the store ([`seal_into_dir`]): a gigabyte must not
//! hold the connection the node loop uses, so the caller seals on a blocking
//! thread and then records the row with [`Store::file_insert`].
//!
//! The directory is named after the database file, as the sidecars are, so
//! two stores in one directory never sweep each other's files.

use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use min_crypto::file_seal::{self, FileOpener, FILE_CHUNK_LEN, FILE_ID_LEN, FILE_KEY_LEN};
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{cells, Result, Store, StoreError};

/// Suffix appended to the database file name to name the files directory.
pub const FILES_DIR_SUFFIX: &str = "-files";
/// Extension of a sealed file in the directory.
const SEALED_EXT: &str = "mnf";
/// Extension of a file being sealed; renamed to [`SEALED_EXT`] when complete.
const PARTIAL_EXT: &str = "part";
/// Extension of a file being pulled (TASK-333); renamed to [`SEALED_EXT`]
/// when its last segment is verified. Kept while its row lives, however
/// long the pull waits: unlike a seal, a pull pauses.
const PULLING_EXT: &str = "pull";
/// How long a file nothing refers to is kept: a compose in progress has
/// sealed its attachment and not yet written the message.
pub const UNREFERENCED_GRACE_MS: i64 = 60 * 60 * 1000;
/// Most bytes one range read returns.
pub const FILE_READ_MAX: u64 = 4 * 1024 * 1024;

/// Files directory for the database file at `db`: `<db file name>-files` in
/// the same directory.
pub fn files_dir_for(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(FILES_DIR_SUFFIX);
    PathBuf::from(name)
}

/// A file sealed into the files directory and not yet recorded.
pub struct SealedFile {
    /// Random id; also the file name and the capability a pull names.
    pub file_id: [u8; FILE_ID_LEN],
    /// Random key of this file alone.
    pub file_key: Zeroizing<[u8; FILE_KEY_LEN]>,
    /// Plaintext size.
    pub size: u64,
    /// Plaintext chunk length the file was sealed with.
    pub chunk_len: u32,
    /// SHA-256 of the plaintext.
    pub content_hash: [u8; 32],
}

/// What the store knows about a file, without its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    /// The file's id.
    pub file_id: [u8; FILE_ID_LEN],
    /// Display name.
    pub name: String,
    /// MIME type.
    pub mime: String,
    /// Plaintext size.
    pub size: u64,
    /// Plaintext chunk length.
    pub chunk_len: u32,
    /// SHA-256 of the plaintext.
    pub content_hash: [u8; 32],
    /// When the row was written, wall-clock ms ([`crate::now_ms`]).
    pub created_at_ms: i64,
    /// TASK-338: the content was dropped to free space; a peer's file can
    /// be pulled again, this device's own cannot.
    pub dropped: bool,
    /// TASK-335: what the sender attached for the bubble, if anything.
    pub preview: Option<StoredPreview>,
}

/// TASK-335: a file's preview as the store keeps it: a small image and a
/// video's length (0 for none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPreview {
    /// A video's length, in milliseconds; 0 when there is none.
    pub duration_ms: u32,
    /// The image bytes; may be empty.
    pub image: Vec<u8>,
}

/// A message row's `file_id` column at `idx`: absent, or exactly
/// [`FILE_ID_LEN`] bytes; any other width is a conversion error.
pub(crate) fn file_id_at(
    row: &rusqlite::Row,
    idx: usize,
) -> rusqlite::Result<Option<[u8; FILE_ID_LEN]>> {
    let stored: Option<Vec<u8>> = row.get(idx)?;
    stored
        .map(|id| {
            <[u8; FILE_ID_LEN]>::try_from(id.as_slice()).map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    idx,
                    rusqlite::types::Type::Blob,
                    format!("file_id: expected {FILE_ID_LEN} bytes, got {}", id.len()).into(),
                )
            })
        })
        .transpose()
}

fn hex_id(file_id: &[u8; FILE_ID_LEN]) -> String {
    file_id.iter().map(|b| format!("{b:02x}")).collect()
}

fn sealed_path(dir: &Path, file_id: &[u8; FILE_ID_LEN]) -> PathBuf {
    dir.join(format!("{}.{SEALED_EXT}", hex_id(file_id)))
}

/// Hashes the plaintext on its way into the sealer.
struct Hashing<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Seal everything `src` yields into `dir` under a fresh id and key. Blocking
/// and as long as the file: call it off the node loop. The file appears under
/// its final name only once it is complete and synced; a crash leaves a
/// `.part` that [`Store::files_gc`] sweeps.
pub fn seal_into_dir(dir: &Path, src: impl Read) -> Result<SealedFile> {
    std::fs::create_dir_all(dir)?;
    let file_id: [u8; FILE_ID_LEN] = rand::random();
    let file_key = Zeroizing::new(rand::random::<[u8; FILE_KEY_LEN]>());
    let part = dir.join(format!("{}.{PARTIAL_EXT}", hex_id(&file_id)));
    let sealed = (|| {
        let mut out = BufWriter::new(File::create_new(&part)?);
        let mut src = Hashing {
            inner: src,
            hasher: Sha256::new(),
        };
        let size = file_seal::seal_file(&file_key, &file_id, FILE_CHUNK_LEN, &mut src, &mut out)?;
        out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        std::fs::rename(&part, sealed_path(dir, &file_id))?;
        Ok::<_, StoreError>(SealedFile {
            file_id,
            file_key,
            size,
            chunk_len: FILE_CHUNK_LEN,
            content_hash: src.hasher.finalize().into(),
        })
    })();
    if sealed.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    sealed
}

impl Store {
    /// Files directory of this store; `Err(NoFilesDir)` for an in-memory one.
    pub fn files_dir(&self) -> Result<PathBuf> {
        match self.conn.path() {
            Some(db) if !db.is_empty() => Ok(files_dir_for(Path::new(db))),
            _ => Err(StoreError::NoFilesDir),
        }
    }

    /// Record a file [`seal_into_dir`] has sealed into this store's directory.
    /// `now_ms` is wall-clock ([`crate::now_ms`]), the axis [`Self::files_gc`]
    /// compares with. `Err(Locked)` before any write.
    pub fn file_insert(
        &self,
        sealed: &SealedFile,
        name: &str,
        mime: &str,
        now_ms: i64,
    ) -> Result<()> {
        let key = self.seal_col(cells::FILES_KEY, sealed.file_key.as_ref())?;
        let name = self.seal_col(cells::FILES_NAME, name.as_bytes())?;
        let mime = self.seal_col(cells::FILES_MIME, mime.as_bytes())?;
        self.conn.execute(
            "INSERT INTO files (file_id, file_key, name, mime, size, chunk_len, \
             content_hash, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                &sealed.file_id[..],
                key,
                name,
                mime,
                sealed.size as i64,
                sealed.chunk_len,
                &sealed.content_hash[..],
                now_ms,
            ],
        )?;
        Ok(())
    }

    /// Record a file a peer's message refers to (TASK-332, `min:file`): the
    /// row that will open the content once it is pulled; no content yet.
    /// `Ok(true)` when recorded, or when the same file is already recorded
    /// (a message delivered twice). `Ok(false)` when a different file holds
    /// the id: a peer that names an id it does not own gets no link to it.
    pub fn file_record_reference(
        &self,
        reference: &SealedFile,
        name: &str,
        mime: &str,
        now_ms: i64,
    ) -> Result<bool> {
        let held = self
            .conn
            .query_row(
                "SELECT file_key, size, chunk_len, content_hash FROM files WHERE file_id = ?1",
                params![&reference.file_id[..]],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((stored_key, size, chunk_len, content_hash)) = held else {
            self.file_insert(reference, name, mime, now_ms)?;
            return Ok(true);
        };
        let same = *self.open_file_key(&stored_key)? == *reference.file_key
            && size as u64 == reference.size
            && chunk_len == reference.chunk_len
            && content_hash == reference.content_hash;
        Ok(same)
    }

    /// The key a file is sealed under, to put in the reference a message
    /// carries; `Ok(None)` when there is no such file.
    pub fn file_key(
        &self,
        file_id: &[u8; FILE_ID_LEN],
    ) -> Result<Option<Zeroizing<[u8; FILE_KEY_LEN]>>> {
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT file_key FROM files WHERE file_id = ?1",
                params![&file_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        stored.map(|k| self.open_file_key(&k)).transpose()
    }

    fn open_file_key(&self, stored: &[u8]) -> Result<Zeroizing<[u8; FILE_KEY_LEN]>> {
        let key = Zeroizing::new(self.open_col(cells::FILES_KEY, stored)?);
        let key: [u8; FILE_KEY_LEN] = key
            .as_slice()
            .try_into()
            .map_err(|_| corrupt("file_key width"))?;
        Ok(Zeroizing::new(key))
    }

    /// TASK-582: a file's plaintext size and chunk length — what serving a
    /// segment needs — read with no key: both lie in the clear, so a locked
    /// store answers too. `None` when the store holds no such file.
    pub fn file_shape(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<Option<(u64, u32)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT size, chunk_len FROM files WHERE file_id = ?1",
                params![&file_id[..]],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, u32>(1)?)),
            )
            .optional()?)
    }

    /// The file's row without its key; `Ok(None)` when there is none.
    pub fn file_info(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<Option<FileInfo>> {
        let row = self
            .conn
            .query_row(
                "SELECT name, mime, size, chunk_len, content_hash, created_at_ms, \
                 dropped_at_ms IS NOT NULL, preview, duration_ms FROM files WHERE file_id = ?1",
                params![&file_id[..]],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, Option<Vec<u8>>>(7)?,
                        r.get::<_, Option<u32>>(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            name,
            mime,
            size,
            chunk_len,
            content_hash,
            created_at_ms,
            dropped,
            image,
            duration,
        )) = row
        else {
            return Ok(None);
        };
        let preview = match (image, duration) {
            (Some(image), Some(duration_ms)) => Some(StoredPreview {
                duration_ms,
                image: self.open_col(cells::FILES_PREVIEW, &image)?,
            }),
            _ => None,
        };
        let text = |cell, stored: &[u8]| {
            String::from_utf8(self.open_col(cell, stored)?).map_err(|_| StoreError::Decrypt)
        };
        Ok(Some(FileInfo {
            file_id: *file_id,
            name: text(cells::FILES_NAME, &name)?,
            mime: text(cells::FILES_MIME, &mime)?,
            size: size as u64,
            chunk_len,
            content_hash: content_hash
                .try_into()
                .map_err(|_| corrupt("content_hash width"))?,
            created_at_ms,
            dropped,
            preview,
        }))
    }

    /// TASK-335: keep `preview` for the bubble of `file_id`: the sender's
    /// own at import, or the one a reference carried. `Ok(false)` when the
    /// file is unknown.
    pub fn file_set_preview(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        preview: &StoredPreview,
    ) -> Result<bool> {
        let image = self.seal_col(cells::FILES_PREVIEW, &preview.image)?;
        let updated = self.conn.execute(
            "UPDATE files SET preview = ?2, duration_ms = ?3 WHERE file_id = ?1",
            params![&file_id[..], image, preview.duration_ms],
        )?;
        Ok(updated == 1)
    }

    /// Plaintext bytes `[offset, offset + len)` of the file, decrypting only
    /// the chunks they touch. At most [`FILE_READ_MAX`] bytes per call. A
    /// dropped file is not found.
    pub fn file_read(&self, file_id: &[u8; FILE_ID_LEN], offset: u64, len: u64) -> Result<Vec<u8>> {
        if len > FILE_READ_MAX {
            return Err(StoreError::FileReadTooLarge {
                len,
                max: FILE_READ_MAX,
            });
        }
        let row = self
            .conn
            .query_row(
                "SELECT file_key, size, chunk_len FROM files \
                 WHERE file_id = ?1 AND dropped_at_ms IS NULL",
                params![&file_id[..]],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, u32>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((stored_key, size, chunk_len)) = row else {
            return Err(StoreError::FileNotFound);
        };
        let key = self.open_file_key(&stored_key)?;
        let opener = FileOpener::new(&key, file_id, chunk_len, size as u64)?;
        let file = File::open(sealed_path(&self.files_dir()?, file_id))?;
        Ok(opener.open_range(file, offset, len)?)
    }

    /// Delete the file when no live message refers to it, whatever its age
    /// (a compose cancelled). `Ok(false)` when a message still does or the
    /// file is unknown.
    pub fn file_delete_if_unreferenced(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<bool> {
        let deleted = self.conn.execute(
            &format!("DELETE FROM files WHERE file_id = ?1 AND {UNREFERENCED}"),
            params![&file_id[..]],
        )?;
        if deleted == 0 {
            return Ok(false);
        }
        let dir = self.files_dir()?;
        remove_if_present(&sealed_path(&dir, file_id))?;
        remove_if_present(&pulling_file_path(&dir, file_id))?;
        Ok(true)
    }

    /// Delete every file no live message refers to and older than
    /// [`UNREFERENCED_GRACE_MS`], then sweep the directory of files with no
    /// row (a crash between the row and the unlink, or mid-seal) older than
    /// the same grace by their mtime; not while the store is locked
    /// (TASK-770). `now_ms` is wall-clock
    /// ([`crate::now_ms`]), the axis rows are written in. Returns the rows
    /// deleted. An in-memory store has nothing to sweep.
    pub fn files_gc(&self, now_ms: i64) -> Result<usize> {
        let Ok(dir) = self.files_dir() else {
            return Ok(0);
        };
        let mut stmt = self.conn.prepare(&format!(
            "DELETE FROM files WHERE created_at_ms <= ?1 AND {UNREFERENCED} RETURNING file_id"
        ))?;
        let gone = stmt
            .query_map(params![now_ms - UNREFERENCED_GRACE_MS], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in &gone {
            let id: &[u8; FILE_ID_LEN] = id
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_id width"))?;
            remove_if_present(&sealed_path(&dir, id))?;
            remove_if_present(&pulling_file_path(&dir, id))?;
        }
        // TASK-770: under the lock a file whose reference waits in the
        // spool is pulled with no row yet; the drain writes it at the unlock.
        if !self.is_locked() {
            self.sweep_rowless(&dir)?;
        }
        Ok(gone.len())
    }

    /// Remove directory entries no row names, once their mtime is older than
    /// the grace (a seal still running owns a young `.part`). A `.pull`
    /// is named by its row as a sealed file is.
    fn sweep_rowless(&self, dir: &Path) -> Result<()> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let grace = Duration::from_millis(UNREFERENCED_GRACE_MS as u64);
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str());
            if ext != Some(SEALED_EXT) && ext != Some(PARTIAL_EXT) && ext != Some(PULLING_EXT) {
                continue;
            }
            let old = entry
                .metadata()?
                .modified()?
                .elapsed()
                .is_ok_and(|age| age >= grace);
            let named = match ext {
                Some(SEALED_EXT) => self.row_names(&path, true)?,
                Some(PULLING_EXT) => self.row_names(&path, false)?,
                _ => false,
            };
            if !old || named {
                continue;
            }
            remove_if_present(&path)?;
        }
        Ok(())
    }

    /// Whether a `files` row names the file at `path`; with `held`, only a
    /// row whose content is not dropped (a crash mid-drop leaves the file).
    fn row_names(&self, path: &Path, held: bool) -> Result<bool> {
        let Some(id) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(parse_hex_id)
        else {
            return Ok(false);
        };
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM files WHERE file_id = ?1 AND (?2 = 0 OR dropped_at_ms IS NULL)",
                params![&id[..], held],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }
}

/// SQL condition: no live message in either table names `files.file_id`.
const UNREFERENCED: &str = "NOT EXISTS (SELECT 1 FROM inbox \
     WHERE inbox.file_id = files.file_id AND inbox.deleted_at_ms IS NULL) \
     AND NOT EXISTS (SELECT 1 FROM outbox \
     WHERE outbox.file_id = files.file_id AND outbox.deleted_at_ms IS NULL)";

fn parse_hex_id(text: &str) -> Option<[u8; FILE_ID_LEN]> {
    if text.len() != FILE_ID_LEN * 2 {
        return None;
    }
    let mut id = [0u8; FILE_ID_LEN];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(id)
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn corrupt(detail: &str) -> StoreError {
    StoreError::CorruptRow {
        table: "files",
        detail: detail.into(),
    }
}

mod storage;
mod transfers;
mod uploads;
pub use storage::{
    ChatFilesUsage, DropScope, FileKind, FilesTally, FilesUsage, HeldFile, KindTally, FILE_KINDS,
};
pub use transfers::{
    pulling_file_path, sealed_file_path, FileTransfer, TransferHolder, TransferState,
};
pub use uploads::{FileUpload, UploadClaim, UploadState};

#[cfg(test)]
mod tests;
