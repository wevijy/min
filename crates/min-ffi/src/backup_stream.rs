// SPDX-License-Identifier: Apache-2.0
//! TASK-338 (plan `large-files.md` D9): a backup with the files, written and
//! read through a descriptor, so no file passes through memory whole.
//!
//! ```text
//! MAGIC(4)="MNBF" || VERSION(1) || head_len(u64 BE) || head
//!   || { ENTRY_FILE || file_id(32) || len(u64 BE) || sealed file } *
//!   || ENTRY_END
//! ```
//!
//! `head` is the `MNB1` blob [`backup_export`] returns: under the passphrase
//! and the mnemonic, it carries the database, and the database carries each
//! file's key. A sealed file is copied as it is on disk, re-encrypting
//! nothing: `MNF1` authenticates every chunk, its order and the file's end
//! under that key, so an altered file fails to open as it would on disk.
//! What restore checks itself is that a file is one the database holds, at
//! the length its row gives; anything else is skipped. A held file the
//! stream does not deliver, the stream cut short included, is marked
//! dropped: a peer's file can be downloaded again.
//!
//! A bare `MNB1` blob still restores, with no files.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;

use min_crypto::file_seal::FILE_ID_LEN;
use min_store::files::sealed_file_path;
use tracing::warn;

use super::*;

/// Marker of a backup stream.
const STREAM_MAGIC: [u8; 4] = *b"MNBF";
/// The only stream layout.
const STREAM_VERSION: u8 = 1;
/// An entry: a sealed file follows.
const ENTRY_FILE: u8 = 1;
/// The last entry.
const ENTRY_END: u8 = 0;
/// Buffer of the descriptor reads and writes; the copy of a file goes
/// through it, whatever the file's size.
const STREAM_BUF: usize = 64 * 1024;

/// What [`backup_export_fd`] wrote.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BackupWritten {
    /// Bytes written to the descriptor.
    pub bytes: u64,
    /// Files carried.
    pub files: u64,
}

/// What [`backup_import_apply_fd`] restored.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BackupRestored {
    /// Files put back.
    pub files: u64,
    /// Files the database names that the backup did not deliver; marked
    /// dropped.
    pub missing: u64,
}

/// Take ownership of `fd`, which the caller handed over (Kotlin:
/// `ParcelFileDescriptor.detachFd()`).
fn take_fd(fd: i32) -> Result<File, FfiError> {
    if fd < 0 {
        return Err(FfiError::InvalidArgument(format!("fd {fd}")));
    }
    // SAFETY: the caller hands over an open descriptor it no longer owns,
    // so this is its only owner and closes it on drop.
    #[allow(unsafe_code)]
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn io(e: std::io::Error) -> FfiError {
    FfiError::Io(e.to_string())
}

/// Counts the bytes that pass.
struct Counting<W> {
    inner: W,
    bytes: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Write the backup of identity `name` to `fd`, with its files when
/// `with_files`. **Takes ownership of `fd`** and closes it in every outcome.
/// The database snapshot is held in memory as [`backup_export`] holds it;
/// each file is copied through a fixed buffer. Blocking: call it off the
/// main thread.
#[uniffi::export]
pub fn backup_export_fd(
    config_dir: String,
    name: String,
    device_dek: Vec<u8>,
    passphrase: String,
    fd: i32,
    with_files: bool,
) -> Result<BackupWritten, FfiError> {
    let sink = take_fd(fd)?;
    let dek = Zeroizing::new(device_dek);
    let head = backup_head(&config_dir, &name, dek.to_vec(), &passphrase)?;
    let held = if with_files {
        held_files(&config_dir, &name, &dek)?
    } else {
        Vec::new()
    };
    let mut out = Counting {
        inner: BufWriter::with_capacity(STREAM_BUF, sink),
        bytes: 0,
    };
    out.write_all(&STREAM_MAGIC).map_err(io)?;
    out.write_all(&[STREAM_VERSION]).map_err(io)?;
    out.write_all(&(head.len() as u64).to_be_bytes())
        .map_err(io)?;
    out.write_all(&head).map_err(io)?;
    let mut files = 0;
    for (dir, file) in &held {
        if write_entry(&mut out, dir, file)? {
            files += 1;
        }
    }
    out.write_all(&[ENTRY_END]).map_err(io)?;
    out.flush().map_err(io)?;
    Ok(BackupWritten {
        bytes: out.bytes,
        files,
    })
}

/// The held files of identity `name`, with their directory.
fn held_files(
    config_dir: &str,
    name: &str,
    dek: &[u8],
) -> Result<Vec<(std::path::PathBuf, min_store::files::HeldFile)>, FfiError> {
    let dek = <[u8; 32]>::try_from(dek)
        .map_err(|_| FfiError::InvalidArgument("device DEK must be exactly 32 bytes".into()))?;
    // TASK-755: the account's directory, found by its nickname.
    let db_path = account_paths(std::path::Path::new(config_dir), name, Some(&dek), false)?
        .dir
        .join(STORE_DB_FILE);
    if !db_path.exists() {
        return Ok(Vec::new());
    }
    let store = min_store::Store::open(&db_path, Some(dek)).map_err(FfiError::from)?;
    let dir = min_store::files::files_dir_for(&db_path);
    Ok(store
        .files_held()
        .map_err(FfiError::from)?
        .into_iter()
        .map(|h| (dir.clone(), h))
        .collect())
}

/// One file entry; `false` when the file is gone or not at its length
/// (dropped while the backup ran), and nothing was written.
fn write_entry(
    out: &mut impl Write,
    dir: &Path,
    file: &min_store::files::HeldFile,
) -> Result<bool, FfiError> {
    let source = match File::open(sealed_file_path(dir, &file.file_id)) {
        Ok(source) => source,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io(e)),
    };
    if source.metadata().map_err(io)?.len() != file.sealed_len {
        warn!(
            file_id = %hex::encode(file.file_id),
            "TASK-338: sealed file not at its length, left out of the backup"
        );
        return Ok(false);
    }
    out.write_all(&[ENTRY_FILE]).map_err(io)?;
    out.write_all(&file.file_id).map_err(io)?;
    out.write_all(&file.sealed_len.to_be_bytes()).map_err(io)?;
    let copied = std::io::copy(&mut source.take(file.sealed_len), out).map_err(io)?;
    if copied != file.sealed_len {
        return Err(FfiError::Io(format!(
            "sealed file shrank while copied: {copied} of {} bytes",
            file.sealed_len
        )));
    }
    Ok(true)
}

/// The `MNB1` blob at the head of the backup behind `fd`, for
/// [`backup_import_parse`]; a bare `MNB1` file is the blob itself.
/// `None` when the blob is longer than `cap` bytes. **Takes ownership of
/// `fd`.**
#[uniffi::export]
pub fn backup_read_head(fd: i32, cap: u64) -> Result<Option<Vec<u8>>, FfiError> {
    let mut source = BufReader::with_capacity(STREAM_BUF, take_fd(fd)?);
    let mut magic = [0u8; 4];
    source.read_exact(&mut magic).map_err(not_a_backup)?;
    if magic == backup::MAGIC {
        let mut blob = magic.to_vec();
        source
            .take(cap.saturating_add(1).saturating_sub(blob.len() as u64))
            .read_to_end(&mut blob)
            .map_err(io)?;
        // TASK-697: a newer Min's blob is refused here, before the app asks
        // for the password and the words.
        backup::check_newer(&blob)?;
        return Ok((blob.len() as u64 <= cap).then_some(blob));
    }
    let head_len = stream_head_len(&mut source, magic)?;
    if head_len > cap {
        return Ok(None);
    }
    let mut head = vec![0u8; head_len as usize];
    source.read_exact(&mut head).map_err(not_a_backup)?;
    backup::check_newer(&head)?;
    Ok(Some(head))
}

fn not_a_backup(e: std::io::Error) -> FfiError {
    if e.kind() == ErrorKind::UnexpectedEof {
        FfiError::InvalidArgument("not a backup, or truncated".into())
    } else {
        io(e)
    }
}

/// After `magic`: the stream's version and head length.
fn stream_head_len(source: &mut impl Read, magic: [u8; 4]) -> Result<u64, FfiError> {
    // TASK-683: a bare blob under a later `MNB` marker is a newer Min's.
    if backup::is_newer_magic(&magic) {
        return Err(FfiError::NeedsNewerApp(format!(
            "backup marker {}",
            String::from_utf8_lossy(&magic)
        )));
    }
    if magic != STREAM_MAGIC {
        return Err(FfiError::InvalidArgument("not a backup".into()));
    }
    let mut version = [0u8; 1];
    source.read_exact(&mut version).map_err(not_a_backup)?;
    if version[0] > STREAM_VERSION {
        return Err(FfiError::NeedsNewerApp(format!(
            "backup stream version {}",
            version[0]
        )));
    }
    if version[0] != STREAM_VERSION {
        return Err(FfiError::InvalidArgument(format!(
            "unsupported backup stream version {}",
            version[0]
        )));
    }
    let mut len = [0u8; 8];
    source.read_exact(&mut len).map_err(not_a_backup)?;
    Ok(u64::from_be_bytes(len))
}

/// [`backup_import_apply`], then the files of the backup behind `fd` (the
/// same file [`backup_read_head`] read, opened again). **Takes ownership
/// of `fd`.** Blocking: call it off the main thread.
#[uniffi::export]
pub fn backup_import_apply_fd(
    config_dir: String,
    content: BackupContent,
    force: bool,
    fd: i32,
) -> Result<BackupRestored, FfiError> {
    let mut source = BufReader::with_capacity(STREAM_BUF, take_fd(fd)?);
    let mut files = 0;
    let missing = apply_restore(&config_dir, &content, force, |dir, held| {
        files = restore_files(&mut source, dir, held)?;
        Ok(())
    })?;
    Ok(BackupRestored { files, missing })
}

/// Put the stream's files into `dir`; returns how many. A file `held` does
/// not name at the entry's length is skipped; a stream cut short ends the
/// files there.
fn restore_files(
    source: &mut impl Read,
    dir: &Path,
    held: &HashMap<[u8; FILE_ID_LEN], u64>,
) -> Result<u64, FfiError> {
    let mut magic = [0u8; 4];
    source.read_exact(&mut magic).map_err(not_a_backup)?;
    if magic == backup::MAGIC {
        return Ok(0);
    }
    let head_len = stream_head_len(source, magic)?;
    skip(source, head_len)?;
    std::fs::create_dir_all(dir).map_err(io)?;
    let mut files = 0;
    loop {
        let mut entry = [0u8; 1 + FILE_ID_LEN + 8];
        match source.read_exact(&mut entry[..1]) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break cut_short(files),
            other => other.map_err(io)?,
        }
        if entry[0] == ENTRY_END {
            break Ok(files);
        }
        if entry[0] != ENTRY_FILE {
            return Err(FfiError::InvalidArgument(format!(
                "backup stream: unknown entry {}",
                entry[0]
            )));
        }
        match source.read_exact(&mut entry[1..]) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break cut_short(files),
            other => other.map_err(io)?,
        }
        let file_id: [u8; FILE_ID_LEN] = entry[1..1 + FILE_ID_LEN]
            .try_into()
            .expect("slice of FILE_ID_LEN");
        let len = u64::from_be_bytes(entry[1 + FILE_ID_LEN..].try_into().expect("8 bytes"));
        if held.get(&file_id) != Some(&len) {
            warn!(
                file_id = %hex::encode(file_id),
                "TASK-338: backup file the database does not hold at this length, skipped"
            );
            if skip(source, len).is_err() {
                break cut_short(files);
            }
            continue;
        }
        match write_file(source, dir, &file_id, len)? {
            true => files += 1,
            false => break cut_short(files),
        }
    }
}

fn cut_short(files: u64) -> Result<u64, FfiError> {
    warn!(
        files,
        "TASK-338: backup stream cut short; the rest are dropped"
    );
    Ok(files)
}

/// Read past `len` bytes.
fn skip(source: &mut impl Read, len: u64) -> Result<(), FfiError> {
    let skipped = std::io::copy(&mut source.take(len), &mut std::io::sink()).map_err(io)?;
    if skipped != len {
        return Err(FfiError::InvalidArgument("backup truncated".into()));
    }
    Ok(())
}

/// Copy `len` bytes into the sealed file `file_id`, under a temporary name
/// until complete; `false` when the stream ended first.
fn write_file(
    source: &mut impl Read,
    dir: &Path,
    file_id: &[u8; FILE_ID_LEN],
    len: u64,
) -> Result<bool, FfiError> {
    let done = sealed_file_path(dir, file_id);
    let part = done.with_extension("part");
    let written = (|| {
        let mut out = BufWriter::with_capacity(STREAM_BUF, File::create(&part)?);
        let copied = std::io::copy(&mut source.take(len), &mut out)?;
        if copied != len {
            return Ok(false);
        }
        out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        std::fs::rename(&part, &done)?;
        Ok(true)
    })();
    if !matches!(written, Ok(true)) {
        let _ = std::fs::remove_file(&part);
    }
    written.map_err(io)
}
