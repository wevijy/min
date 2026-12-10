// SPDX-License-Identifier: Apache-2.0
//! Saving and loading a `PrivateIdentity` to/from a file.
//!
//! File format — 64 bytes `X25519_priv (32) || Ed25519_priv (32)`, identical to
//! `RNS.Identity.load_private_key`. This module writes them in the clear: the
//! app seals the same bytes under the device DEK (`min-ffi`, `write_identity`)
//! and falls back here only without one; the CLI stores them as is.
//!
//! Security/UX decisions:
//! - **File permissions 0600** — a private key, not visible to other users.
//! - **fsync** before returning — guarantees the key is on disk after `save_identity`,
//!   even on an immediate kill -9 / power loss.
//! - **Conflict without `force`** — we return `StorageError::Exists`, because
//!   a silent overwrite of a private-key file means a lost key. `force = true`
//!   allows an overwrite (used by the `--force` CLI flag).
//! - **Parent directory** is created automatically (mkdir -p), also with 0700.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use thiserror::Error;
use zeroize::Zeroizing;

use crate::PrivateIdentity;

const IDENTITY_FILE_LEN: usize = 64;
const IDENTITY_FILE_MODE: u32 = 0o600;
const IDENTITY_DIR_MODE: u32 = 0o700;

/// Why an identity file could not be saved or loaded.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Saving would overwrite an existing file.
    #[error("file already exists: {0} (use --force to overwrite)")]
    Exists(String),
    /// The file is not the size of an identity.
    #[error("invalid identity file size: expected {expected} bytes, got {got}")]
    InvalidSize {
        /// The size of an identity file.
        expected: usize,
        /// The size found.
        got: usize,
    },
    /// The file system refused.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// Save the identity to a file with 0600 permissions and fsync. Creates the parent dir if needed.
pub fn save_identity(
    path: &Path,
    identity: &PrivateIdentity,
    force: bool,
) -> Result<(), StorageError> {
    save_identity_with(path, identity, force, &mut || Ok(()))
}

/// [`save_identity`] with a seam: `before_write` runs right before the bytes
/// go into the file being written, so a test can look at `path` there or
/// fail the write as a crash would.
fn save_identity_with(
    path: &Path,
    identity: &PrivateIdentity,
    force: bool,
    before_write: &mut dyn FnMut() -> std::io::Result<()>,
) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
            let mut perms = fs::metadata(parent)?.permissions();
            perms.set_mode(IDENTITY_DIR_MODE);
            fs::set_permissions(parent, perms)?;
        }
    }

    if path.exists() && !force {
        return Err(StorageError::Exists(path.display().to_string()));
    }

    // SEC-4: private_bytes now returns Zeroizing<[u8;64]> — the buffer
    // is wiped on exit from the function (after the write).
    let bytes = identity.private_bytes();
    // TASK-704: never open the identity itself for writing. A truncate under
    // the final name let a reader find an empty key and, with `force`, a
    // crash before the write destroyed the previous identity.
    if force {
        write_owner_only_atomic_with(path, &bytes[..], before_write)?;
    } else if !create_owner_only_if_absent_with(path, &bytes[..], before_write)? {
        return Err(StorageError::Exists(path.display().to_string()));
    }
    Ok(())
}

/// Infix of the staging file a write of a secret file uses beside it:
/// `<path>.staging-<pid>-<n>`, unique to the write.
const STAGING_INFIX: &str = ".staging-";

/// Suffix of the one staging file earlier builds (`min-ffi`) used for every
/// write of a path; only the sweep still names it, to remove a leftover.
const LEGACY_STAGING_SUFFIX: &str = ".tmp";

/// File names of the staging files of writes in flight in this process: the
/// sweep leaves these alone.
static STAGING_IN_FLIGHT: std::sync::Mutex<Vec<std::ffi::OsString>> =
    std::sync::Mutex::new(Vec::new());

/// A staging file name unique to the write, registered as in flight for as
/// long as the value lives.
struct Staging {
    path: PathBuf,
}

impl Staging {
    fn beside(path: &Path) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static WRITES: AtomicU64 = AtomicU64::new(0);
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(
            "{STAGING_INFIX}{}-{}",
            std::process::id(),
            WRITES.fetch_add(1, Ordering::Relaxed)
        ));
        let path = PathBuf::from(name);
        if let Some(name) = path.file_name() {
            in_flight().push(name.to_os_string());
        }
        Self { path }
    }

    /// Write `bytes` to a new owner-only staging file and fsync it.
    fn fill(
        &self,
        bytes: &[u8],
        before_write: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(IDENTITY_FILE_MODE)
            .open(&self.path)?;
        before_write()?;
        file.write_all(bytes)?;
        file.sync_all()
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let Some(name) = self.path.file_name() else {
            return;
        };
        let mut live = in_flight();
        if let Some(at) = live.iter().position(|n| n == name) {
            live.swap_remove(at);
        }
    }
}

fn in_flight() -> std::sync::MutexGuard<'static, Vec<std::ffi::OsString>> {
    STAGING_IN_FLIGHT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn parent_dir(path: &Path) -> Option<&Path> {
    let dir = path.parent()?;
    Some(if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    })
}

/// Remove the staging files beside `path` that no write in this process is
/// using — ones a crash left. Each holds a copy of a secret, so every write
/// of `path` sweeps first, before it changes anything.
fn sweep_staging(path: &Path) -> std::io::Result<()> {
    let (Some(dir), Some(target)) = (parent_dir(path), path.file_name()) else {
        return Ok(());
    };
    let live = in_flight();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut removed = false;
    for entry in entries {
        let name = entry?.file_name();
        let staging = name
            .as_encoded_bytes()
            .strip_prefix(target.as_encoded_bytes())
            .is_some_and(|rest| {
                rest.starts_with(STAGING_INFIX.as_bytes())
                    || rest == LEGACY_STAGING_SUFFIX.as_bytes()
            });
        if !staging || live.contains(&name) {
            continue;
        }
        match fs::remove_file(dir.join(&name)) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    drop(live);
    if removed {
        sync_parent_dir(path)?;
    }
    Ok(())
}

/// A rename or a new link is durable only once its directory entry is.
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    match parent_dir(path) {
        Some(dir) => fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// TASK-704: replace the file at `path` with `bytes` atomically: an
/// owner-only (`0600`) staging file beside it, fsync, rename, fsync of the
/// directory. A reader sees the old bytes or the new ones, and a crash
/// leaves the old file whole. Staging files a crash left are swept first.
pub fn write_owner_only_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_owner_only_atomic_with(path, bytes, &mut || Ok(()))
}

/// [`write_owner_only_atomic`] with a test seam: `before_write` runs right
/// before the bytes go into the staging file.
#[doc(hidden)]
pub fn write_owner_only_atomic_with(
    path: &Path,
    bytes: &[u8],
    before_write: &mut dyn FnMut() -> std::io::Result<()>,
) -> std::io::Result<()> {
    sweep_staging(path)?;
    let staging = Staging::beside(path);
    let renamed = staging
        .fill(bytes, before_write)
        .and_then(|()| fs::rename(&staging.path, path));
    if renamed.is_err() {
        let _ = fs::remove_file(&staging.path);
    }
    drop(staging);
    renamed?;
    sync_parent_dir(path)
}

/// TASK-704: create the file at `path` holding `bytes` only if there is no
/// file there yet: `Ok(true)` when this call created it, `Ok(false)` when one
/// was there. The bytes go to an owner-only staging file first and are
/// fsynced; then the staging file is hard-linked to `path`. `link` fails when
/// the target exists, so this is create-if-absent as `O_EXCL` is, but the
/// name appears with its bytes already in it.
pub fn create_owner_only_if_absent(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    create_owner_only_if_absent_with(path, bytes, &mut || Ok(()))
}

/// [`create_owner_only_if_absent`] with a test seam: `before_write` runs
/// right before the bytes go into the staging file.
#[doc(hidden)]
pub fn create_owner_only_if_absent_with(
    path: &Path,
    bytes: &[u8],
    before_write: &mut dyn FnMut() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    sweep_staging(path)?;
    let staging = Staging::beside(path);
    let linked =
        staging
            .fill(bytes, before_write)
            .and_then(|()| match fs::hard_link(&staging.path, path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            });
    let _ = fs::remove_file(&staging.path);
    drop(staging);
    let created = linked?;
    sync_parent_dir(path)?;
    Ok(created)
}

/// Load an identity from a file. Checks the size; does not validate the file permissions
/// (so that an identity can be imported from other sources).
pub fn load_identity(path: &Path) -> Result<PrivateIdentity, StorageError> {
    let mut file = fs::File::open(path)?;
    // SEC-4 follow-up: read_to_end into a Vec on a file of a different size would
    // realloc — the old backing is freed WITHOUT zeroize (heap residue
    // of secrets on the failure path). We check the size before reading via metadata,
    // then read_exact into a fixed-size Zeroizing buffer.
    let file_len = file.metadata()?.len();
    if file_len != IDENTITY_FILE_LEN as u64 {
        return Err(StorageError::InvalidSize {
            expected: IDENTITY_FILE_LEN,
            got: file_len as usize,
        });
    }
    let mut bytes = Zeroizing::new([0u8; IDENTITY_FILE_LEN]);
    file.read_exact(&mut bytes[..])?;
    Ok(PrivateIdentity::from_private_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn tempfile() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-id-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        p.push("identity");
        p
    }

    #[test]
    fn save_then_load_roundtrips_hash() {
        let id = PrivateIdentity::generate();
        let path = tempfile();
        save_identity(&path, &id, false).unwrap();
        let loaded = load_identity(&path).unwrap();
        assert_eq!(loaded.hash(), id.hash());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(path.parent().unwrap());
    }

    #[test]
    fn save_sets_mode_0600() {
        let id = PrivateIdentity::generate();
        let path = tempfile();
        save_identity(&path, &id, false).unwrap();
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected mode 0o600, got 0o{:o}", mode);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(path.parent().unwrap());
    }

    #[test]
    fn save_refuses_overwrite_without_force() {
        let id = PrivateIdentity::generate();
        let path = tempfile();
        save_identity(&path, &id, false).unwrap();
        let err = save_identity(&path, &id, false).unwrap_err();
        assert!(matches!(err, StorageError::Exists(_)));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(path.parent().unwrap());
    }

    #[test]
    fn save_overwrites_with_force() {
        let id1 = PrivateIdentity::generate();
        let id2 = PrivateIdentity::generate();
        let path = tempfile();
        save_identity(&path, &id1, false).unwrap();
        save_identity(&path, &id2, true).unwrap();
        let loaded = load_identity(&path).unwrap();
        assert_eq!(loaded.hash(), id2.hash());
        assert_ne!(loaded.hash(), id1.hash());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(path.parent().unwrap());
    }

    fn cleanup(path: &Path) {
        let dir = path.parent().unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    /// TASK-704: a forced overwrite that dies before its bytes are written
    /// must leave the previous identity in place, not an empty file.
    #[test]
    fn forced_overwrite_interrupted_mid_write_keeps_the_old_identity() {
        let old = PrivateIdentity::generate();
        let new = PrivateIdentity::generate();
        let path = tempfile();
        save_identity(&path, &old, false).unwrap();
        let crash = save_identity_with(&path, &new, true, &mut || {
            Err(std::io::Error::other("simulated crash mid-write"))
        });
        assert!(crash.is_err(), "the interrupted write must fail");
        let survived = load_identity(&path).map(|id| id.hash());
        cleanup(&path);
        assert_eq!(
            survived.expect("the old identity must still load"),
            old.hash()
        );
    }

    /// TASK-704: while an identity is being created or replaced, a reader of
    /// `path` finds either no file or a whole identity — never a short one.
    #[test]
    fn a_reader_never_sees_a_half_written_identity() {
        let old = PrivateIdentity::generate();
        let new = PrivateIdentity::generate();
        let path = tempfile();
        let mut seen = Vec::new();
        let look = |seen: &mut Vec<String>| match load_identity(&path) {
            Ok(id) => seen.push(format!("whole {}", hex::encode(id.hash()))),
            Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                seen.push("absent".into())
            }
            Err(e) => seen.push(format!("BROKEN {e}")),
        };
        save_identity_with(&path, &old, false, &mut || {
            look(&mut seen);
            Ok(())
        })
        .unwrap();
        save_identity_with(&path, &new, true, &mut || {
            look(&mut seen);
            Ok(())
        })
        .unwrap();
        cleanup(&path);
        assert_eq!(
            seen,
            vec![
                "absent".to_string(),
                format!("whole {}", hex::encode(old.hash()))
            ],
            "reader observations during create, then during forced replace"
        );
    }

    /// TASK-704: without `force`, an identity that appears at `path` after
    /// the existence check is not overwritten: the save reports `Exists`.
    #[test]
    fn save_without_force_does_not_replace_an_identity_that_appeared_meanwhile() {
        let theirs = PrivateIdentity::generate();
        let mine = PrivateIdentity::generate();
        let path = tempfile();
        let result = save_identity_with(&path, &mine, false, &mut || {
            save_identity(&path, &theirs, false).map_err(|e| std::io::Error::other(e.to_string()))
        });
        let on_disk = load_identity(&path).map(|id| id.hash());
        cleanup(&path);
        assert!(
            matches!(result, Err(StorageError::Exists(_))),
            "expected Exists, got {result:?}"
        );
        assert_eq!(on_disk.unwrap(), theirs.hash());
    }

    /// TASK-704: staging files a crash left beside the identity hold a copy
    /// of a private key; the next save of that path removes them.
    #[test]
    fn save_sweeps_staging_files_a_crash_left() {
        let path = tempfile();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut leftovers = Vec::new();
        for suffix in [".staging-1-0", ".tmp"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            fs::write(&name, [7u8; IDENTITY_FILE_LEN]).unwrap();
            leftovers.push(std::path::PathBuf::from(name));
        }
        save_identity(&path, &PrivateIdentity::generate(), false).unwrap();
        let remaining: Vec<_> = leftovers.iter().filter(|p| p.exists()).cloned().collect();
        let dir_entries = fs::read_dir(path.parent().unwrap()).unwrap().count();
        cleanup(&path);
        assert!(remaining.is_empty(), "leftovers not swept: {remaining:?}");
        assert_eq!(dir_entries, 1, "only the identity file must remain");
    }

    #[test]
    fn load_rejects_wrong_size() {
        let path = tempfile();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"too short").unwrap();
        let err = load_identity(&path).unwrap_err();
        assert!(matches!(err, StorageError::InvalidSize { .. }));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(path.parent().unwrap());
    }
}
