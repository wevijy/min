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
    } else if !create_owner_only_if_absent_with(path, &bytes[..], Publish::NATIVE, before_write)? {
        return Err(StorageError::Exists(path.display().to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Secret files: staging, publish, sweep (TASK-698, TASK-702, TASK-703, TASK-704).
// The one copy: `min-store` (own prekeys, pair secrets), `min-cli` (db key,
// wrapper state, TLS key) and `min-ffi` (sealed identity, salt, seed) write
// their secret files through these.
// ---------------------------------------------------------------------------

/// Infix of the staging file a write of the file at `path` goes through
/// first: `<path>.staging-<pid>-<n>`, unique to the write.
pub const STAGING_INFIX: &str = ".staging-";

/// Suffix of the one staging file earlier builds used for every write of a
/// path; only the sweep still names it, to remove one a crash left.
pub const LEGACY_STAGING_SUFFIX: &str = ".tmp";

/// File names of the staging files of writes in flight in this process, one
/// entry per write: the sweep leaves these alone.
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

    /// Write `bytes` to the owner-only staging file and fsync it.
    fn fill(
        &self,
        bytes: &[u8],
        before_write: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(IDENTITY_FILE_MODE)
            .open(&self.path)?;
        // `mode` applies only on creation; a leftover file keeps its old bits.
        file.set_permissions(fs::Permissions::from_mode(IDENTITY_FILE_MODE))?;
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

/// TASK-698 review: remove the staging files beside `path` that no write in
/// this process is using — ones a crash or a failed removal left. A staging
/// file holds a copy of a secret, so one left behind would outlive the file
/// that replaced it. Every write of `path` sweeps first, before it changes
/// anything, and returns the sweep's error. The in-flight list is held for
/// the whole sweep, so a write that registered its name is never swept.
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

/// AUDIT-4: a rename or a new link is durable only once its directory entry
/// is; without this fsync a power loss can bring back the old file.
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    match parent_dir(path) {
        Some(dir) => fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// How [`create_owner_only_if_absent`] puts the staging file under its
/// final name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    /// `link(2)`: fails when the target exists, across processes too.
    HardLink,
    /// Check that the target is absent, then `rename(2)`, both under the
    /// process-wide publish lock: create-if-absent between the writers of
    /// one process only. Android denies an app `link` on its data files
    /// (TASK-703) and runs one process per app.
    RenameUnderLock,
}

impl Publish {
    /// The way this platform allows.
    pub const NATIVE: Self = if cfg!(target_os = "android") {
        Self::RenameUnderLock
    } else {
        Self::HardLink
    };
}

/// Held across every rename of a secret file into place in this process,
/// and by [`Publish::RenameUnderLock`] across its absence check as well, so
/// no writer of this process can put a file under the name between the check
/// and the rename.
static PUBLISH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn publish_lock() -> std::sync::MutexGuard<'static, ()> {
    PUBLISH_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Replace the file at `path` with `bytes` atomically: an owner-only
/// (`0600`) staging file beside it, fsync, rename under the publish lock,
/// fsync of the directory. A reader sees the old bytes or the new ones, and
/// a crash leaves the old file whole. Staging files a crash left beside
/// `path` are swept first; one this write fails to remove after an error is
/// left to the next write's sweep, as the write's own error is the one
/// returned.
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
    let renamed = staging.fill(bytes, before_write).and_then(|()| {
        let _held = publish_lock();
        fs::rename(&staging.path, path)
    });
    if renamed.is_err() {
        let _ = fs::remove_file(&staging.path);
    }
    drop(staging);
    renamed?;
    sync_parent_dir(path)
}

/// TASK-698: create the file at `path` holding `bytes` only if there is no
/// file there yet: `Ok(true)` when this call created it, `Ok(false)` when one
/// was there. The bytes go to an owner-only staging file beside `path` first
/// and are fsynced; then the staging file is put under the name
/// ([`Publish::NATIVE`]), so the name appears with its bytes already in it.
/// Opening `path` itself and writing it then let a reader in between find an
/// empty file, and a crash leave one.
///
/// The staging file is removed before returning. A failure to remove it is
/// not returned — once published, the file at `path` is the one, and on
/// `Ok(false)` the caller must re-read — the next write of `path` sweeps it
/// and returns that error instead.
///
/// TASK-702: `min-cli` creates its secret files with this too. There several
/// processes may create the same file at once; the sweep of one can then
/// remove another's staging file before it is linked, and that creator gets
/// an I/O error — loud, with nothing under `path` from it — as a creator
/// losing an `O_EXCL` race does.
///
/// TASK-703: Android's SELinux policy gives an app no `link` on its own data
/// files, so there the staging file is renamed to `path` instead
/// ([`Publish::RenameUnderLock`]): create-if-absent holds within the one
/// process an Android app runs.
pub fn create_owner_only_if_absent(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    create_owner_only_if_absent_with(path, bytes, Publish::NATIVE, &mut || Ok(()))
}

/// [`create_owner_only_if_absent`] with the publish way chosen, and a test
/// seam: `before_write` runs right before the bytes go into the staging file.
#[doc(hidden)]
pub fn create_owner_only_if_absent_with(
    path: &Path,
    bytes: &[u8],
    publish: Publish,
    before_write: &mut dyn FnMut() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    sweep_staging(path)?;
    let staging = Staging::beside(path);
    let published = staging
        .fill(bytes, before_write)
        .and_then(|()| match publish {
            Publish::HardLink => match fs::hard_link(&staging.path, path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            },
            Publish::RenameUnderLock => {
                let _held = publish_lock();
                match fs::symlink_metadata(path) {
                    Ok(_) => Ok(false),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::rename(&staging.path, path).map(|()| true)
                    }
                    Err(e) => Err(e),
                }
            }
        });
    let _ = fs::remove_file(&staging.path);
    drop(staging);
    let created = published?;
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

    /// TASK-703 (moved from `min_store::own_prekeys` with the helper): the
    /// way Android creates a secret file — rename under the process lock, as
    /// the app may not `link` — keeps a file already under the name and
    /// answers `false`; two writers racing on one absent path leave one file,
    /// the winner's, and no staging file beside it.
    #[test]
    fn creating_by_rename_under_the_lock_keeps_an_existing_file_and_one_racer_wins() {
        use std::sync::{Arc, Barrier};
        const ROUNDS: usize = 500;
        const MINE: &[u8] = b"slot-bytes-are-opaque-to-the-store";
        const THEIRS: &[u8] = b"the other creator's epoch";
        let create = |path: &Path, bytes: &[u8]| {
            create_owner_only_if_absent_with(path, bytes, Publish::RenameUnderLock, &mut || Ok(()))
        };

        let sidecar = tempfile();
        fs::create_dir_all(sidecar.parent().unwrap()).unwrap();
        fs::write(&sidecar, b"already here").unwrap();
        let kept = create(&sidecar, MINE);
        assert!(matches!(kept, Ok(false)), "{kept:?}");
        assert_eq!(fs::read(&sidecar).unwrap(), b"already here");
        fs::remove_file(&sidecar).unwrap();

        let start = Arc::new(Barrier::new(2));
        let end = Arc::new(Barrier::new(2));
        let other = {
            let (sidecar, start, end) = (sidecar.clone(), start.clone(), end.clone());
            std::thread::spawn(move || {
                let mut won = Vec::new();
                for _ in 0..ROUNDS {
                    start.wait();
                    won.push(create(&sidecar, THEIRS).map_err(|e| e.to_string()));
                    end.wait();
                    end.wait();
                }
                won
            })
        };
        let mut wrong = Vec::new();
        for round in 0..ROUNDS {
            start.wait();
            let mine = create(&sidecar, MINE).map_err(|e| e.to_string());
            end.wait();
            let held = fs::read(&sidecar).ok();
            wrong.push((round, mine, held));
            let _ = fs::remove_file(&sidecar);
            end.wait();
        }
        let theirs = other.join().unwrap();
        let dir = sidecar.parent().unwrap();
        let prefix = sidecar.file_name().unwrap().to_string_lossy().into_owned();
        let left: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        cleanup(&sidecar);

        assert!(left.is_empty(), "left beside the sidecar: {left:?}");
        let wrong: Vec<_> = wrong
            .into_iter()
            .zip(theirs)
            .filter(|((_, mine, held), their)| match (mine, their) {
                (Ok(true), Ok(false)) => held.as_deref() != Some(MINE),
                (Ok(false), Ok(true)) => held.as_deref() != Some(THEIRS),
                _ => true,
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} of {ROUNDS} rounds did not leave one file, the first: {:?}",
            wrong.len(),
            wrong.first()
        );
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
