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
use std::path::Path;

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

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(IDENTITY_FILE_MODE);
    let mut file = opts.open(path)?;

    // SEC-4: private_bytes now returns Zeroizing<[u8;64]> — the buffer
    // is wiped on exit from the function (after write_all/sync_all).
    let bytes = identity.private_bytes();
    file.write_all(&bytes[..])?;
    file.sync_all()?;
    Ok(())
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
