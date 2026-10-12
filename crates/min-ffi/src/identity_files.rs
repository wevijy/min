// SPDX-License-Identifier: Apache-2.0
//! Identity files: the per-install name salt, hashed file stems, the identity and seed paths, and the identity name rule.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// TASK-300: first creates of the salt take turns under this lock. Its
/// reach is one process, and that is the whole scene: the Android app is
/// the only user of this crate and declares no second process. A
/// cross-process guard is out of reach: SELinux denies the app `link` in
/// its data dir, and std's `File::lock` is unsupported on Android.
pub(super) static NAME_SALT_CREATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// SEC-13: read (or, on first install, create on the fly) the per-install
/// salt from `<config_dir>/.identity_salt`. The salt is not a secret; it only protects
/// against a rainbow table when the directory is accessed without install-time access.
pub(super) fn name_salt(
    config_dir: &std::path::Path,
) -> Result<[u8; IDENTITY_NAME_SALT_LEN], FfiError> {
    let salt_path = config_dir.join(IDENTITY_NAME_SALT_FILE);
    if let Some(salt) = read_name_salt(&salt_path)? {
        return Ok(salt);
    }
    // TASK-284: only a salt that does not exist is created, and never over
    // one that appeared meanwhile. Two first creates used to stage through
    // one fixed `.tmp` and rename over each other, so an identity named
    // under the loser's salt could no longer be found. TASK-300: they now
    // take turns, and the one that finds a salt on its turn uses it.
    let _turn = NAME_SALT_CREATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(salt) = read_name_salt(&salt_path)? {
        return Ok(salt);
    }
    use rand::Rng;
    let mut buf = [0u8; IDENTITY_NAME_SALT_LEN];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    NodeApi::atomic_write_0600(&salt_path, &buf)?;
    Ok(buf)
}

/// TASK-284: the salt, `None` only if there is none. Any other read error,
/// and a salt of the wrong length, is an error: every identity file is
/// named from the salt, and a fresh one would strand them all with no error.
pub(super) fn read_name_salt(
    salt_path: &std::path::Path,
) -> Result<Option<[u8; IDENTITY_NAME_SALT_LEN]>, FfiError> {
    match std::fs::read(salt_path) {
        Ok(buf) => <[u8; IDENTITY_NAME_SALT_LEN]>::try_from(buf.as_slice())
            .map(Some)
            .map_err(|_| {
                FfiError::Io(format!(
                    "identity salt is {} bytes, expected {IDENTITY_NAME_SALT_LEN}",
                    buf.len()
                ))
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FfiError::Io(format!("identity salt unreadable: {e}"))),
    }
}

/// SEC-13: 16-hex-char stem = `hex(sha256(salt || name)[..8])`. 8 bytes
/// = 64 bits of uniqueness, enough for a directory with a few identities
/// (birthday collision resistance ≈ 2³² — irrelevant on a device).
pub(super) fn hashed_stem(salt: &[u8], name: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(name.as_bytes());
    let d = h.finalize();
    hex::encode(&d[..IDENTITY_NAME_HASH_BYTES])
}

/// SEC-13: path of the identity file under the hashed stem.
pub(super) fn identity_file_path(
    config_dir: &std::path::Path,
    name: &str,
) -> Result<PathBuf, FfiError> {
    validate_identity_name(name)?;
    let salt = name_salt(config_dir)?;
    Ok(config_dir.join(format!("{}.{}", hashed_stem(&salt, name), IDENTITY_EXT)))
}

/// SEC-13: path of the sealed-entropy file (SEED_EXT) under the hashed stem.
pub(super) fn seed_file_path(
    config_dir: &std::path::Path,
    name: &str,
) -> Result<PathBuf, FfiError> {
    validate_identity_name(name)?;
    let salt = name_salt(config_dir)?;
    Ok(config_dir.join(format!("{}.{}", hashed_stem(&salt, name), SEED_EXT)))
}

pub(super) fn validate_identity_name(name: &str) -> Result<(), FfiError> {
    // SEC: "."/".." — path traversal (config_dir/../x) bypassing the separator filter.
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(FfiError::InvalidArgument(format!(
            "identity name must be non-empty and not contain path separators: {name:?}"
        )));
    }
    if name.len() > MAX_IDENTITY_NAME_BYTES {
        return Err(FfiError::InvalidArgument(format!(
            "identity name longer than {MAX_IDENTITY_NAME_BYTES} bytes: {}",
            name.len()
        )));
    }
    Ok(())
}
