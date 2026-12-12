// SPDX-License-Identifier: Apache-2.0
//! Identity files: the per-install name salt, hashed file stems, the identity and seed paths, and the identity name rule.
//!
//! `NodeApi`'s own reads and writes of these files (the identity, the sealed seed,
//! the store) moved here from `lib.rs` verbatim (TASK-322).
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

impl NodeApi {
    /// SEC-13: path of the identity file under the hashed stem.
    pub(super) fn identity_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        identity_file_path(&self.config_dir, name)
    }

    /// SEC-1: atomic write of `bytes` with mode 0600. TASK-704: through
    /// [`min_identity::storage::write_owner_only_atomic`] — a staging file
    /// unique to the write (0600 + fsync), `rename`, fsync of the directory.
    /// A crash mid-write leaves the previous file whole, and two writes of one
    /// path no longer share one `<path>.tmp`. The parent dir is created with 0700.
    pub(super) fn atomic_write_0600(path: &std::path::Path, bytes: &[u8]) -> Result<(), FfiError> {
        Self::atomic_write_0600_with(path, bytes, &mut || Ok(()))
    }

    /// [`Self::atomic_write_0600`] with a seam: `before_write` runs right
    /// before the bytes go into the file being written.
    pub(super) fn atomic_write_0600_with(
        path: &std::path::Path,
        bytes: &[u8],
        before_write: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> Result<(), FfiError> {
        Self::ensure_parent_0700(path)?;
        min_identity::storage::write_owner_only_atomic_with(path, bytes, before_write)
            .map_err(|e| FfiError::Io(e.to_string()))
    }

    /// TASK-704: create the 0600 file at `path` only if there is none:
    /// `Ok(false)` when one was there. The name appears with its bytes in it
    /// ([`min_identity::storage::create_owner_only_if_absent`]).
    fn create_0600_if_absent_with(
        path: &std::path::Path,
        bytes: &[u8],
        before_write: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> Result<bool, FfiError> {
        Self::ensure_parent_0700(path)?;
        min_identity::storage::create_owner_only_if_absent_with(
            path,
            bytes,
            min_identity::storage::Publish::NATIVE,
            before_write,
        )
        .map_err(|e| FfiError::Io(e.to_string()))
    }

    fn ensure_parent_0700(path: &std::path::Path) -> Result<(), FfiError> {
        use std::os::unix::fs::PermissionsExt;
        let io = |e: std::io::Error| FfiError::Io(e.to_string());
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(io)?;
                let mut perms = std::fs::metadata(parent).map_err(io)?.permissions();
                perms.set_mode(0o700);
                std::fs::set_permissions(parent, perms).map_err(io)?;
            }
        }
        Ok(())
    }

    /// Save an identity: sealed under the device DEK (if set) or legacy
    /// plaintext. `force=false` + an existing file → `AlreadyExists`
    /// (semantics as in `save_identity` — a silent overwrite = a lost key).
    pub(super) fn write_identity(
        &self,
        path: &std::path::Path,
        id: &PrivateIdentity,
        force: bool,
    ) -> Result<(), FfiError> {
        self.write_identity_with(path, id, force, &mut || Ok(()))
    }

    /// [`Self::write_identity`] with the seam of [`Self::atomic_write_0600_with`].
    pub(super) fn write_identity_with(
        &self,
        path: &std::path::Path,
        id: &PrivateIdentity,
        force: bool,
        before_write: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> Result<(), FfiError> {
        // SEC-9: dek_unlocked() reads the Mutex'd value under a short lock.
        // `Locked` ⇒ refusal, NOT the `None` branch (a plaintext key write).
        match self.dek_unlocked()? {
            Some(dek) => {
                if path.exists() && !force {
                    return Err(FfiError::AlreadyExists(path.display().to_string()));
                }
                // SEC-4: see the id_priv binding above in init_with_mnemonic.
                let id_priv = id.private_bytes();
                let blob = at_rest::seal(&id_priv[..], &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
                if force {
                    return Self::atomic_write_0600_with(path, &blob, before_write);
                }
                // TASK-704: the `exists` check above is only a shortcut; a
                // file that appears after it is not replaced.
                if !Self::create_0600_if_absent_with(path, &blob, before_write)? {
                    return Err(FfiError::AlreadyExists(path.display().to_string()));
                }
                Ok(())
            }
            None => Ok(save_identity(path, id, force)?),
        }
    }

    /// Load an identity, auto-detecting the format (marker `MNK1` → sealed,
    /// otherwise 64B plaintext). A plaintext file is read only without a
    /// device DEK: under a DEK it is refused, not resealed (TASK-174).
    pub(super) fn read_identity(
        &self,
        path: &std::path::Path,
    ) -> Result<PrivateIdentity, FfiError> {
        Self::read_identity_with_dek(path, self.dek_copy())
    }

    /// PROD-ASYNC-BLOCKING-IO: a version of `read_identity` without `&self` — it takes
    /// an already taken byte copy of the DEK ⇒ it is called from a `spawn_blocking` closure
    /// (`'static`, does not hold the node's Mutexes on the blocking pool).
    pub(super) fn read_identity_with_dek(
        path: &std::path::Path,
        dek_opt: Option<[u8; 32]>,
    ) -> Result<PrivateIdentity, FfiError> {
        let buf = std::fs::read(path).map_err(|e| FfiError::Io(e.to_string()))?;
        if at_rest::is_sealed(&buf) {
            let dek = dek_opt.as_ref().ok_or_else(|| {
                FfiError::Identity("identity sealed, but DEK not provided".into())
            })?;
            let bytes = at_rest::unseal(&buf, dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE)?;
            let arr = <[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
                FfiError::Identity(format!("sealed identity bad len {}", bytes.len()))
            })?;
            return Ok(PrivateIdentity::from_private_bytes(&arr));
        }
        if dek_opt.is_some() {
            return Err(FfiError::Identity(
                "identity is plaintext, but a device DEK is set".into(),
            ));
        }
        // Plaintext: exactly 64B (X25519||Ed25519).
        let arr = <[u8; 64]>::try_from(buf.as_slice())
            .map_err(|_| FfiError::Identity(format!("identity bad size {}", buf.len())))?;
        Ok(PrivateIdentity::from_private_bytes(&arr))
    }

    /// SEC-13: path of the sealed-entropy file under the hashed stem.
    pub(super) fn seed_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        seed_file_path(&self.config_dir, name)
    }

    /// Seal the 128-bit mnemonic entropy under the device DEK (a separate
    /// at-rest domain `MNEMONIC_AT_REST_DOMAIN`). Without a DEK — no-op (honestly:
    /// plaintext entropy at-rest is not allowed; the mnemonic is handed out only on create).
    pub(super) fn write_sealed_entropy(
        &self,
        name: &str,
        phrase: &str,
        force: bool,
    ) -> Result<(), FfiError> {
        self.write_sealed_entropy_with(name, phrase, force, &mut || Ok(()))
    }

    /// [`Self::write_sealed_entropy`] with the seam of [`Self::atomic_write_0600_with`].
    pub(super) fn write_sealed_entropy_with(
        &self,
        name: &str,
        phrase: &str,
        force: bool,
        before_write: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> Result<(), FfiError> {
        // SEC-9: dek_unlocked() — a short Mutex lock; `Locked` ⇒ refusal,
        // NOT a silent no-op of the `None` branch.
        let Some(dek) = self.dek_unlocked()? else {
            return Ok(());
        };
        let path = self.seed_path(name)?;
        if path.exists() && !force {
            return Err(FfiError::AlreadyExists(path.display().to_string()));
        }
        let entropy =
            mnemonic::phrase_to_entropy(phrase).map_err(|e| FfiError::Identity(e.to_string()))?;
        let blob = at_rest::seal(
            &entropy[..],
            &dek,
            MNEMONIC_AT_REST_DOMAIN,
            MNEMONIC_AT_REST_PLACE,
        );
        if force {
            return Self::atomic_write_0600_with(&path, &blob, before_write);
        }
        // TASK-704: as in `write_identity`, a seed that appears after the
        // `exists` check above is not replaced.
        if !Self::create_0600_if_absent_with(&path, &blob, before_write)? {
            return Err(FfiError::AlreadyExists(path.display().to_string()));
        }
        Ok(())
    }

    /// Path to the `messages.db` of identity `name`.
    ///
    /// `FFI-OPEN-STORE-CREATES-ON-READ`: the method did not call `validate_identity_name`
    /// (unlike `identity_file_path`/`seed_file_path`) and unconditionally did
    /// `create_dir_all` ⇒ any READING FFI call with a typo in the name silently
    /// created a directory and a full empty DB with all migrations. Validation on the
    /// production path happened by chance — via `prepare_node`, which calls
    /// `identity_path` earlier; 17 sites via `open_store` did not call it at all.
    /// Without validation `history("../evil")` created a directory and a DB **outside**
    /// `config_dir`.
    ///
    /// ⚠️ Remainder: a valid but unknown name (typo `alcie`) still
    /// creates an empty store — the contract "nonexistent store → `Ok(vec![])`"
    /// is frozen by `ffi_lifecycle::history_empty_when_no_store` and changes
    /// the behaviour of 17 FFI methods together with the Kotlin side.
    pub(super) fn store_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        validate_identity_name(name)?;
        let dir = self.config_dir.join(name);
        std::fs::create_dir_all(&dir).map_err(|e| FfiError::Io(e.to_string()))?;
        Ok(dir.join("messages.db"))
    }

    /// TASK-502: run `op` on `identity`'s store on the blocking pool — the
    /// store-direct path of an action taken with no node running. The
    /// caller holds the node state lock across the call, so a start cannot
    /// load what `op` is about to change. A locked key is `DekLocked`.
    pub(super) async fn store_direct<T: Send + 'static>(
        &self,
        identity: &str,
        label: &'static str,
        op: impl FnOnce(&min_store::Store) -> min_store::Result<T> + Send + 'static,
    ) -> Result<T, FfiError> {
        let store_path = self.store_path(identity)?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| op(&store))
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("{label}: {e}")))?
    }

    /// ROSTER R-S3 — open `messages.db` under the current identity with the device DEK
    /// (if set). Used by the roster_* FFI methods; node_loop holds
    /// its own Store inside `min_node::NodeContext`.
    pub(super) fn open_store(&self, identity: &str) -> Result<min_store::Store, FfiError> {
        let path = self.store_path(identity)?;
        min_store::Store::open(&path, self.dek_unlocked()?).map_err(FfiError::from)
    }
}
