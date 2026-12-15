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
#[cfg(test)]
pub(super) static NAME_SALT_CREATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// SEC-13: read (or, on first install, create on the fly) the per-install
/// salt from `<config_dir>/.identity_salt`. The salt is not a secret; it only protects
/// against a rainbow table when the directory is accessed without install-time access.
/// TASK-755: nothing names a file by the salt any more; a test builds the
/// layouts before with it.
#[cfg(test)]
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

/// TASK-699: path of the identity file, in the account directory. TASK-755:
/// an account that does not exist is not created: the path is in a
/// directory that is not there.
pub(super) fn identity_file_path(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
) -> Result<PathBuf, FfiError> {
    account_paths(config_dir, name, dek, false).map(|p| p.identity)
}

/// TASK-699: path of the store of account `name`, its directory created:
/// [`NodeApi::store_path`] without `&self`. TASK-755: an account that does
/// not exist is created, its nickname in it.
pub(super) fn store_file_path(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
) -> Result<PathBuf, FfiError> {
    let dir = account_paths(config_dir, name, dek, true)?.dir;
    std::fs::create_dir_all(&dir).map_err(|e| FfiError::Io(e.to_string()))?;
    Ok(dir.join(STORE_DB_FILE))
}

/// TASK-699: path of the sealed-entropy file, in the account directory;
/// as [`identity_file_path`], nothing is created.
pub(super) fn seed_file_path(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
) -> Result<PathBuf, FfiError> {
    account_paths(config_dir, name, dek, false).map(|p| p.seed)
}

/// TASK-755: the path of the store of account `name` under `config_dir`,
/// as the node resolves it, the account created (with its nickname under
/// `dek`) if there is none. Not exported to the app: for Rust code that
/// opens an account's store beside the FFI, such as tests and tools.
pub fn account_store_path(
    config_dir: impl AsRef<std::path::Path>,
    name: &str,
    dek: Option<[u8; 32]>,
) -> Result<PathBuf, FfiError> {
    store_file_path(config_dir.as_ref(), name, dek.as_ref())
}

/// TASK-699: the identity key of an account, inside its directory
/// `<config_dir>/<id>/`. Mirrored by Kotlin's
/// `BackupRestore.ACCOUNT_IDENTITY_FILE` (the DEK brick guard and the
/// restore staging look for it); a JVM test compares the two.
pub(super) const ACCOUNT_IDENTITY_FILE: &str = "account.identity";
/// TASK-699: the sealed mnemonic entropy of an account, beside its key.
pub(super) const ACCOUNT_SEED_FILE: &str = "account.seed";
/// TASK-755: the account's nickname, beside its key: the one place the
/// name is on disk, sealed under the device key when one is set
/// ([`NAME_AT_REST_DOMAIN`]). Mirrored by Kotlin's
/// `BackupRestore.ACCOUNT_NAME_FILE`; a JVM test compares the two.
pub(super) const ACCOUNT_NAME_FILE: &str = "account.name";
/// TASK-755: bytes of an account's id; its directory is named by their hex.
const ACCOUNT_ID_BYTES: usize = 16;

/// TASK-755: a new account id. Random, from the OS: not derived from the
/// key (the list of files would give away the address in the network) nor
/// from the name (it would give away the name, and a rename would move the
/// files).
fn new_account_id() -> String {
    use rand::Rng;
    let mut buf = [0u8; ACCOUNT_ID_BYTES];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    hex::encode(buf)
}

/// TASK-755: whether `s` has the shape of an account id, lower-case hex
/// of [`ACCOUNT_ID_BYTES`].
fn is_account_id(s: &str) -> bool {
    s.len() == 2 * ACCOUNT_ID_BYTES && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// TASK-755: the bytes of the nickname file for `name`: sealed under `dek`,
/// or the name itself without one (the key is then in the clear too).
fn name_file_bytes(name: &str, dek: Option<&[u8; 32]>) -> Vec<u8> {
    match dek {
        Some(dek) => at_rest::seal(
            name.as_bytes(),
            dek,
            NAME_AT_REST_DOMAIN,
            NAME_AT_REST_PLACE,
        ),
        None => name.as_bytes().to_vec(),
    }
}

/// TASK-755: the nickname kept in the account directory `dir`; `None` when
/// there is no nickname file or it does not open under `dek`. A nickname in
/// the clear, written with no device key, still reads under one: the
/// account is found, and its key in the clear is what is then refused
/// (TASK-174), as before the nickname file.
pub(super) fn read_account_name(dir: &std::path::Path, dek: Option<&[u8; 32]>) -> Option<String> {
    let buf = std::fs::read(dir.join(ACCOUNT_NAME_FILE)).ok()?;
    let bytes = match dek {
        _ if !at_rest::is_sealed(&buf) => buf,
        Some(dek) => at_rest::unseal(&buf, dek, NAME_AT_REST_DOMAIN, NAME_AT_REST_PLACE).ok()?,
        None => return None,
    };
    String::from_utf8(bytes).ok()
}

/// TASK-755: write `name` as the nickname of the account directory `dir`,
/// in place of any it had, durably, and read it back: an account whose
/// nickname does not read is one nobody finds.
pub(super) fn write_account_name(
    dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
    seam: LayoutSeam<'_>,
) -> Result<(), FfiError> {
    let path = dir.join(ACCOUNT_NAME_FILE);
    NodeApi::atomic_write_0600(&path, &name_file_bytes(name, dek))?;
    seam(&LayoutStep::Written(path));
    sync_dir(dir, seam)?;
    if read_account_name(dir, dek).as_deref() != Some(name) {
        return Err(FfiError::Io(format!(
            "{}: the nickname written does not read back",
            dir.display()
        )));
    }
    Ok(())
}

/// TASK-755: make a new directory `<config_dir>/<new id>`, 0700, durably.
fn create_id_dir(config_dir: &std::path::Path, seam: LayoutSeam<'_>) -> Result<PathBuf, FfiError> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = config_dir.join(new_account_id());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| FfiError::Io(e.to_string()))?;
    seam(&LayoutStep::Created(dir.clone()));
    sync_dir(config_dir, seam)?;
    Ok(dir)
}

/// TASK-755: a new account `name`: its directory under a new id, then its
/// nickname in it. A cut between the two leaves an empty directory, which
/// the next settle removes ([`account_ids_named`]).
fn create_account(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
    seam: LayoutSeam<'_>,
) -> Result<String, FfiError> {
    let dir = create_id_dir(config_dir, seam)?;
    write_account_name(&dir, name, dek, seam)?;
    Ok(dir_name(&dir)?.to_string())
}

fn dir_name(dir: &std::path::Path) -> Result<&str, FfiError> {
    dir.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FfiError::Io(format!("{}: no name", dir.display())))
}

/// TASK-755: move `files` (each to its name in the new directory) into a
/// new directory under an id and no nickname, in order, each move durable
/// before the next. Keys that are not the account's are kept there, out of
/// any name's way: nothing finds them by a name, nothing removes them.
fn park(
    config_dir: &std::path::Path,
    files: &[(&std::path::Path, &str)],
    seam: LayoutSeam<'_>,
) -> Result<(), FfiError> {
    let files: Vec<_> = files.iter().filter(|(from, _)| from.exists()).collect();
    if files.is_empty() {
        return Ok(());
    }
    let dir = create_id_dir(config_dir, seam)?;
    for (from, to) in files {
        rename_durably(from, &dir.join(to), seam)?;
    }
    Ok(())
}

/// TASK-699: one change a restore or a layout migration makes on disk,
/// reported to a test seam: a cut after any of them is a crash there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LayoutStep {
    /// The directory was created.
    Created(PathBuf),
    /// The new account was built in this staging directory.
    Staged(PathBuf),
    /// TASK-755: the file was written in place of any there.
    Written(PathBuf),
    /// The first path was renamed to the second.
    Renamed(PathBuf, PathBuf),
    /// The directory was fsynced.
    Synced(PathBuf),
    /// The path was removed.
    Removed(PathBuf),
}

impl LayoutStep {
    /// Whether the step changed what is on disk, as opposed to making a
    /// change durable.
    #[cfg(test)]
    pub(super) fn changes_disk(&self) -> bool {
        !matches!(self, LayoutStep::Synced(_))
    }
}

/// The seam [`LayoutStep`]s are reported to; production passes a no-op.
pub(super) type LayoutSeam<'a> = &'a mut dyn FnMut(&LayoutStep);

fn parent_of(path: &std::path::Path) -> Result<&std::path::Path, FfiError> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| FfiError::Io(format!("{} has no parent directory", path.display())))
}

/// Fsync the directory `dir`: the renames, creations and removals of its
/// entries before this are durable after it.
pub(super) fn sync_dir(dir: &std::path::Path, seam: LayoutSeam<'_>) -> Result<(), FfiError> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| FfiError::Io(format!("fsync {}: {e}", dir.display())))?;
    seam(&LayoutStep::Synced(dir.to_path_buf()));
    Ok(())
}

/// TASK-699 point 3: rename `from` to `to`, then fsync the directory of
/// each end, so that the step is on disk before the caller takes the next.
pub(super) fn rename_durably(
    from: &std::path::Path,
    to: &std::path::Path,
    seam: LayoutSeam<'_>,
) -> Result<(), FfiError> {
    std::fs::rename(from, to).map_err(|e| FfiError::Io(e.to_string()))?;
    seam(&LayoutStep::Renamed(from.to_path_buf(), to.to_path_buf()));
    let (from_dir, to_dir) = (parent_of(from)?, parent_of(to)?);
    sync_dir(to_dir, seam)?;
    if from_dir != to_dir {
        sync_dir(from_dir, seam)?;
    }
    Ok(())
}

/// Remove the file or directory at `path` ([`remove_any`]) and fsync its
/// directory; absent is fine and does nothing.
pub(super) fn remove_durably(path: &std::path::Path, seam: LayoutSeam<'_>) -> Result<(), FfiError> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    remove_any(path)?;
    seam(&LayoutStep::Removed(path.to_path_buf()));
    sync_dir(parent_of(path)?, seam)
}

/// TASK-699: settling a name ([`settle_account`]) and a restore take turns
/// under this lock, so neither sees the other's account half-moved. Its
/// reach is one process: the Android app is the only user of this crate
/// and declares no second process (TASK-300). A restore holds
/// it throughout: it runs with the node stopped, and a call that names an
/// account in the meantime waits for it.
static ACCOUNT_LAYOUT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take the turn of [`ACCOUNT_LAYOUT`]. A restore cut by a panic leaves
/// the lock poisoned and the disk as a crash would: settling is what
/// follows either, so the poison is ignored.
pub(super) fn account_layout_turn() -> std::sync::MutexGuard<'static, ()> {
    ACCOUNT_LAYOUT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// TASK-699: where an account lives. Everything of it is in one directory,
/// so a restore replaces an account by one rename. TASK-755: the directory
/// is named by the account's id; the name is the nickname in it.
pub(super) struct AccountPaths {
    /// `<config_dir>/<id>`: the store, its sidecars, the key, the seed and
    /// the nickname. Absent for an account that does not exist.
    pub(super) dir: PathBuf,
    /// The sealed identity key, [`ACCOUNT_IDENTITY_FILE`].
    pub(super) identity: PathBuf,
    /// The sealed mnemonic entropy, [`ACCOUNT_SEED_FILE`].
    pub(super) seed: PathBuf,
}

impl AccountPaths {
    fn at(config_dir: &std::path::Path, id: &str) -> Self {
        let dir = config_dir.join(id);
        Self {
            identity: dir.join(ACCOUNT_IDENTITY_FILE),
            seed: dir.join(ACCOUNT_SEED_FILE),
            dir,
        }
    }

    /// The id the directory is named by.
    pub(super) fn id(&self) -> Result<&str, FfiError> {
        dir_name(&self.dir)
    }
}

/// TASK-699: the paths of account `name`, settled ([`settle_account`])
/// under the turn of [`ACCOUNT_LAYOUT`]. Every name-to-path resolution
/// goes through here, so the first use of an account after a crash or an
/// upgrade (a node start included) finds it whole and on this layout.
/// TASK-755: `dek` opens the nicknames; with `create` an account that does
/// not exist is created, without it its paths point into a directory that
/// is not there.
pub(super) fn account_paths(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
    create: bool,
) -> Result<AccountPaths, FfiError> {
    validate_identity_name(name)?;
    let _turn = account_layout_turn();
    settle_account(config_dir, name, dek, create, &mut |_| {})
}

/// TASK-755: the ids of the accounts in `config_dir` whose nickname opens
/// under `dek` to `name`: of their directory `<id>`, or of a restore's
/// `<id>.restoring`, `.replaced` or `.discarded` of it. An id-shaped
/// directory that is empty is removed: a step cut before its first write
/// made it ([`create_account`], [`park`], a restore's staging).
fn account_ids_named(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
    seam: LayoutSeam<'_>,
) -> Result<Vec<String>, FfiError> {
    let entries = match std::fs::read_dir(config_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(e)),
    };
    let mut ids = Vec::new();
    let mut empty = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_err)?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let id = match file_name.split_once('.') {
            None => file_name,
            Some((id, ext))
                if [
                    RESTORE_STAGED_EXT,
                    RESTORE_REPLACED_EXT,
                    RESTORE_DISCARDED_EXT,
                ]
                .contains(&ext) =>
            {
                id
            }
            Some(_) => continue,
        };
        let path = entry.path();
        if !is_account_id(id) || !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        if read_account_name(&path, dek).as_deref() == Some(name) {
            if !ids.iter().any(|known| known == id) {
                ids.push(id.to_string());
            }
        } else if std::fs::read_dir(&path).is_ok_and(|mut d| d.next().is_none()) {
            empty.push(path);
        }
    }
    for dir in empty {
        if std::fs::remove_dir(&dir).is_ok() {
            seam(&LayoutStep::Removed(dir));
            sync_dir(config_dir, seam)?;
        }
    }
    Ok(ids)
}

/// TASK-699, TASK-755: settle what a crash or an earlier build left for
/// account `name`, then return its paths; the caller holds the turn of
/// [`ACCOUNT_LAYOUT`]. In order:
///
/// 1. The account is found by its nickname ([`account_ids_named`]). A
///    restore of it cut before its point of no return is rolled back, the
///    old account coming back whole, and whatever a restore staged is
///    dropped ([`StoreSwap::roll_back`]). Past that point the new account
///    is already whole in place.
/// 2. The same for a restore of a build before TASK-755, staged under the
///    name's hashed stem beside the name's directory. Builds before
///    TASK-699 staged a restore's identity and seed as `<file>.restoring`
///    beside the live ones in `config_dir`; such files are never part of
///    the account and are removed.
/// 3. The layout of TASK-699 kept the account in a directory named by its
///    name. Its nickname is written in it and read back, then the
///    directory is renamed to a new id: one rename, so a cut leaves it
///    whole under the name (and the next settle does it again) or under
///    the id. If the account is already under an id (a build of TASK-699
///    run after this one made another), the name's directory is parked:
///    its nickname removed first, then the directory renamed to an id.
/// 4. The layout before TASK-699 kept the identity and the seed as
///    `<hashed stem>.identity` and `.seed` in `config_dir`; they are moved
///    into the account directory (created if need be), the seed first and
///    the identity last, each rename made durable before the next. The
///    old identity file is what says the move is due, so a move cut
///    anywhere is finished by the next settle. Files left under the stem
///    beside an account with its own key (TASK-747) are a copy of that key,
///    removed once read and compared, or another key, parked ([`park`]).
/// 5. With `create`, an account not found is created.
pub(super) fn settle_account(
    config_dir: &std::path::Path,
    name: &str,
    dek: Option<&[u8; 32]>,
    create: bool,
    seam: LayoutSeam<'_>,
) -> Result<AccountPaths, FfiError> {
    validate_identity_name(name)?;
    let stem = read_name_salt(&config_dir.join(IDENTITY_NAME_SALT_FILE))?
        .map(|salt| hashed_stem(&salt, name));
    let legacy_swap = stem
        .as_deref()
        .map(|stem| StoreSwap::legacy(config_dir, stem, name));
    let stem_file = |ext: &str| {
        stem.as_deref()
            .map(|stem| config_dir.join(format!("{stem}.{ext}")))
    };
    let (old_identity, old_seed) = (stem_file(IDENTITY_EXT), stem_file(SEED_EXT));
    let old_files: Vec<&PathBuf> = old_identity.iter().chain(&old_seed).collect();
    let old_staged: Vec<PathBuf> = old_files
        .iter()
        .map(|f| with_ext(f, RESTORE_STAGED_EXT))
        .collect();
    let name_dir = config_dir.join(name);
    // Every path this renames away or removes is absent or what a restore
    // or a build of this app makes there; anything else is refused with
    // nothing touched. (A rename only lands on a path that is absent.)
    ensure_absent_or_kind(&name_dir, true)?;
    for dir in legacy_swap.iter().flat_map(StoreSwap::dirs) {
        ensure_absent_or_kind(dir, true)?;
    }
    for file in old_files.iter().copied().chain(&old_staged) {
        ensure_absent_or_kind(file, false)?;
    }

    // 1.
    let ids = account_ids_named(config_dir, name, dek, seam)?;
    if ids.len() > 1 {
        return Err(FfiError::Io(format!(
            "{} account directories carry one nickname",
            ids.len()
        )));
    }
    let mut id = ids.into_iter().next();
    if let Some(found) = &id {
        let swap = StoreSwap::at(config_dir, found);
        for dir in swap.dirs() {
            ensure_absent_or_kind(dir, true)?;
        }
        swap.roll_back(seam)?;
        if std::fs::symlink_metadata(config_dir.join(found)).is_err() {
            id = None;
        }
    }
    // 2.
    if let Some(swap) = &legacy_swap {
        swap.roll_back(seam)?;
    }
    for file in &old_staged {
        remove_durably(file, seam)?;
    }
    // 3.
    let is_legacy = id.as_deref() != Some(name)
        && holds_an_account(&name_dir)
        && (!name_dir.join(ACCOUNT_NAME_FILE).exists()
            || read_account_name(&name_dir, dek).as_deref() == Some(name));
    if is_legacy {
        let to = config_dir.join(new_account_id());
        if id.is_none() {
            write_account_name(&name_dir, name, dek, seam)?;
            rename_durably(&name_dir, &to, seam)?;
            id = Some(dir_name(&to)?.to_string());
        } else {
            remove_durably(&name_dir.join(ACCOUNT_NAME_FILE), seam)?;
            rename_durably(&name_dir, &to, seam)?;
        }
    }
    // 4.
    if let (Some(old_identity), Some(old_seed)) = (&old_identity, &old_seed) {
        if id.is_none() && old_identity.exists() {
            id = Some(create_account(config_dir, name, dek, seam)?);
        }
        if let Some(found) = &id {
            let paths = AccountPaths::at(config_dir, found);
            if old_identity.exists() && !paths.identity.exists() {
                if old_seed.exists() && !paths.seed.exists() {
                    rename_durably(old_seed, &paths.seed, seam)?;
                }
                rename_durably(old_identity, &paths.identity, seam)?;
            }
            settle_strays(config_dir, old_identity, old_seed, &paths, dek, seam)?;
        } else {
            park(config_dir, &[(old_seed, ACCOUNT_SEED_FILE)], seam)?;
        }
    }
    // 5.
    if id.is_none() && create {
        id = Some(create_account(config_dir, name, dek, seam)?);
    }
    Ok(AccountPaths::at(
        config_dir,
        &id.unwrap_or_else(new_account_id),
    ))
}

/// TASK-755: whether `dir` is a directory holding any file an account
/// keeps in its directory, as Kotlin's restore staging tells one: a
/// directory of the app's own named like an account (`logs`) is not one.
fn holds_an_account(dir: &std::path::Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        && [
            STORE_DB_FILE,
            ACCOUNT_IDENTITY_FILE,
            ACCOUNT_SEED_FILE,
            ACCOUNT_NAME_FILE,
        ]
        .iter()
        .any(|file| dir.join(file).exists())
}

/// TASK-747, TASK-755: the key files an earlier layout left under the
/// name's hashed stem beside `account`, which has its key: a build before
/// TASK-699 run over the account (a downgrade) leaves them.
///
/// The account's key is read back first. A stray key that is the same key
/// is removed; its seed goes into the account when the account has none,
/// and is removed when it is the account's. A key or a seed that is not
/// the account's, or does not read, is parked ([`park`]), seed first and
/// key last: nothing is removed that the account does not hold.
fn settle_strays(
    config_dir: &std::path::Path,
    stray_id: &std::path::Path,
    stray_seed: &std::path::Path,
    account: &AccountPaths,
    dek: Option<&[u8; 32]>,
    seam: LayoutSeam<'_>,
) -> Result<(), FfiError> {
    if !stray_id.exists() && !stray_seed.exists() {
        return Ok(());
    }
    let read = |p: &std::path::Path| NodeApi::read_identity_with_dek(p, dek.copied());
    let same_key = stray_id.exists()
        && match (read(&account.identity), read(stray_id)) {
            // Same key ⇔ same public key: the pair derives from the
            // private bytes, and no secret is read for the comparison.
            (Ok(mine), Ok(stray)) => stray.public_bytes() == mine.public_bytes(),
            _ => false,
        };
    if !same_key {
        return park(
            config_dir,
            &[
                (stray_seed, ACCOUNT_SEED_FILE),
                (stray_id, ACCOUNT_IDENTITY_FILE),
            ],
            seam,
        );
    }
    if stray_seed.exists() {
        if !account.seed.exists() {
            rename_durably(stray_seed, &account.seed, seam)?;
        } else if same_seed(stray_seed, &account.seed, dek) {
            remove_durably(stray_seed, seam)?;
        } else {
            park(config_dir, &[(stray_seed, ACCOUNT_SEED_FILE)], seam)?;
        }
    }
    remove_durably(stray_id, seam)
}

/// Whether the sealed seeds at `a` and `b` open, under `dek`, to the same
/// entropy. Unreadable is not the same.
fn same_seed(a: &std::path::Path, b: &std::path::Path, dek: Option<&[u8; 32]>) -> bool {
    let Some(dek) = dek else {
        return false;
    };
    let open = |p: &std::path::Path| {
        std::fs::read(p).ok().and_then(|buf| {
            at_rest::unseal(&buf, dek, MNEMONIC_AT_REST_DOMAIN, MNEMONIC_AT_REST_PLACE).ok()
        })
    };
    matches!((open(a), open(b)), (Some(x), Some(y)) if x[..] == y[..])
}

/// TASK-731: what [`validate_identity_name`] refuses, and why; `None` for a
/// name it takes.
pub(super) fn identity_name_shape_refusal(name: &str) -> Option<NameRefusal> {
    if name.is_empty() {
        Some(NameRefusal::Empty)
    } else if name.contains('/') || name.contains('\\') {
        Some(NameRefusal::Separator)
    } else if name == "." || name == ".." {
        // SEC: "."/".." — path traversal (config_dir/../x) bypassing the separator filter.
        Some(NameRefusal::LeadingDot)
    } else if name.len() > MAX_IDENTITY_NAME_BYTES {
        Some(NameRefusal::TooLong {
            max_bytes: MAX_IDENTITY_NAME_BYTES as u32,
        })
    } else {
        None
    }
}

pub(super) fn validate_identity_name(name: &str) -> Result<(), FfiError> {
    match identity_name_shape_refusal(name) {
        None => Ok(()),
        Some(NameRefusal::TooLong { .. }) => Err(FfiError::InvalidArgument(format!(
            "identity name longer than {MAX_IDENTITY_NAME_BYTES} bytes: {}",
            name.len()
        ))),
        Some(_) => Err(FfiError::InvalidArgument(format!(
            "identity name must be non-empty and not contain path separators: {name:?}"
        ))),
    }
}

impl NodeApi {
    /// TASK-699: path of the identity file, in the account directory.
    pub(super) fn identity_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        identity_file_path(&self.config_dir, name, self.dek_unlocked()?.as_ref())
    }

    /// TASK-755: the paths of account `name`, created with its nickname if
    /// there is none: where a new account's key and seed are written.
    pub(super) fn account_paths_created(&self, name: &str) -> Result<AccountPaths, FfiError> {
        account_paths(&self.config_dir, name, self.dek_unlocked()?.as_ref(), true)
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

    /// [`NodeApi::identity_rename`] with the seam each change on disk is
    /// reported to ([`LayoutStep`]); production passes a no-op.
    pub(super) fn identity_rename_with(
        &self,
        old_name: String,
        new_name: String,
        seam: LayoutSeam<'_>,
    ) -> Result<IdentityInfo, FfiError> {
        validate_identity_name(&old_name)?;
        if old_name == new_name {
            return self.identity_load(new_name);
        }
        // TASK-699: the new name is one an account is created under.
        validate_backup_name(&new_name)?;
        let dek = self.dek_unlocked()?;
        let turn = account_layout_turn();
        let old = settle_account(&self.config_dir, &old_name, dek.as_ref(), false, seam)?;
        if !old.identity.exists() {
            return Err(FfiError::NotFound(old_name));
        }
        let new = settle_account(&self.config_dir, &new_name, dek.as_ref(), false, seam)?;
        if std::fs::symlink_metadata(&new.dir).is_ok() {
            return Err(FfiError::AlreadyExists(new_name));
        }
        // TASK-755: the nickname is the one thing that changes.
        write_account_name(&old.dir, &new_name, dek.as_ref(), seam)?;
        drop(turn);
        let id = self.read_identity(&old.identity)?;
        build_identity_info(&new_name, &id, None)
    }

    /// TASK-699: path of the sealed-entropy file, in the account directory.
    pub(super) fn seed_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        seed_file_path(&self.config_dir, name, self.dek_unlocked()?.as_ref())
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
        // TASK-755: written after the key, so the account is there; were
        // it not, it is made with its nickname, not as a nameless directory.
        let path = self.account_paths_created(name)?.seed;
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
    ///
    /// TASK-699: the account is settled first ([`account_paths`]), so a
    /// restore cut mid-swap is rolled back before a store is created here.
    pub(super) fn store_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        store_file_path(&self.config_dir, name, self.dek_unlocked()?.as_ref())
    }

    /// TASK-699 review: [`Self::store_path`] for an async fn. Settling the
    /// name may wait for a restore and fsync, rename or remove, so it runs
    /// on the blocking pool, never on the async worker.
    pub(super) async fn store_path_off_worker(&self, name: &str) -> Result<PathBuf, FfiError> {
        let (config_dir, name) = (self.config_dir.clone(), name.to_string());
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || store_file_path(&config_dir, &name, dek.as_ref()))
            .await
            .map_err(|e| FfiError::Io(format!("store path: {e}")))?
    }

    /// TASK-699 review: [`Self::identity_path`] for an async fn, on the
    /// blocking pool as [`Self::store_path_off_worker`].
    pub(super) async fn identity_path_off_worker(&self, name: &str) -> Result<PathBuf, FfiError> {
        let (config_dir, name) = (self.config_dir.clone(), name.to_string());
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || identity_file_path(&config_dir, &name, dek.as_ref()))
            .await
            .map_err(|e| FfiError::Io(format!("identity path: {e}")))?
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
        let store_path = self.store_path_off_worker(identity).await?;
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
