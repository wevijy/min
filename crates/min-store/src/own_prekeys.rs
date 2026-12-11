// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-ROTATION` S2: this node's own offline prekey slots at rest.
//!
//! The slots (`min_ratchet::OfflinePrekeyStore::to_bytes`) are opaque to the
//! store. They live in a sidecar file next to the database, not in a table:
//! `messages.db` is what the backup snapshots (`VACUUM INTO`), and a restored
//! device must not resurrect retired private keys. The sidecar is named from
//! the database file, so two stores in one directory never share it.
//!
//! Sealing follows the identity file's rule: under the device DEK with its own
//! HKDF domain when the store has one, plaintext `0600` when it does not, and
//! `Err(Locked)` while the DEK is cleared (writing then would downgrade the
//! file to plaintext). An in-memory store keeps the slots in memory for its
//! life, as it keeps its rows.

use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{cells, open_with, seal_with, Result, Store, StoreError};

/// Suffix appended to the database file name to name the sidecar.
pub const OWN_PREKEYS_SUFFIX: &str = "-offline-prekeys";

/// Sidecar path for the database file at `db`: `<db file name>-offline-prekeys`
/// in the same directory.
pub fn own_prekeys_path_for(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(OWN_PREKEYS_SUFFIX);
    PathBuf::from(name)
}

impl Store {
    /// Sidecar path of this store, or `None` for an in-memory database.
    fn own_prekeys_path(&self) -> Option<PathBuf> {
        match self.conn.path() {
            Some(db) if !db.is_empty() => Some(own_prekeys_path_for(Path::new(db))),
            _ => None,
        }
    }

    /// Load this node's own offline prekey slots. `Ok(None)` when none were
    /// saved yet; `Err(Locked)` while locked;
    /// `Err(Decrypt)` when the sealed file does not open under the DEK.
    /// The slots carry private seeds, so the buffer zeroes on drop.
    pub fn own_prekeys_load(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.own_prekeys_path() else {
            let held = self.memory_sidecars.own_prekeys.borrow();
            return Ok(held.as_ref().map(|slots| Zeroizing::new(slots.to_vec())));
        };
        let stored = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(Zeroizing::new(open_with(
            self.dek.as_deref(),
            cells::OWN_PREKEYS_FILE,
            &stored,
        )?)))
    }

    /// Persist this node's own offline prekey slots, replacing the previous
    /// file atomically (write a `0600` temp file, fsync, rename), or in memory
    /// for an in-memory store; `Err(Locked)` while locked.
    pub fn own_prekeys_save(&self, slots: &[u8]) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.own_prekeys_path() else {
            *self.memory_sidecars.own_prekeys.borrow_mut() = Some(Zeroizing::new(slots.to_vec()));
            return Ok(());
        };
        let blob = seal_with(self.dek.as_deref(), cells::OWN_PREKEYS_FILE, slots);
        write_owner_only_atomic(&path, &blob)
    }

    /// `PREKEY-ROTATION` S3: persist the FIRST epoch only if the sidecar does
    /// not exist yet. Two independent callers can both reach "no slots on
    /// disk" for the same store path and both try to create the first epoch —
    /// FFI's `intro_card_export` (`min_node::pq_bundle_session::load_own_prekeys`,
    /// called before the node has ever booted, or while it runs) racing the
    /// node loop's own boot (`boot_own_prekeys`). Unconditional overwrite
    /// (`own_prekeys_save`) would let the second writer silently discard the
    /// first writer's epoch — including one already handed to a peer (an NFC
    /// card physically exchanged) — losing that epoch's private half forever.
    ///
    /// Returns `Ok(true)` when this call created the file (the caller's slots
    /// are now the ones on disk), `Ok(false)` when it already existed (the
    /// caller lost the race and must re-read rather than trust its own
    /// in-memory copy). `Err(Locked)` while locked. An in-memory store
    /// answers the same about the slots it holds.
    ///
    /// The sidecar appears under its name with all its bytes already in it
    /// (`create_owner_only_if_absent`): a reader beside the creator sees
    /// either no file or the whole one (TASK-698).
    pub fn own_prekeys_save_new(&self, slots: &[u8]) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.own_prekeys_path() else {
            let mut held = self.memory_sidecars.own_prekeys.borrow_mut();
            if held.is_some() {
                return Ok(false);
            }
            *held = Some(Zeroizing::new(slots.to_vec()));
            return Ok(true);
        };
        let blob = seal_with(self.dek.as_deref(), cells::OWN_PREKEYS_FILE, slots);
        create_owner_only_if_absent(&path, &blob)
    }
}

/// Infix of the staging file a write of the file at `path` goes through
/// first: `<path>.staging-<pid>-<n>`, unique to the write.
const STAGING_INFIX: &str = ".staging-";

/// Suffix of the one staging file earlier builds used for every write of
/// `path`; only [`sweep_staging`] still names it, to remove one a crash left.
const LEGACY_STAGING_SUFFIX: &str = ".tmp";

/// File names of the staging files of writes in flight in this process, one
/// entry per write: [`sweep_staging`] leaves these alone.
static STAGING_IN_FLIGHT: std::sync::Mutex<Vec<std::ffi::OsString>> =
    std::sync::Mutex::new(Vec::new());

/// A staging file name, unique to the write, registered as in flight for as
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

/// TASK-698 review: remove the staging files beside `path` that no write in
/// this process is using — ones a crash or a failed removal left. A staging
/// file holds a sealed copy of the sidecar (private prekey seeds), so one
/// left behind would outlive the rotation that retires its epoch. Every
/// write of `path` sweeps first, before it changes anything, and returns
/// the sweep's error. The in-flight list is held for the whole sweep, so a
/// write that registered its name is never swept; another process writing
/// the same store is not provided for (a store has one process).
fn sweep_staging(path: &Path) -> Result<()> {
    let (Some(dir), Some(target)) = (path.parent(), path.file_name()) else {
        return Ok(());
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let live = in_flight();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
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
        match std::fs::remove_file(dir.join(&name)) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    drop(live);
    if removed {
        sync_parent_dir(path)?;
    }
    Ok(())
}

/// TASK-698: create the file at `path` holding `blob` only if there is no
/// file there yet: `Ok(true)` when this call created it, `Ok(false)` when one
/// was there. The bytes go to a `0600` staging file beside `path` first and
/// are fsynced; then the staging file is hard-linked to `path`. `link` fails
/// when the target exists, so this is create-if-absent as `O_EXCL` is, but
/// the name appears with its bytes already in it. Opening `path` itself with
/// `create_new` and writing it then — the previous way — let a reader in
/// between find an empty file and fail to decrypt it. `rename` cannot do
/// this: it has no "fail if the target exists" mode.
///
/// The staging file is removed before returning. A failure to remove it is
/// not returned — once linked, the file at `path` is the epoch, and on
/// `Ok(false)` the caller must re-read, while an error would have either
/// caller replace the sidecar — the next write of `path` sweeps it
/// ([`sweep_staging`]) and returns that error instead.
///
/// TASK-702: `min-cli` creates its secret files (`db.key`, wrapper state,
/// TLS key) with this too. There several processes may create the same file
/// at once; the sweep of one can then remove another's staging file before
/// it is linked, and that creator gets an I/O error — loud, with nothing
/// under `path` from it — as a creator losing an `O_EXCL` race does.
///
/// TASK-703: Android's SELinux policy gives an app no `link` on its own
/// data files, so there the staging file is renamed to `path` instead
/// ([`Publish::RenameUnderLock`]): create-if-absent holds within the one
/// process an Android app runs, which is the race TASK-698 is about.
pub fn create_owner_only_if_absent(path: &Path, blob: &[u8]) -> Result<bool> {
    create_if_absent(path, blob, Publish::NATIVE)
}

/// How [`create_if_absent`] puts the staging file under its final name.
#[derive(Clone, Copy, Debug)]
enum Publish {
    /// `link(2)`: fails when the target exists, across processes too.
    HardLink,
    /// Check that the target is absent, then `rename(2)`, both under
    /// [`PUBLISH_LOCK`]: create-if-absent between the writers of one
    /// process only. Android denies an app `link` (TASK-703) and runs one
    /// process per app.
    RenameUnderLock,
}

impl Publish {
    /// The way this platform allows.
    const NATIVE: Self = if cfg!(target_os = "android") {
        Self::RenameUnderLock
    } else {
        Self::HardLink
    };
}

/// Held across every rename of a sidecar into place in this process, and by
/// [`Publish::RenameUnderLock`] across its absence check as well, so no
/// writer of this process can put a file under the name between the check
/// and the rename.
static PUBLISH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn publish_lock() -> std::sync::MutexGuard<'static, ()> {
    PUBLISH_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn create_if_absent(path: &Path, blob: &[u8], publish: Publish) -> Result<bool> {
    sweep_staging(path)?;
    let staging = Staging::beside(path);
    let linked = (|| {
        {
            let mut file = open_owner_only(&staging.path)?;
            file.write_all(blob)?;
            file.sync_all()?;
        }
        match publish {
            Publish::HardLink => match std::fs::hard_link(&staging.path, path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            },
            Publish::RenameUnderLock => {
                let _held = publish_lock();
                match std::fs::symlink_metadata(path) {
                    Ok(_) => Ok(false),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::rename(&staging.path, path).map(|()| true)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    })();
    let _ = std::fs::remove_file(&staging.path);
    drop(staging);
    let created = linked?;
    sync_parent_dir(path)?;
    Ok(created)
}

/// Replace the file at `path` with `blob` atomically: write a `0600` staging
/// file beside it, fsync, rename. Staging files a crash left beside `path`
/// are swept first ([`sweep_staging`]); one this write fails to remove after
/// an error is left to the next write's sweep, as the write's own error is
/// the one returned.
pub(crate) fn write_owner_only_atomic(path: &Path, blob: &[u8]) -> Result<()> {
    sweep_staging(path)?;
    let staging = Staging::beside(path);
    let renamed = (|| {
        {
            let mut file = open_owner_only(&staging.path)?;
            file.write_all(blob)?;
            file.sync_all()?;
        }
        let _held = publish_lock();
        std::fs::rename(&staging.path, path)
    })();
    if renamed.is_err() {
        let _ = std::fs::remove_file(&staging.path);
    }
    drop(staging);
    renamed?;
    sync_parent_dir(path)
}

/// AUDIT-4: a rename (or a newly created file) is durable only once its
/// directory entry is; without this fsync a power loss can bring back the old
/// sidecar — an epoch whose private half the peer no longer expects.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<()> {
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn open_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` applies only on creation; a leftover temp file keeps its old bits.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const DEK: [u8; 32] = [0x7Cu8; 32];
    const SLOTS: &[u8] = b"slot-bytes-are-opaque-to-the-store";

    /// TASK-302: the loaded slots carry private seeds; the type is the
    /// claim that they zero on drop, on disk and in memory alike.
    #[test]
    fn loaded_slots_zero_on_drop() {
        let store = Store::open_in_memory().unwrap();
        store.own_prekeys_save(SLOTS).unwrap();
        let loaded: Option<Zeroizing<Vec<u8>>> = store.own_prekeys_load().unwrap();
        assert_eq!(loaded.as_deref().map(Vec::as_slice), Some(SLOTS));
    }

    fn db_path(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "min-store-own-prekeys-{tag}-{}-{n}.db",
            std::process::id()
        ))
    }

    fn cleanup(db: &std::path::Path) {
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(own_prekeys_path_for(db));
    }

    /// The slots survive a reopen of the store, and on disk they are sealed
    /// under the device DEK: the raw sidecar carries the at-rest marker and not
    /// one plaintext byte run of the slots.
    #[test]
    fn own_prekeys_round_trip_sealed_under_the_dek_next_to_the_db() {
        let db = db_path("sealed");
        cleanup(&db);
        {
            let store = Store::open(&db, Some(DEK)).unwrap();
            assert_eq!(
                store.own_prekeys_load().unwrap(),
                None,
                "fresh store has no slots"
            );
            store.own_prekeys_save(SLOTS).unwrap();
            assert_eq!(
                store
                    .own_prekeys_load()
                    .unwrap()
                    .as_deref()
                    .map(Vec::as_slice),
                Some(SLOTS)
            );
        }

        let raw = std::fs::read(own_prekeys_path_for(&db)).expect("sidecar written");
        assert!(min_crypto::at_rest::is_sealed(&raw));
        assert!(!raw.windows(SLOTS.len()).any(|w| w == SLOTS));

        let reopened = Store::open(&db, Some(DEK)).unwrap();
        assert_eq!(
            reopened
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(SLOTS)
        );
        cleanup(&db);
    }

    /// A sidecar the v1 writer left (golden, sealed under `[0x3D; 32]`) does
    /// not load and is left as it was: nothing reads v1 any more (TASK-174).
    #[test]
    fn a_version_1_sidecar_is_refused() {
        const V1_DEK: [u8; 32] = [0x3D; 32];
        const V1_SIDECAR: &str = "4d4e4b3101b6f6b90e949aa26d0897a241f11f0f5d1f51216ad6377507ef01be8cafe08a7eb5408f40cb5527f1ce3a0fb0dc0d722f8888d7c9c8ac06b56f9e355c4510cc4a";
        let db = db_path("v1");
        cleanup(&db);
        let store = Store::open(&db, Some(V1_DEK)).unwrap();
        let path = own_prekeys_path_for(&db);
        store.own_prekeys_save(SLOTS).unwrap();
        assert_eq!(
            store
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(SLOTS),
            "control: a v2 sidecar loads"
        );
        let v1 = hex::decode(V1_SIDECAR).unwrap();
        std::fs::write(&path, &v1).unwrap();

        assert!(matches!(store.own_prekeys_load(), Err(StoreError::Decrypt)));
        assert_eq!(std::fs::read(&path).unwrap(), v1, "left as it was");
        cleanup(&db);
    }

    /// Without a DEK the rule is the identity file's: plaintext, owner-only.
    #[test]
    fn own_prekeys_without_a_dek_are_plain_and_owner_only() {
        let db = db_path("plain");
        cleanup(&db);
        let store = Store::open(&db, None).unwrap();
        store.own_prekeys_save(SLOTS).unwrap();
        let path = own_prekeys_path_for(&db);
        assert_eq!(std::fs::read(&path).unwrap(), SLOTS);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            store
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(SLOTS)
        );
        cleanup(&db);
    }

    /// A locked store neither reads nor writes: reading would need the DEK, and
    /// writing without it would downgrade the file to plaintext.
    #[test]
    fn a_locked_store_neither_reads_nor_writes_own_prekeys() {
        let db = db_path("locked");
        cleanup(&db);
        let mut store = Store::open(&db, Some(DEK)).unwrap();
        store.own_prekeys_save(SLOTS).unwrap();
        store.lock();
        assert!(matches!(
            store.own_prekeys_load(),
            Err(crate::StoreError::Locked)
        ));
        assert!(matches!(
            store.own_prekeys_save(b"other"),
            Err(crate::StoreError::Locked)
        ));
        store.unlock(DEK);
        assert_eq!(
            store
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(SLOTS)
        );
        cleanup(&db);
    }

    /// `own_prekeys_save_new` is the primitive `PREKEY-ROTATION` S3 leans on
    /// to make first-epoch creation race-safe: the first call wins and
    /// creates the file, a second call against the same path loses and must
    /// not have touched what the first one wrote.
    #[test]
    fn own_prekeys_save_new_only_the_first_writer_wins() {
        let db = db_path("create-new");
        cleanup(&db);
        let store = Store::open(&db, Some(DEK)).unwrap();

        assert!(
            store.own_prekeys_save_new(SLOTS).unwrap(),
            "first writer creates the file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(own_prekeys_path_for(&db)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "owner-only");
        }
        assert!(
            !store
                .own_prekeys_save_new(b"a different loser epoch")
                .unwrap(),
            "second writer on the same path loses the race"
        );
        assert_eq!(
            store
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(SLOTS),
            "the loser's write never landed"
        );
        cleanup(&db);
    }

    /// Rounds of [`a_reader_never_sees_a_half_created_prekey_sidecar`].
    const RACE_ROUNDS: usize = 1000;

    /// TASK-698: a reader racing the creator of the first epoch sees either no
    /// sidecar or the whole one — never a file that exists under its final
    /// name before its bytes are in it (`at-rest decrypt failed` in the field:
    /// `intro_card_export` beside the node's own boot). Each round removes the
    /// sidecar, lines both threads up on a barrier, and has the reader poll
    /// `own_prekeys_load` until the creator's file shows up.
    #[test]
    fn a_reader_never_sees_a_half_created_prekey_sidecar() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};

        let db = db_path("create-race");
        cleanup(&db);
        drop(Store::open(&db, Some(DEK)).unwrap());
        let sidecar = own_prekeys_path_for(&db);
        let start = Arc::new(Barrier::new(2));
        let end = Arc::new(Barrier::new(2));
        // Set once the creator has returned: a sidecar still absent then is a
        // failure too, and the reader must not poll forever.
        let returned = Arc::new(AtomicBool::new(false));

        let reader = {
            let (db, start, end) = (db.clone(), start.clone(), end.clone());
            let returned = returned.clone();
            std::thread::spawn(move || {
                let store = Store::open(&db, Some(DEK)).unwrap();
                let mut bad = Vec::new();
                for round in 0..RACE_ROUNDS {
                    start.wait();
                    loop {
                        let gave_up = returned.load(Ordering::Acquire);
                        match store.own_prekeys_load() {
                            Ok(None) if gave_up => {
                                bad.push((round, "no sidecar".to_string()));
                                break;
                            }
                            Ok(None) => continue,
                            Ok(Some(slots)) if slots.as_slice() == SLOTS => break,
                            Ok(Some(_)) => {
                                bad.push((round, "wrong bytes".to_string()));
                                break;
                            }
                            Err(e) => {
                                bad.push((round, e.to_string()));
                                break;
                            }
                        }
                    }
                    end.wait();
                }
                bad
            })
        };

        let store = Store::open(&db, Some(DEK)).unwrap();
        let mut created = 0;
        for _ in 0..RACE_ROUNDS {
            start.wait();
            if matches!(store.own_prekeys_save_new(SLOTS), Ok(true)) {
                created += 1;
            }
            returned.store(true, Ordering::Release);
            end.wait();
            returned.store(false, Ordering::Release);
            let _ = std::fs::remove_file(&sidecar);
        }
        let bad = reader.join().unwrap();
        cleanup(&db);

        assert_eq!(created, RACE_ROUNDS, "every round created the sidecar");
        assert!(
            bad.is_empty(),
            "{} of {RACE_ROUNDS} rounds saw a half-created sidecar, the first: {:?}",
            bad.len(),
            bad.first()
        );
    }

    /// TASK-698: two creators of the first epoch racing on one path still
    /// leave one epoch — exactly one wins, both then read the winner's — and
    /// no staging file is left beside the sidecar.
    #[test]
    fn racing_creators_leave_one_epoch_and_no_staging_file() {
        use std::sync::{Arc, Barrier};
        const ROUNDS: usize = 200;
        const THEIRS: &[u8] = b"the other creator's epoch";

        let db = db_path("create-both");
        cleanup(&db);
        drop(Store::open(&db, Some(DEK)).unwrap());
        let sidecar = own_prekeys_path_for(&db);
        let start = Arc::new(Barrier::new(2));
        let end = Arc::new(Barrier::new(2));
        // Errors are kept, not unwrapped: a thread that panicked would leave
        // the other one waiting on the barrier for good.
        let attempt = |store: &Store, slots: &[u8]| -> std::result::Result<_, String> {
            let won = store
                .own_prekeys_save_new(slots)
                .map_err(|e| e.to_string())?;
            let held = store.own_prekeys_load().map_err(|e| e.to_string())?;
            Ok((won, held.map(|s| s.to_vec())))
        };

        let other = {
            let (db, start, end) = (db.clone(), start.clone(), end.clone());
            std::thread::spawn(move || {
                let store = Store::open(&db, Some(DEK)).unwrap();
                let mut seen = Vec::new();
                for _ in 0..ROUNDS {
                    start.wait();
                    seen.push(attempt(&store, THEIRS));
                    end.wait();
                    end.wait();
                }
                seen
            })
        };

        let store = Store::open(&db, Some(DEK)).unwrap();
        let mut mine = Vec::new();
        for _ in 0..ROUNDS {
            start.wait();
            mine.push(attempt(&store, SLOTS));
            end.wait();
            let _ = std::fs::remove_file(&sidecar);
            end.wait();
        }
        let theirs = other.join().unwrap();
        let dir = db.parent().unwrap();
        let prefix = sidecar.file_name().unwrap().to_string_lossy().into_owned();
        let left: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        cleanup(&db);

        assert!(left.is_empty(), "left beside the sidecar: {left:?}");
        let wrong: Vec<_> = mine
            .iter()
            .zip(&theirs)
            .enumerate()
            .filter(|(_, pair)| match pair {
                (Ok((my_win, my_view)), Ok((their_win, their_view))) => {
                    let winner: &[u8] = if *my_win { SLOTS } else { THEIRS };
                    my_win == their_win
                        || my_view.as_deref() != Some(winner)
                        || their_view.as_deref() != Some(winner)
                }
                _ => true,
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} of {ROUNDS} rounds did not leave one epoch, the first: {:?}",
            wrong.len(),
            wrong.first()
        );
    }

    /// TASK-698 review: a staging file a crash left beside the sidecar holds a
    /// sealed copy of prekey slots — an epoch rotation retires must not live
    /// on in it. The next write, a save or a first-epoch create, removes it
    /// and the `.tmp` earlier builds staged in; a file that is not a staging
    /// file of this sidecar stays.
    #[test]
    fn a_staging_file_left_by_a_crash_goes_with_the_next_write() {
        let mut wrong = Vec::new();
        for (tag, first_epoch) in [("swept-save", false), ("swept-create", true)] {
            let db = db_path(tag);
            cleanup(&db);
            let store = Store::open(&db, Some(DEK)).unwrap();
            let beside = |sidecar: PathBuf, suffix: &str| {
                let mut name = sidecar.into_os_string();
                name.push(suffix);
                PathBuf::from(name)
            };
            let sidecar = own_prekeys_path_for(&db);
            let left = [
                beside(sidecar.clone(), &format!("{STAGING_INFIX}1-0")),
                beside(sidecar.clone(), LEGACY_STAGING_SUFFIX),
            ];
            let kept = [
                beside(sidecar.clone(), ".bak"),
                beside(
                    crate::pair_secrets::pair_secrets_path_for(&db),
                    &format!("{STAGING_INFIX}1-0"),
                ),
            ];
            for file in left.iter().chain(&kept) {
                std::fs::write(file, b"sealed slots of a retired epoch").unwrap();
            }

            if first_epoch {
                assert!(store.own_prekeys_save_new(SLOTS).unwrap());
            } else {
                store.own_prekeys_save(SLOTS).unwrap();
            }
            let still: Vec<_> = left.iter().filter(|f| f.exists()).collect();
            let gone: Vec<_> = kept.iter().filter(|f| !f.exists()).collect();
            for file in left.iter().chain(&kept) {
                let _ = std::fs::remove_file(file);
            }
            cleanup(&db);
            if !still.is_empty() || !gone.is_empty() {
                wrong.push(format!("{tag}: left behind {still:?}, removed {gone:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// TASK-703: the way Android creates the first epoch — rename under the
    /// process lock, as the app may not `link` — keeps a file already under
    /// the name and answers `false`; two writers racing on one absent path
    /// leave one file, the winner's, and no staging file beside it.
    #[test]
    fn creating_by_rename_under_the_lock_keeps_an_existing_file_and_one_racer_wins() {
        use std::sync::{Arc, Barrier};
        const ROUNDS: usize = 500;
        const THEIRS: &[u8] = b"the other creator's epoch";

        let db = db_path("rename-create");
        cleanup(&db);
        let sidecar = own_prekeys_path_for(&db);
        std::fs::write(&sidecar, b"already here").unwrap();
        let kept = create_if_absent(&sidecar, SLOTS, Publish::RenameUnderLock);
        assert!(matches!(kept, Ok(false)), "{kept:?}");
        assert_eq!(std::fs::read(&sidecar).unwrap(), b"already here");
        std::fs::remove_file(&sidecar).unwrap();

        let start = Arc::new(Barrier::new(2));
        let end = Arc::new(Barrier::new(2));
        let other = {
            let (sidecar, start, end) = (sidecar.clone(), start.clone(), end.clone());
            std::thread::spawn(move || {
                let mut won = Vec::new();
                for _ in 0..ROUNDS {
                    start.wait();
                    won.push(
                        create_if_absent(&sidecar, THEIRS, Publish::RenameUnderLock)
                            .map_err(|e| e.to_string()),
                    );
                    end.wait();
                    end.wait();
                }
                won
            })
        };
        let mut wrong = Vec::new();
        for round in 0..ROUNDS {
            start.wait();
            let mine = create_if_absent(&sidecar, SLOTS, Publish::RenameUnderLock)
                .map_err(|e| e.to_string());
            end.wait();
            let held = std::fs::read(&sidecar).ok();
            wrong.push((round, mine, held));
            let _ = std::fs::remove_file(&sidecar);
            end.wait();
        }
        let theirs = other.join().unwrap();
        let dir = db.parent().unwrap();
        let prefix = sidecar.file_name().unwrap().to_string_lossy().into_owned();
        let left: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        cleanup(&db);

        assert!(left.is_empty(), "left beside the sidecar: {left:?}");
        let wrong: Vec<_> = wrong
            .into_iter()
            .zip(theirs)
            .filter(|((_, mine, held), their)| match (mine, their) {
                (Ok(true), Ok(false)) => held.as_deref() != Some(SLOTS),
                (Ok(false), Ok(true)) => held.as_deref() != Some(THEIRS),
                _ => true,
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} of {ROUNDS} rounds did not leave one epoch, the first: {:?}",
            wrong.len(),
            wrong.first()
        );
    }

    /// A locked store can neither create nor overwrite the sidecar via
    /// `own_prekeys_save_new` — same rule as plain `own_prekeys_save`.
    #[test]
    fn a_locked_store_does_not_create_own_prekeys_new() {
        let db = db_path("create-new-locked");
        cleanup(&db);
        let mut store = Store::open(&db, Some(DEK)).unwrap();
        store.lock();
        assert!(matches!(
            store.own_prekeys_save_new(SLOTS),
            Err(crate::StoreError::Locked)
        ));
        store.unlock(DEK);
        assert_eq!(
            store.own_prekeys_load().unwrap(),
            None,
            "nothing was created"
        );
        cleanup(&db);
    }

    /// An in-memory store keeps its slots in memory for its life, as it keeps
    /// its rows: the simulator seeds a node's slots this way (TASK-170 step 6).
    /// The first epoch is created once there too.
    #[test]
    fn an_in_memory_store_keeps_its_own_prekeys_in_memory() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.own_prekeys_load().unwrap(), None);
        assert!(store.own_prekeys_save_new(SLOTS).unwrap(), "created");
        assert!(!store.own_prekeys_save_new(b"second").unwrap(), "held");
        assert_eq!(
            store
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(SLOTS)
        );
        store.own_prekeys_save(b"replaced").unwrap();
        assert_eq!(
            store
                .own_prekeys_load()
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"replaced"[..])
        );
    }
}
