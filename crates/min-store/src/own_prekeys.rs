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
//! file to plaintext). An in-memory store has no file: nothing is kept.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::{seal_with_domain, unseal_with_domain, Result, Store, StoreError};

/// HKDF domain of the sealed sidecar; isolated from every column domain.
pub const OWN_PREKEYS_DOMAIN: &[u8] = b"min-store-own-prekeys-v1";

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
    /// saved yet or the store is in memory; `Err(Locked)` while locked;
    /// `Err(Decrypt)` when the sealed file does not open under the DEK.
    pub fn own_prekeys_load(&self) -> Result<Option<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.own_prekeys_path() else {
            return Ok(None);
        };
        let stored = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        unseal_with_domain(self.dek.as_deref(), &stored, OWN_PREKEYS_DOMAIN).map(Some)
    }

    /// Persist this node's own offline prekey slots, replacing the previous
    /// file atomically (write a `0600` temp file, fsync, rename). No-op for an
    /// in-memory store; `Err(Locked)` while locked.
    pub fn own_prekeys_save(&self, slots: &[u8]) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.own_prekeys_path() else {
            return Ok(());
        };
        let blob = seal_with_domain(self.dek.as_deref(), slots, OWN_PREKEYS_DOMAIN);
        let mut tmp_name = path.as_os_str().to_os_string();
        tmp_name.push(".tmp");
        let tmp = PathBuf::from(tmp_name);
        {
            let mut file = open_owner_only(&tmp)?;
            file.write_all(&blob)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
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
            assert_eq!(store.own_prekeys_load().unwrap().as_deref(), Some(SLOTS));
        }

        let raw = std::fs::read(own_prekeys_path_for(&db)).expect("sidecar written");
        assert!(min_crypto::at_rest::is_sealed(&raw));
        assert!(!raw.windows(SLOTS.len()).any(|w| w == SLOTS));

        let reopened = Store::open(&db, Some(DEK)).unwrap();
        assert_eq!(reopened.own_prekeys_load().unwrap().as_deref(), Some(SLOTS));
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
        assert_eq!(store.own_prekeys_load().unwrap().as_deref(), Some(SLOTS));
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
        assert_eq!(store.own_prekeys_load().unwrap().as_deref(), Some(SLOTS));
        cleanup(&db);
    }

    /// An in-memory store has no file to keep slots in; saving is accepted and
    /// nothing comes back.
    #[test]
    fn an_in_memory_store_has_no_own_prekeys_file() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.own_prekeys_load().unwrap(), None);
        store.own_prekeys_save(SLOTS).unwrap();
        assert_eq!(store.own_prekeys_load().unwrap(), None);
    }
}
