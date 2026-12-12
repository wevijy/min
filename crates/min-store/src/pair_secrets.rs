// SPDX-License-Identifier: Apache-2.0
//! Pair secrets at rest (`plans/pq-pair-envelope.md` §6, TASK-170 stage 1).
//!
//! The registry bytes (`min_ratchet::pair_registry::PairRegistry::to_bytes`)
//! are opaque to the store and live in a sidecar next to the database, for
//! the reason the own prekey slots do (`own_prekeys`): the backup snapshots
//! `messages.db`, and a restored device must not resurrect pair seeds that
//! expired or were dropped since. Sealing, locking and the atomic write are
//! the prekey sidecar's; an in-memory store keeps the registry in memory.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{cells, open_with, seal_with, Result, Store, StoreError};
use min_identity::storage::write_owner_only_atomic;

/// Suffix appended to the database file name to name the sidecar.
pub const PAIR_SECRETS_SUFFIX: &str = "-pair-secrets";

/// Sidecar path for the database file at `db`: `<db file name>-pair-secrets`
/// in the same directory.
pub fn pair_secrets_path_for(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(PAIR_SECRETS_SUFFIX);
    PathBuf::from(name)
}

impl Store {
    /// Sidecar path of this store, or `None` for an in-memory database.
    fn pair_secrets_path(&self) -> Option<PathBuf> {
        match self.conn.path() {
            Some(db) if !db.is_empty() => Some(pair_secrets_path_for(Path::new(db))),
            _ => None,
        }
    }

    /// Load the pair registry bytes. `Ok(None)` when none were saved yet;
    /// `Err(Locked)` while locked; `Err(Decrypt)` when
    /// the sealed file does not open under the DEK.
    pub fn pair_secrets_load(&self) -> Result<Option<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.pair_secrets_path() else {
            let held = self.memory_sidecars.pair_secrets.borrow();
            return Ok(held.as_ref().map(|registry| registry.to_vec()));
        };
        let stored = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(open_with(
            self.dek.as_deref(),
            cells::PAIR_SECRETS_FILE,
            &stored,
        )?))
    }

    /// Persist the pair registry bytes, replacing the previous file
    /// atomically, or in memory for an in-memory store; `Err(Locked)` while
    /// locked.
    pub fn pair_secrets_save(&self, registry: &[u8]) -> Result<()> {
        match self.pair_secrets_seal(registry)? {
            Some(sealed) => sealed.write(),
            None => Ok(()),
        }
    }

    /// Erase the registry, on disk or in memory; absent is fine. TASK-288: a
    /// rolled-back sidecar would bring back seeds `confirm_outbound`,
    /// `drop_outbound` and `prune` erased since, and the format carries no
    /// generation to tell; a sender without its pair recovers by a resend.
    pub fn pair_secrets_forget(&self) -> Result<()> {
        let Some(path) = self.pair_secrets_path() else {
            *self.memory_sidecars.pair_secrets.borrow_mut() = None;
            return Ok(());
        };
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Seal the registry bytes for [`SealedPairSecrets::write`], which may run
    /// off the thread that owns the store. `Ok(None)` for an in-memory store,
    /// which keeps the bytes in memory at once; `Err(Locked)` while locked.
    pub fn pair_secrets_seal(&self, registry: &[u8]) -> Result<Option<SealedPairSecrets>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let Some(path) = self.pair_secrets_path() else {
            *self.memory_sidecars.pair_secrets.borrow_mut() =
                Some(Zeroizing::new(registry.to_vec()));
            return Ok(None);
        };
        // Zeroized on drop: without a DEK the blob is the plaintext seeds.
        let blob = Zeroizing::new(seal_with(
            self.dek.as_deref(),
            cells::PAIR_SECRETS_FILE,
            registry,
        ));
        Ok(Some(SealedPairSecrets { path, blob }))
    }
}

/// Sealed pair registry bound to its sidecar path: `Send`, unlike the store.
pub struct SealedPairSecrets {
    path: PathBuf,
    blob: Zeroizing<Vec<u8>>,
}

impl SealedPairSecrets {
    /// Replace the sidecar atomically (tmp, fsync, rename).
    pub fn write(self) -> Result<()> {
        Ok(write_owner_only_atomic(&self.path, &self.blob)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::own_prekeys::own_prekeys_path_for;

    const DEK: [u8; 32] = [0x5Eu8; 32];
    const REGISTRY: &[u8] = b"pair-registry-bytes-are-opaque-to-the-store";

    fn db_path(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "min-store-pair-secrets-{tag}-{}-{n}.db",
            std::process::id()
        ))
    }

    fn cleanup(db: &Path) {
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(pair_secrets_path_for(db));
        let _ = std::fs::remove_file(own_prekeys_path_for(db));
    }

    /// The registry survives a reopen, sealed under the DEK: the raw sidecar
    /// carries the at-rest marker and no plaintext run of the registry.
    #[test]
    fn pair_secrets_round_trip_sealed_under_the_dek_next_to_the_db() {
        let db = db_path("sealed");
        cleanup(&db);
        {
            let store = Store::open(&db, Some(DEK)).unwrap();
            assert_eq!(store.pair_secrets_load().unwrap(), None);
            store.pair_secrets_save(REGISTRY).unwrap();
            store.pair_secrets_save(REGISTRY).unwrap();
            assert_eq!(
                store.pair_secrets_load().unwrap().as_deref(),
                Some(REGISTRY)
            );
        }
        let raw = std::fs::read(pair_secrets_path_for(&db)).expect("sidecar written");
        assert!(min_crypto::at_rest::is_sealed(&raw));
        assert!(!raw.windows(REGISTRY.len()).any(|w| w == REGISTRY));

        let reopened = Store::open(&db, Some(DEK)).unwrap();
        assert_eq!(
            reopened.pair_secrets_load().unwrap().as_deref(),
            Some(REGISTRY)
        );
        cleanup(&db);
    }

    /// The pair file and the prekey file are separate: each holds its own
    /// bytes, and neither opens under the other's cell (domain and place).
    #[test]
    fn pair_secrets_do_not_share_the_prekey_sidecar_or_its_cell() {
        let db = db_path("separate");
        cleanup(&db);
        let store = Store::open(&db, Some(DEK)).unwrap();
        store.pair_secrets_save(REGISTRY).unwrap();
        store.own_prekeys_save(b"slots").unwrap();
        assert_eq!(
            store.pair_secrets_load().unwrap().as_deref(),
            Some(REGISTRY)
        );

        std::fs::copy(own_prekeys_path_for(&db), pair_secrets_path_for(&db)).unwrap();
        assert!(matches!(
            store.pair_secrets_load(),
            Err(StoreError::Decrypt)
        ));
        cleanup(&db);
    }

    /// Without a DEK the file is plaintext and owner-only.
    #[test]
    fn pair_secrets_without_a_dek_are_plain_and_owner_only() {
        let db = db_path("plain");
        cleanup(&db);
        let store = Store::open(&db, None).unwrap();
        store.pair_secrets_save(REGISTRY).unwrap();
        let path = pair_secrets_path_for(&db);
        assert_eq!(std::fs::read(&path).unwrap(), REGISTRY);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        cleanup(&db);
    }

    /// A locked store neither reads nor writes the registry.
    #[test]
    fn a_locked_store_neither_reads_nor_writes_pair_secrets() {
        let db = db_path("locked");
        cleanup(&db);
        let mut store = Store::open(&db, Some(DEK)).unwrap();
        store.pair_secrets_save(REGISTRY).unwrap();
        store.lock();
        assert!(matches!(store.pair_secrets_load(), Err(StoreError::Locked)));
        assert!(matches!(
            store.pair_secrets_save(b"other"),
            Err(StoreError::Locked)
        ));
        store.unlock(DEK);
        assert_eq!(
            store.pair_secrets_load().unwrap().as_deref(),
            Some(REGISTRY)
        );
        cleanup(&db);
    }

    /// An in-memory store keeps the registry in memory for its life, saved
    /// whole or through the seal the node loop takes; nothing is left to
    /// write off the loop.
    #[test]
    fn an_in_memory_store_keeps_its_pair_secrets_in_memory() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.pair_secrets_load().unwrap(), None);
        store.pair_secrets_save(REGISTRY).unwrap();
        assert_eq!(
            store.pair_secrets_load().unwrap().as_deref(),
            Some(REGISTRY)
        );
        assert!(store.pair_secrets_seal(b"sealed").unwrap().is_none());
        assert_eq!(
            store.pair_secrets_load().unwrap().as_deref(),
            Some(&b"sealed"[..])
        );
    }
}
