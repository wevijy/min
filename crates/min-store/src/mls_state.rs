//! A-S1-persist S2: MLS-state snapshot persistence (sealed под Tier-2 DEK +
//! отдельный HKDF domain) с monotonic version counter.
//!
//! API:
//! - [`Store::mls_state_save`] — простой save (read curr, write curr+1).
//! - [`Store::mls_state_save_cas`] — CAS-стиль: save fail если
//!   `stored.version != expected_version`. Используется orchestrator'ом
//!   когда тот знает last-known version (rollback-detection).
//! - [`Store::mls_state_load`] — load `(blob, version)`.
//!
//! Boundary (advisor): rollback-protection — security-critical, not
//! optimization. Atomic txn: SELECT current → INSERT OR REPLACE с
//! version=current+1. CAS вариант гарантирует «нельзя записать поверх
//! более нового state».
//!
//! Sealing: при `dek=Some` blob seal/unseal через `min_crypto::at_rest`
//! с HKDF domain `MLS_STATE_DOMAIN` — изолирован от прочих store-blob'ов
//! даже на одном DEK (unit-proven `at_rest::domain_separation_*`).

use rusqlite::params;

use crate::{now_ms, Result, Store, StoreError};

/// HKDF domain для MLS-state blob'а. Отделён от `STORE_BLOB_DOMAIN`
/// (inbox/outbox bodies) — атакующий не сможет переиспользовать
/// extracted MLS-blob как inbox-row или наоборот.
pub const MLS_STATE_DOMAIN: &[u8] = b"min-ratchet-state-v1";

/// Snapshot, как он живёт на диске.
#[derive(Debug, Clone)]
pub struct MlsStateRow {
    /// Расшифрованный `Identity::serialize_state()` bytes.
    pub blob: Vec<u8>,
    /// Monotonic version counter.
    pub version: u64,
}

impl Store {
    /// Сохранить snapshot. Atomic: читает текущую version → пишет new=curr+1.
    /// `dek=Some` → blob sealed; `dek=None` → legacy plaintext (для in-memory
    /// тестов). `locked=true` → `Err(Locked)` (SEC-9).
    pub fn mls_state_save(&mut self, credential_pk: &[u8], state_bytes: &[u8]) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_state(self.dek.as_deref(), state_bytes);
        let tx = self.conn.transaction()?;
        let current: i64 = tx
            .query_row(
                "SELECT COALESCE(version, 0) FROM mls_state WHERE credential_pk = ?",
                params![credential_pk],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let new = (current as u64) + 1;
        tx.execute(
            "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(credential_pk) DO UPDATE SET \
                 blob=excluded.blob, version=excluded.version, updated_at_ms=excluded.updated_at_ms",
            params![credential_pk, sealed, new as i64, now_ms()],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// CAS-стиль save: пишет только если на диске `version == expected_version`.
    /// `expected_version=0` означает «нет prior row». При несовпадении →
    /// [`StoreError::RollbackDetected`]. Caller перечитывает state и решает
    /// что делать (обычно reload + retry).
    pub fn mls_state_save_cas(
        &mut self,
        credential_pk: &[u8],
        state_bytes: &[u8],
        expected_version: u64,
    ) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_state(self.dek.as_deref(), state_bytes);
        let tx = self.conn.transaction()?;
        let current: u64 = tx
            .query_row(
                "SELECT COALESCE(version, 0) FROM mls_state WHERE credential_pk = ?",
                params![credential_pk],
                |r| r.get::<_, i64>(0).map(|v| v as u64),
            )
            .unwrap_or(0);
        if current != expected_version {
            return Err(StoreError::RollbackDetected {
                stored: current,
                expected: expected_version,
            });
        }
        let new = current + 1;
        tx.execute(
            "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(credential_pk) DO UPDATE SET \
                 blob=excluded.blob, version=excluded.version, updated_at_ms=excluded.updated_at_ms",
            params![credential_pk, sealed, new as i64, now_ms()],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// A-S1 S3: список всех `credential_pk` (= peer-identifier), для которых
    /// есть persisted MLS-state row. Используется responder'ом restore-LR
    /// для поиска session'а с матчем `StateFingerprint` (iterate-and-compare).
    /// Sealed-blob НЕ читается — только ключи; дешёво.
    pub fn mls_state_list_credentials(&self) -> Result<Vec<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT credential_pk FROM mls_state ORDER BY updated_at_ms DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// A-S1 S4a: удалить snapshot. `Ok(true)` если строка была и удалена,
    /// `Ok(false)` если ничего не было (idempotent). `locked=true` →
    /// `Err(Locked)`. Используется `NodeCommand::ResetRatchet` после
    /// `SessionDesyncDetected`: caller инициирует свежий BUNDLE_REQUEST
    /// handshake отдельной командой (no coupling).
    pub fn mls_state_delete(&mut self, credential_pk: &[u8]) -> Result<bool> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let affected = self.conn.execute(
            "DELETE FROM mls_state WHERE credential_pk = ?",
            params![credential_pk],
        )?;
        Ok(affected > 0)
    }

    /// Загрузить snapshot. `None` если нет row для этого credential_pk.
    /// `locked=true` → `Err(Locked)`. Sealed blob с битым DEK → `Err(Decrypt)`.
    pub fn mls_state_load(&self, credential_pk: &[u8]) -> Result<Option<MlsStateRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT blob, version FROM mls_state WHERE credential_pk = ?",
                params![credential_pk],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match row {
            None => Ok(None),
            Some((stored, version)) => {
                let blob = unseal_state(self.dek.as_deref(), &stored)?;
                Ok(Some(MlsStateRow {
                    blob,
                    version: version as u64,
                }))
            }
        }
    }
}

fn seal_state(dek: Option<&[u8; 32]>, plain: &[u8]) -> Vec<u8> {
    match dek {
        Some(d) => min_crypto::at_rest::seal(plain, d, MLS_STATE_DOMAIN),
        None => plain.to_vec(),
    }
}

fn unseal_state(dek: Option<&[u8; 32]>, stored: &[u8]) -> Result<Vec<u8>> {
    match dek {
        Some(d) => {
            if min_crypto::at_rest::is_sealed(stored) {
                min_crypto::at_rest::unseal(stored, d, MLS_STATE_DOMAIN)
                    .map_err(|_| StoreError::Decrypt)
            } else {
                // Legacy passthrough (in-memory тесты, DEK был None при save).
                Ok(stored.to_vec())
            }
        }
        None => Ok(stored.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &[u8] = &[0x11; 32];

    #[test]
    fn save_then_load_roundtrip() {
        let mut s = Store::open_in_memory().unwrap();
        let v = s.mls_state_save(PK, b"snap-1").unwrap();
        assert_eq!(v, 1);
        let row = s.mls_state_load(PK).unwrap().unwrap();
        assert_eq!(row.blob, b"snap-1");
        assert_eq!(row.version, 1);
    }

    #[test]
    fn save_monotonic_increments() {
        let mut s = Store::open_in_memory().unwrap();
        let v1 = s.mls_state_save(PK, b"a").unwrap();
        let v2 = s.mls_state_save(PK, b"b").unwrap();
        let v3 = s.mls_state_save(PK, b"c").unwrap();
        assert_eq!((v1, v2, v3), (1, 2, 3));
        let row = s.mls_state_load(PK).unwrap().unwrap();
        assert_eq!(row.blob, b"c");
        assert_eq!(row.version, 3);
    }

    #[test]
    fn load_missing_returns_none() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.mls_state_load(PK).unwrap().is_none());
    }

    #[test]
    fn cas_save_succeeds_when_expected_matches() {
        let mut s = Store::open_in_memory().unwrap();
        let v1 = s.mls_state_save(PK, b"a").unwrap();
        let v2 = s.mls_state_save_cas(PK, b"b", v1).unwrap();
        assert_eq!(v2, 2);
    }

    #[test]
    fn cas_save_rejects_stale_expected() {
        let mut s = Store::open_in_memory().unwrap();
        let _v1 = s.mls_state_save(PK, b"a").unwrap();
        let v2 = s.mls_state_save(PK, b"b").unwrap();
        // Caller знал version=v1, но между чтением и записью кто-то записал v2.
        let err = s.mls_state_save_cas(PK, b"stale", 1).unwrap_err();
        assert!(
            matches!(err, StoreError::RollbackDetected { stored, expected } if stored == v2 && expected == 1)
        );
    }

    #[test]
    fn cas_save_first_with_zero_expected() {
        let mut s = Store::open_in_memory().unwrap();
        let v = s.mls_state_save_cas(PK, b"first", 0).unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn cas_save_zero_expected_rejects_existing() {
        let mut s = Store::open_in_memory().unwrap();
        let _ = s.mls_state_save(PK, b"a").unwrap();
        // expected=0 не подходит когда уже есть row.
        let err = s.mls_state_save_cas(PK, b"x", 0).unwrap_err();
        assert!(matches!(err, StoreError::RollbackDetected { .. }));
    }

    #[test]
    fn sealed_roundtrip_with_dek() {
        let dek = [0x42u8; 32];
        let tmp = tempfile_path("mls_state_sealed");
        {
            let mut s = Store::open(&tmp, Some(dek)).unwrap();
            s.mls_state_save(PK, b"sealed snapshot").unwrap();
        }
        // Reopen and verify sealed blob decrypts back.
        {
            let s = Store::open(&tmp, Some(dek)).unwrap();
            let row = s.mls_state_load(PK).unwrap().unwrap();
            assert_eq!(row.blob, b"sealed snapshot");
            assert_eq!(row.version, 1);
        }
        // Sealed-at-rest: байты в БД должны быть отличны от plaintext.
        let s2 = Store::open(&tmp, Some(dek)).unwrap();
        let raw: Vec<u8> = s2
            .conn
            .query_row(
                "SELECT blob FROM mls_state WHERE credential_pk = ?",
                params![PK],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(raw, b"sealed snapshot", "blob должен быть sealed на диске");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn list_credentials_returns_all_keys() {
        let mut s = Store::open_in_memory().unwrap();
        let pk_a = &[0x0A; 32];
        let pk_b = &[0x0B; 32];
        assert!(s.mls_state_list_credentials().unwrap().is_empty());
        s.mls_state_save(pk_a, b"a").unwrap();
        s.mls_state_save(pk_b, b"b").unwrap();
        let mut creds = s.mls_state_list_credentials().unwrap();
        creds.sort();
        assert_eq!(creds, vec![pk_a.to_vec(), pk_b.to_vec()]);
    }

    #[test]
    fn list_credentials_locked_store_errs() {
        let dek = [0x88u8; 32];
        let tmp = tempfile_path("mls_state_list_locked");
        let mut s = Store::open(&tmp, Some(dek)).unwrap();
        s.mls_state_save(PK, b"x").unwrap();
        s.lock();
        assert!(matches!(
            s.mls_state_list_credentials().unwrap_err(),
            StoreError::Locked
        ));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn delete_removes_row_and_is_idempotent() {
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"snap").unwrap();
        assert!(s.mls_state_load(PK).unwrap().is_some());
        // First delete returns true; row gone.
        assert!(s.mls_state_delete(PK).unwrap());
        assert!(s.mls_state_load(PK).unwrap().is_none());
        // Second delete returns false (idempotent, no error).
        assert!(!s.mls_state_delete(PK).unwrap());
    }

    #[test]
    fn delete_locked_store_errs() {
        let dek = [0x99u8; 32];
        let tmp = tempfile_path("mls_state_delete_locked");
        let mut s = Store::open(&tmp, Some(dek)).unwrap();
        s.mls_state_save(PK, b"x").unwrap();
        s.lock();
        assert!(matches!(
            s.mls_state_delete(PK).unwrap_err(),
            StoreError::Locked
        ));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn locked_store_refuses_mls_state_ops() {
        let dek = [0x77u8; 32];
        let tmp = tempfile_path("mls_state_locked");
        let mut s = Store::open(&tmp, Some(dek)).unwrap();
        s.mls_state_save(PK, b"before").unwrap();
        s.lock();
        assert!(matches!(
            s.mls_state_save(PK, b"after").unwrap_err(),
            StoreError::Locked
        ));
        assert!(matches!(
            s.mls_state_load(PK).unwrap_err(),
            StoreError::Locked
        ));
        let _ = std::fs::remove_file(&tmp);
    }

    fn tempfile_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-mls-state-{}-{}-{tag}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }
}
