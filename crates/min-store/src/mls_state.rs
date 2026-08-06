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

/// Длина `fingerprint`-половины restore-маркера. Зеркалит
/// `min_ratchet::StateFingerprint::fingerprint` и `min_packet`-константу
/// `RESTORE_MARKER_LEN - 8`; дублируется здесь, чтобы min-store не тянул
/// openmls ради 16 байт (min-store — низкий слой, min-ratchet — высокий).
pub const MLS_FINGERPRINT_LEN: usize = 16;

/// A-S1-RESTORE-SCAN-PREAUTH: денормализованный `StateFingerprint` строки
/// `mls_state`, по которому responder ищет сессию для restore-LR ОДНИМ
/// индексным SELECT'ом, без расшифровки чужих blob'ов.
///
/// Инвариант: пишется в одной транзакции с `blob` (см. `mls_state_save*`).
/// Рассинхрон индекса и blob'а был бы хуже медленного перебора — вернул бы
/// «match» на состояние, которого нет; поэтому caller не может обновить blob,
/// молча оставив старый индекс, а `resolve_restore_marker` дополнительно
/// перепроверяет fingerprint уже по расшифрованному snapshot'у.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlsStateIndex {
    /// `MlsGroup::epoch().as_u64()`.
    pub epoch: u64,
    /// `SHA-256(domain-sep ‖ epoch_authenticator)[:16]`.
    pub fingerprint: [u8; MLS_FINGERPRINT_LEN],
}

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
    ///
    /// `index` — денормализованный [`MlsStateIndex`] того же snapshot'а
    /// (write-through, одна транзакция с blob'ом). `None` = blob не MLS-снимок
    /// (тестовые данные) ⇒ строка не участвует в restore-LR lookup'е.
    pub fn mls_state_save(
        &mut self,
        credential_pk: &[u8],
        state_bytes: &[u8],
        index: Option<MlsStateIndex>,
    ) -> Result<u64> {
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
        write_row(&tx, credential_pk, &sealed, new, index)?;
        tx.commit()?;
        Ok(new)
    }

    /// CAS-стиль save: пишет только если на диске `version == expected_version`.
    /// `expected_version=0` означает «нет prior row». При несовпадении →
    /// [`StoreError::RollbackDetected`]. Caller перечитывает state и решает
    /// что делать (обычно reload + retry).
    ///
    /// `index` — см. [`Store::mls_state_save`].
    pub fn mls_state_save_cas(
        &mut self,
        credential_pk: &[u8],
        state_bytes: &[u8],
        expected_version: u64,
        index: Option<MlsStateIndex>,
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
        write_row(&tx, credential_pk, &sealed, new, index)?;
        tx.commit()?;
        Ok(new)
    }

    /// A-S1-RESTORE-SCAN-PREAUTH: найти `credential_pk` строки, чей
    /// денормализованный индекс совпадает с restore-маркером — ОДИН SELECT по
    /// `idx_mls_state_marker`, без чтения и расшифровки blob'ов.
    ///
    /// Заменил `mls_state_list_credentials` + перебор с `unseal` на каждой
    /// строке: тот перебор запускался неаутентифицированным 24-байтным
    /// маркером с провода (см. `0024_mls_state_marker_index.sql`).
    ///
    /// Строки с NULL-индексом (записаны до v24 / не MLS-снимок) не матчатся
    /// никогда — fail-closed, инициатор откатится на vanilla-LR.
    ///
    /// Совпадение по индексу ещё не является доказательством: caller обязан
    /// перепроверить fingerprint по расшифрованному snapshot'у (защита от
    /// рассинхрона индекса и blob'а).
    pub fn mls_state_find_by_marker(
        &self,
        epoch: u64,
        fingerprint: &[u8; MLS_FINGERPRINT_LEN],
    ) -> Result<Option<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        // `epoch as i64` — тот же каст, что на записи (`write_row`). u64 с
        // провода > i64::MAX станет отрицательным и честно не найдёт ничего.
        let found = self
            .conn
            .query_row(
                "SELECT credential_pk FROM mls_state \
                 WHERE epoch = ? AND fingerprint = ? \
                 ORDER BY updated_at_ms DESC LIMIT 1",
                params![epoch as i64, &fingerprint[..]],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .ok();
        Ok(found)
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

/// Upsert строки `mls_state` вместе с её денормализованным индексом — общее
/// тело `mls_state_save` и `mls_state_save_cas`. Индекс пишется в ТОЙ ЖЕ
/// транзакции, что blob: раздельная запись оставила бы окно, в котором индекс
/// указывает на состояние, которого в blob'е уже нет.
fn write_row(
    tx: &rusqlite::Transaction<'_>,
    credential_pk: &[u8],
    sealed: &[u8],
    new_version: u64,
    index: Option<MlsStateIndex>,
) -> Result<()> {
    let (epoch, fingerprint) = match index {
        Some(i) => (Some(i.epoch as i64), Some(i.fingerprint.to_vec())),
        None => (None, None),
    };
    tx.execute(
        "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms, epoch, fingerprint) \
         VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT(credential_pk) DO UPDATE SET \
             blob=excluded.blob, version=excluded.version, \
             updated_at_ms=excluded.updated_at_ms, \
             epoch=excluded.epoch, fingerprint=excluded.fingerprint",
        params![
            credential_pk,
            sealed,
            new_version as i64,
            now_ms(),
            epoch,
            fingerprint
        ],
    )?;
    Ok(())
}

fn seal_state(dek: Option<&[u8; 32]>, plain: &[u8]) -> Vec<u8> {
    crate::seal_with_domain(dek, plain, MLS_STATE_DOMAIN)
}

fn unseal_state(dek: Option<&[u8; 32]>, stored: &[u8]) -> Result<Vec<u8>> {
    crate::unseal_with_domain(dek, stored, MLS_STATE_DOMAIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &[u8] = &[0x11; 32];

    #[test]
    fn save_then_load_roundtrip() {
        let mut s = Store::open_in_memory().unwrap();
        let v = s.mls_state_save(PK, b"snap-1", None).unwrap();
        assert_eq!(v, 1);
        let row = s.mls_state_load(PK).unwrap().unwrap();
        assert_eq!(row.blob, b"snap-1");
        assert_eq!(row.version, 1);
    }

    #[test]
    fn save_monotonic_increments() {
        let mut s = Store::open_in_memory().unwrap();
        let v1 = s.mls_state_save(PK, b"a", None).unwrap();
        let v2 = s.mls_state_save(PK, b"b", None).unwrap();
        let v3 = s.mls_state_save(PK, b"c", None).unwrap();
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
        let v1 = s.mls_state_save(PK, b"a", None).unwrap();
        let v2 = s.mls_state_save_cas(PK, b"b", v1, None).unwrap();
        assert_eq!(v2, 2);
    }

    #[test]
    fn cas_save_rejects_stale_expected() {
        let mut s = Store::open_in_memory().unwrap();
        let _v1 = s.mls_state_save(PK, b"a", None).unwrap();
        let v2 = s.mls_state_save(PK, b"b", None).unwrap();
        // Caller знал version=v1, но между чтением и записью кто-то записал v2.
        let err = s.mls_state_save_cas(PK, b"stale", 1, None).unwrap_err();
        assert!(
            matches!(err, StoreError::RollbackDetected { stored, expected } if stored == v2 && expected == 1)
        );
    }

    #[test]
    fn cas_save_first_with_zero_expected() {
        let mut s = Store::open_in_memory().unwrap();
        let v = s.mls_state_save_cas(PK, b"first", 0, None).unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn cas_save_zero_expected_rejects_existing() {
        let mut s = Store::open_in_memory().unwrap();
        let _ = s.mls_state_save(PK, b"a", None).unwrap();
        // expected=0 не подходит когда уже есть row.
        let err = s.mls_state_save_cas(PK, b"x", 0, None).unwrap_err();
        assert!(matches!(err, StoreError::RollbackDetected { .. }));
    }

    #[test]
    fn sealed_roundtrip_with_dek() {
        let dek = [0x42u8; 32];
        let tmp = tempfile_path("mls_state_sealed");
        {
            let mut s = Store::open(&tmp, Some(dek)).unwrap();
            s.mls_state_save(PK, b"sealed snapshot", None).unwrap();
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

    fn idx(epoch: u64, b: u8) -> MlsStateIndex {
        MlsStateIndex {
            epoch,
            fingerprint: [b; MLS_FINGERPRINT_LEN],
        }
    }

    #[test]
    fn find_by_marker_returns_only_exact_epoch_and_fingerprint() {
        let mut s = Store::open_in_memory().unwrap();
        let pk_a = &[0x0A; 32];
        let pk_b = &[0x0B; 32];
        s.mls_state_save(pk_a, b"a", Some(idx(7, 0xAA))).unwrap();
        s.mls_state_save(pk_b, b"b", Some(idx(7, 0xBB))).unwrap();

        assert_eq!(
            s.mls_state_find_by_marker(7, &[0xAA; MLS_FINGERPRINT_LEN])
                .unwrap(),
            Some(pk_a.to_vec())
        );
        // Тот же epoch, чужой fingerprint — НЕ матч (иначе перебор epoch'ов
        // неаутентифицированными маркерами снова называл бы случайного пира).
        assert_eq!(
            s.mls_state_find_by_marker(7, &[0xCC; MLS_FINGERPRINT_LEN])
                .unwrap(),
            None
        );
        // Правильный fingerprint, чужой epoch — тоже нет.
        assert_eq!(
            s.mls_state_find_by_marker(8, &[0xAA; MLS_FINGERPRINT_LEN])
                .unwrap(),
            None
        );
    }

    #[test]
    fn find_by_marker_ignores_unindexed_rows() {
        // Строка, записанная до v24 (или не-MLS blob): epoch/fingerprint NULL.
        // Такая строка не должна матчиться ничем, включая NULL-подобный маркер.
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"legacy", None).unwrap();
        assert!(s
            .mls_state_find_by_marker(0, &[0x00; MLS_FINGERPRINT_LEN])
            .unwrap()
            .is_none());
    }

    #[test]
    fn find_by_marker_survives_u64_epoch_overflowing_i64() {
        // Маркер приходит с провода как сырой u64 — значение > i64::MAX не
        // должно ни паниковать, ни случайно совпасть с реальной строкой.
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"x", Some(idx(1, 0x11))).unwrap();
        assert!(s
            .mls_state_find_by_marker(u64::MAX, &[0x11; MLS_FINGERPRINT_LEN])
            .unwrap()
            .is_none());
    }

    #[test]
    fn save_overwrites_stale_index_in_same_transaction() {
        // Рассинхрон индекса и blob'а вернул бы «match» на состояние, которого
        // нет. Перезапись blob'а обязана перезаписать и индекс.
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"v1", Some(idx(1, 0x11))).unwrap();
        s.mls_state_save(PK, b"v2", Some(idx(2, 0x22))).unwrap();
        assert!(s
            .mls_state_find_by_marker(1, &[0x11; MLS_FINGERPRINT_LEN])
            .unwrap()
            .is_none());
        assert_eq!(
            s.mls_state_find_by_marker(2, &[0x22; MLS_FINGERPRINT_LEN])
                .unwrap(),
            Some(PK.to_vec())
        );
    }

    #[test]
    fn find_by_marker_locked_store_errs() {
        let dek = [0x88u8; 32];
        let tmp = tempfile_path("mls_state_find_locked");
        let mut s = Store::open(&tmp, Some(dek)).unwrap();
        s.mls_state_save(PK, b"x", Some(idx(1, 0x11))).unwrap();
        s.lock();
        assert!(matches!(
            s.mls_state_find_by_marker(1, &[0x11; MLS_FINGERPRINT_LEN])
                .unwrap_err(),
            StoreError::Locked
        ));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn delete_removes_row_and_is_idempotent() {
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"snap", None).unwrap();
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
        s.mls_state_save(PK, b"x", None).unwrap();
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
        s.mls_state_save(PK, b"before", None).unwrap();
        s.lock();
        assert!(matches!(
            s.mls_state_save(PK, b"after", None).unwrap_err(),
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
