// SPDX-License-Identifier: Apache-2.0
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
/// `min_ratchet::StateFingerprint::fingerprint`; дублируется здесь, чтобы
/// min-store не тянул openmls ради 16 байт (min-store — низкий слой,
/// min-ratchet — высокий).
pub const MLS_FINGERPRINT_LEN: usize = 16;

/// Длина `salt`-половины restore-маркера (RESTORE-MARKER-UNLINKABLE, волна 4
/// рука N). Совпадает по ширине с [`MLS_FINGERPRINT_LEN`] — оба под один
/// SHA-256 — отдельная константа только ради читаемых сигнатур.
pub const MLS_RESTORE_SALT_LEN: usize = 16;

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

    /// A-S1-RESTORE-SCAN-PREAUTH + RESTORE-MARKER-UNLINKABLE (волна 4 рука
    /// N): найти `credential_pk` строки, чей `fingerprint` блиндируется в
    /// `blinded` под данный `salt` — индексный SELECT по `idx_mls_state_marker`
    /// (ведущая колонка `epoch`, leftmost-prefix), дальше дешёвое сравнение
    /// хэшей по кандидатам этого `epoch`'а, БЕЗ unseal ни одного blob'а.
    ///
    /// Раньше здесь стоял точный `WHERE epoch = ? AND fingerprint = ?`:
    /// `fingerprint` на проводе был бы неизменной величиной на каждом
    /// реконнекте одной пары — пассивный наблюдатель коррелирует сессии
    /// (замер волны 3). Теперь инициатор шлёт свежий `salt` на каждой
    /// попытке и `blinded = SHA-256(fingerprint‖salt)[:16]`
    /// (`min_packet::link::blind_restore_fingerprint` — байт-идентичная копия
    /// формулы здесь, см. коммент [`blind`]); точным equality колонкой это
    /// сравнить нельзя, сравнение обязано идти по каждому кандидату.
    ///
    /// Заменил (в A-S1-RESTORE-SCAN-PREAUTH) `mls_state_list_credentials` +
    /// перебор с `unseal` на КАЖДОЙ строке таблицы — здесь unseal не
    /// участвует вообще: стоимость — `O(строк на этом epoch'е)` дешёвых
    /// SHA-256 (обычно 0-1-N чужих 1:1-сессий на этом epoch'е у узла, не
    /// размер таблицы целиком), не `O(N)` таблицы с расшифровкой.
    ///
    /// Строки с NULL-индексом (записаны до v24 / не MLS-снимок) не матчатся
    /// никогда — fail-closed, инициатор откатится на vanilla-LR.
    ///
    /// Совпадение здесь ещё не является доказательством: caller обязан
    /// перепроверить fingerprint по расшифрованному snapshot'у (защита от
    /// рассинхрона индекса и blob'а) — не изменилось относительно
    /// предыдущей версии.
    pub fn mls_state_find_by_marker(
        &self,
        epoch: u64,
        salt: &[u8; MLS_RESTORE_SALT_LEN],
        blinded: &[u8; MLS_FINGERPRINT_LEN],
    ) -> Result<Option<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        // `epoch as i64` — тот же каст, что на записи (`write_row`). u64 с
        // провода > i64::MAX станет отрицательным и честно не найдёт ничего.
        let mut stmt = self.conn.prepare(
            "SELECT credential_pk, fingerprint FROM mls_state \
             WHERE epoch = ? ORDER BY updated_at_ms DESC",
        )?;
        let candidates = stmt
            .query_map(params![epoch as i64], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (credential_pk, stored_fingerprint) in candidates {
            let Ok(fp) = <[u8; MLS_FINGERPRINT_LEN]>::try_from(stored_fingerprint.as_slice())
            else {
                continue; // malformed индекс — пропускаем, fail-closed
            };
            if blind(&fp, salt) == *blinded {
                return Ok(Some(credential_pk));
            }
        }
        Ok(None)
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

/// `SHA-256(fingerprint ‖ salt)[:16]` — байт-идентичная копия
/// `min_packet::link::blind_restore_fingerprint`. Дублирована (не
/// импортирована), потому что min-store не зависит от min-packet — та же
/// причина, что у [`MLS_FINGERPRINT_LEN`] выше. Изменение формулы на одной
/// стороне без другой ломает matching МОЛЧА (`NoMatch` на каждой попытке),
/// а не компиляцией — обе стороны нужно менять вместе.
fn blind(
    fingerprint: &[u8; MLS_FINGERPRINT_LEN],
    salt: &[u8; MLS_RESTORE_SALT_LEN],
) -> [u8; MLS_FINGERPRINT_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(fingerprint);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut out = [0u8; MLS_FINGERPRINT_LEN];
    out.copy_from_slice(&digest[..MLS_FINGERPRINT_LEN]);
    out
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

    fn salt_of(b: u8) -> [u8; MLS_RESTORE_SALT_LEN] {
        [b; MLS_RESTORE_SALT_LEN]
    }

    #[test]
    fn find_by_marker_returns_only_exact_epoch_and_fingerprint() {
        let mut s = Store::open_in_memory().unwrap();
        let pk_a = &[0x0A; 32];
        let pk_b = &[0x0B; 32];
        s.mls_state_save(pk_a, b"a", Some(idx(7, 0xAA))).unwrap();
        s.mls_state_save(pk_b, b"b", Some(idx(7, 0xBB))).unwrap();

        let salt = salt_of(0x01);
        let blinded_a = blind(&[0xAA; MLS_FINGERPRINT_LEN], &salt);
        let blinded_b = blind(&[0xBB; MLS_FINGERPRINT_LEN], &salt);
        let blinded_stranger = blind(&[0xCC; MLS_FINGERPRINT_LEN], &salt);

        // Два кандидата на epoch 7 — блиндирование выбирает СВОЙ, не первый
        // попавшийся.
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded_a).unwrap(),
            Some(pk_a.to_vec())
        );
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded_b).unwrap(),
            Some(pk_b.to_vec())
        );
        // Тот же epoch, blinded от НИЧЬЕГО fingerprint'а — НЕ матч (иначе
        // перебор epoch'ов неаутентифицированными маркерами снова называл бы
        // случайного пира).
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded_stranger)
                .unwrap(),
            None
        );
        // Правильный blinded, чужой epoch — тоже нет.
        assert_eq!(
            s.mls_state_find_by_marker(8, &salt, &blinded_a).unwrap(),
            None
        );
    }

    #[test]
    fn find_by_marker_finds_target_among_many_candidates_on_same_epoch() {
        // RESTORE-MARKER-UNLINKABLE (волна 4 рука N): точное equality-сравнение
        // колонкой заменено перебором кандидатов ОДНОГО epoch'а — доказываем,
        // что перебор действительно находит СВОЙ среди многих, а не только
        // когда кандидат один (как в тесте выше).
        let mut s = Store::open_in_memory().unwrap();
        const N: u8 = 64;
        for i in 0..N {
            let pk = vec![i; 32];
            s.mls_state_save(&pk, b"snap", Some(idx(7, i))).unwrap();
        }
        let salt = salt_of(0x09);
        let target = 40u8;
        let blinded = blind(&[target; MLS_FINGERPRINT_LEN], &salt);
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded).unwrap(),
            Some(vec![target; 32]),
            "N={N} кандидатов на одном epoch'е — верный найден"
        );
    }

    #[test]
    fn find_by_marker_ignores_unindexed_rows() {
        // Строка, записанная до v24 (или не-MLS blob): epoch/fingerprint NULL.
        // Такая строка не должна матчиться ничем, включая NULL-подобный маркер.
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"legacy", None).unwrap();
        let salt = salt_of(0x00);
        let blinded = blind(&[0x00; MLS_FINGERPRINT_LEN], &salt);
        assert!(s
            .mls_state_find_by_marker(0, &salt, &blinded)
            .unwrap()
            .is_none());
    }

    #[test]
    fn find_by_marker_survives_u64_epoch_overflowing_i64() {
        // Маркер приходит с провода как сырой u64 — значение > i64::MAX не
        // должно ни паниковать, ни случайно совпасть с реальной строкой.
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"x", Some(idx(1, 0x11))).unwrap();
        let salt = salt_of(0x02);
        let blinded = blind(&[0x11; MLS_FINGERPRINT_LEN], &salt);
        assert!(s
            .mls_state_find_by_marker(u64::MAX, &salt, &blinded)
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
        let salt = salt_of(0x03);
        let blinded1 = blind(&[0x11; MLS_FINGERPRINT_LEN], &salt);
        let blinded2 = blind(&[0x22; MLS_FINGERPRINT_LEN], &salt);
        assert!(s
            .mls_state_find_by_marker(1, &salt, &blinded1)
            .unwrap()
            .is_none());
        assert_eq!(
            s.mls_state_find_by_marker(2, &salt, &blinded2).unwrap(),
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
        let salt = salt_of(0x04);
        let blinded = blind(&[0x11; MLS_FINGERPRINT_LEN], &salt);
        assert!(matches!(
            s.mls_state_find_by_marker(1, &salt, &blinded).unwrap_err(),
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
