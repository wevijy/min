// SPDX-License-Identifier: Apache-2.0
//! `F4-PREJOIN-STATE-NOT-PERSISTED`: снимок pre-join состояния `GroupRegistry`
//! (sealed под Tier-2 DEK + отдельный HKDF-домен) с monotonic version.
//!
//! API зеркалит [`crate::mls_state`] — [`Store::group_prejoin_save`] /
//! [`Store::group_prejoin_load`]. Отличия ровно два, и оба намеренные:
//!
//! - **CAS-варианта нет.** У `mls_state` rollback-detection защищает MLS-epoch:
//!   перезапись более свежего состояния более старым сломала бы forward
//!   secrecy. Здесь снимок — RAM-производная одного владельца (`GroupRegistry`
//!   в `node_loop`), конкурентных писателей нет, а «более старый» снимок в
//!   худшем случае теряет пару выданных KeyPackage'ей, которые приглашающий
//!   всё равно перезапросит по `KP_REQ_RETRY_INTERVAL`. `version` тем не менее
//!   ведётся: он различает «строка не писалась» и «писалась, но пуста».
//! - **Один row на identity**, а не на пира: pre-join состояние узла — одно.
//!
//! Запертый DEK (`SEC-9`) на записи даёт `Err(Locked)`. Вызывающий обязан
//! трактовать это как «не сохранили», а не как «операция не удалась»: RAM
//! остаётся авторитетным (см. `GroupRegistry::persist_prejoin`).

use rusqlite::params;

use crate::{now_ms, Result, Store, StoreError};

/// HKDF-домен снимка pre-join состояния. Отделён и от `MLS_STATE_DOMAIN`, и от
/// `MLS_GROUPS_DOMAIN`: извлечённый blob нельзя подставить как снимок другого
/// слоя (unit-proven `at_rest::domain_separation_*`).
pub const GROUP_PREJOIN_DOMAIN: &[u8] = b"min-group-prejoin-v1";

/// Snapshot, как он живёт на диске.
#[derive(Debug, Clone)]
pub struct GroupPrejoinRow {
    /// Расшифрованный снимок (кодек — на стороне `min-node`).
    pub blob: Vec<u8>,
    /// Monotonic version counter.
    pub version: u64,
}

impl Store {
    /// Сохранить снимок. Atomic: читает текущую version → пишет `curr + 1`.
    /// `locked=true` → `Err(Locked)` (SEC-9).
    pub fn group_prejoin_save(&mut self, credential_pk: &[u8], state_bytes: &[u8]) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed =
            crate::seal_with_domain(self.dek.as_deref(), state_bytes, GROUP_PREJOIN_DOMAIN);
        let tx = self.conn.transaction()?;
        let current: i64 = tx
            .query_row(
                "SELECT COALESCE(version, 0) FROM group_prejoin WHERE credential_pk = ?",
                params![credential_pk],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let new = (current as u64) + 1;
        tx.execute(
            "INSERT INTO group_prejoin (credential_pk, blob, version, updated_at_ms) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(credential_pk) DO UPDATE SET \
                 blob=excluded.blob, version=excluded.version, \
                 updated_at_ms=excluded.updated_at_ms",
            params![credential_pk, sealed, new as i64, now_ms()],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// Загрузить снимок. `None` если строки нет (свежая установка — обычный
    /// случай, а не ошибка). `locked=true` → `Err(Locked)`; sealed blob с
    /// битым DEK → `Err(Decrypt)`.
    pub fn group_prejoin_load(&self, credential_pk: &[u8]) -> Result<Option<GroupPrejoinRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT blob, version FROM group_prejoin WHERE credential_pk = ?",
                params![credential_pk],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match row {
            None => Ok(None),
            Some((stored, version)) => {
                let blob =
                    crate::unseal_with_domain(self.dek.as_deref(), &stored, GROUP_PREJOIN_DOMAIN)?;
                Ok(Some(GroupPrejoinRow {
                    blob,
                    version: version as u64,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &[u8] = &[0x33; 32];

    #[test]
    fn save_then_load_roundtrip() {
        let mut s = Store::open_in_memory().unwrap();
        assert!(s.group_prejoin_load(PK).unwrap().is_none());
        let v = s.group_prejoin_save(PK, b"prejoin-snapshot").unwrap();
        assert_eq!(v, 1);
        let row = s.group_prejoin_load(PK).unwrap().unwrap();
        assert_eq!(row.blob, b"prejoin-snapshot");
        assert_eq!(row.version, 1);
    }

    #[test]
    fn version_is_monotonic_across_saves() {
        let mut s = Store::open_in_memory().unwrap();
        assert_eq!(s.group_prejoin_save(PK, b"a").unwrap(), 1);
        assert_eq!(s.group_prejoin_save(PK, b"bb").unwrap(), 2);
        assert_eq!(s.group_prejoin_save(PK, b"ccc").unwrap(), 3);
        let row = s.group_prejoin_load(PK).unwrap().unwrap();
        assert_eq!(row.blob, b"ccc", "последняя запись выигрывает");
        assert_eq!(row.version, 3);
    }

    #[test]
    fn rows_are_isolated_per_credential() {
        let mut s = Store::open_in_memory().unwrap();
        s.group_prejoin_save(PK, b"mine").unwrap();
        s.group_prejoin_save(&[0x44; 32], b"theirs").unwrap();
        assert_eq!(s.group_prejoin_load(PK).unwrap().unwrap().blob, b"mine");
        assert_eq!(
            s.group_prejoin_load(&[0x44; 32]).unwrap().unwrap().blob,
            b"theirs"
        );
    }

    /// SEC-9: запертый Store не пишет и не читает снимок. Именно на записи это
    /// и важно — она происходит на горячем пути `handle_kp_request`.
    #[test]
    fn locked_store_refuses_both_directions() {
        let mut s = Store::open_in_memory().unwrap();
        s.group_prejoin_save(PK, b"before-lock").unwrap();
        s.lock();
        assert!(matches!(
            s.group_prejoin_save(PK, b"x"),
            Err(StoreError::Locked)
        ));
        assert!(matches!(s.group_prejoin_load(PK), Err(StoreError::Locked)));
    }

    /// Домен отделён от `mls_state`: тот же DEK, тот же blob, но снимок
    /// pre-join не читается как MLS-state и наоборот. Проверяем на sealed
    /// Store'е — на `open_in_memory` (dek=None) seal — passthrough, и тест
    /// доказывал бы обратное.
    #[test]
    fn domain_is_separated_from_mls_state() {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-group-prejoin-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut s = Store::open(&p, Some([7u8; 32])).unwrap();
        s.group_prejoin_save(PK, b"payload").unwrap();
        let sealed: Vec<u8> = s
            .conn
            .query_row(
                "SELECT blob FROM group_prejoin WHERE credential_pk = ?",
                params![PK],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            crate::unseal_with_domain(
                Some(&[7u8; 32]),
                &sealed,
                crate::mls_state::MLS_STATE_DOMAIN
            )
            .is_err(),
            "снимок pre-join не имеет права открываться доменом mls_state"
        );
        let _ = std::fs::remove_file(&p);
    }
}
