// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F0.5: per-group MLS-state persistence.
//!
//! API parallel to [`crate::mls_state`] (1↔1 per-identity), but the key is `group_id`,
//! plus `epoch` (denormalized) and a `previous_membership` flag are stored
//! (UX distinction between a fresh join and a rejoin when a Welcome is received, F11).
//!
//! Sealing: `dek=Some` → the blob is sealed via `min_crypto::at_rest::seal` with the
//! HKDF domain `cells::MLS_GROUPS_BLOB` (separated from `mls_state` by domain:
//! compromising one blob does not allow unsealing another, even under the same DEK;
//! unit-proven by `at_rest::domain_separation_*`).
//!
//! CAS save: rollback-protection — security-critical. `expected_version`
//! is checked atomically against the stored version; a mismatch → `RollbackDetected`.

use rusqlite::{params, OptionalExtension};

use crate::{cells, now_ms, Result, Store, StoreError};

/// Intermediate row for the query → the fields are parsed into [`MlsGroupRow`] after
/// unsealing. It exists so that a complex tuple is not carried around (clippy::type_complexity).
struct LoadedRow {
    credential_pk: Vec<u8>,
    stored: Vec<u8>,
    version: i64,
    epoch: i64,
    prev: i64,
}

#[derive(Debug, Clone)]
pub struct MlsGroupRow {
    /// Decrypted `Session::snapshot()` bytes.
    pub blob: Vec<u8>,
    pub credential_pk: Vec<u8>,
    pub version: u64,
    pub epoch: u64,
    pub previous_membership: bool,
}

impl Store {
    /// Save a group-state snapshot. Atomic: reads the current version →
    /// writes new = curr + 1. Saves epoch and `previous_membership` as passed.
    pub fn mls_group_save(
        &mut self,
        group_id: &[u8],
        credential_pk: &[u8],
        state_bytes: &[u8],
        epoch: u64,
        previous_membership: bool,
    ) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_state(self.dek.as_deref(), state_bytes);
        let tx = self.conn.transaction()?;
        let current: u64 = tx
            .query_row(
                "SELECT COALESCE(version, 0) FROM mls_groups WHERE group_id = ?",
                params![group_id],
                |r| r.get::<_, i64>(0).map(|v| v as u64),
            )
            .optional()?
            .unwrap_or(0);
        let new = current + 1;
        tx.execute(
            "INSERT INTO mls_groups \
                (group_id, credential_pk, blob, version, epoch, updated_at_ms, previous_membership) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(group_id) DO UPDATE SET \
                 credential_pk=excluded.credential_pk, \
                 blob=excluded.blob, \
                 version=excluded.version, \
                 epoch=excluded.epoch, \
                 updated_at_ms=excluded.updated_at_ms, \
                 previous_membership=excluded.previous_membership",
            params![
                group_id,
                credential_pk,
                sealed,
                new as i64,
                epoch as i64,
                now_ms(),
                previous_membership as i64,
            ],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// CAS-style save. Writes only if `version == expected_version` on disk.
    /// `expected_version=0` means "no prior row". On a mismatch →
    /// [`StoreError::RollbackDetected`].
    pub fn mls_group_save_cas(
        &mut self,
        group_id: &[u8],
        credential_pk: &[u8],
        state_bytes: &[u8],
        epoch: u64,
        previous_membership: bool,
        expected_version: u64,
    ) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_state(self.dek.as_deref(), state_bytes);
        let tx = self.conn.transaction()?;
        let current: u64 = tx
            .query_row(
                "SELECT COALESCE(version, 0) FROM mls_groups WHERE group_id = ?",
                params![group_id],
                |r| r.get::<_, i64>(0).map(|v| v as u64),
            )
            .optional()?
            .unwrap_or(0);
        if current != expected_version {
            return Err(StoreError::RollbackDetected {
                stored: current,
                expected: expected_version,
            });
        }
        let new = current + 1;
        tx.execute(
            "INSERT INTO mls_groups \
                (group_id, credential_pk, blob, version, epoch, updated_at_ms, previous_membership) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(group_id) DO UPDATE SET \
                 credential_pk=excluded.credential_pk, \
                 blob=excluded.blob, \
                 version=excluded.version, \
                 epoch=excluded.epoch, \
                 updated_at_ms=excluded.updated_at_ms, \
                 previous_membership=excluded.previous_membership",
            params![
                group_id,
                credential_pk,
                sealed,
                new as i64,
                epoch as i64,
                now_ms(),
                previous_membership as i64,
            ],
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// Load group state. `None` if there is no row for this group_id.
    pub fn mls_group_load(&self, group_id: &[u8]) -> Result<Option<MlsGroupRow>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let row: Option<LoadedRow> = self
            .conn
            .query_row(
                "SELECT credential_pk, blob, version, epoch, previous_membership \
                 FROM mls_groups WHERE group_id = ?",
                params![group_id],
                |r| {
                    Ok(LoadedRow {
                        credential_pk: r.get(0)?,
                        stored: r.get(1)?,
                        version: r.get(2)?,
                        epoch: r.get(3)?,
                        prev: r.get(4)?,
                    })
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(r) => {
                let blob = unseal_state(self.dek.as_deref(), &r.stored)?;
                Ok(Some(MlsGroupRow {
                    blob,
                    credential_pk: r.credential_pk,
                    version: r.version as u64,
                    epoch: r.epoch as u64,
                    previous_membership: r.prev != 0,
                }))
            }
        }
    }

    /// Delete group state. Used on a full leave/wipe of the group.
    /// Idempotent: a missing row is not an error.
    pub fn mls_group_delete(&mut self, group_id: &[u8]) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        self.conn.execute(
            "DELETE FROM mls_groups WHERE group_id = ?",
            params![group_id],
        )?;
        Ok(())
    }

    /// List the group_ids this identity is a member of. Returns them in
    /// `updated_at_ms` DESC order (most recent first).
    pub fn mls_group_list_by_cred(&self, credential_pk: &[u8]) -> Result<Vec<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT group_id FROM mls_groups WHERE credential_pk = ? ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map(params![credential_pk], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Set `previous_membership=1` for a group (called on leave/remove).
    /// Does not touch blob/version/epoch: this is a UI signal, not a state change.
    pub fn mls_group_mark_previous_membership(&mut self, group_id: &[u8]) -> Result<()> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        self.conn.execute(
            "UPDATE mls_groups SET previous_membership = 1 WHERE group_id = ?",
            params![group_id],
        )?;
        Ok(())
    }
}

fn seal_state(dek: Option<&[u8; 32]>, plain: &[u8]) -> Vec<u8> {
    crate::seal_with(dek, cells::MLS_GROUPS_BLOB, plain)
}

fn unseal_state(dek: Option<&[u8; 32]>, stored: &[u8]) -> Result<Vec<u8>> {
    Ok(crate::open_with(dek, cells::MLS_GROUPS_BLOB, stored)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GID: &[u8] = &[0xAB; 16];
    const PK: &[u8] = &[0x11; 32];

    #[test]
    fn save_then_load_roundtrip() {
        let mut s = Store::open_in_memory().unwrap();
        let v = s.mls_group_save(GID, PK, b"snap-1", 0, false).unwrap();
        assert_eq!(v, 1);
        let row = s.mls_group_load(GID).unwrap().unwrap();
        assert_eq!(row.blob, b"snap-1");
        assert_eq!(row.credential_pk, PK);
        assert_eq!(row.version, 1);
        assert_eq!(row.epoch, 0);
        assert!(!row.previous_membership);
    }

    #[test]
    fn save_monotonic_increments_and_overwrites() {
        let mut s = Store::open_in_memory().unwrap();
        let v1 = s.mls_group_save(GID, PK, b"a", 0, false).unwrap();
        let v2 = s.mls_group_save(GID, PK, b"b", 1, false).unwrap();
        let v3 = s.mls_group_save(GID, PK, b"c", 7, false).unwrap();
        assert_eq!((v1, v2, v3), (1, 2, 3));
        let row = s.mls_group_load(GID).unwrap().unwrap();
        assert_eq!(row.blob, b"c");
        assert_eq!(row.version, 3);
        assert_eq!(row.epoch, 7);
    }

    #[test]
    fn load_missing_returns_none() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.mls_group_load(GID).unwrap().is_none());
    }

    #[test]
    fn cas_save_succeeds_when_expected_matches() {
        let mut s = Store::open_in_memory().unwrap();
        let v1 = s.mls_group_save(GID, PK, b"a", 0, false).unwrap();
        let v2 = s.mls_group_save_cas(GID, PK, b"b", 1, false, v1).unwrap();
        assert_eq!(v2, 2);
    }

    #[test]
    fn cas_save_rejects_stale_expected() {
        let mut s = Store::open_in_memory().unwrap();
        let _ = s.mls_group_save(GID, PK, b"a", 0, false).unwrap();
        let v2 = s.mls_group_save(GID, PK, b"b", 1, false).unwrap();
        let err = s
            .mls_group_save_cas(GID, PK, b"stale", 2, false, 1)
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::RollbackDetected { stored, expected } if stored == v2 && expected == 1
        ));
    }

    #[test]
    fn cas_save_first_with_zero_expected() {
        let mut s = Store::open_in_memory().unwrap();
        let v = s
            .mls_group_save_cas(GID, PK, b"first", 0, false, 0)
            .unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn delete_removes_row() {
        let mut s = Store::open_in_memory().unwrap();
        s.mls_group_save(GID, PK, b"a", 0, false).unwrap();
        assert!(s.mls_group_load(GID).unwrap().is_some());
        s.mls_group_delete(GID).unwrap();
        assert!(s.mls_group_load(GID).unwrap().is_none());
        // Idempotent: a repeated delete is not an error.
        s.mls_group_delete(GID).unwrap();
    }

    #[test]
    fn list_by_cred_returns_all_for_identity() {
        let mut s = Store::open_in_memory().unwrap();
        let g1: &[u8] = &[0x01; 16];
        let g2: &[u8] = &[0x02; 16];
        let g3: &[u8] = &[0x03; 16];
        let other_pk: &[u8] = &[0x22; 32];
        s.mls_group_save(g1, PK, b"x", 0, false).unwrap();
        s.mls_group_save(g2, PK, b"y", 0, false).unwrap();
        s.mls_group_save(g3, other_pk, b"z", 0, false).unwrap();
        let mut list = s.mls_group_list_by_cred(PK).unwrap();
        list.sort();
        let mut expected: Vec<Vec<u8>> = vec![g1.to_vec(), g2.to_vec()];
        expected.sort();
        assert_eq!(list, expected);
        assert_eq!(
            s.mls_group_list_by_cred(other_pk).unwrap(),
            vec![g3.to_vec()]
        );
    }

    #[test]
    fn mark_previous_membership_flips_flag() {
        let mut s = Store::open_in_memory().unwrap();
        s.mls_group_save(GID, PK, b"a", 0, false).unwrap();
        let row1 = s.mls_group_load(GID).unwrap().unwrap();
        assert!(!row1.previous_membership);
        s.mls_group_mark_previous_membership(GID).unwrap();
        let row2 = s.mls_group_load(GID).unwrap().unwrap();
        assert!(row2.previous_membership);
        // Does not change blob/version/epoch: this is a UI signal.
        assert_eq!(row2.blob, b"a");
        assert_eq!(row2.version, row1.version);
        assert_eq!(row2.epoch, row1.epoch);
    }

    #[test]
    fn sealed_roundtrip_with_dek() {
        let dek = [0x42u8; 32];
        let tmp = tempfile_path("mls_groups_sealed");
        {
            let mut s = Store::open(&tmp, Some(dek)).unwrap();
            s.mls_group_save(GID, PK, b"sealed snapshot", 5, false)
                .unwrap();
        }
        // Reopen and make sure that unseal works.
        {
            let s = Store::open(&tmp, Some(dek)).unwrap();
            let row = s.mls_group_load(GID).unwrap().unwrap();
            assert_eq!(row.blob, b"sealed snapshot");
            assert_eq!(row.epoch, 5);
        }
        // Sealed at rest: the bytes in the DB must differ from the plaintext.
        let s2 = Store::open(&tmp, Some(dek)).unwrap();
        let raw: Vec<u8> = s2
            .conn
            .query_row(
                "SELECT blob FROM mls_groups WHERE group_id = ?",
                params![GID],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(raw, b"sealed snapshot", "blob must be sealed on disk");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn locked_store_refuses_mls_group_ops() {
        let dek = [0x77u8; 32];
        let tmp = tempfile_path("mls_groups_locked");
        let mut s = Store::open(&tmp, Some(dek)).unwrap();
        s.mls_group_save(GID, PK, b"before", 0, false).unwrap();
        s.lock();
        assert!(matches!(
            s.mls_group_save(GID, PK, b"after", 1, false).unwrap_err(),
            StoreError::Locked
        ));
        assert!(matches!(
            s.mls_group_save_cas(GID, PK, b"after-cas", 1, false, 1)
                .unwrap_err(),
            StoreError::Locked
        ));
        assert!(matches!(
            s.mls_group_load(GID).unwrap_err(),
            StoreError::Locked
        ));
        assert!(matches!(
            s.mls_group_delete(GID).unwrap_err(),
            StoreError::Locked
        ));
        assert!(matches!(
            s.mls_group_list_by_cred(PK).unwrap_err(),
            StoreError::Locked
        ));
        assert!(matches!(
            s.mls_group_mark_previous_membership(GID).unwrap_err(),
            StoreError::Locked
        ));
        let _ = std::fs::remove_file(&tmp);
    }

    fn tempfile_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-mls-groups-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        p
    }

    /// TASK-262: a read error is not "no row" (see the `mls_state` twin).
    #[test]
    fn corrupt_row_is_an_error_not_absence() {
        let mut s = Store::open_in_memory().unwrap();
        s.mls_group_save(GID, PK, b"snap", 0, false).unwrap();
        s.conn
            .execute("UPDATE mls_groups SET version = 'garbage'", [])
            .unwrap();
        assert!(
            s.mls_group_load(GID).is_err(),
            "load reads a failed row as absent"
        );
        assert!(
            s.mls_group_save(GID, PK, b"next", 0, false).is_err(),
            "save restarts the version"
        );
        assert!(
            s.mls_group_save_cas(GID, PK, b"next", 0, false, 0).is_err(),
            "CAS reads a failed row as version 0"
        );
    }
}
