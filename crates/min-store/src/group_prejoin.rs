// SPDX-License-Identifier: Apache-2.0
//! `F4-PREJOIN-STATE-NOT-PERSISTED`: snapshot of the pre-join state of `GroupRegistry`
//! (sealed under the Tier-2 DEK + a separate HKDF domain) with a monotonic version.
//!
//! The API mirrors [`crate::mls_state`]: [`Store::group_prejoin_save`] /
//! [`Store::group_prejoin_load`]. There are exactly two differences, both intentional:
//!
//! - **No CAS variant.** In `mls_state`, rollback detection protects the MLS epoch:
//!   overwriting a newer state with an older one would break forward
//!   secrecy. Here the snapshot is a RAM-derived copy with a single owner (`GroupRegistry`
//!   in `node_loop`). There are no concurrent writers, and an older snapshot at worst loses a
//!   pair of issued KeyPackages, which the inviter will re-request anyway via
//!   `KP_REQ_RETRY_INTERVAL`. `version` is still kept, since it tells a row that was never
//!   written apart from one that was written but is empty.
//! - **One row per identity**, not per peer: the node's pre-join state is a single one.
//!
//! A locked DEK (`SEC-9`) makes a write return `Err(Locked)`. The caller must
//! treat this as "not saved", not as "operation failed": RAM
//! remains authoritative (see `GroupRegistry::persist_prejoin`).

use rusqlite::{params, OptionalExtension};

use crate::{cells, now_ms, Result, Store, StoreError};

/// Snapshot as it lives on disk.
#[derive(Debug, Clone)]
pub struct GroupPrejoinRow {
    /// Decrypted snapshot (the codec lives on the `min-node` side).
    pub blob: Vec<u8>,
    /// Monotonic version counter.
    pub version: u64,
}

impl Store {
    /// Save a snapshot. Atomic: reads the current version, then writes `curr + 1`.
    /// `locked=true` → `Err(Locked)` (SEC-9).
    pub fn group_prejoin_save(&mut self, credential_pk: &[u8], state_bytes: &[u8]) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = crate::seal_with(self.dek.as_deref(), cells::GROUP_PREJOIN_BLOB, state_bytes);
        let tx = self.conn.transaction()?;
        let current: i64 = tx
            .query_row(
                "SELECT COALESCE(version, 0) FROM group_prejoin WHERE credential_pk = ?",
                params![credential_pk],
                |r| r.get(0),
            )
            .optional()?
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

    /// Load a snapshot. `None` if there is no row (a fresh install is the usual
    /// case, not an error). `locked=true` → `Err(Locked)`; a sealed blob with a
    /// broken DEK → `Err(Decrypt)`.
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
            .optional()?;
        match row {
            None => Ok(None),
            Some((stored, version)) => {
                let blob =
                    crate::open_with(self.dek.as_deref(), cells::GROUP_PREJOIN_BLOB, &stored)?.0;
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
        assert_eq!(row.blob, b"ccc", "the last write wins");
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

    /// SEC-9: a locked Store neither writes nor reads the snapshot. It matters precisely on
    /// write: that happens on the hot path of `handle_kp_request`.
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

    /// The domain is separated from `mls_state`: the same DEK and blob, but a pre-join snapshot
    /// is not read as MLS state and vice versa. We check it on a sealed Store, because
    /// `open_in_memory` (dek=None) makes seal a passthrough, and the test would prove the
    /// opposite.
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
            crate::open_with(
                Some(&[7u8; 32]),
                crate::cells::Cell {
                    domain: crate::cells::MLS_STATE_BLOB.domain,
                    ..crate::cells::GROUP_PREJOIN_BLOB
                },
                &sealed,
            )
            .is_err(),
            "a pre-join snapshot must not be opened by the mls_state domain"
        );
        let _ = std::fs::remove_file(&p);
    }

    /// TASK-262: a read error is not "no row" (see the `mls_state` twin).
    #[test]
    fn corrupt_row_is_an_error_not_absence() {
        let mut s = Store::open_in_memory().unwrap();
        s.group_prejoin_save(PK, b"snap").unwrap();
        s.conn
            .execute("UPDATE group_prejoin SET version = 'garbage'", [])
            .unwrap();
        assert!(
            s.group_prejoin_load(PK).is_err(),
            "load reads a failed row as absent"
        );
        assert!(
            s.group_prejoin_save(PK, b"next").is_err(),
            "save restarts the version"
        );
    }
}
