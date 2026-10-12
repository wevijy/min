// SPDX-License-Identifier: Apache-2.0
//! A-S1-persist S2: MLS-state snapshot persistence (sealed under the Tier-2 DEK +
//! a separate HKDF domain) with a monotonic version counter.
//!
//! API:
//! - [`Store::mls_state_save`]: a plain save (read curr, write curr+1).
//! - [`Store::mls_state_save_cas`]: CAS style: the save fails if
//!   `stored.version != expected_version`. Used by the orchestrator
//!   when it knows the last-known version (rollback detection).
//! - [`Store::mls_state_load`] — load `(blob, version)`.
//!
//! Boundary (advisor): rollback-protection — security-critical, not
//! optimization. Atomic txn: SELECT current → INSERT OR REPLACE with
//! version=current+1. The CAS variant guarantees "a newer state cannot be overwritten".
//!
//! Sealing: when `dek=Some` the blob is sealed/unsealed via `min_crypto::at_rest`
//! with HKDF domain `cells::MLS_STATE_BLOB`: isolated from other store blobs even
//! under the same DEK (unit-proven by `at_rest::domain_separation_*`).

use rusqlite::{params, OptionalExtension};

use crate::{cells, now_ms, Result, Store, StoreError};

/// Length of the `fingerprint` half of the restore marker. Mirrors
/// `min_ratchet::StateFingerprint::fingerprint`; duplicated here so that
/// min-store does not pull in openmls for the sake of 16 bytes (min-store is the low layer,
/// min-ratchet is the high layer).
pub const MLS_FINGERPRINT_LEN: usize = 16;

/// Length of the `salt` half of the restore marker (RESTORE-MARKER-UNLINKABLE, wave 4,
/// arm N). Same width as [`MLS_FINGERPRINT_LEN`], since both use one
/// SHA-256; a separate constant exists only for readable signatures.
pub const MLS_RESTORE_SALT_LEN: usize = 16;

/// A-S1-RESTORE-SCAN-PREAUTH: the denormalized `StateFingerprint` of a `mls_state` row,
/// by which the responder finds the session for a restore LR with ONE indexed SELECT,
/// without decrypting other parties' blobs.
///
/// Invariant: it is written in the same transaction as the `blob` (see `mls_state_save*`).
/// A desynchronised index and blob would be worse than a slow scan: it would return a
/// "match" on a state that does not exist. So the caller cannot update the blob and silently
/// leave the old index, and `resolve_restore_marker` also re-checks the fingerprint against the
/// decrypted snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlsStateIndex {
    /// `MlsGroup::epoch().as_u64()`.
    pub epoch: u64,
    /// `SHA-256(domain-sep ‖ epoch_authenticator)[:16]`.
    pub fingerprint: [u8; MLS_FINGERPRINT_LEN],
}

/// Snapshot as it lives on disk.
#[derive(Debug, Clone)]
pub struct MlsStateRow {
    /// Decrypted `Identity::serialize_state()` bytes.
    pub blob: Vec<u8>,
    /// Monotonic version counter.
    pub version: u64,
}

impl Store {
    /// Save a snapshot. Atomic: reads the current version → writes new=curr+1.
    /// `dek=Some` → the blob is sealed; `dek=None` → legacy plaintext (for in-memory
    /// tests). `locked=true` → `Err(Locked)` (SEC-9).
    ///
    /// `index`: the denormalized [`MlsStateIndex`] of the same snapshot
    /// (write-through, same transaction as the blob). `None` = the blob is not an MLS
    /// snapshot (test data) ⇒ the row does not take part in the restore-LR lookup.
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
            .optional()?
            .unwrap_or(0);
        let new = (current as u64) + 1;
        write_row(&tx, credential_pk, &sealed, new, index)?;
        tx.commit()?;
        Ok(new)
    }

    /// CAS-style save: writes only if `version == expected_version` on disk.
    /// `expected_version=0` means "no prior row". On a mismatch →
    /// [`StoreError::RollbackDetected`]. The caller re-reads the state and decides
    /// what to do (usually reload + retry).
    ///
    /// `index`: see [`Store::mls_state_save`].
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
            .optional()?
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

    /// A-S1-RESTORE-SCAN-PREAUTH + RESTORE-MARKER-UNLINKABLE (wave 4, arm
    /// N): find the `credential_pk` of the row whose `fingerprint` is blinded into
    /// `blinded` under the given `salt`: an index SELECT over `idx_mls_state_marker`
    /// (leading column `epoch`, leftmost prefix), then a cheap hash comparison over the
    /// candidates of that `epoch`, WITHOUT unsealing any blob.
    ///
    /// Previously this was an exact `WHERE epoch = ? AND fingerprint = ?`: the `fingerprint`
    /// on the wire would be constant across every reconnect of one pair, so a passive
    /// observer could correlate sessions (wave 3 measurement). Now the initiator sends a fresh
    /// `salt` on every attempt and `blinded = SHA-256(fingerprint‖salt)[:16]`
    /// (`min_packet::link::blind_restore_fingerprint`, a byte-identical copy of the formula
    /// here, see the comment on [`blind`]); an exact column equality cannot do this, so the
    /// comparison must run over each candidate.
    ///
    /// It replaced (in A-S1-RESTORE-SCAN-PREAUTH) `mls_state_list_credentials` plus a
    /// scan with `unseal` on EVERY row of the table. Here no unseal takes part at all. The
    /// cost is `O(rows on this epoch)` of cheap SHA-256 operations (usually 0-1-N foreign 1:1
    /// sessions on this epoch for the node, not the size of the whole table), not `O(N)` of the
    /// table with decryption.
    ///
    /// Rows with a NULL index (written before v24 / not an MLS snapshot) never match:
    /// fail-closed, and the initiator falls back to vanilla LR.
    ///
    /// A match here is not yet proof: the caller must re-check the fingerprint against the
    /// decrypted snapshot (protection against a desynchronised index and blob), unchanged
    /// relative to the previous version.
    pub fn mls_state_find_by_marker(
        &self,
        epoch: u64,
        salt: &[u8; MLS_RESTORE_SALT_LEN],
        blinded: &[u8; MLS_FINGERPRINT_LEN],
    ) -> Result<Option<Vec<u8>>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        // `epoch as i64`: the same cast as on write (`write_row`). A u64 from the wire
        // > i64::MAX becomes negative and honestly finds nothing.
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
                continue; // malformed index: skip, fail-closed
            };
            if blind(&fp, salt) == *blinded {
                return Ok(Some(credential_pk));
            }
        }
        Ok(None)
    }

    /// A-S1 S4a: delete a snapshot. `Ok(true)` if the row existed and was deleted,
    /// `Ok(false)` if there was nothing (idempotent). `locked=true` →
    /// `Err(Locked)`. Used by `NodeCommand::ResetRatchet` after
    /// `SessionDesyncDetected`: the caller initiates a fresh BUNDLE_REQUEST
    /// handshake via a separate command (no coupling).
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

    /// Load a snapshot. `None` if there is no row for this credential_pk.
    /// `locked=true` → `Err(Locked)`. A sealed blob with a broken DEK → `Err(Decrypt)`.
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
            .optional()?;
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

/// Upsert of an `mls_state` row together with its denormalized index: the shared body of
/// `mls_state_save` and `mls_state_save_cas`. The index is written in the SAME
/// transaction as the blob: a separate write would leave a window in which the index points
/// to a state that is no longer in the blob.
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

/// `SHA-256(fingerprint ‖ salt)[:16]`: a byte-identical copy of
/// `min_packet::link::blind_restore_fingerprint`. It is duplicated (not imported) because
/// min-store does not depend on min-packet, for the same reason as
/// [`MLS_FINGERPRINT_LEN`] above. Changing the formula on one side without the other silently
/// breaks matching (`NoMatch` on every attempt), not at compile time, so both sides
/// must be changed together.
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
    crate::seal_with(dek, cells::MLS_STATE_BLOB, plain)
}

fn unseal_state(dek: Option<&[u8; 32]>, stored: &[u8]) -> Result<Vec<u8>> {
    Ok(crate::open_with(dek, cells::MLS_STATE_BLOB, stored)?.0)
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
        // The caller knew version=v1, but someone wrote v2 between its read and write.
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
        // expected=0 does not fit when a row already exists.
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
        // Sealed at rest: the bytes in the DB must differ from the plaintext.
        let s2 = Store::open(&tmp, Some(dek)).unwrap();
        let raw: Vec<u8> = s2
            .conn
            .query_row(
                "SELECT blob FROM mls_state WHERE credential_pk = ?",
                params![PK],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(raw, b"sealed snapshot", "blob must be sealed on disk");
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

        // Two candidates on epoch 7: blinding selects the MATCHING one, not the first
        // one encountered.
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded_a).unwrap(),
            Some(pk_a.to_vec())
        );
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded_b).unwrap(),
            Some(pk_b.to_vec())
        );
        // The same epoch, blinded from NO fingerprint at all: NOT a match (otherwise
        // probing epochs with unauthenticated markers would again name a random peer).
        assert_eq!(
            s.mls_state_find_by_marker(7, &salt, &blinded_stranger)
                .unwrap(),
            None
        );
        // Correct blinded value, a different epoch: also no.
        assert_eq!(
            s.mls_state_find_by_marker(8, &salt, &blinded_a).unwrap(),
            None
        );
    }

    #[test]
    fn find_by_marker_finds_target_among_many_candidates_on_same_epoch() {
        // RESTORE-MARKER-UNLINKABLE (wave 4, arm N): the exact column equality was replaced by
        // a scan over the candidates of ONE epoch. We prove that the scan really finds the right
        // one among many, not only when there is a single candidate (as in the test above).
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
            "N={N} candidates in one epoch — the correct one found"
        );
    }

    #[test]
    fn find_by_marker_ignores_unindexed_rows() {
        // A row written before v24 (or a non-MLS blob): epoch/fingerprint are NULL.
        // Such a row must not match anything, including a NULL-like marker.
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
        // The marker arrives from the wire as a raw u64: a value > i64::MAX must neither panic
        // nor accidentally match a real row.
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
        // An index/blob desync would return a "match" on a state that does not exist.
        // Overwriting the blob must also overwrite the index.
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

    /// TASK-262: a read error is not "no row". A `version` of the wrong type
    /// fails the row read: the loader must surface it instead of reporting
    /// absence, and the saves must not restart the counter from 0.
    #[test]
    fn corrupt_row_is_an_error_not_absence() {
        let mut s = Store::open_in_memory().unwrap();
        s.mls_state_save(PK, b"snap", None).unwrap();
        s.conn
            .execute("UPDATE mls_state SET version = 'garbage'", [])
            .unwrap();
        assert!(
            s.mls_state_load(PK).is_err(),
            "load reads a failed row as absent"
        );
        assert!(
            s.mls_state_save(PK, b"next", None).is_err(),
            "save restarts the version"
        );
        assert!(
            s.mls_state_save_cas(PK, b"next", 0, None).is_err(),
            "CAS reads a failed row as version 0"
        );
    }
}
