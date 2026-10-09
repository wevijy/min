// SPDX-License-Identifier: Apache-2.0
//! MSGR-EPHEMERAL: sweep of "disappearing" messages (slice E1a).
//!
//! `expires_at_ms` (schema v5, migration 0005) is an absolute unix-ms;
//! a row is deleted once it is set AND has passed. NULL = never expires.
//! The column is populated by the send path (from-send) / LXMF wire (from-received);
//! later slices E1b/E2; here there is only the cleanup primitive.
//!
//! `DELETE` without `VACUUM` is deliberate: SEC-1 Tier-2 sealed `content`/
//! `title` under the Keystore DEK, so leftover free-page ciphertext is
//! unreadable without the key (the threat model is closed); `VACUUM` is a frequent
//! source of ANR, so it is not needed. The FK `proof_index → outbox ON DELETE CASCADE`
//! itself removes the orphaned proof of a deleted message.

use rusqlite::params;

use crate::{Result, Store};

impl Store {
    /// Delete expired rows (`expires_at_ms` set and `< now_ms`) from
    /// `outbox` and `inbox`. Returns the total number of deleted rows.
    /// Idempotent; `NULL`-TTL rows are left untouched.
    pub fn purge_expired(&self, now_ms: i64) -> Result<u64> {
        let outbox = self.conn.execute(
            "DELETE FROM outbox WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1",
            params![now_ms],
        )?;
        let inbox = self.conn.execute(
            "DELETE FROM inbox WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1",
            params![now_ms],
        )?;
        Ok((outbox + inbox) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw insert with an explicit `expires_at_ms` (the send path arrives in E1b;
    /// here we check the sweep primitive itself).
    fn seed_outbox(store: &Store, created: i64, expires: Option<i64>) {
        store
            .conn
            .execute(
                "INSERT INTO outbox \
                 (dest_hash, payload, status, attempts, created_at_ms, \
                  next_attempt_at_ms, expires_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4)",
                params![&[7u8; 16][..], b"p".as_ref(), created, expires],
            )
            .unwrap();
    }
    fn seed_inbox(store: &Store, received: i64, expires: Option<i64>) {
        store
            .conn
            .execute(
                "INSERT INTO inbox \
                 (from_hash, content, received_at_ms, read, expires_at_ms) \
                 VALUES (?1, ?2, ?3, 0, ?4)",
                params![&[9u8; 16][..], b"c".as_ref(), received, expires],
            )
            .unwrap();
    }
    fn count(store: &Store, table: &str) -> i64 {
        store
            .conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn purges_only_expired_keeps_null_and_future() {
        let s = Store::open_in_memory().unwrap();
        // past (expired), NULL (permanent), future: in both tables.
        seed_outbox(&s, 10, Some(100));
        seed_outbox(&s, 10, None);
        seed_outbox(&s, 10, Some(5_000));
        seed_inbox(&s, 10, Some(100));
        seed_inbox(&s, 10, None);
        seed_inbox(&s, 10, Some(5_000));

        let deleted = s.purge_expired(1_000).unwrap();

        assert_eq!(deleted, 2, "по одному истёкшему из outbox и inbox");
        assert_eq!(count(&s, "outbox"), 2, "NULL+future выжили");
        assert_eq!(count(&s, "inbox"), 2);
    }

    #[test]
    fn noop_when_nothing_expired() {
        let s = Store::open_in_memory().unwrap();
        seed_outbox(&s, 10, None);
        seed_inbox(&s, 10, Some(9_999));
        assert_eq!(s.purge_expired(1_000).unwrap(), 0);
        assert_eq!(count(&s, "outbox"), 1);
        assert_eq!(count(&s, "inbox"), 1);
    }

    #[test]
    fn boundary_is_strictly_less_than_now() {
        let s = Store::open_in_memory().unwrap();
        seed_outbox(&s, 10, Some(1_000));
        // expires == now → NOT expired (strict <).
        assert_eq!(s.purge_expired(1_000).unwrap(), 0);
        assert_eq!(count(&s, "outbox"), 1);
        // now is 1 ms later → expired.
        assert_eq!(s.purge_expired(1_001).unwrap(), 1);
        assert_eq!(count(&s, "outbox"), 0);
    }

    #[test]
    fn idempotent_second_sweep_zero() {
        let s = Store::open_in_memory().unwrap();
        seed_inbox(&s, 10, Some(100));
        assert_eq!(s.purge_expired(1_000).unwrap(), 1);
        assert_eq!(
            s.purge_expired(1_000).unwrap(),
            0,
            "повторный sweep — no-op"
        );
    }
}
