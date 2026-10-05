// SPDX-License-Identifier: Apache-2.0
//! `pair_seen` — what each inbound pair opened, for as long as the pair lives
//! (TASK-224; migration 0043).

use rusqlite::params;

use crate::{Result, Store};

impl Store {
    /// Record that an envelope with `ephemeral` opened under a pair that
    /// expires at `expires_at` (unix seconds). `false` if it was recorded
    /// before: the envelope is a copy.
    pub fn pair_seen_insert(&self, ephemeral: &[u8; 32], expires_at: u64) -> Result<bool> {
        let added = self.conn.execute(
            "INSERT OR IGNORE INTO pair_seen (ephemeral, expires_at) VALUES (?1, ?2)",
            params![
                &ephemeral[..],
                i64::try_from(expires_at).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(added == 1)
    }

    /// Forget what pairs expired by `now` (unix seconds) opened. Returns the
    /// number of rows removed.
    pub fn pair_seen_purge_expired(&self, now: u64) -> Result<usize> {
        let n = self.conn.execute(
            "DELETE FROM pair_seen WHERE expires_at <= ?1",
            params![i64::try_from(now).unwrap_or(i64::MAX)],
        )?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use crate::Store;

    #[test]
    fn a_copy_is_seen_until_its_pair_expires() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.pair_seen_insert(&[1; 32], 100).unwrap());
        assert!(!store.pair_seen_insert(&[1; 32], 100).unwrap());
        assert!(store.pair_seen_insert(&[2; 32], 200).unwrap());

        assert_eq!(store.pair_seen_purge_expired(99).unwrap(), 0);
        assert_eq!(store.pair_seen_purge_expired(100).unwrap(), 1);
        assert!(store.pair_seen_insert(&[1; 32], 100).unwrap());
        assert!(!store.pair_seen_insert(&[2; 32], 200).unwrap());
    }
}
