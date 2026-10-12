// SPDX-License-Identifier: Apache-2.0
//! `pair_seen` — what each inbound pair opened, for as long as the pair lives
//! (TASK-224; migration 0043), and the offline envelopes this node opened,
//! for as long as the network remembers an envelope (TASK-292). Both are
//! keyed by a fresh ephemeral X25519 key, so the two never collide.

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

    /// TASK-292: forget one record — an envelope opened but whose message
    /// the store then refused, so that the sender's retry still lands.
    pub fn pair_seen_forget(&self, ephemeral: &[u8; 32]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM pair_seen WHERE ephemeral = ?1",
            params![&ephemeral[..]],
        )?;
        Ok(())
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
