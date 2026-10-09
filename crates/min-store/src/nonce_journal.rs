// SPDX-License-Identifier: Apache-2.0
//! `nonce_journal`: persistence layer for the in-memory `NonceCache` (C-S3, SEC-8).
//!
//! An async-batched writer (C-S3c) pulls nonces from an mpsc channel, buffers them and
//! periodically calls [`Store::nonce_journal_append_batch`]. On boot
//! [`Store::nonce_journal_load_recent`] returns unsorted records from the last `ttl_ms`;
//! the caller sorts them and feeds them into `NonceCache::populate_from`.
//!
//! TTL purge: [`Store::nonce_journal_purge_expired`], called on the gc tick.

use rusqlite::params;

use crate::{Result, Store};

impl Store {
    /// Write a batch of nonces with their observation time `seen_at_ms`. Duplicates
    /// are ignored (PRIMARY KEY conflict → IGNORE).
    pub fn nonce_journal_append_batch(&mut self, entries: &[([u8; 32], i64)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO nonce_journal (nonce, seen_at) VALUES (?1, ?2)",
            )?;
            for (nonce, at) in entries {
                stmt.execute(params![&nonce[..], at])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Read the nonces seen within the last `ttl_ms` relative to `now_ms`.
    /// Records are returned sorted by `seen_at` ASC, ready for
    /// `NonceCache::populate_from`.
    pub fn nonce_journal_load_recent(
        &self,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Vec<([u8; 32], i64)>> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let mut stmt = self.conn.prepare(
            "SELECT nonce, seen_at FROM nonce_journal WHERE seen_at >= ?1 ORDER BY seen_at ASC",
        )?;
        let rows = stmt.query_map(params![cutoff], |r| {
            let blob: Vec<u8> = r.get(0)?;
            let seen_at: i64 = r.get(1)?;
            Ok((blob, seen_at))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (blob, seen_at) = row?;
            if blob.len() != 32 {
                continue;
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&blob);
            out.push((arr, seen_at));
        }
        Ok(out)
    }

    /// Delete records older than `ttl_ms`. Returns the number of deleted rows.
    pub fn nonce_journal_purge_expired(&mut self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let n = self.conn.execute(
            "DELETE FROM nonce_journal WHERE seen_at < ?1",
            params![cutoff],
        )?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn store() -> Store {
        Store::open_in_memory().expect("open in-memory store")
    }

    #[test]
    fn append_then_load_recent() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100), (n(2), 200)])
            .unwrap();
        let got = s.nonce_journal_load_recent(1_000, 10_000).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], (n(1), 100));
        assert_eq!(got[1], (n(2), 200));
    }

    #[test]
    fn load_recent_filters_by_cutoff() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100), (n(2), 2_000), (n(3), 5_000)])
            .unwrap();
        let got = s.nonce_journal_load_recent(5_000, 4_000).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, n(2));
        assert_eq!(got[1].0, n(3));
    }

    #[test]
    fn append_duplicate_ignored() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100)]).unwrap();
        s.nonce_journal_append_batch(&[(n(1), 999)]).unwrap();
        let got = s.nonce_journal_load_recent(10_000, 100_000).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, 100);
    }

    #[test]
    fn purge_expired_drops_old_rows() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100), (n(2), 9_500)])
            .unwrap();
        let dropped = s.nonce_journal_purge_expired(10_000, 4_000).unwrap();
        assert_eq!(dropped, 1);
        let got = s.nonce_journal_load_recent(10_000, 100_000).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, n(2));
    }

    #[test]
    fn empty_batch_is_noop() {
        let mut s = store();
        s.nonce_journal_append_batch(&[]).unwrap();
        let got = s.nonce_journal_load_recent(10_000, 100_000).unwrap();
        assert!(got.is_empty());
    }
}
