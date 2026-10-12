// SPDX-License-Identifier: Apache-2.0
//! `nonce_journal`: persistence layer for the in-memory `NonceCache` (C-S3, SEC-8).
//!
//! An async-batched writer (C-S3c) pulls nonces from an mpsc channel, buffers them and
//! periodically calls [`Store::nonce_journal_append_batch`]. On boot
//! [`Store::nonce_journal_load_recent`] returns unsorted records from the last `ttl_ms`;
//! the caller sorts them and feeds them into `NonceCache::populate_from`.
//!
//! TTL purge: [`Store::nonce_journal_purge_expired`], called on the gc tick.
//!
//! TASK-283: the TTL alone did not bound the table. A Link anyone can open
//! writes a nonce per packet, so an hour of one peer's traffic grew the
//! journal without limit while the RAM cache kept 10 000. Both the write and
//! the boot read now take a row ceiling — the caller passes the cache's.

use rusqlite::params;

use crate::{Result, Store};

impl Store {
    /// Write a batch of nonces with their observation time `seen_at_ms`. Duplicates
    /// are ignored (PRIMARY KEY conflict → IGNORE). Then the oldest rows beyond
    /// `max_rows` are evicted, in the same transaction.
    pub fn nonce_journal_append_batch(
        &mut self,
        entries: &[([u8; 32], i64)],
        max_rows: usize,
    ) -> Result<()> {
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
        tx.execute(
            "DELETE FROM nonce_journal WHERE nonce IN (\
                SELECT nonce FROM nonce_journal \
                ORDER BY seen_at DESC, nonce DESC LIMIT -1 OFFSET ?1)",
            params![i64::try_from(max_rows).unwrap_or(i64::MAX)],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Read the newest `limit` nonces seen within the last `ttl_ms` relative
    /// to `now_ms`. Records are returned sorted by `seen_at` ASC, ready for
    /// `NonceCache::populate_from`.
    pub fn nonce_journal_load_recent(
        &self,
        now_ms: i64,
        ttl_ms: i64,
        limit: usize,
    ) -> Result<Vec<([u8; 32], i64)>> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let mut stmt = self.conn.prepare(
            "SELECT nonce, seen_at FROM nonce_journal WHERE seen_at >= ?1 \
             ORDER BY seen_at DESC, nonce DESC LIMIT ?2",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![cutoff, limit], |r| {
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
        out.reverse();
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

    /// A ceiling no test below reaches.
    const CAP: usize = 1_000;

    fn store() -> Store {
        Store::open_in_memory().expect("open in-memory store")
    }

    fn rows(s: &Store) -> i64 {
        s.conn
            .query_row("SELECT COUNT(*) FROM nonce_journal", [], |r| r.get(0))
            .unwrap()
    }

    /// TASK-283: a batch past the ceiling evicts the oldest rows, and the
    /// boot read returns no more than its limit — the newest, oldest first.
    #[test]
    fn the_journal_keeps_the_newest_rows_under_its_ceiling() {
        let mut s = store();
        let batch: Vec<_> = (0..10u8).map(|b| (n(b), 1_000 + i64::from(b))).collect();
        s.nonce_journal_append_batch(&batch, 4).unwrap();
        assert_eq!(rows(&s), 4, "rows past the ceiling stayed");
        let got = s.nonce_journal_load_recent(2_000, 10_000, CAP).unwrap();
        let kept: Vec<_> = got.iter().map(|(nonce, _)| nonce[0]).collect();
        assert_eq!(
            kept,
            vec![6, 7, 8, 9],
            "not the newest, or not oldest first"
        );

        s.nonce_journal_append_batch(&batch, CAP).unwrap();
        assert_eq!(rows(&s), 10);
        let limited = s.nonce_journal_load_recent(2_000, 10_000, 3).unwrap();
        let kept: Vec<_> = limited.iter().map(|(nonce, _)| nonce[0]).collect();
        assert_eq!(kept, vec![7, 8, 9], "the boot read ignored its limit");
    }

    #[test]
    fn append_then_load_recent() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100), (n(2), 200)], CAP)
            .unwrap();
        let got = s.nonce_journal_load_recent(1_000, 10_000, CAP).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], (n(1), 100));
        assert_eq!(got[1], (n(2), 200));
    }

    #[test]
    fn load_recent_filters_by_cutoff() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100), (n(2), 2_000), (n(3), 5_000)], CAP)
            .unwrap();
        let got = s.nonce_journal_load_recent(5_000, 4_000, CAP).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, n(2));
        assert_eq!(got[1].0, n(3));
    }

    #[test]
    fn append_duplicate_ignored() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100)], CAP).unwrap();
        s.nonce_journal_append_batch(&[(n(1), 999)], CAP).unwrap();
        let got = s.nonce_journal_load_recent(10_000, 100_000, CAP).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, 100);
    }

    #[test]
    fn purge_expired_drops_old_rows() {
        let mut s = store();
        s.nonce_journal_append_batch(&[(n(1), 100), (n(2), 9_500)], CAP)
            .unwrap();
        let dropped = s.nonce_journal_purge_expired(10_000, 4_000).unwrap();
        assert_eq!(dropped, 1);
        let got = s.nonce_journal_load_recent(10_000, 100_000, CAP).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, n(2));
    }

    #[test]
    fn empty_batch_is_noop() {
        let mut s = store();
        s.nonce_journal_append_batch(&[], CAP).unwrap();
        let got = s.nonce_journal_load_recent(10_000, 100_000, CAP).unwrap();
        assert!(got.is_empty());
    }
}
