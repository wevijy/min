// SPDX-License-Identifier: Apache-2.0
//! `nonce_journal` — persist слой для in-memory `NonceCache` (C-S3, SEC-8).
//!
//! Async-batched writer (C-S3c) пуллит nonce'ы из mpsc-канала, буферизует и
//! периодически зовёт [`Store::nonce_journal_append_batch`]. На boot
//! [`Store::nonce_journal_load_recent`] возвращает unsorted записи за
//! последние `ttl_ms`; caller сортирует и заливает в `NonceCache::populate_from`.
//!
//! TTL purge — [`Store::nonce_journal_purge_expired`], вызывается на gc-tick.

use rusqlite::params;

use crate::{Result, Store};

impl Store {
    /// Записать батч nonce'ов с момент-видения `seen_at_ms`. Дубликаты
    /// игнорируются (PRIMARY KEY conflict → IGNORE).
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

    /// Прочитать nonce'ы, увиденные за последние `ttl_ms` относительно
    /// `now_ms`. Записи возвращаются отсортированными по `seen_at` ASC,
    /// готовые для `NonceCache::populate_from`.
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

    /// Удалить записи старше `ttl_ms`. Возвращает количество удалённых строк.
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
