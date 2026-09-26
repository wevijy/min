// SPDX-License-Identifier: Apache-2.0
//! MSGR-EPHEMERAL — sweep «исчезающих» сообщений (slice E1a).
//!
//! `expires_at_ms` (schema v5, миграция 0005) — абсолютный unix-ms;
//! строка подлежит удалению, когда задан И прошёл. NULL = не истекает.
//! Заполнение колонки (send-path from-send / LXMF-wire from-received) —
//! последующие слайсы E1b/E2; здесь — только примитив зачистки.
//!
//! `DELETE` без `VACUUM` намеренно: SEC-1 Tier-2 запечатал `content`/
//! `title` под Keystore-DEK, поэтому остаточный free-page-шифротекст
//! нечитаем без ключа (модель угроз закрыта); `VACUUM` — частый
//! ANR-источник, не нужен. FK `proof_index → outbox ON DELETE CASCADE`
//! сам убирает осиротевший proof удалённого сообщения.

use rusqlite::params;

use crate::{Result, Store};

impl Store {
    /// Удалить истёкшие строки (`expires_at_ms` задан и `< now_ms`) из
    /// `outbox` и `inbox`. Возвращает суммарное число удалённых строк.
    /// Идемпотентно; `NULL`-TTL строки не трогаются.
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

    /// Сырая вставка с явным `expires_at_ms` (send-path появится в E1b —
    /// тут проверяем сам sweep-примитив).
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
        // past (истёк), NULL (вечный), future — в обеих таблицах.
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
        // expires == now → НЕ истёк (строгое <).
        assert_eq!(s.purge_expired(1_000).unwrap(), 0);
        assert_eq!(count(&s, "outbox"), 1);
        // now на 1 мс позже → истёк.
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
