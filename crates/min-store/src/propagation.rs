//! Propagation queue — store-and-forward для оффлайн-получателей (Шаг 4.5 MVP).
//!
//! MVP-scope: client→single-node delivery + client-pull. Node-to-node peering
//! (требует RNS Resource, gap-G6) отложено. Дедуп — по `transient_id`
//! (`full_hash(lxmf_bytes)`, естественный PRIMARY KEY → `INSERT OR IGNORE`
//! идемпотентен). TTL-eviction по `received_at_ms` (LXMF `MESSAGE_EXPIRY` 30д).
//!
//! Жизненный цикл строки:
//!   store (ingestion от клиента) → list_for_dest (pull получателем) →
//!   delete (ack после подтверждённой доставки) | gc (истёк TTL).

use crate::{Result, Store};

/// Одна очередённая для пересылки LXMF-запись.
#[derive(Debug, Clone)]
pub struct PropagationEntry {
    /// `RNS.Identity.full_hash(lxmf_bytes)` — дедуп-ключ.
    pub transient_id: Vec<u8>,
    /// Destination получателя (16B).
    pub dest_hash: Vec<u8>,
    /// Сырые байты LXMF-сообщения (как пришли по Link).
    pub payload: Vec<u8>,
    /// Локальное время приёма, epoch ms (база TTL).
    pub received_at_ms: i64,
    /// Размер payload в байтах.
    pub msg_size: i64,
    /// Значение stamp-PoW; `None` если stamp отсутствует (SEC-2: храним всегда).
    pub stamp_value: Option<i64>,
}

impl Store {
    /// Положить сообщение в очередь пересылки. Идемпотентно по `transient_id`:
    /// повторная доставка того же сообщения — no-op. Возвращает `true`, если
    /// строка реально добавлена (новая), `false` — дубликат (уже была).
    pub fn propagation_store(
        &self,
        transient_id: &[u8],
        dest_hash: &[u8],
        payload: &[u8],
        received_at_ms: i64,
        stamp_value: Option<i64>,
    ) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO propagation_queue \
             (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                transient_id,
                dest_hash,
                payload,
                received_at_ms,
                payload.len() as i64,
                stamp_value,
            ],
        )?;
        Ok(n > 0)
    }

    /// Все очередённые сообщения для получателя, FIFO по времени приёма
    /// (старые первыми — порядок доставки при pull).
    pub fn propagation_list_for_dest(
        &self,
        dest_hash: &[u8],
    ) -> Result<Vec<PropagationEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value \
             FROM propagation_queue WHERE dest_hash = ?1 \
             ORDER BY received_at_ms ASC, transient_id ASC",
        )?;
        let rows = stmt.query_map([dest_hash], |r| {
            Ok(PropagationEntry {
                transient_id: r.get(0)?,
                dest_hash: r.get(1)?,
                payload: r.get(2)?,
                received_at_ms: r.get(3)?,
                msg_size: r.get(4)?,
                stamp_value: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Удалить запись по `transient_id` (ack после подтверждённой доставки
    /// получателем — Explore D `have_transient_ids`). Возвращает `true`, если
    /// строка реально удалена.
    pub fn propagation_delete(&self, transient_id: &[u8]) -> Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM propagation_queue WHERE transient_id = ?1",
            [transient_id],
        )?;
        Ok(n > 0)
    }

    /// TTL-eviction: удалить записи старше `ttl_ms` относительно `now_ms`
    /// (LXMF `MESSAGE_EXPIRY` = 30 дней). Возвращает число удалённых.
    pub fn propagation_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let n = self.conn.execute(
            "DELETE FROM propagation_queue WHERE received_at_ms < ?1",
            [cutoff],
        )?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use crate::Store;

    const D1: &[u8] = &[0xA1; 16];
    const D2: &[u8] = &[0xB2; 16];

    fn tid(byte: u8) -> Vec<u8> {
        vec![byte; 32]
    }

    #[test]
    fn store_is_idempotent_by_transient_id() {
        let s = Store::open_in_memory().unwrap();
        assert!(s
            .propagation_store(&tid(1), D1, b"msg-1", 1000, Some(16))
            .unwrap());
        // Тот же transient_id — дубликат, no-op.
        assert!(!s
            .propagation_store(&tid(1), D1, b"msg-1-dup", 2000, None)
            .unwrap());
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].payload, b"msg-1");
        assert_eq!(list[0].msg_size, 5);
        assert_eq!(list[0].stamp_value, Some(16));
    }

    #[test]
    fn list_for_dest_is_fifo_and_isolated() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(2), D1, b"second", 2000, None).unwrap();
        s.propagation_store(&tid(1), D1, b"first", 1000, None).unwrap();
        s.propagation_store(&tid(9), D2, b"other-dest", 1500, None)
            .unwrap();
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 2);
        // FIFO по received_at_ms.
        assert_eq!(list[0].payload, b"first");
        assert_eq!(list[1].payload, b"second");
        // D2 не протёк в выборку D1.
        assert_eq!(s.propagation_list_for_dest(D2).unwrap().len(), 1);
    }

    #[test]
    fn delete_acks_one_and_reports_presence() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(1), D1, b"x", 1000, None).unwrap();
        assert!(s.propagation_delete(&tid(1)).unwrap());
        assert!(s.propagation_list_for_dest(D1).unwrap().is_empty());
        // Повторный delete — нечего удалять.
        assert!(!s.propagation_delete(&tid(1)).unwrap());
    }

    #[test]
    fn gc_evicts_only_expired() {
        let s = Store::open_in_memory().unwrap();
        let now = 1_000_000i64;
        let ttl = 30 * 24 * 60 * 60 * 1000i64; // 30 дней в ms
        s.propagation_store(&tid(1), D1, b"old", now - ttl - 1, None)
            .unwrap();
        s.propagation_store(&tid(2), D1, b"fresh", now - 1000, None)
            .unwrap();
        let removed = s.propagation_gc(now, ttl).unwrap();
        assert_eq!(removed, 1);
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].payload, b"fresh");
    }
}
