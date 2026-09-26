// SPDX-License-Identifier: Apache-2.0
//! PROOF outgoing index — reverse-lookup `packet_hash → outbox_id` для matching
//! входящих PROOF-пакетов (RNS `packet_type = 0x03`) с нашими исходящими сообщениями.
//!
//! Layer-3 PROOF в RNS:
//! - Receiver видит DATA-пакет, verify() подписи (или Token-decrypt), и шлёт
//!   `Packet.prove()` → пакет с `packet_type = 0x03` и payload = signed `packet_hash`.
//! - Sender по `packet_hash` находит свой исходящий, mark_delivered(Packet).
//!
//! Index не нужен дольше 5 минут — за это время PROOF либо пришёл, либо потерян.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store};

pub const PROOF_TTL_MS: i64 = 5 * 60 * 1000;

impl Store {
    /// Записать связь `packet_hash → outbox_id` после отправки.
    /// При duplicate (повтор того же packet_hash) — обновляет `sent_at_ms`.
    pub fn proof_record_outgoing(
        &self,
        packet_hash: [u8; 16],
        outbox_id: i64,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO proof_index (packet_hash, outbox_id, dest_hash, sent_at_ms) \
             VALUES (?1, ?2, ?3, ?4)",
            params![&packet_hash[..], outbox_id, &dest_hash[..], now_ms],
        )?;
        Ok(())
    }

    /// Найти `outbox_id` по `packet_hash` входящего PROOF.
    pub fn proof_lookup(&self, packet_hash: [u8; 16]) -> Result<Option<i64>> {
        let id = self
            .conn
            .query_row(
                "SELECT outbox_id FROM proof_index WHERE packet_hash = ?1",
                params![&packet_hash[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
        Ok(id)
    }

    /// Удалить записи старше `PROOF_TTL_MS`. Возвращает число удалённых строк.
    pub fn proof_gc(&self, now_ms: i64) -> Result<usize> {
        let cutoff = now_ms - PROOF_TTL_MS;
        let affected = self.conn.execute(
            "DELETE FROM proof_index WHERE sent_at_ms < ?1",
            params![cutoff],
        )?;
        Ok(affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::Status;

    #[test]
    fn record_and_lookup() {
        let store = Store::open_in_memory().unwrap();
        let outbox_id = store
            .outbox_insert([0xAA; ADDRESS_LEN], b"x", 1000)
            .unwrap();
        store
            .proof_record_outgoing([0x42; 16], outbox_id, [0xAA; ADDRESS_LEN], 2000)
            .unwrap();
        let found = store.proof_lookup([0x42; 16]).unwrap();
        assert_eq!(found, Some(outbox_id));
        let missing = store.proof_lookup([0xFF; 16]).unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn gc_removes_old_records() {
        let store = Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert([1; ADDRESS_LEN], b"x", 0).unwrap();
        store
            .proof_record_outgoing([1; 16], outbox_id, [1; ADDRESS_LEN], 1_000)
            .unwrap();
        store
            .proof_record_outgoing([2; 16], outbox_id, [1; ADDRESS_LEN], 1_000_000)
            .unwrap();
        // now=1_000_000 → cutoff = now - TTL = 700_000.
        // sent=1_000 < 700_000 → выпадает; sent=1_000_000 не < 700_000 → остаётся.
        let now = 1_000_000;
        let removed = store.proof_gc(now).unwrap();
        assert_eq!(removed, 1);
        assert!(store.proof_lookup([1; 16]).unwrap().is_none());
        assert!(store.proof_lookup([2; 16]).unwrap().is_some());
    }

    #[test]
    fn outbox_cascade_drops_proof_rows() {
        // FOREIGN KEY ON DELETE CASCADE → удаление outbox row уносит proof_index rows.
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 0).unwrap();
        store
            .proof_record_outgoing([7; 16], id, [1; ADDRESS_LEN], 100)
            .unwrap();
        store
            .conn
            .execute("DELETE FROM outbox WHERE id = ?1", params![id])
            .unwrap();
        assert!(store.proof_lookup([7; 16]).unwrap().is_none());
        // Status sanity check — outbox row действительно удалён.
        assert!(store.outbox_get(id).unwrap().is_none());
        let _ = Status::Pending; // silence unused-import on minimal builds
    }
}
