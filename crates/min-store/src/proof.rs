// SPDX-License-Identifier: Apache-2.0
//! PROOF outgoing index: reverse lookup `packet_hash → outbox_id` for matching
//! incoming PROOF packets (RNS `packet_type = 0x03`) with our outgoing messages.
//!
//! Layer-3 PROOF in RNS:
//! - The receiver sees a DATA packet, verifies the signature (or decrypts the Token), and
//!   sends `Packet.prove()` → a packet with `packet_type = 0x03`, payload = signed `packet_hash`.
//! - The sender looks up its outgoing message by `packet_hash` and calls mark_delivered(Packet).
//!
//! The index is not needed for longer than 5 minutes; by then the PROOF has either arrived
//! or been lost.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store};

pub const PROOF_TTL_MS: i64 = 5 * 60 * 1000;

impl Store {
    /// Record the `packet_hash → outbox_id` link after sending.
    /// On a duplicate (the same packet_hash again) it updates `sent_at_ms`.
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

    /// Find `outbox_id` by the `packet_hash` of an incoming PROOF.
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

    /// Delete records older than `PROOF_TTL_MS`. Returns the number of deleted rows.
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
        // sent=1_000 < 700_000 → dropped; sent=1_000_000 is not < 700_000 → kept.
        let now = 1_000_000;
        let removed = store.proof_gc(now).unwrap();
        assert_eq!(removed, 1);
        assert!(store.proof_lookup([1; 16]).unwrap().is_none());
        assert!(store.proof_lookup([2; 16]).unwrap().is_some());
    }

    #[test]
    fn outbox_cascade_drops_proof_rows() {
        // FOREIGN KEY ON DELETE CASCADE: deleting the outbox row also removes proof_index rows.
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
        // Status sanity check: the outbox row is indeed deleted.
        assert!(store.outbox_get(id).unwrap().is_none());
        let _ = Status::Pending; // silence unused-import on minimal builds
    }
}
