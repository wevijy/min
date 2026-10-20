// SPDX-License-Identifier: Apache-2.0
//! MSGR-EDITDEL (Batch A / B1): Edit of messages with LWW semantics. Delete
//! erases the row (TASK-417, `crate::erase`).
//!
//! The author edits its own message → meta-msg to the recipient → the recipient
//! applies it to its copy in the inbox; the author in parallel applies it to its own
//! outbox row (mirror). Direction-relative: the same logic applies to inbox and outbox.
//!
//! Column purpose (schema v12):
//!   - `edit_at_ms`   wallclock when applied: LWW tie-breaker; NULL ⇒ original
//!   - `edit_content` UTF-8 after edit (sealed Tier-2); NULL ⇒ original
//!   - `deleted_at_ms` no longer written: v57 turned the soft deletes into
//!     tombstones (`0057_message_tombstones.sql`)
//!
//! Invariants:
//!   - LWW: the setter accepts only a new ts >= the existing one (a late
//!     retransmission = no-op).
//!   - Delete is final: the row is gone, so an edit of it finds nothing.
//!   - The target row is resolved by (peer, lxmf_timestamp_f64): the same primary
//!     primitive as MSGR-REACT/READ.
//!
//! TASK-432: the edit's signed meta LXMF goes as an outbox row of its own
//! ([`Store::edit_request_enqueue`]), as a delete request does, so it
//! survives a restart and goes to the storage node for a peer who is away.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::outbox::PayloadKind;
use crate::{cells, seal_with, Result, Store, StoreError};

/// The head of an edit's send id ([`edit_request_send_id`]).
const EDIT_REQUEST_ID_PREFIX: &str = "edit:";

/// TASK-432: the outbox row with this send id carries an edit of a message.
pub fn is_edit_request(send_id: &str) -> bool {
    send_id.starts_with(EDIT_REQUEST_ID_PREFIX)
}

/// The send id of the edit row of our message to `peer` stamped `lxmf_ts`:
/// one per message, so a later edit replaces one still queued.
pub fn edit_request_send_id(peer: [u8; ADDRESS_LEN], lxmf_ts: f64) -> String {
    let peer: String = peer.iter().map(|b| format!("{b:02x}")).collect();
    format!("{EDIT_REQUEST_ID_PREFIX}{peer}:{:016x}", lxmf_ts.to_bits())
}

impl Store {
    /// TASK-432: queue the edit of our message to `peer` stamped `lxmf_ts`
    /// as an outbox row of its own: `signed_lxmf` is the signed meta LXMF the
    /// outbox tick seals and sends like any signed row, and hands to the
    /// storage node like a delete request. The row has no content, so
    /// history and search never show it. An earlier edit of the same
    /// message still queued is replaced: only the latest text goes.
    pub fn edit_request_enqueue(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
        signed_lxmf: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        let payload = self.seal_col(cells::OUTBOX_PAYLOAD, signed_lxmf)?;
        let send_id = edit_request_send_id(peer, lxmf_ts);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM outbox WHERE send_id = ?1", params![send_id])?;
        tx.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, send_id, payload_kind) \
             VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4, ?5)",
            params![
                &peer[..],
                payload,
                now_ms,
                send_id,
                PayloadKind::SignedLxmf.as_i64(),
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Apply an edit to our inbox row (the peer-author edits its message and we
    /// received the meta-msg). Returns the number of updated rows
    /// (0 = target not found / cut by LWW / deleted state).
    pub fn inbox_set_edit(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        new_content: &[u8],
        edit_at_ms: i64,
    ) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_with(self.dek.as_deref(), cells::INBOX_EDIT_CONTENT, new_content);
        let n = self.conn.execute(
            "UPDATE inbox SET edit_content = ?3, edit_at_ms = ?4 \
             WHERE from_hash = ?1 \
               AND lxmf_timestamp_f64 = ?2 \
               AND deleted_at_ms IS NULL \
               AND (edit_at_ms IS NULL OR edit_at_ms < ?4)",
            params![&peer_hash[..], target_ts_f64, &sealed, edit_at_ms],
        )?;
        Ok(n as u64)
    }

    /// Apply an edit to our outbox row (our own message, our own self-apply
    /// or a relay from another device). Mirror of `inbox_set_edit`.
    pub fn outbox_set_edit(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        new_content: &[u8],
        edit_at_ms: i64,
    ) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_with(self.dek.as_deref(), cells::OUTBOX_EDIT_CONTENT, new_content);
        let n = self.conn.execute(
            "UPDATE outbox SET edit_content = ?3, edit_at_ms = ?4 \
             WHERE dest_hash = ?1 \
               AND lxmf_timestamp_f64 = ?2 \
               AND deleted_at_ms IS NULL \
               AND (edit_at_ms IS NULL OR edit_at_ms < ?4)",
            params![&dest_hash[..], target_ts_f64, &sealed, edit_at_ms],
        )?;
        Ok(n as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    /// TASK-432: the edit is a signed row of its own, out of the history;
    /// a second edit of the same message replaces the first, and an edit
    /// of another message is a row of its own.
    #[test]
    fn an_edit_request_is_one_signed_row_per_message() {
        let s = Store::open_in_memory().unwrap();
        let peer = [0x22u8; ADDRESS_LEN];
        let first = s.edit_request_enqueue(peer, 7.0, b"wire-1", 100).unwrap();
        let second = s.edit_request_enqueue(peer, 7.0, b"wire-2", 200).unwrap();
        let other = s.edit_request_enqueue(peer, 8.0, b"wire-3", 300).unwrap();
        assert_ne!(first, second);
        assert!(
            s.outbox_get(first).unwrap().is_none(),
            "the first edit is replaced"
        );
        let row = s.outbox_get(second).unwrap().expect("the latest edit");
        assert_eq!(row.payload, b"wire-2");
        assert_eq!(row.payload_kind, PayloadKind::SignedLxmf);
        let id = row.send_id.as_deref().unwrap();
        assert!(is_edit_request(id));
        assert_eq!(id, edit_request_send_id(peer, 7.0));
        assert!(s.outbox_get(other).unwrap().is_some());
        assert!(s.outbox_list(10).unwrap().is_empty(), "not in the history");
    }

    fn seed_inbox(s: &Store, peer: [u8; ADDRESS_LEN], ts_f64: f64) {
        s.conn
            .execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms, read, lxmf_timestamp_f64) \
                 VALUES (?1, ?2, ?3, 0, ?4)",
                params![&peer[..], b"original".as_ref(), 100i64, ts_f64],
            )
            .unwrap();
    }

    fn seed_outbox(s: &Store, dest: [u8; ADDRESS_LEN], ts_f64: f64) {
        s.conn
            .execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
                 next_attempt_at_ms, lxmf_timestamp_f64) VALUES \
                 (?1, ?2, 'pending', 0, ?3, ?3, ?4)",
                params![&dest[..], b"original".as_ref(), 100i64, ts_f64],
            )
            .unwrap();
    }

    fn read_edit(s: &Store, table: &str) -> (Option<Vec<u8>>, Option<i64>, Option<i64>) {
        s.conn
            .query_row(
                &format!("SELECT edit_content, edit_at_ms, deleted_at_ms FROM {table} LIMIT 1"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    }

    #[test]
    fn inbox_edit_writes_content_and_ts_lww_holds() {
        let s = Store::open_in_memory().unwrap();
        let peer = [0x11u8; ADDRESS_LEN];
        let ts = 1000.5;
        seed_inbox(&s, peer, ts);

        let n = s.inbox_set_edit(peer, ts, b"edited", 200).unwrap();
        assert_eq!(n, 1);
        let (ec, eat, _) = read_edit(&s, "inbox");
        assert_eq!(ec.as_deref(), Some(b"edited".as_ref()));
        assert_eq!(eat, Some(200));

        // Earlier ts → LWW cuts it off, no-op.
        let n2 = s.inbox_set_edit(peer, ts, b"older", 150).unwrap();
        assert_eq!(n2, 0, "earlier edit_at_ms must be cut off");

        // Later ts → updates.
        let n3 = s.inbox_set_edit(peer, ts, b"newest", 300).unwrap();
        assert_eq!(n3, 1);
        let (ec3, eat3, _) = read_edit(&s, "inbox");
        assert_eq!(ec3.as_deref(), Some(b"newest".as_ref()));
        assert_eq!(eat3, Some(300));
    }

    #[test]
    fn outbox_edit_mirror_inbox_semantics() {
        let s = Store::open_in_memory().unwrap();
        let dest = [0x44u8; ADDRESS_LEN];
        let ts = 99.99;
        seed_outbox(&s, dest, ts);

        assert_eq!(s.outbox_set_edit(dest, ts, b"my-edit", 100).unwrap(), 1);
        assert_eq!(
            s.outbox_set_edit(dest, ts, b"older", 50).unwrap(),
            0,
            "earlier edit_at_ms is cut off on the outbox too"
        );
    }

    #[test]
    fn no_target_row_returns_zero_no_error() {
        let s = Store::open_in_memory().unwrap();
        let peer = [0x55u8; ADDRESS_LEN];
        // No rows seeded.
        assert_eq!(s.inbox_set_edit(peer, 1.0, b"x", 1).unwrap(), 0);
        assert_eq!(s.outbox_set_edit(peer, 1.0, b"x", 1).unwrap(), 0);
    }

    #[test]
    fn locked_store_refuses_edit() {
        let path = std::env::temp_dir().join(format!(
            "min-store-editdel-lock-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut s = Store::open(&path, Some([0x66u8; 32])).unwrap();
        let peer = [0x77u8; ADDRESS_LEN];
        seed_inbox(&s, peer, 1.0);
        s.lock();
        assert!(matches!(
            s.inbox_set_edit(peer, 1.0, b"x", 1).unwrap_err(),
            StoreError::Locked
        ));
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn edit_content_sealed_under_dek() {
        let path = std::env::temp_dir().join(format!(
            "min-store-editdel-seal-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let s = Store::open(&path, Some([0x88u8; 32])).unwrap();
        let peer = [0x99u8; ADDRESS_LEN];
        seed_inbox(&s, peer, 1.0);
        s.inbox_set_edit(peer, 1.0, "новое".as_bytes(), 100)
            .unwrap();
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT edit_content FROM inbox LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert!(
            min_crypto::at_rest::is_sealed(&raw),
            "edit_content must be sealed under DEK"
        );
        drop(s);
        let _ = std::fs::remove_file(&path);
    }
}
