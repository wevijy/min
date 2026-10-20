// SPDX-License-Identifier: Apache-2.0
//! MSGR-EDITDEL (Batch A / B1): Edit of messages with LWW semantics. Delete
//! erases the row (TASK-417, `crate::erase`).
//!
//! The author edits its own message → meta-msg to the recipient → the recipient
//! applies it to its copy in the inbox; the author in parallel applies it to its own
//! outbox row (mirror). Direction-relative: the same logic applies to inbox and outbox.
//!
//! Column purpose (schema v12):
//!   - `edit_at_ms`   wallclock when applied; NULL ⇒ original
//!   - `edit_ts`      inbox only (v59, TASK-436): the LXMF stamp of the applied
//!     edit, the LWW key; the outbox keeps `edit_at_ms` (our own clock)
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
use rusqlite::{params, OptionalExtension};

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
    /// received the meta-msg). Returns the number of updated rows: 0 = the
    /// target is erased, or a later edit by its stamp is already applied, or
    /// the message is not here yet.
    ///
    /// TASK-436: `edit_ts` is the edit's own LXMF stamp, and the later edit
    /// by it wins, not the later to arrive: the pair channel and the storage
    /// node bring edits in any order. An edit whose message is not here yet
    /// is held (one per message, the latest) and applied by
    /// [`Store::inbox_insert_full`] when the message comes. `edit_at_ms` is
    /// this device's time of applying.
    pub fn inbox_set_edit(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        new_content: &[u8],
        edit_ts: f64,
        edit_at_ms: i64,
    ) -> Result<u64> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let sealed = seal_with(self.dek.as_deref(), cells::INBOX_EDIT_CONTENT, new_content);
        let n = self.conn.execute(
            "UPDATE inbox SET edit_content = ?3, edit_at_ms = ?4, edit_ts = ?5 \
             WHERE from_hash = ?1 \
               AND lxmf_timestamp_f64 = ?2 \
               AND deleted_at_ms IS NULL \
               AND (edit_ts IS NULL OR edit_ts < ?5)",
            params![&peer_hash[..], target_ts_f64, &sealed, edit_at_ms, edit_ts],
        )?;
        if n > 0 || self.inbox_has(peer_hash, target_ts_f64)? {
            return Ok(n as u64);
        }
        if self.direct_tombstoned(peer_hash, false, target_ts_f64)? {
            return Ok(0);
        }
        let held = seal_with(
            self.dek.as_deref(),
            cells::DIRECT_HELD_EDIT_CONTENT,
            new_content,
        );
        self.conn.execute(
            "INSERT INTO direct_held_edits (peer, lxmf_ts, edit_ts, edit_content, held_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (peer, lxmf_ts) DO UPDATE SET edit_ts = excluded.edit_ts, \
             edit_content = excluded.edit_content, held_at_ms = excluded.held_at_ms \
             WHERE excluded.edit_ts > edit_ts",
            params![&peer_hash[..], target_ts_f64, edit_ts, held, edit_at_ms],
        )?;
        Ok(0)
    }

    /// Whether the inbox holds the peer's message stamped `lxmf_ts`.
    fn inbox_has(&self, peer: [u8; ADDRESS_LEN], lxmf_ts: f64) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM inbox WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2 LIMIT 1",
                params![&peer[..], lxmf_ts],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// TASK-436: the edit applied to the peer's message stamped `lxmf_ts`:
    /// its text and this device's time of applying. `None` = not edited, or
    /// not here.
    pub fn inbox_edit_of(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<(Vec<u8>, i64)>> {
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT edit_content, edit_at_ms FROM inbox \
                 WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2 \
                   AND edit_content IS NOT NULL AND edit_at_ms IS NOT NULL LIMIT 1",
                params![&peer[..], lxmf_ts],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(sealed, at)| Ok((self.open_col(cells::INBOX_EDIT_CONTENT, &sealed)?, at)))
            .transpose()
    }

    /// TASK-436: the edit held for the peer's message stamped `lxmf_ts`,
    /// resealed for its inbox row: `(edit_content, edit_at_ms, edit_ts)`.
    /// The held row stays until the message is stored.
    pub(crate) fn held_edit_for_inbox(
        &self,
        peer: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<(Vec<u8>, i64, f64)>> {
        let row: Option<(Vec<u8>, i64, f64)> = self
            .conn
            .query_row(
                "SELECT edit_content, held_at_ms, edit_ts FROM direct_held_edits \
                 WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&peer[..], lxmf_ts],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((sealed, at, edit_ts)) = row else {
            return Ok(None);
        };
        let plain = self.open_col(cells::DIRECT_HELD_EDIT_CONTENT, &sealed)?;
        Ok(Some((
            self.seal_col(cells::INBOX_EDIT_CONTENT, &plain)?,
            at,
            edit_ts,
        )))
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

        let n = s.inbox_set_edit(peer, ts, b"edited", 1020.0, 200).unwrap();
        assert_eq!(n, 1);
        let (ec, eat, _) = read_edit(&s, "inbox");
        assert_eq!(ec.as_deref(), Some(b"edited".as_ref()));
        assert_eq!(eat, Some(200));

        // TASK-436: an earlier edit by its stamp, arriving later, is cut off.
        let n2 = s.inbox_set_edit(peer, ts, b"older", 1015.0, 300).unwrap();
        assert_eq!(n2, 0, "an earlier stamp must be cut off");
        let n2 = s.inbox_set_edit(peer, ts, b"again", 1020.0, 350).unwrap();
        assert_eq!(n2, 0, "a repeat of the applied edit changes nothing");

        // A later stamp → updates.
        let n3 = s.inbox_set_edit(peer, ts, b"newest", 1030.0, 400).unwrap();
        assert_eq!(n3, 1);
        let (ec3, eat3, _) = read_edit(&s, "inbox");
        assert_eq!(ec3.as_deref(), Some(b"newest".as_ref()));
        assert_eq!(eat3, Some(400));
        assert_eq!(
            s.inbox_edit_of(peer, ts).unwrap(),
            Some((b"newest".to_vec(), 400))
        );
    }

    fn arrives(s: &Store, peer: [u8; ADDRESS_LEN], ts: f64) -> Option<i64> {
        s.inbox_insert_full(crate::inbox::InboxInsertFull {
            from_hash: peer,
            title: None,
            content: b"original",
            received_at_ms: 900,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(ts),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: None,
            voice: false,
        })
        .unwrap()
    }

    fn held(s: &Store) -> i64 {
        s.conn
            .query_row("SELECT COUNT(*) FROM direct_held_edits", [], |r| r.get(0))
            .unwrap()
    }

    /// TASK-436: edits that came before their message, out of order, are
    /// held as the latest by stamp and stored with the message.
    #[test]
    fn an_edit_before_its_message_is_held_and_stored_with_it() {
        let s = Store::open_in_memory().unwrap();
        let peer = [0x12u8; ADDRESS_LEN];
        assert_eq!(
            s.inbox_set_edit(peer, 5.0, b"second", 11.0, 100).unwrap(),
            0
        );
        assert_eq!(s.inbox_set_edit(peer, 5.0, b"first", 10.0, 200).unwrap(), 0);
        assert_eq!(held(&s), 1, "one held edit per message");
        assert_eq!(s.inbox_edit_of(peer, 5.0).unwrap(), None, "not here yet");

        arrives(&s, peer, 5.0).expect("stored");
        assert_eq!(
            s.inbox_edit_of(peer, 5.0).unwrap(),
            Some((b"second".to_vec(), 100))
        );
        assert_eq!(held(&s), 0, "the held edit is used up");
        assert_eq!(
            s.inbox_set_edit(peer, 5.0, b"first", 10.0, 300).unwrap(),
            0,
            "the stamp of the held edit keeps its order"
        );
    }

    /// TASK-436: an edit of a message erased here is not held, and erasing
    /// a message, or forgetting its peer, erases its held edit.
    #[test]
    fn a_held_edit_goes_with_its_message() {
        use crate::erase::ChatMessage;
        let mut s = Store::open_in_memory().unwrap();
        let peer = [0x13u8; ADDRESS_LEN];
        s.erase_direct(peer, &ChatMessage::ReceivedAt(5.0), false, 100)
            .unwrap();
        s.inbox_set_edit(peer, 5.0, b"edited", 11.0, 200).unwrap();
        assert_eq!(held(&s), 0, "an erased message keeps no edit");

        s.inbox_set_edit(peer, 6.0, b"edited", 11.0, 200).unwrap();
        assert_eq!(held(&s), 1);
        s.erase_direct(peer, &ChatMessage::ReceivedAt(6.0), false, 300)
            .unwrap();
        assert_eq!(held(&s), 0, "erasing the message erases its held edit");

        s.inbox_set_edit(peer, 7.0, b"edited", 11.0, 400).unwrap();
        s.forget_contact(&peer).unwrap();
        assert_eq!(held(&s), 0, "forgetting the peer erases its held edits");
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
        assert_eq!(s.inbox_set_edit(peer, 1.0, b"x", 2.0, 1).unwrap(), 0);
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
            s.inbox_set_edit(peer, 1.0, b"x", 2.0, 1).unwrap_err(),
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
        s.inbox_set_edit(peer, 1.0, "новое".as_bytes(), 2.0, 100)
            .unwrap();
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT edit_content FROM inbox LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert!(
            min_crypto::at_rest::is_sealed(&raw),
            "edit_content must be sealed under DEK"
        );
        // TASK-436: a held edit is sealed too, and opens on its inbox row.
        s.inbox_set_edit(peer, 9.0, "позже".as_bytes(), 10.0, 200)
            .unwrap();
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT edit_content FROM direct_held_edits", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(min_crypto::at_rest::is_sealed(&raw), "held edit sealed");
        arrives(&s, peer, 9.0).expect("stored");
        assert_eq!(
            s.inbox_edit_of(peer, 9.0).unwrap(),
            Some(("позже".as_bytes().to_vec(), 200))
        );
        drop(s);
        let _ = std::fs::remove_file(&path);
    }
}
