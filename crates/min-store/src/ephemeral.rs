// SPDX-License-Identifier: Apache-2.0
//! MSGR-EPHEMERAL: sweep of "disappearing" messages (slice E1a).
//!
//! `expires_at_ms` (schema v5, migration 0005) is an absolute unix-ms;
//! a row is deleted once it is set AND has passed. NULL = never expires.
//! The column is populated by the send path (from-send) / LXMF wire (from-received);
//! later slices E1b/E2; here there is only the cleanup primitive.
//!
//! `DELETE` without `VACUUM` is deliberate: SEC-1 Tier-2 sealed `content`/
//! `title` under the Keystore DEK, so leftover free-page ciphertext is
//! unreadable without the key (the threat model is closed); `VACUUM` is a frequent
//! source of ANR, so it is not needed. The FK `proof_index → outbox ON DELETE CASCADE`
//! itself removes the orphaned proof of a deleted message.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{Result, Store};

/// TASK-520: the sender and LXMF stamp of a received message the sweep erased.
pub type ExpiredReceived = ([u8; ADDRESS_LEN], f64);

impl Store {
    /// Delete expired rows (`expires_at_ms` set and `< now_ms`) from
    /// `outbox` and `inbox`. Returns the total number of deleted rows.
    /// Idempotent; `NULL`-TTL rows are left untouched.
    ///
    /// TASK-504: an expired received message leaves a settled tombstone
    /// (TASK-417), keyed by its sender and stamp, in the same transaction.
    /// Without it a later copy (a resend after a lost ACK, a storage node's
    /// copy) found no row to collide with and was stored again with a fresh
    /// timer, and an edit waiting for it was applied to it. The tombstone
    /// also keeps an edit of it from being held (`inbox_set_edit`). A
    /// row without a stamp has nothing a copy could be matched by. Our own
    /// expired rows need none: nothing from the wire writes an outbox row.
    /// An edit of our expired message goes with it: its row (TASK-432)
    /// carries the edited text and has no timer of its own.
    pub fn purge_expired(&self, now_ms: i64) -> Result<u64> {
        self.purge_expired_received(now_ms).map(|(n, _)| n)
    }

    /// TASK-520: [`Store::purge_expired`] that also returns the (sender,
    /// LXMF stamp) of each received message it erased, so the node can tell
    /// the UI which ones went. Read in the sweep's own transaction: a failed
    /// sweep erases nothing and the next one finds them again, so no erased
    /// message goes untold. A row without a stamp has nothing the UI could
    /// match it by and is left out of the list.
    pub fn purge_expired_received(&self, now_ms: i64) -> Result<(u64, Vec<ExpiredReceived>)> {
        let tx = self.conn.unchecked_transaction()?;
        let edited: Vec<(Vec<u8>, f64)> = {
            let mut stmt = tx.prepare(
                "SELECT dest_hash, lxmf_timestamp_f64 FROM outbox \
                 WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1 \
                   AND lxmf_timestamp_f64 IS NOT NULL",
            )?;
            let rows = stmt.query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (peer, ts) in edited {
            if let Ok(peer) = <[u8; ADDRESS_LEN]>::try_from(peer.as_slice()) {
                crate::editdel::delete_edit_request(&tx, peer, ts)?;
            }
        }
        let outbox = tx.execute(
            "DELETE FROM outbox WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1",
            params![now_ms],
        )?;
        let received: Vec<(Vec<u8>, f64)> = {
            let mut stmt = tx.prepare(
                "SELECT from_hash, lxmf_timestamp_f64 FROM inbox \
                 WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1 \
                   AND lxmf_timestamp_f64 IS NOT NULL",
            )?;
            let rows = stmt.query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        tx.execute(
            "INSERT OR IGNORE INTO direct_tombstones \
             (peer, mine, lxmf_ts, erased_at_ms, pending, notify, by_peer) \
             SELECT from_hash, 0, lxmf_timestamp_f64, ?1, 0, 0, 1 FROM inbox \
             WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1 \
               AND lxmf_timestamp_f64 IS NOT NULL",
            params![now_ms],
        )?;
        let inbox = tx.execute(
            "DELETE FROM inbox WHERE expires_at_ms IS NOT NULL AND expires_at_ms < ?1",
            params![now_ms],
        )?;
        tx.commit()?;
        let received = received
            .into_iter()
            .filter_map(|(peer, ts)| {
                Some((<[u8; ADDRESS_LEN]>::try_from(peer.as_slice()).ok()?, ts))
            })
            .collect();
        Ok(((outbox + inbox) as u64, received))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw insert with an explicit `expires_at_ms` (the send path arrives in E1b;
    /// here we check the sweep primitive itself).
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
        // past (expired), NULL (permanent), future: in both tables.
        seed_outbox(&s, 10, Some(100));
        seed_outbox(&s, 10, None);
        seed_outbox(&s, 10, Some(5_000));
        seed_inbox(&s, 10, Some(100));
        seed_inbox(&s, 10, None);
        seed_inbox(&s, 10, Some(5_000));

        let deleted = s.purge_expired(1_000).unwrap();

        assert_eq!(deleted, 2, "by one expired from outbox and inbox");
        assert_eq!(count(&s, "outbox"), 2, "NULL+future survived");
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
        // expires == now → NOT expired (strict <).
        assert_eq!(s.purge_expired(1_000).unwrap(), 0);
        assert_eq!(count(&s, "outbox"), 1);
        // now is 1 ms later → expired.
        assert_eq!(s.purge_expired(1_001).unwrap(), 1);
        assert_eq!(count(&s, "outbox"), 0);
    }

    /// TASK-504: a disappeared message stays gone when a copy of it comes
    /// again (a resend after a lost ACK, a storage node's copy), and an
    /// edit of it is not held for it.
    #[test]
    fn an_expired_message_does_not_come_back_on_redelivery() {
        const PEER: [u8; min_identity::ADDRESS_LEN] = [0x50; min_identity::ADDRESS_LEN];
        const TS: f64 = 1_700_000_000.0;
        const HASH: [u8; 16] = [0xE4; 16];
        let s = Store::open_in_memory().unwrap();
        let copy = |received_at_ms: i64| crate::inbox::InboxInsertFull {
            from_hash: PEER,
            title: None,
            content: b"vanishing",
            received_at_ms,
            expires_at_ms: Some(received_at_ms + 60_000),
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(TS),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: Some(&HASH),
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        };
        assert!(s.inbox_insert_full(copy(1_000)).unwrap().is_some());
        assert_eq!(
            s.inbox_insert_full(copy(1_500)).unwrap(),
            None,
            "control: a copy of a stored message is refused"
        );
        assert_eq!(s.purge_expired(100_000).unwrap(), 1, "the message expired");

        assert_eq!(
            s.inbox_insert_full(copy(200_000)).unwrap(),
            None,
            "a copy of an expired message is stored again"
        );
        assert_eq!(count(&s, "inbox"), 0);
        assert_eq!(
            s.inbox_set_edit(PEER, TS, b"edited", TS + 1.0, 200_000)
                .unwrap(),
            0
        );
        assert_eq!(
            s.held_edits_count().unwrap(),
            0,
            "an edit of an expired message is held for it"
        );
    }

    /// TASK-504, the outbox half: the edit row of our expired message
    /// carries the edited text and has no timer; it goes with the message.
    #[test]
    fn an_edit_of_our_expired_message_goes_with_it() {
        const PEER: [u8; ADDRESS_LEN] = [0x51; ADDRESS_LEN];
        const TS: f64 = 1_700_000_100.0;
        let s = Store::open_in_memory().unwrap();
        s.outbox_insert_full(crate::outbox::OutboxInsertFull {
            send_id: "s1",
            dest_hash: PEER,
            payload: b"wire",
            payload_kind: crate::outbox::PayloadKind::SignedLxmf,
            title: None,
            content: b"vanishing",
            now_ms: 1_000,
            expires_at_ms: Some(61_000),
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(TS),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
        })
        .unwrap();
        s.edit_request_enqueue(PEER, TS, b"EDITED-TEXT", 2_000)
            .unwrap();
        s.edit_request_enqueue([0x52; ADDRESS_LEN], TS, b"OTHER", 2_000)
            .unwrap();
        assert_eq!(
            count(&s, "outbox"),
            3,
            "control: the message and two edit rows"
        );

        assert_eq!(s.purge_expired(100_000).unwrap(), 1, "the message expired");
        let edit_rows: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE send_id = ?1",
                params![crate::edit_request_send_id(PEER, TS)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(edit_rows, 0, "the edit of the expired message stayed");
        assert_eq!(count(&s, "outbox"), 1, "another chat's edit row stays");
    }

    #[test]
    fn idempotent_second_sweep_zero() {
        let s = Store::open_in_memory().unwrap();
        seed_inbox(&s, 10, Some(100));
        assert_eq!(s.purge_expired(1_000).unwrap(), 1);
        assert_eq!(s.purge_expired(1_000).unwrap(), 0, "repeated sweep — no-op");
    }
}
