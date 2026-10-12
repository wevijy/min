// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F5 cross-restart: history of the group's application messages
//! (incoming + outgoing). Mirror 1:1 [`crate::inbox`]/[`crate::outbox`]
//! sealing pattern (Tier-2 device-DEK sealed `plaintext` column),
//! but the index is by `group_id`, not by peer.
//!
//! The `mine` discriminator tells incoming (`0`) from outgoing (`1`), both
//! branches in one table, so that `group_history` returns a single sorted
//! stream by `ts_ms` (the UI draws a `mine` bubble on the right, `!mine` on the left). The same
//! pattern holds in the FFI history loader 1:1 (HistoryItem.mine).
//!
//! The sender (`ADDRESS_LEN` = 24B LXMF dest_hash) is stored **raw**: it is a network address,
//! not a secret; the same model as `inbox.from_hash`/`mls_state.credential_pk`.
//! The group_id is also raw (32B MLS group_id; an internal identifier).

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{cells, Result, Store};

/// TASK-317: the `sender` of a received row whose author is not known yet —
/// no binding names the dest of its MLS sender. The carrier is not stored in
/// its place: it only delivered the message. No dest hashes to all zeros,
/// and a row of another width is skipped as damaged (TASK-303), so the
/// value is free. [`Store::group_inbox_resolve_author`] replaces it once the
/// sender's dest is known.
pub const GROUP_AUTHOR_UNKNOWN: [u8; ADDRESS_LEN] = [0; ADDRESS_LEN];

/// HKDF info of the key `group_inbox.body_mac` is taken under.
const GROUP_DEDUP_INFO: &[u8] = b"min-store-group-dedup-v1";

/// `body_mac` of `plaintext`: keyed by the DEK, by zeros without one.
fn body_mac(dek: Option<&[u8; 32]>, plaintext: &[u8]) -> [u8; 32] {
    let key = dek.copied().unwrap_or([0; min_crypto::at_rest::DEK_LEN]);
    min_crypto::at_rest::keyed_digest(&key, GROUP_DEDUP_INFO, plaintext)
}

/// A parsed `group_inbox` row (with the decrypted plaintext).
#[derive(Debug, Clone)]
pub struct GroupInboxEntry {
    pub id: i64,
    pub group_id: Vec<u8>,
    /// The author dest; [`GROUP_AUTHOR_UNKNOWN`] while it is not known.
    pub sender: [u8; ADDRESS_LEN],
    /// The sender's MLS credential; `None` on a post of our own still
    /// waiting for a transport and on rows from before migration 0042.
    pub sender_key: Option<Vec<u8>>,
    /// `true` ⇒ outgoing (our own send_group_message);
    /// `false` ⇒ incoming (decrypted from mls_app_msg).
    pub mine: bool,
    /// UTF-8 plaintext of the message (the same as emitted in
    /// `NodeEvent::GroupMessageReceived.plaintext`).
    pub plaintext: Vec<u8>,
    pub ts_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: not `None` ⇒ the row was written
    /// while transports were off and it has not gone to the network yet; the value is
    /// the `send_id` under which `node_loop` will hand it back at the next start.
    /// `None` ⇒ an ordinary history row.
    pub pending_send_id: Option<String>,
}

/// Internal row (the sealed blob is not yet opened).
struct RawGroupInbox {
    id: i64,
    group_id: Vec<u8>,
    sender: [u8; ADDRESS_LEN],
    sender_key: Option<Vec<u8>>,
    mine: bool,
    plaintext: Vec<u8>,
    ts_ms: i64,
    pending_send_id: Option<String>,
}

impl Store {
    /// Insert an incoming/outgoing application message of the group.
    /// `mine=true` ⇒ outgoing (caller — the `SendGroupMessage` handler after
    /// successful encrypt/transmit); `false` ⇒ incoming (caller — handler,
    /// that emits `NodeEvent::GroupMessageReceived`).
    ///
    /// `msg_ts_ms` is the sender's stamp, `ts_ms` the row's time. `sender` is
    /// the author dest shown; `sender_key` the sender's MLS credential, the
    /// same in every copy whoever carried it. A message already stored —
    /// same group, sender key, stamp and body — is not stored again:
    /// `Ok(None)`, and the caller emits no event for it (TASK-170 §5).
    #[allow(clippy::too_many_arguments)]
    pub fn group_inbox_insert(
        &self,
        group_id: &[u8],
        sender: [u8; ADDRESS_LEN],
        sender_key: &[u8],
        mine: bool,
        plaintext: &[u8],
        msg_ts_ms: i64,
        ts_ms: i64,
    ) -> Result<Option<i64>> {
        // SEC-1 Tier-2: plaintext sealed under the device DEK (mirror of inbox.content).
        // SEC-9: locked-Store ⇒ Err(Locked); the node spools the incoming
        // row and writes it on unlock (TASK-219).
        let sealed = self.seal_col(cells::GROUP_INBOX_PLAINTEXT, plaintext)?;
        let mac = body_mac(self.dek.as_deref(), plaintext);
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO group_inbox \
             (group_id, sender, sender_key, mine, plaintext, ts_ms, msg_ts_ms, body_mac) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                group_id,
                &sender[..],
                sender_key,
                mine as i64,
                sealed,
                ts_ms,
                msg_ts_ms,
                &mac[..]
            ],
        )?;
        Ok((inserted > 0).then(|| self.conn.last_insert_rowid()))
    }

    /// TASK-317: name `author` on the received rows of `group_id` whose
    /// sender key is `sender_key` and whose author was stored as
    /// [`GROUP_AUTHOR_UNKNOWN`]. Returns how many rows it named.
    pub fn group_inbox_resolve_author(
        &self,
        group_id: &[u8],
        sender_key: &[u8],
        author: [u8; ADDRESS_LEN],
    ) -> Result<usize> {
        let affected = self.conn.execute(
            "UPDATE group_inbox SET sender = ?3 \
             WHERE group_id = ?1 AND sender_key = ?2 AND sender = ?4 AND mine = 0",
            params![group_id, sender_key, &author[..], &GROUP_AUTHOR_UNKNOWN[..]],
        )?;
        Ok(affected)
    }

    /// Per-group history in ascending `ts_ms` order (like inbox for 1:1: the caller
    /// renders it straight to the UI in arrival order). Decrypts the sealed `plaintext`.
    pub fn group_history(&self, group_id: &[u8], limit: i64) -> Result<Vec<GroupInboxEntry>> {
        let raws = self.group_inbox_raw(
            "SELECT id, group_id, sender, mine, plaintext, ts_ms, pending_send_id, sender_key \
             FROM group_inbox WHERE group_id = ?1 \
             ORDER BY ts_ms ASC, id ASC LIMIT ?2",
            params![group_id, limit],
        )?;
        self.group_inbox_open(raws)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: rows written while
    /// transports were off and not yet sent to the network, across all groups
    /// at once. The FFI side drains them at startup.
    ///
    /// Order: ascending `ts_ms`, so the user sees them sent in the same
    /// order in which they were written.
    pub fn group_inbox_list_pending(&self, limit: i64) -> Result<Vec<GroupInboxEntry>> {
        let raws = self.group_inbox_raw(
            "SELECT id, group_id, sender, mine, plaintext, ts_ms, pending_send_id, sender_key \
             FROM group_inbox WHERE pending_send_id IS NOT NULL \
             ORDER BY ts_ms ASC, id ASC LIMIT ?1",
            params![limit],
        )?;
        self.group_inbox_open(raws)
    }

    /// Shared parsing of `group_inbox` rows in raw form (sealed blob left untouched).
    fn group_inbox_raw(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<RawGroupInbox>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(args, |r| {
            let sender_vec: Vec<u8> = r.get(2)?;
            // TASK-303 STORE2-10: a sender of another width is a damaged
            // row; it used to be listed from the zero address.
            let Ok(sender) = <[u8; ADDRESS_LEN]>::try_from(sender_vec.as_slice()) else {
                return Ok(None);
            };
            Ok(Some(RawGroupInbox {
                id: r.get(0)?,
                group_id: r.get(1)?,
                sender,
                mine: r.get::<_, i64>(3)? != 0,
                plaintext: r.get(4)?,
                ts_ms: r.get(5)?,
                pending_send_id: r.get(6)?,
                sender_key: r.get(7)?,
            }))
        })?;
        let mut out: Vec<RawGroupInbox> = Vec::new();
        for r in rows {
            match r? {
                Some(raw) => out.push(raw),
                None => self.note_unreadable(1),
            }
        }
        Ok(out)
    }

    /// Decrypt the raw rows.
    /// A row that does not decrypt is skipped (TASK-303, [`Store::keep_readable`]).
    fn group_inbox_open(&self, raws: Vec<RawGroupInbox>) -> Result<Vec<GroupInboxEntry>> {
        self.keep_readable(raws, |raw| {
            Ok(GroupInboxEntry {
                plaintext: self.open_col(cells::GROUP_INBOX_PLAINTEXT, &raw.plaintext)?,
                id: raw.id,
                group_id: raw.group_id,
                sender: raw.sender,
                sender_key: raw.sender_key,
                mine: raw.mine,
                ts_ms: raw.ts_ms,
                pending_send_id: raw.pending_send_id,
            })
        })
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: store an outgoing
    /// group message that has not gone to the network yet (there were no transports).
    ///
    /// Always `mine = 1`: only one's own message can wait for a transport.
    /// The row is visible in the group history at once; that is the point of the chosen home:
    /// the bubble stays where the user wrote it, not in a foreign 1-1 feed.
    pub fn group_inbox_insert_pending(
        &self,
        group_id: &[u8],
        sender: [u8; ADDRESS_LEN],
        plaintext: &[u8],
        ts_ms: i64,
        send_id: &str,
    ) -> Result<i64> {
        let sealed = self.seal_col(cells::GROUP_INBOX_PLAINTEXT, plaintext)?;
        self.conn.execute(
            "INSERT INTO group_inbox (group_id, sender, mine, plaintext, ts_ms, pending_send_id) \
             VALUES (?1, ?2, 1, ?3, ?4, ?5)",
            params![group_id, &sender[..], sealed, ts_ms, send_id],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Clear the "waiting for transport" mark: the message was handed to the node, and the
    /// row stays in the history.
    ///
    /// `UPDATE`, not `DELETE`, and this choice is measured, not taste. The node
    /// writes its own history row (`group_inbox_insert`, `mine = 1`) only
    /// after it has something to send, and **before that it has four
    /// early exits**: the group is unknown, MLS encrypt failed, the ciphertext is past the
    /// cap, and — measured 2026-09-03 — `no known members yet (pending
    /// invites)`. The last one is exactly "a group of one", that is, the slice
    /// for which the row was created: deleting the waiting row lost the message there
    /// outright (`group_history`: 0 rows instead of 1).
    ///
    /// Returns `true` if the mark was present and was cleared.
    ///
    /// Scoped to `group_id`, so the lookup goes through the
    /// `group_inbox_by_group_ts` index instead of a full table scan. Measured
    /// 2026-09-13 with the `sqlite3` CLI on the host, 50 000 rows (the
    /// retention cap): unscoped `SCAN group_inbox` ~3 ms per call, scoped
    /// `SEARCH ... USING INDEX` ~0.01 ms. It matters because the call sits on
    /// every group send, not once per node start.
    pub fn group_inbox_clear_pending(&self, group_id: &[u8], send_id: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE group_inbox SET pending_send_id = NULL \
             WHERE group_id = ?1 AND pending_send_id = ?2",
            params![group_id, send_id],
        )?;
        Ok(affected > 0)
    }

    /// PROD-STORE-RETENTION: in each group keep only the `keep_last_n` newest rows
    /// (by `ts_ms` DESC, tie-break by `id`) and delete the rest. `keep_last_n <= 0`
    /// deletes everything. Returns the number of deleted rows. Called from the periodic
    /// tick in node.rs
    /// (`MESSAGE_RETENTION_KEEP_LAST`).
    ///
    /// TASK-200: the limit is per group, not per table. A shared cap by `ts_ms`
    /// gave every group's history to any member of any of them: its message stream
    /// evicted other groups.
    pub fn group_inbox_gc(&self, keep_last_n: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "DELETE FROM group_inbox WHERE id IN ( \
                 SELECT id FROM ( \
                     SELECT id, ROW_NUMBER() OVER ( \
                         PARTITION BY group_id ORDER BY ts_ms DESC, id DESC \
                     ) AS rank FROM group_inbox \
                 ) WHERE rank > ?1 \
             )",
            params![keep_last_n.max(0)],
        )?;
        Ok(affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_read_back_in_order() {
        let store = Store::open_in_memory().unwrap();
        let gid = vec![0xAB; 32];
        store
            .group_inbox_insert(
                &gid,
                [1u8; ADDRESS_LEN],
                &[1u8; ADDRESS_LEN],
                false,
                b"hello",
                1_000,
                1_000,
            )
            .unwrap();
        store
            .group_inbox_insert(
                &gid,
                [2u8; ADDRESS_LEN],
                &[2u8; ADDRESS_LEN],
                true,
                b"hi back",
                2_000,
                2_000,
            )
            .unwrap();
        let items = store.group_history(&gid, 100).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].plaintext, b"hello");
        assert!(!items[0].mine);
        assert_eq!(items[0].sender, [1u8; ADDRESS_LEN]);
        assert_eq!(items[1].plaintext, b"hi back");
        assert!(items[1].mine);
        assert_eq!(items[1].sender, [2u8; ADDRESS_LEN]);
    }

    #[test]
    fn per_group_isolation() {
        let store = Store::open_in_memory().unwrap();
        let g1 = vec![1u8; 32];
        let g2 = vec![2u8; 32];
        store
            .group_inbox_insert(
                &g1,
                [9u8; ADDRESS_LEN],
                &[9u8; ADDRESS_LEN],
                false,
                b"in-g1",
                1,
                1,
            )
            .unwrap();
        store
            .group_inbox_insert(
                &g2,
                [9u8; ADDRESS_LEN],
                &[9u8; ADDRESS_LEN],
                false,
                b"in-g2",
                1,
                1,
            )
            .unwrap();
        let h1 = store.group_history(&g1, 100).unwrap();
        let h2 = store.group_history(&g2, 100).unwrap();
        assert_eq!(h1.len(), 1);
        assert_eq!(h1[0].plaintext, b"in-g1");
        assert_eq!(h2.len(), 1);
        assert_eq!(h2[0].plaintext, b"in-g2");
    }

    #[test]
    fn empty_group_history_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        let items = store.group_history(&[0xCC; 32], 100).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn group_inbox_gc_keeps_newest_n_per_group() {
        // TASK-200: the cap is per group. A flood in g1, newer than anything
        // in g2, trims g1 only.
        let store = Store::open_in_memory().unwrap();
        let g1 = vec![1u8; 32];
        let g2 = vec![2u8; 32];
        for (text, ts) in [(&b"b"[..], 100), (b"d", 200)] {
            store
                .group_inbox_insert(
                    &g2,
                    [9u8; ADDRESS_LEN],
                    &[9u8; ADDRESS_LEN],
                    false,
                    text,
                    ts,
                    ts,
                )
                .unwrap();
        }
        for ts in 1_000..1_005 {
            store
                .group_inbox_insert(
                    &g1,
                    [8u8; ADDRESS_LEN],
                    &[8u8; ADDRESS_LEN],
                    false,
                    b"flood",
                    ts,
                    ts,
                )
                .unwrap();
        }
        assert_eq!(store.group_inbox_gc(2).unwrap(), 3, "g1 loses its 3 oldest");
        let h1 = store.group_history(&g1, 100).unwrap();
        assert_eq!(
            h1.iter().map(|e| e.ts_ms).collect::<Vec<_>>(),
            vec![1_003, 1_004]
        );
        let h2 = store.group_history(&g2, 100).unwrap();
        assert_eq!(h2.len(), 2, "g2 keeps its history");
        assert_eq!(store.group_inbox_gc(2).unwrap(), 0, "repeated GC — no-op");
        assert_eq!(store.group_inbox_gc(0).unwrap(), 4);
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: a waiting row is visible in
    /// its OWN group's history at once: the bubble stays where it was written.
    #[test]
    fn pending_row_shows_up_in_its_own_group_history() {
        let store = Store::open_in_memory().unwrap();
        let gid = vec![0xEE; 32];
        store
            .group_inbox_insert_pending(
                &gid,
                [4u8; ADDRESS_LEN],
                "без сети".as_bytes(),
                500,
                "sid-1",
            )
            .unwrap();
        let items = store.group_history(&gid, 100).unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].mine, "only one's own may wait for transport");
        assert_eq!(items[0].plaintext, "без сети".as_bytes());
        assert_eq!(items[0].pending_send_id.as_deref(), Some("sid-1"));
        // Another group does not see it: the column does not break isolation.
        assert!(store.group_history(&[0x11; 32], 100).unwrap().is_empty());
    }

    #[test]
    fn pending_list_sees_only_pending_rows_and_drop_removes_exactly_one() {
        let store = Store::open_in_memory().unwrap();
        let g1 = vec![1u8; 32];
        let g2 = vec![2u8; 32];
        // Ordinary rows (already sent and already received) must not get into the
        // selection, otherwise the drain would send them again.
        store
            .group_inbox_insert(
                &g1,
                [9u8; ADDRESS_LEN],
                &[9u8; ADDRESS_LEN],
                true,
                "уже ушло".as_bytes(),
                100,
                100,
            )
            .unwrap();
        store
            .group_inbox_insert(
                &g1,
                [8u8; ADDRESS_LEN],
                &[8u8; ADDRESS_LEN],
                false,
                "пришло".as_bytes(),
                200,
                200,
            )
            .unwrap();
        store
            .group_inbox_insert_pending(&g1, [7u8; ADDRESS_LEN], "ждёт-1".as_bytes(), 300, "sid-a")
            .unwrap();
        store
            .group_inbox_insert_pending(&g2, [7u8; ADDRESS_LEN], "ждёт-2".as_bytes(), 400, "sid-b")
            .unwrap();

        let pending = store.group_inbox_list_pending(100).unwrap();
        assert_eq!(pending.len(), 2, "exactly two waiting rows out of four");
        assert_eq!(pending[0].plaintext, "ждёт-1".as_bytes());
        assert_eq!(
            pending[0].group_id, g1,
            "the waiting row's group is not lost"
        );
        assert_eq!(pending[1].plaintext, "ждёт-2".as_bytes());
        assert_eq!(pending[1].group_id, g2);

        assert!(
            !store.group_inbox_clear_pending(&g2, "sid-a").unwrap(),
            "a marker is cleared only inside its own group"
        );
        assert!(store.group_inbox_clear_pending(&g1, "sid-a").unwrap());
        assert!(
            !store.group_inbox_clear_pending(&g1, "sid-a").unwrap(),
            "repeated clearing — no-op, not an edit of someone else's row"
        );
        assert_eq!(store.group_inbox_list_pending(100).unwrap().len(), 1);
        // Clearing the mark does NOT delete what was written: the row stayed in the history.
        let h1 = store.group_history(&g1, 100).unwrap();
        assert_eq!(h1.len(), 3, "there were three rows in g1 — three remained");
        assert!(h1.iter().all(|e| e.pending_send_id.is_none()));
        assert_eq!(h1[2].plaintext, "ждёт-1".as_bytes());
    }

    #[test]
    fn limit_caps_results() {
        let store = Store::open_in_memory().unwrap();
        let gid = vec![0xDD; 32];
        for i in 0..10 {
            store
                .group_inbox_insert(
                    &gid,
                    [3u8; ADDRESS_LEN],
                    &[3u8; ADDRESS_LEN],
                    false,
                    format!("msg{i}").as_bytes(),
                    i,
                    i,
                )
                .unwrap();
        }
        let items = store.group_history(&gid, 3).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].plaintext, b"msg0");
        assert_eq!(items[1].plaintext, b"msg1");
        assert_eq!(items[2].plaintext, b"msg2");
    }

    const G: [u8; 32] = [0xE1; 32];
    const ALICE: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];

    fn rows(store: &Store) -> usize {
        store.group_history(&G, 100).unwrap().len()
    }

    fn tmpdb() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "min-store-group-dedup-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    fn raw_mac(store: &Store, id: i64) -> Vec<u8> {
        store
            .conn
            .query_row(
                "SELECT body_mac FROM group_inbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// TASK-170 §5: one row per message — group, sender, stamp and body.
    #[test]
    fn a_repeat_of_a_message_is_not_stored_again() {
        let store = Store::open_in_memory().unwrap();
        let first = store
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"hi", 5_000, 5_000)
            .unwrap();
        assert!(first.is_some());
        let repeat = store
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"hi", 5_000, 4_000)
            .unwrap();
        assert_eq!(repeat, None, "the row time is not part of the message");
        assert_eq!(rows(&store), 1);

        for (sender, body, stamp) in [
            (ALICE, &b"hi!"[..], 5_000),
            (ALICE, b"hi", 5_001),
            ([0xB0; ADDRESS_LEN], b"hi", 5_000),
        ] {
            let other = store
                .group_inbox_insert(&G, sender, &sender, false, body, stamp, stamp)
                .unwrap();
            assert!(
                other.is_some(),
                "another message: {sender:?} {body:?} {stamp}"
            );
        }
        assert_eq!(rows(&store), 4);
    }

    /// §5 step 4: the key names the sender, not the author dest shown. Two
    /// copies whose authors differ (each named after its carrier) are one
    /// message.
    #[test]
    fn copies_under_two_author_dests_are_one_message() {
        let store = Store::open_in_memory().unwrap();
        let key = [0x5C; 32];
        let first = store
            .group_inbox_insert(&G, ALICE, &key, false, b"hi", 5_000, 5_000)
            .unwrap();
        assert!(first.is_some());
        let other_carrier = store
            .group_inbox_insert(&G, [0xB0; ADDRESS_LEN], &key, false, b"hi", 5_000, 5_000)
            .unwrap();
        assert_eq!(other_carrier, None);
        assert_eq!(rows(&store), 1);
    }

    /// TASK-317: an unknown author is named on that sender's unknown rows
    /// only; a row with an author keeps it.
    #[test]
    fn a_resolved_author_names_only_its_senders_unknown_rows() {
        let store = Store::open_in_memory().unwrap();
        let carol_key = [0xC0; 32];
        let dave_key = [0xD0; 32];
        let carol = [0xC1; ADDRESS_LEN];
        for (ts, key, body) in [
            (1, &carol_key, &b"one"[..]),
            (2, &carol_key, b"two"),
            (3, &dave_key, b"dave"),
        ] {
            store
                .group_inbox_insert(&G, GROUP_AUTHOR_UNKNOWN, key, false, body, ts, ts)
                .unwrap();
        }
        store
            .group_inbox_insert(&G, ALICE, &carol_key, false, b"named", 4, 4)
            .unwrap();

        let named = store
            .group_inbox_resolve_author(&G, &carol_key, carol)
            .unwrap();

        assert_eq!(named, 2);
        let senders: Vec<_> = store
            .group_history(&G, 10)
            .unwrap()
            .into_iter()
            .map(|r| (r.plaintext, r.sender, r.sender_key))
            .collect();
        assert_eq!(
            senders,
            vec![
                (b"one".to_vec(), carol, Some(carol_key.to_vec())),
                (b"two".to_vec(), carol, Some(carol_key.to_vec())),
                (
                    b"dave".to_vec(),
                    GROUP_AUTHOR_UNKNOWN,
                    Some(dave_key.to_vec())
                ),
                (b"named".to_vec(), ALICE, Some(carol_key.to_vec())),
            ]
        );
    }

    /// The mac is keyed by the DEK: not the plain hash of the body, and not
    /// the same under another DEK.
    #[test]
    fn the_body_mac_is_keyed_by_the_dek() {
        let (path_a, path_b) = (tmpdb(), tmpdb());
        let store_a = Store::open(&path_a, Some([0x11; 32])).unwrap();
        let store_b = Store::open(&path_b, Some([0x22; 32])).unwrap();
        let id_a = store_a
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"guess me", 1, 1)
            .unwrap()
            .unwrap();
        let id_b = store_b
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"guess me", 1, 1)
            .unwrap()
            .unwrap();
        let (mac_a, mac_b) = (raw_mac(&store_a, id_a), raw_mac(&store_b, id_b));
        let plain: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(b"guess me").into();
        assert_eq!(mac_a.len(), 32);
        assert_ne!(mac_a, plain.to_vec());
        assert_ne!(mac_a, mac_b);
        drop((store_a, store_b));
        let _ = std::fs::remove_file(&path_a);
        let _ = std::fs::remove_file(&path_b);
    }

    /// TASK-303 STORE1-5: one group message that does not decrypt is
    /// skipped; the rest of the group history is still listed.
    #[test]
    fn one_unreadable_group_message_does_not_hide_the_rest() {
        let path = tmpdb();
        let store = Store::open(&path, Some([0x45; 32])).unwrap();
        let bad = store
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"bad", 1, 1)
            .unwrap()
            .unwrap();
        store
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"good", 2, 2)
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE group_inbox SET plaintext = x'00' WHERE id = ?1",
                [bad],
            )
            .unwrap();
        let history = store.group_history(&G, 10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].plaintext, b"good");
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    /// TASK-303 STORE2-10: a sender of the wrong width is a damaged row, and
    /// it is skipped and counted. It used to be listed from the zero address.
    #[test]
    fn a_sender_of_the_wrong_width_is_skipped_not_zeroed() {
        let store = Store::open_in_memory().unwrap();
        let bad = store
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"bad", 1, 1)
            .unwrap()
            .unwrap();
        store
            .group_inbox_insert(&G, ALICE, &ALICE, false, b"good", 2, 2)
            .unwrap();
        store
            .conn
            .execute("UPDATE group_inbox SET sender = x'00' WHERE id = ?1", [bad])
            .unwrap();
        let history = store.group_history(&G, 10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].sender, ALICE);
        assert_eq!(store.unreadable_rows_skipped(), 1);
    }

    /// A locked store refuses the insert as before; the node's in-memory
    /// filter is the only layer then.
    #[test]
    fn a_locked_store_refuses_the_insert() {
        let path = tmpdb();
        let mut store = Store::open(&path, Some([0x44; 32])).unwrap();
        store.lock();
        assert!(matches!(
            store.group_inbox_insert(&G, ALICE, &ALICE, false, b"x", 1, 1),
            Err(crate::StoreError::Locked)
        ));
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
