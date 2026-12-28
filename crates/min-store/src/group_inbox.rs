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
    /// `Ok(None)`, and the caller emits no event for it (TASK-170 §5). Nor is
    /// one erased here (TASK-417: same group, sender key and stamp).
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
        // TASK-417: a message erased here does not come back with a catch-up.
        if self.group_tombstoned(group_id, sender_key, msg_ts_ms)? {
            return Ok(None);
        }
        let sealed = self.seal_col(cells::GROUP_INBOX_PLAINTEXT, plaintext)?;
        let mac = body_mac(self.dek.as_deref(), plaintext);
        // The tombstone is checked again in the insert itself: the FFI
        // erases beside the running node, and an erase landing between the
        // check above and the insert would let the copy back in.
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO group_inbox \
             (group_id, sender, sender_key, mine, plaintext, ts_ms, msg_ts_ms, body_mac) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 \
             WHERE NOT EXISTS (SELECT 1 FROM group_tombstones \
                 WHERE group_id = ?1 AND sender_key = ?3 AND msg_ts_ms = ?7)",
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

    /// The newest `limit` rows of a group in ascending `ts_ms` order (the caller
    /// renders them straight to the UI). Decrypts the sealed `plaintext`.
    /// TASK-509: it used to keep the oldest ones, so a long group reopened
    /// without its latest messages.
    pub fn group_history(&self, group_id: &[u8], limit: i64) -> Result<Vec<GroupInboxEntry>> {
        let mut raws = self.group_inbox_raw(
            "SELECT id, group_id, sender, mine, plaintext, ts_ms, pending_send_id, sender_key \
             FROM group_inbox WHERE group_id = ?1 \
             ORDER BY ts_ms DESC, id DESC LIMIT ?2",
            params![group_id, limit],
        )?;
        raws.reverse();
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
mod tests;
