// SPDX-License-Identifier: Apache-2.0
//! TASK-417: deleting a message erases it.
//!
//! The row goes, and with it everything that holds the message: its text and
//! edit, inline attachments, reactions (columns of the row), a large file it
//! carried by reference (its `files` row with the per-file key and preview,
//! and the sealed file on disk), and the quotes other rows of the same chat
//! keep of it: by reference for a reply that names it (TASK-433), by text
//! for a reply in the old format. `PRAGMA secure_delete` (see
//! `Store::configure`) zeroes the freed bytes in the database file.
//!
//! What stays is a tombstone (`0057_message_tombstones.sql`): the key the
//! wire names the message by, nothing of its content. It keeps a later copy
//! of the message from being stored again, so deletion does not depend on
//! the order in which a mesh delivers the message and the request to delete
//! it.
//!
//! Erasing reads the text, to find the quotes of it, and so needs the DEK.
//! A request that arrives while the store is locked leaves a pending
//! tombstone; [`Store::erase_pending`] finishes it after the unlock.
//!
//! TASK-639: a peer picks how many of its messages it asks to delete,
//! whether they are here or not, so the tombstones a peer asks for
//! (`by_peer = 1`, TASK-646; disappearing messages count too) are bounded,
//! as held edits are (`held_edits.rs`):
//!   - [`TOMBSTONES_PER_PEER`] per peer, the oldest erased going first, and
//!     a pending one (its message still waits for the DEK) only after every
//!     settled one;
//!   - [`TOMBSTONES_TOTAL`] in all, a row going from the peer holding the
//!     most, so many identities cannot push out a contact's tombstones;
//!   - [`TOMBSTONE_TTL_MS`] from the erasure, once settled
//!     ([`Store::tombstones_gc`]).
//!
//! A tombstone with a request still due to the peer (`notify = 1`) is
//! never dropped, and neither is any the user left (`by_peer = 0`), ours
//! or the peer's message: their count is the user's own, and a peer's flood
//! must not push one out (TASK-646). Dropping one costs only this: a late copy of that message,
//! if one still exists in the network, would be stored again.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::outbox::PayloadKind;
use crate::{cells, Result, Store, StoreError};

/// Which message of a 1:1 chat to erase.
#[derive(Debug, Clone, PartialEq)]
pub enum ChatMessage {
    /// Our message, by the send id it went under. The UI knows it from the
    /// moment it sends, before any timestamp reaches it.
    SentId(String),
    /// Our message, by its LXMF timestamp.
    SentAt(f64),
    /// The peer's message, by its LXMF timestamp.
    ReceivedAt(f64),
}

/// What [`Store::erase_direct`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct Erasure {
    /// The message was ours.
    pub mine: bool,
    /// The LXMF timestamp the message is known by on the wire; `None` when
    /// there was no such message or it never had one.
    pub lxmf_ts: Option<f64>,
    /// Rows erased now.
    pub rows: usize,
    /// The store is locked: the tombstone is written, the row waits for
    /// [`Store::erase_pending`].
    pub pending: bool,
    /// Under a locked store, the rows that wait for [`Store::erase_pending`]
    /// (0 = the message is not here; the tombstone keeps it out if it comes).
    /// Counted by the plain columns, which need no DEK.
    pub waiting: usize,
    /// The peer is to be asked to delete it too ([`Store::delete_requests_due`]).
    pub notify: bool,
}

/// TASK-639: how long a settled tombstone of a peer's message keeps a late
/// copy out, from the erasure: 60 days. A storage node keeps a copy 30 days
/// from its own receipt (`min_node::propagation::PROP_TTL_MS`), which may
/// come after ours; twice that is the node's own "seen" window for the same
/// reason (`SEEN_TTL_MS`, which asserts the bound).
pub const TOMBSTONE_TTL_MS: i64 = 60 * 24 * 60 * 60 * 1000;

/// TASK-639: tombstones of one peer's messages kept at once. Sixteen times
/// [`crate::held_edits::HELD_EDITS_PER_PEER`]: a tombstone is the trace of a
/// real deletion far more often than a held edit is, and "clear the chat
/// for both" asks for many at once; ≈ 64 KiB a peer at most.
pub const TOMBSTONES_PER_PEER: usize = 1024;

/// TASK-639: tombstones of peers' messages kept in all, ≈ 1 MiB.
pub const TOMBSTONES_TOTAL: usize = 16 * TOMBSTONES_PER_PEER;

/// The head of a delete request's send id ([`DeleteRequestDue::send_id`]).
const DELETE_REQUEST_ID_PREFIX: &str = "delete:";

/// The outbox row with this send id is a request to delete a message.
pub fn is_delete_request(send_id: &str) -> bool {
    send_id.starts_with(DELETE_REQUEST_ID_PREFIX)
}

/// A request to delete a message that still has to go to the peer.
#[derive(Debug, Clone, PartialEq)]
pub struct DeleteRequestDue {
    /// The peer of the chat.
    pub peer: [u8; ADDRESS_LEN],
    /// The message was ours (the peer holds it in its inbox).
    pub mine: bool,
    /// Its LXMF timestamp.
    pub lxmf_ts: f64,
}

impl DeleteRequestDue {
    /// The send id of the request's outbox row: one per message, so the
    /// same request is never queued twice.
    pub fn send_id(&self) -> String {
        let peer: String = self.peer.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "{DELETE_REQUEST_ID_PREFIX}{peer}:{}:{:016x}",
            u8::from(self.mine),
            self.lxmf_ts.to_bits()
        )
    }
}

/// A row about to be erased, read before the transaction that deletes it.
struct Doomed {
    id: i64,
    content: Option<Vec<u8>>,
    edit: Option<Vec<u8>>,
    file_id: Option<Vec<u8>>,
}

/// The message a target names, as found in the store.
struct Resolved {
    mine: bool,
    lxmf_ts: Option<f64>,
    /// The message may have left this device, so the peer may hold it.
    may_have_left: bool,
    /// Our row with no timestamp to key a tombstone by.
    untimed_row: Option<i64>,
}

/// One side of a 1:1 chat: the table, its peer column, its sealed cells.
struct Side {
    table: &'static str,
    peer_col: &'static str,
    content: cells::Cell,
    edit: cells::Cell,
    quote: cells::Cell,
}

const INBOX_SIDE: Side = Side {
    table: "inbox",
    peer_col: "from_hash",
    content: cells::INBOX_CONTENT,
    edit: cells::INBOX_EDIT_CONTENT,
    quote: cells::INBOX_REPLY_QUOTE,
};

const OUTBOX_SIDE: Side = Side {
    table: "outbox",
    peer_col: "dest_hash",
    content: cells::OUTBOX_CONTENT,
    edit: cells::OUTBOX_EDIT_CONTENT,
    quote: cells::OUTBOX_REPLY_QUOTE,
};

fn side(mine: bool) -> &'static Side {
    if mine {
        &OUTBOX_SIDE
    } else {
        &INBOX_SIDE
    }
}

/// Outbox statuses of a message that never went to the network.
const NEVER_SENT: &str = "('awaiting_transport', 'local')";

impl Store {
    /// Erase one message of the chat with `peer`, on this device.
    ///
    /// `notify_peer` asks for the peer to delete it too: a request is left
    /// due ([`Self::delete_requests_due`]) unless the message never left the
    /// device. A message the store no longer holds may still be the peer's.
    ///
    /// A target named by timestamp leaves a tombstone whether or not the row
    /// is here yet: a peer's request may arrive before its message. Repeating
    /// a call changes nothing more.
    pub fn erase_direct(
        &self,
        peer: [u8; ADDRESS_LEN],
        target: &ChatMessage,
        notify_peer: bool,
        now_ms: i64,
    ) -> Result<Erasure> {
        self.erase_direct_as(peer, target, notify_peer, false, now_ms)
    }

    /// Erase one message of the chat with `peer` because the peer asked to
    /// (its delete request). The tombstone counts against the bounds of
    /// TASK-639; one the user left for the same message is never weakened
    /// by it (TASK-646).
    pub fn erase_direct_for_peer(
        &self,
        peer: [u8; ADDRESS_LEN],
        target: &ChatMessage,
        now_ms: i64,
    ) -> Result<Erasure> {
        self.erase_direct_as(peer, target, false, true, now_ms)
    }

    fn erase_direct_as(
        &self,
        peer: [u8; ADDRESS_LEN],
        target: &ChatMessage,
        notify_peer: bool,
        by_peer: bool,
        now_ms: i64,
    ) -> Result<Erasure> {
        let resolved = self.resolve(peer, target)?;
        let mut out = Erasure {
            mine: resolved.mine,
            lxmf_ts: resolved.lxmf_ts,
            rows: 0,
            pending: false,
            waiting: 0,
            notify: false,
        };
        let Some(ts) = resolved.lxmf_ts else {
            // Never on the wire under a timestamp: nothing can bring it back,
            // and nobody else holds it.
            if let Some(id) = resolved.untimed_row {
                if self.locked {
                    return Err(StoreError::Locked);
                }
                let doomed = self.doomed(side(true), "id = ?1", params![id])?;
                out.rows = self.erase_rows(peer, true, doomed, None)?;
            }
            return Ok(out);
        };
        out.notify = notify_peer && resolved.may_have_left;
        self.conn.execute(
            "INSERT INTO direct_tombstones \
             (peer, mine, lxmf_ts, erased_at_ms, pending, notify, by_peer) \
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6) \
             ON CONFLICT (peer, mine, lxmf_ts) DO UPDATE SET pending = 1, \
             notify = max(notify, excluded.notify), \
             by_peer = min(by_peer, excluded.by_peer)",
            params![&peer[..], resolved.mine, ts, now_ms, out.notify, by_peer],
        )?;
        // TASK-436: an edit held for the message goes with it; TASK-836: so
        // does a held reaction.
        if !resolved.mine {
            self.conn.execute(
                "DELETE FROM direct_held_edits WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&peer[..], ts],
            )?;
            self.conn.execute(
                "DELETE FROM direct_held_reactions WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&peer[..], ts],
            )?;
        }
        if by_peer {
            // TASK-639: the peer's tombstones over its cap, then everyone's.
            // Only those a peer asked for (TASK-646): the user's own are
            // the user's count, like ours.
            self.conn.execute(
                "DELETE FROM direct_tombstones WHERE peer = ?1 AND by_peer = 1 AND lxmf_ts IN ( \
                   SELECT lxmf_ts FROM direct_tombstones \
                   WHERE peer = ?1 AND by_peer = 1 AND notify = 0 \
                   ORDER BY pending DESC, erased_at_ms DESC, lxmf_ts DESC \
                   LIMIT -1 OFFSET ?2)",
                params![&peer[..], TOMBSTONES_PER_PEER as i64],
            )?;
            trim_tombstones_total(&self.conn)?;
        }
        if self.locked {
            out.pending = true;
            let s = side(resolved.mine);
            out.waiting = self.conn.query_row(
                &format!(
                    "SELECT count(*) FROM {} WHERE {} = ?1 AND lxmf_timestamp_f64 = ?2 \
                     AND content IS NOT NULL",
                    s.table, s.peer_col
                ),
                params![&peer[..], ts],
                |r| r.get::<_, i64>(0),
            )? as usize;
            return Ok(out);
        }
        out.rows = self.erase_tombstoned(peer, resolved.mine, ts)?;
        Ok(out)
    }

    /// Finish the tombstones left pending under a locked store. Returns the
    /// rows erased. `Err(Locked)` while the store is still locked.
    pub fn erase_pending(&self) -> Result<usize> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let due: Vec<(Vec<u8>, bool, f64)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT peer, mine, lxmf_ts FROM direct_tombstones WHERE pending = 1")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut erased = 0;
        for (peer, mine, ts) in due {
            let Ok(peer) = <[u8; ADDRESS_LEN]>::try_from(peer.as_slice()) else {
                self.note_unreadable(1);
                continue;
            };
            erased += self.erase_tombstoned(peer, mine, ts)?;
        }
        Ok(erased)
    }

    /// Requests to delete a message that still have to go to the peer.
    pub fn delete_requests_due(&self, limit: usize) -> Result<Vec<DeleteRequestDue>> {
        let mut stmt = self.conn.prepare(
            "SELECT peer, mine, lxmf_ts FROM direct_tombstones WHERE notify = 1 \
             ORDER BY erased_at_ms LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (peer, mine, lxmf_ts) = row?;
            match <[u8; ADDRESS_LEN]>::try_from(peer.as_slice()) {
                Ok(peer) => out.push(DeleteRequestDue {
                    peer,
                    mine,
                    lxmf_ts,
                }),
                Err(_) => self.note_unreadable(1),
            }
        }
        Ok(out)
    }

    /// Queue the request as an outbox row of its own: `signed_lxmf` is the
    /// signed meta LXMF the outbox tick seals and sends like any signed row,
    /// until it is delivered or its TTL runs out. The row has no content, so
    /// history and search never show it. The request stops being due in the
    /// same transaction. `Ok(None)` when it is already queued.
    pub fn delete_request_enqueue(
        &self,
        due: &DeleteRequestDue,
        signed_lxmf: &[u8],
        now_ms: i64,
    ) -> Result<Option<i64>> {
        let payload = self.seal_col(cells::OUTBOX_PAYLOAD, signed_lxmf)?;
        let tx = self.conn.unchecked_transaction()?;
        let inserted = tx.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, send_id, payload_kind) \
             VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4, ?5) \
             ON CONFLICT (send_id) WHERE send_id IS NOT NULL DO NOTHING",
            params![
                &due.peer[..],
                payload,
                now_ms,
                due.send_id(),
                PayloadKind::SignedLxmf.as_i64(),
            ],
        )?;
        let id = (inserted > 0).then(|| tx.last_insert_rowid());
        tx.execute(
            "UPDATE direct_tombstones SET notify = 0 \
             WHERE peer = ?1 AND mine = ?2 AND lxmf_ts = ?3",
            params![&due.peer[..], due.mine, due.lxmf_ts],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Whether a message of the chat with `peer` was erased here.
    pub fn direct_tombstoned(&self, peer: [u8; ADDRESS_LEN], mine: bool, ts: f64) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM direct_tombstones WHERE peer = ?1 AND mine = ?2 AND lxmf_ts = ?3",
                params![&peer[..], mine, ts],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Erase one row of a group's history, on this device. The tombstone
    /// keeps a copy that arrives later (a catch-up) from being stored again.
    /// `Ok(false)` when the group holds no such row.
    pub fn group_erase(&self, group_id: &[u8], row_id: i64, now_ms: i64) -> Result<bool> {
        let row: Option<(Option<Vec<u8>>, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT sender_key, msg_ts_ms FROM group_inbox WHERE group_id = ?1 AND id = ?2",
                params![group_id, row_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((sender_key, msg_ts_ms)) = row else {
            return Ok(false);
        };
        let tx = self.conn.unchecked_transaction()?;
        if let (Some(key), Some(ts)) = (sender_key, msg_ts_ms) {
            tx.execute(
                "INSERT OR IGNORE INTO group_tombstones (group_id, sender_key, msg_ts_ms, \
                 erased_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![group_id, key, ts, now_ms],
            )?;
        }
        tx.execute(
            "DELETE FROM group_inbox WHERE group_id = ?1 AND id = ?2",
            params![group_id, row_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Whether a group message with this dedup key was erased here.
    pub(crate) fn group_tombstoned(
        &self,
        group_id: &[u8],
        sender_key: &[u8],
        msg_ts_ms: i64,
    ) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM group_tombstones \
                 WHERE group_id = ?1 AND sender_key = ?2 AND msg_ts_ms = ?3",
                params![group_id, sender_key, msg_ts_ms],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    fn resolve(&self, peer: [u8; ADDRESS_LEN], target: &ChatMessage) -> Result<Resolved> {
        let ours = |by: &str, key: &dyn rusqlite::ToSql| {
            self.conn
                .query_row(
                    &format!(
                        "SELECT id, lxmf_timestamp_f64, status NOT IN {NEVER_SENT} FROM outbox \
                         WHERE dest_hash = ?1 AND {by} AND content IS NOT NULL LIMIT 1"
                    ),
                    params![&peer[..], key],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<f64>>(1)?,
                            r.get::<_, bool>(2)?,
                        ))
                    },
                )
                .optional()
        };
        Ok(match target {
            ChatMessage::SentId(send_id) => match ours("send_id = ?2", send_id)? {
                None => Resolved {
                    mine: true,
                    lxmf_ts: None,
                    may_have_left: false,
                    untimed_row: None,
                },
                Some((id, ts, left)) => Resolved {
                    mine: true,
                    lxmf_ts: ts,
                    may_have_left: left,
                    untimed_row: ts.is_none().then_some(id),
                },
            },
            // No row here says nothing of the peer's copy.
            ChatMessage::SentAt(ts) => Resolved {
                mine: true,
                lxmf_ts: Some(*ts),
                may_have_left: ours("lxmf_timestamp_f64 = ?2", ts)?.is_none_or(|(_, _, left)| left),
                untimed_row: None,
            },
            ChatMessage::ReceivedAt(ts) => Resolved {
                mine: false,
                lxmf_ts: Some(*ts),
                may_have_left: true,
                untimed_row: None,
            },
        })
    }

    /// Erase the rows a tombstone names and settle it.
    /// TASK-639: drop the settled tombstones peers asked for older than
    /// [`TOMBSTONE_TTL_MS`], and those over [`TOMBSTONES_TOTAL`]. Returns
    /// the rows deleted. Runs with the held-edit GC.
    pub fn tombstones_gc(&self, now_ms: i64) -> Result<usize> {
        let expired = self.conn.execute(
            "DELETE FROM direct_tombstones WHERE by_peer = 1 AND notify = 0 AND pending = 0 \
             AND erased_at_ms <= ?1",
            params![now_ms.saturating_sub(TOMBSTONE_TTL_MS)],
        )?;
        Ok(expired + trim_tombstones_total(&self.conn)?)
    }

    fn erase_tombstoned(&self, peer: [u8; ADDRESS_LEN], mine: bool, ts: f64) -> Result<usize> {
        let s = side(mine);
        let by = format!(
            "{} = ?1 AND lxmf_timestamp_f64 = ?2 AND content IS NOT NULL",
            s.peer_col
        );
        let doomed = self.doomed(s, &by, params![&peer[..], ts])?;
        self.erase_rows(peer, mine, doomed, Some(ts))
    }

    fn doomed(&self, s: &Side, by: &str, args: impl rusqlite::Params) -> Result<Vec<Doomed>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, content, edit_content, file_id FROM {} WHERE {by}",
            s.table
        ))?;
        let rows = stmt.query_map(args, |r| {
            Ok(Doomed {
                id: r.get(0)?,
                content: r.get(1)?,
                edit: r.get(2)?,
                file_id: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Delete `doomed` rows of one side of the chat with `peer`, clear the
    /// quotes of them in that chat, settle the tombstone `ts` names, and
    /// then drop the files nothing refers to any more.
    fn erase_rows(
        &self,
        peer: [u8; ADDRESS_LEN],
        mine: bool,
        doomed: Vec<Doomed>,
        ts: Option<f64>,
    ) -> Result<usize> {
        let s = side(mine);
        // A text that does not open cannot be matched; the row goes anyway.
        let mut texts: Vec<String> = Vec::new();
        for row in &doomed {
            for (cell, stored) in [(s.content, &row.content), (s.edit, &row.edit)] {
                let Some(stored) = stored else { continue };
                match self.open_col(cell, stored) {
                    Ok(plain) => texts.extend(String::from_utf8(plain).ok()),
                    Err(StoreError::Decrypt | StoreError::NewerSeal(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        texts.retain(|t| !t.is_empty());
        let quotes = if texts.is_empty() {
            Vec::new()
        } else {
            self.quotes_of(peer, &texts)?
        };
        let files: Vec<Vec<u8>> = doomed.iter().filter_map(|r| r.file_id.clone()).collect();

        let tx = self.conn.unchecked_transaction()?;
        for row in &doomed {
            tx.execute(
                &format!("DELETE FROM {} WHERE id = ?1", s.table),
                params![row.id],
            )?;
        }
        for (table, id) in &quotes {
            tx.execute(
                &format!("UPDATE {table} SET reply_quote = NULL WHERE id = ?1"),
                params![id],
            )?;
        }
        if let Some(ts) = ts {
            // TASK-433: a reply that names the message keeps no copy of it,
            // whatever text it quoted.
            for s in [&INBOX_SIDE, &OUTBOX_SIDE] {
                tx.execute(
                    &format!(
                        "UPDATE {} SET reply_quote = NULL \
                         WHERE {} = ?1 AND reply_to_mine = ?2 AND reply_to_ts = ?3",
                        s.table, s.peer_col
                    ),
                    params![&peer[..], mine, ts],
                )?;
            }
            // TASK-507: the edit row of our message (TASK-432) carries the
            // edited text; it goes with the message, delivered or not.
            if mine {
                crate::editdel::delete_edit_request(&tx, peer, ts)?;
            }
            tx.execute(
                "UPDATE direct_tombstones SET pending = 0 \
                 WHERE peer = ?1 AND mine = ?2 AND lxmf_ts = ?3",
                params![&peer[..], mine, ts],
            )?;
        }
        tx.commit()?;

        for id in files {
            let Ok(id) = <[u8; min_crypto::file_seal::FILE_ID_LEN]>::try_from(id.as_slice()) else {
                continue;
            };
            match self.file_delete_if_unreferenced(&id) {
                Ok(_) | Err(StoreError::NoFilesDir) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(doomed.len())
    }

    /// Rows of the chat with `peer` whose reply quote is a copy of one of
    /// `texts`: the whole text, or its head as the wire caps it. Only replies
    /// in the old format, which name no target; the others go by reference.
    fn quotes_of(
        &self,
        peer: [u8; ADDRESS_LEN],
        texts: &[String],
    ) -> Result<Vec<(&'static str, i64)>> {
        let mut out = Vec::new();
        for s in [&INBOX_SIDE, &OUTBOX_SIDE] {
            let raw: Vec<(i64, Vec<u8>)> = {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT id, reply_quote FROM {} \
                     WHERE {} = ?1 AND reply_quote IS NOT NULL AND reply_to_ts IS NULL",
                    s.table, s.peer_col
                ))?;
                let rows = stmt.query_map(params![&peer[..]], |r| Ok((r.get(0)?, r.get(1)?)))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            for (id, stored) in raw {
                let quote = match self.open_col(s.quote, &stored) {
                    Ok(q) => q,
                    Err(StoreError::Decrypt | StoreError::NewerSeal(_)) => continue,
                    Err(e) => return Err(e),
                };
                let Ok(quote) = String::from_utf8(quote) else {
                    continue;
                };
                if !quote.is_empty() && texts.iter().any(|t| t.starts_with(&quote)) {
                    out.push((s.table, id));
                }
            }
        }
        Ok(out)
    }
}

/// TASK-639: bring the droppable tombstones (asked for by peers, no request
/// due) down to [`TOMBSTONES_TOTAL`], one row at a time from the peer
/// holding the most; among equals, the peer that began holding last loses
/// its oldest settled row first. Returns the rows deleted.
fn trim_tombstones_total(conn: &rusqlite::Connection) -> Result<usize> {
    let mut deleted = 0;
    loop {
        let rows: i64 = conn.query_row(
            "SELECT COUNT(*) FROM direct_tombstones WHERE by_peer = 1 AND notify = 0",
            [],
            |r| r.get(0),
        )?;
        if rows <= TOMBSTONES_TOTAL as i64 {
            return Ok(deleted);
        }
        let excess = rows - TOMBSTONES_TOTAL as i64;
        // From the peer holding the most, as many as it is over the next
        // one or the excess, whichever is fewer: one statement per peer
        // instead of one per row.
        deleted += conn.execute(
            "DELETE FROM direct_tombstones WHERE (peer, mine, lxmf_ts) IN ( \
               SELECT t.peer, t.mine, t.lxmf_ts FROM direct_tombstones t \
               JOIN (SELECT peer, COUNT(*) AS n, MIN(erased_at_ms) AS first \
                     FROM direct_tombstones WHERE by_peer = 1 AND notify = 0 \
                     GROUP BY peer ORDER BY n DESC, first DESC, peer DESC LIMIT 1) c \
                 ON c.peer = t.peer \
               WHERE t.by_peer = 1 AND t.notify = 0 \
               ORDER BY t.pending, t.erased_at_ms, t.lxmf_ts LIMIT ?1)",
            params![excess.min(64)],
        )?;
    }
}

#[cfg(test)]
mod tests;
