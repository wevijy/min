// SPDX-License-Identifier: Apache-2.0
//! Retry and redrive of outbox rows: bringing in-flight rows back, the
//! retry frame, rows waiting for a transport, the unacked redrive, and
//! claiming the rows due now (with `claimed_entry`). Moved out of
//! `outbox.rs` verbatim (TASK-322).

use super::*;

/// TASK-922: the unread letters to `?1` on the storage node, written after
/// `?2`.
const LETTERS_ON_NODE: &str = "dest_hash = ?1 AND status = 'stored_on_node' \
     AND created_at_ms > ?2 AND read_at_ms IS NULL";

impl Store {
    /// Resurrect: reset `in_flight` rows back to `pending`,
    /// setting `next_attempt_at_ms = now_ms` (ready for replay immediately).
    /// Called at `node_loop` startup — a restart of our process
    /// interrupts deliveries, but the PROOF may never have arrived.
    /// Returns the number of resurrected rows.
    ///
    /// MSGR-DELIVERY: rows with `msg_hash` (the 1-1 secure queue) are NOT touched —
    /// they stay `in_flight` and belong to the delivery tick. Previously they got pulled here:
    /// replay saw an empty `payload` and honestly but fatally
    /// marked them `dead` with the reason 'lost-during-resolution': the only
    /// path of such a message into 'not delivered' was an application restart.
    /// Their deadline is already past ⇒ the delivery tick picks them up and retries at once.
    pub fn outbox_resurrect_in_flight(&self, now_ms: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "UPDATE outbox SET status = 'pending', next_attempt_at_ms = ?1 \
             WHERE status = 'in_flight' AND msg_hash IS NULL",
            params![now_ms],
        )?;
        Ok(affected)
    }

    /// List of `pending` rows with `next_attempt_at_ms <= now_ms`, without mutating the
    /// status. The caller decides which to promote (`outbox_promote_to_in_flight`).
    /// Used for startup replay and periodic re-send.
    pub fn outbox_list_pending(&self, now_ms: i64, limit: usize) -> Result<Vec<OutboxEntry>> {
        let raws: Vec<RawOutbox> = {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {OUTBOX_COLS} FROM outbox \
                 WHERE status = 'pending' AND next_attempt_at_ms <= ?1 \
                 ORDER BY next_attempt_at_ms ASC, id ASC \
                 LIMIT ?2"
            ))?;
            let rows = stmt
                .query_map(params![now_ms, limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// Targeted promote: one `pending` row → `in_flight`, `attempts += 1`.
    /// A replacement for `outbox_claim_due(now_ms, N)` where the caller knows exactly
    /// which specific row it is sending, so there are no accidental claims of neighbouring
    /// pending rows. Returns `true` if the transition took place.
    pub fn outbox_promote_to_in_flight(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1 \
             WHERE id = ?1 AND status = 'pending'",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// MSGR-DELIVERY: promote `pending → in_flight` with an explicit ACK deadline.
    /// `next_attempt_at_ms` on an in_flight row = the moment after which
    /// the absence of acknowledgement is treated as loss and the row is returned to
    /// `pending` ([`Store::outbox_due_unacked`]). Reuses the existing
    /// index `idx_outbox_due(status, next_attempt_at_ms)` — a separate column for
    /// 'when it went out' is not needed.
    pub fn outbox_promote_to_in_flight_until(&self, id: i64, ack_deadline_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1, \
             next_attempt_at_ms = ?2 \
             WHERE id = ?1 AND status = 'pending'",
            params![id, ack_deadline_ms],
        )?;
        Ok(n > 0)
    }

    /// TASK-350: a frame of an `in_flight` row went on the wire; its ACK
    /// window starts now. `attempts` stays: the send that the row was
    /// waiting for is not a retry. Without it a row redriven to 'now' while
    /// it waited for its session was sent by the session flush and, on the
    /// same turn, again by the delivery tick.
    pub fn outbox_restart_ack_window(&self, id: i64, ack_deadline_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET next_attempt_at_ms = ?2 \
             WHERE id = ?1 AND status = 'in_flight'",
            params![id, ack_deadline_ms],
        )?;
        Ok(n > 0)
    }

    /// MSGR-DELIVERY: store the bytes for re-sending a secure message.
    ///
    /// `frame` = MLS `PrivateMessage` (output of `Session::encrypt`), `flags` =
    /// wrapper flags, `msg_hash` = `truncated_hash(lxmf_wire)` — the key by
    /// which an incoming delivery ACK finds this row.
    ///
    /// **Deliberately NOT sealed** (unlike `payload`/`content`): this is already
    /// ciphertext for the peer, and 'background resend' must work while the DEK is
    /// locked. Therefore the method does not call `seal_col` and does not check
    /// `self.locked` — it writes only plain columns. See `0020_delivery_retry.sql`.
    ///
    /// TASK-858: a delivered row takes no frame. Its frame went with the move
    /// to `delivered_*` ([`Store::outbox_mark_delivered`]), and a re-encrypt
    /// that finishes after the ACK must not bring it back. `msg_hash` is not
    /// lost: [`Store::outbox_set_msg_hash`] wrote it before the encryption.
    pub fn outbox_set_retry_frame(
        &self,
        id: i64,
        frame: &[u8],
        flags: u8,
        msg_hash: &[u8; 16],
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET retry_frame = ?1, retry_flags = ?2, msg_hash = ?3 \
             WHERE id = ?4 AND status NOT IN ('delivered_packet', 'delivered_lxmf')",
            params![frame, i64::from(flags), &msg_hash[..], id],
        )?;
        Ok(())
    }

    /// MSGR-DELIVERY: mark a row as belonging to the secure queue.
    ///
    /// `msg_hash` is known right after the signed LXMF wire is assembled — BEFORE
    /// encryption, and it must be recorded exactly then. Otherwise a message
    /// sent while the Link is dead (the recipient went away) does not reach
    /// encryption, stays with `msg_hash IS NULL` and is therefore invisible to
    /// [`Store::outbox_has_unacked`] — the announce of a returning recipient does not
    /// bring up the session, and the whole queue to it sits until the TTL expires.
    pub fn outbox_set_msg_hash(&self, id: i64, msg_hash: &[u8; 16]) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET msg_hash = ?1 WHERE id = ?2",
            params![&msg_hash[..], id],
        )?;
        Ok(())
    }

    /// MSGR-DELIVERY: bytes for a retry. `None` = no row, or the frame is not
    /// stored/was reset (after rekey — then a re-encrypt from `content` is needed,
    /// and that requires an unlocked DEK). Works with a locked Store.
    pub fn outbox_retry_frame(&self, id: i64) -> Result<Option<(Vec<u8>, u8)>> {
        let row: Option<(Option<Vec<u8>>, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT retry_frame, retry_flags FROM outbox WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        // TASK-303 STORE1-9: the writers set and clear the pair together, so
        // half a pair, or flags past `u8`, is damage, not "no frame".
        match row {
            None | Some((None, None)) => Ok(None),
            Some((Some(frame), Some(flags))) => match u8::try_from(flags) {
                Ok(flags) => Ok(Some((frame, flags))),
                Err(_) => Err(crate::StoreError::CorruptRow {
                    table: "outbox",
                    detail: format!("row {id}: retry_flags {flags}"),
                }),
            },
            Some((frame, flags)) => Err(crate::StoreError::CorruptRow {
                table: "outbox",
                detail: format!(
                    "row {id}: retry_frame present {}, retry_flags present {}",
                    frame.is_some(),
                    flags.is_some()
                ),
            }),
        }
    }

    /// MSGR-DELIVERY: find a row by `msg_hash` from an incoming delivery ACK.
    /// Returns `(id, send_id)` — `send_id` is needed in order to address
    /// `SendReceipt` to the specific bubble in the UI. The caller makes the status transition
    /// via [`Store::outbox_mark_delivered`] (which also suppresses duplicate ACKs with its own
    /// `WHERE status IN (...)`). Both columns are plain ⇒ works with a locked Store.
    ///
    /// `ACK-MATCHES-ROW-WITHOUT-CHECKING-SENDER`: the lookup is scoped to
    /// `dest_hash` — the row's recipient. `msg_hash` by itself is NOT an
    /// authorising key: it is taken from the signed wire, and an acknowledgement from
    /// peer B without this predicate would close a row of the queue to peer A. The same
    /// predicate removes the non-adversarial `LIMIT 1` outcome — two rows to different
    /// recipients with the same hash no longer compete.
    pub fn outbox_by_msg_hash(
        &self,
        msg_hash: &[u8; 16],
        dest_hash: &[u8; ADDRESS_LEN],
    ) -> Result<Option<(i64, Option<String>)>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, send_id FROM outbox WHERE msg_hash = ?1 AND dest_hash = ?2 \
                 ORDER BY id DESC LIMIT 1",
                params![&msg_hash[..], &dest_hash[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    /// MSGR-DELIVERY: reset the stored frames of all unsent rows
    /// to `dest_hash`. Called on rotation of the secure session (A-S4c2): the old
    /// ciphertext was made by the previous ratchet and will not open under the new session —
    /// the row must be re-encrypted from `content`. Returns the number of rows.
    pub fn outbox_clear_retry_frames(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET retry_frame = NULL, retry_flags = NULL \
             WHERE dest_hash = ?1 AND status IN ('pending', 'in_flight')",
            params![&dest_hash[..]],
        )?;
        Ok(n)
    }

    /// MSGR-DELIVERY: postpone the next attempt, leaving the row `in_flight`.
    ///
    /// This is how the queue 'ticks': the row is NOT returned to `pending`, because
    /// `pending` belongs to the opportunistic replay, which would send it with an
    /// empty `payload` (fail-closed P1b) or would downgrade the 1-1 body to
    /// classical. A growing `attempts` gives the backoff, and `next_attempt_at_ms` is the
    /// moment of the next pass. Only plain columns ⇒ works with
    /// locked-Store.
    pub fn outbox_reschedule_unacked(&self, id: i64, next_attempt_at_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_attempt_at_ms = ?2 \
             WHERE id = ?1 AND status = 'in_flight'",
            params![id, next_attempt_at_ms],
        )?;
        Ok(n > 0)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: rows written while transports were
    /// disabled, oldest → newest. Read by the node's startup drain.
    /// Order is the order of writing: the user expects their conversation in the
    /// form in which they typed it.
    pub fn outbox_list_awaiting_transport(&self, limit: usize) -> Result<Vec<OutboxEntry>> {
        let raws: Vec<RawOutbox> = {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {OUTBOX_COLS} FROM outbox \
                 WHERE status = 'awaiting_transport' \
                 ORDER BY created_at_ms ASC, id ASC \
                 LIMIT ?1"
            ))?;
            let rows = stmt
                .query_map(params![limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: take the row off the waiting list —
    /// the startup drain has taken its content and will now send it via the normal path,
    /// which creates its own row under the same `send_id`.
    ///
    /// Deleting BEFORE sending is mandatory, not after: the `send_id` index is unique
    /// (`0002_send_id.sql`), so the insert of the send path would hit the
    /// constraint and the message would silently never go out. The `status =
    /// 'awaiting_transport'` gate is a safety catch of the same kind as in
    /// `outbox_delete_local`: this call cannot wipe out a real queue row,
    /// even when coming with a foreign `send_id`.
    pub fn outbox_drop_awaiting_transport(&self, send_id: &str) -> Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM outbox WHERE send_id = ?1 AND status = 'awaiting_transport'",
            params![send_id],
        )?;
        Ok(n > 0)
    }

    /// MSGR-DELIVERY: manual retry — revive a queue row by `send_id`.
    ///
    /// The row returns to `in_flight` with a deadline of 'now', so
    /// the nearest delivery tick sends it by the same path as the original
    /// (the stored frame or a re-assembly). `send_id` is KEPT in this case:
    /// the UI updates the existing bubble rather than creating a second one; the order and
    /// deduplication also stay intact.
    ///
    /// `created_at_ms` is shifted to 'now': the user explicitly asked to
    /// send again, and counting the 7-day TTL from the original moment would mean
    /// instantly returning 'not delivered' for an expired message. The waiting mark
    /// of the old attempt goes for the same reason (TASK-374). Returns the `id` of
    /// the revived row.
    ///
    /// `stored_on_node` is NOT excluded from the ban, and this is a decision, not an oversight:
    /// the envelope sits on the node, but has not been handed to the recipient, so there is
    /// nothing to refuse the user's explicit request to 'send again'. A repeat upload
    /// arrives at the node with the same envelope and returns `IngestOutcome::Duplicate`
    /// ⇒ verdict `Accepted`, without a second entry in the node's queue.
    pub fn outbox_revive_for_resend(&self, send_id: &str, now_ms: i64) -> Result<Option<i64>> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'in_flight', next_attempt_at_ms = ?2, \
             created_at_ms = ?2, last_error = NULL, waiting_peer_since_ms = NULL \
             WHERE send_id = ?1 AND msg_hash IS NOT NULL \
             AND status NOT IN ('delivered_packet', 'delivered_lxmf')",
            params![send_id, now_ms],
        )?;
        if n == 0 {
            return Ok(None);
        }
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM outbox WHERE send_id = ?1",
                params![send_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    /// TASK-922: the storage node holds these letters to `dest_hash` sealed
    /// to a key their reader lost, so nobody will open them: they go back in
    /// flight, due at `now_ms`, and the delivery tick sends them again. Only
    /// rows created after `created_after_ms` (an older one has outlived the
    /// queue, and the tick would call it undelivered although it may have
    /// been read before the loss) and not read since. A letter the reader did
    /// open before is a copy it drops by `msg_hash`. An own message counts its
    /// attempts anew, so the direct path is tried before the node; a signed
    /// row keeps them, since only the hand-off to the node carries it.
    /// Returns the number of rows. Plain columns ⇒ works with locked-Store.
    pub fn outbox_return_from_node(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        created_after_ms: i64,
        now_ms: i64,
    ) -> Result<usize> {
        let n = self.conn.execute(
            &format!(
                "UPDATE outbox SET status = 'in_flight', next_attempt_at_ms = ?3, \
                 attempts = CASE WHEN payload_kind = ?4 THEN attempts ELSE 1 END \
                 WHERE {LETTERS_ON_NODE}"
            ),
            params![
                &dest_hash[..],
                created_after_ms,
                now_ms,
                PAYLOAD_KIND_SIGNED_LXMF
            ],
        )?;
        Ok(n)
    }

    /// TASK-922: whether [`Store::outbox_return_from_node`] would find any.
    pub fn outbox_has_letters_on_node(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        created_after_ms: i64,
    ) -> Result<bool> {
        Ok(self.conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM outbox WHERE {LETTERS_ON_NODE})"),
            params![&dest_hash[..], created_after_ms],
            |r| r.get(0),
        )?)
    }

    /// MSGR-DELIVERY: does the peer have unacknowledged messages? Needed by the
    /// announce handler: on seeing a returning peer, the node re-establishes the secure-
    /// session, otherwise a retry would hit a dead Link and the queue would sit idle
    /// until the next backoff for nothing. Plain columns ⇒ works with
    /// locked-Store.
    pub fn outbox_has_unacked(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE dest_hash = ?1 AND status = 'in_flight' \
             AND msg_hash IS NOT NULL)",
            params![&dest_hash[..]],
            |r| r.get(0),
        )?;
        Ok(n != 0)
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: have we ever written to this
    /// address ourselves?
    ///
    /// The prompt queue keeps most of its room for senders the user chose to
    /// talk to, and this row is the predicate for "chose". It cannot be
    /// forged at any price, because the only thing that creates it is the
    /// victim's own outgoing message — which is what separates it from
    /// everything else that looks like acquaintance: a PQ bundle or an inbox
    /// row costs the flooder one announce or one message.
    ///
    /// Reads the same `(outbox, dest_hash)` pair that [`Store::forget_contact`]
    /// deletes, so forgetting a contact also forgets that he was known here.
    /// Plain column ⇒ works while the Store is locked.
    pub fn outbox_has_any_to(&self, dest_hash: &[u8; ADDRESS_LEN]) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE dest_hash = ?1)",
            params![&dest_hash[..]],
            |r| r.get(0),
        )?;
        Ok(n != 0)
    }

    /// MSGR-DELIVERY: the peer is back online — make all its unacknowledged
    /// rows ready to send right now. We do NOT touch `attempts`: this is not a
    /// new attempt but a move of an already-scheduled one to 'now', and bumping the
    /// counter would inflate the backoff on every announce from the peer.
    /// Plain columns only ⇒ works with locked-Store.
    pub fn outbox_redrive_unacked(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET next_attempt_at_ms = ?2 \
             WHERE dest_hash = ?1 AND status = 'in_flight' AND next_attempt_at_ms > ?2",
            params![&dest_hash[..], now_ms],
        )?;
        Ok(n)
    }

    /// PKT-F19: the same, but ONLY for rows that have already failed at least one
    /// deadline — those sitting on a backoff (30 s → 60 s → … → 1 h).
    ///
    /// Unlike [`Store::outbox_redrive_unacked`], it keeps the invariant 'the ACK window
    /// is inviolable'. Called when a session appears, which can also be a resumption
    /// (`restore_established`) of a session with a peer we had just been sending to: such
    /// rows have an ACK deadline that has not expired yet, and an unconditional move to
    /// 'now' would send them a second copy.
    /// Measured: on mesh-4 from `topology_sim::same_seed_same_counts` this gave
    /// 27 sends for 20 deliveries.
    ///
    /// `attempts` = 1 right after promote (the first send), ≥ 2 after the
    /// first missed deadline ([`Store::outbox_reschedule_unacked`]).
    /// Hence the strict `> 1`.
    pub fn outbox_redrive_retried(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET next_attempt_at_ms = ?2 \
             WHERE dest_hash = ?1 AND status = 'in_flight' AND next_attempt_at_ms > ?2 \
               AND attempts > 1",
            params![&dest_hash[..], now_ms],
        )?;
        Ok(n)
    }

    /// TASK-610: [`Store::outbox_redrive_retried`] for every peer at once — a
    /// new neighbour may be the way to any of them. The ACK window stays
    /// inviolable and `attempts` untouched, for the reasons given there.
    pub fn outbox_redrive_retried_all(&self, now_ms: i64) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET next_attempt_at_ms = ?1 \
             WHERE status = 'in_flight' AND next_attempt_at_ms > ?1 AND attempts > 1",
            params![now_ms],
        )?;
        Ok(n)
    }

    /// TASK-614: the peers that have a row waiting on the backoff ladder
    /// (one attempt went unanswered), at most `limit` of them. The node keeps
    /// its search for such a peer alive between the rungs. Plain columns ⇒
    /// works with locked-Store.
    pub fn outbox_waiting_peers(&self, limit: usize) -> Result<Vec<[u8; ADDRESS_LEN]>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT dest_hash FROM outbox \
             WHERE status = 'in_flight' AND attempts > 1 LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|blob| blob.try_into().ok())
            .collect())
    }

    /// MSGR-DELIVERY: `in_flight` rows whose ACK deadline has expired. Lite query
    /// (plain columns only) ⇒ works with locked-Store, unlike
    /// [`Store::outbox_claim_due`]. The caller decides: retry with backoff or
    /// `dead` once the queue TTL expires.
    pub fn outbox_due_unacked(&self, now_ms: i64, limit: usize) -> Result<Vec<UnackedRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, dest_hash, attempts, created_at_ms, send_id, retry_frame IS NOT NULL, \
             payload_kind \
             FROM outbox \
             WHERE status = 'in_flight' AND next_attempt_at_ms <= ?1 \
             ORDER BY next_attempt_at_ms ASC, id ASC \
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![now_ms, limit as i64], |row| {
                let dest_blob: Vec<u8> = row.get(1)?;
                let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Blob,
                        format!("dest_hash: expected {ADDRESS_LEN} bytes, got {}", v.len()).into(),
                    )
                })?;
                Ok(UnackedRow {
                    id: row.get(0)?,
                    dest_hash,
                    attempts: row.get::<_, i64>(2)? as u32,
                    created_at_ms: row.get(3)?,
                    send_id: row.get(4)?,
                    has_retry_frame: row.get(5)?,
                    payload_kind: payload_kind_at(row, 6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Atomically take N messages ready to send and mark them in_flight (incr. attempts).
    pub fn outbox_claim_due(&mut self, now_ms: i64, limit: usize) -> Result<Vec<OutboxEntry>> {
        // SEC-9: a gate on entry — free fns crate::{seal,open}_with do not distinguish
        // locked vs legacy, so we check here before the tx (otherwise a locked Store
        // would return the ciphertext as plaintext and break outbox rows).
        if self.locked {
            return Err(crate::StoreError::Locked);
        }
        // `dek` is borrowed BEFORE the tx (disjoint-field borrow with
        // self.conn): `tx` takes `&mut self.conn`, and the `&self` methods
        // (`open_col`/`seal_col`) are unavailable inside → we use the
        // free fns `crate::{open,seal}_with` with `Option<&[u8;32]>`.
        let dek: Option<&[u8; 32]> = self.dek.as_deref();
        let unreadable_rows = &self.unreadable_rows;
        let newer_rows = &self.newer_rows;
        let tx = self.conn.transaction()?;
        let raws: Vec<RawOutbox> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT {OUTBOX_COLS} FROM outbox \
                 WHERE status = 'pending' AND next_attempt_at_ms <= ?1 \
                 ORDER BY next_attempt_at_ms ASC, id ASC \
                 LIMIT ?2"
            ))?;
            let rows = stmt
                .query_map(params![now_ms, limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let total = raws.len();
        let mut entries = Vec::with_capacity(total);
        let mut newer = None;
        let mut newer_count = 0;
        for raw in raws {
            let id = raw.id;
            // TASK-303 STORE1-5: a row that does not decrypt stays pending
            // and is skipped, as in `Store::keep_readable`; it used to fail
            // every claim, and it sits at the head of the queue.
            let entry = match claimed_entry(dek, raw) {
                Ok(entry) => entry,
                Err(crate::StoreError::Decrypt) => continue,
                // TASK-697: a newer Min's row stays pending too, counted apart.
                Err(crate::StoreError::NewerSeal(v)) => {
                    newer = Some(v);
                    newer_count += 1;
                    continue;
                }
                Err(e) => return Err(e),
            };
            tx.execute(
                "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1 WHERE id = ?1",
                params![id],
            )?;
            entries.push(entry);
        }
        let skipped = total - entries.len();
        if skipped > 0 && entries.is_empty() {
            return Err(newer.map_or(crate::StoreError::Decrypt, crate::StoreError::NewerSeal));
        }
        unreadable_rows.set(unreadable_rows.get() + (skipped - newer_count) as u64);
        newer_rows.set(newer_rows.get() + newer_count as u64);
        tx.commit()?;
        Ok(entries)
    }
}

/// [`Store::outbox_claim_due`]: open one claimed row, as it goes out.
fn claimed_entry(dek: Option<&[u8; 32]>, raw: RawOutbox) -> Result<OutboxEntry> {
    let payload = crate::open_with(dek, cells::OUTBOX_PAYLOAD, &raw.payload)?;
    let content = match &raw.content {
        Some(c) => Some(crate::open_with(dek, cells::OUTBOX_CONTENT, c)?),
        None => None,
    };
    let title = match &raw.title {
        Some(t) => Some(crate::open_with(dek, cells::OUTBOX_TITLE, t)?),
        None => None,
    };
    let reply_quote = match &raw.reply_quote {
        Some(q) => Some(crate::open_with(dek, cells::OUTBOX_REPLY_QUOTE, q)?),
        None => None,
    };
    let id = raw.id;
    Ok(OutboxEntry {
        id,
        dest_hash: raw.dest_hash,
        payload,
        payload_kind: raw.payload_kind,
        status: Status::InFlight,
        attempts: raw.attempts + 1,
        created_at_ms: raw.created_at_ms,
        next_attempt_at_ms: raw.next_attempt_at_ms,
        last_error: raw.last_error,
        send_id: raw.send_id,
        content,
        title,
        reply_quote,
        reply_to: raw.reply_to,
        lxmf_timestamp_f64: raw.lxmf_timestamp_f64,
        read_at_ms: raw.read_at_ms,
        reaction_mine_emoji: crate::open_text_with(
            dek,
            cells::OUTBOX_REACTION_MINE,
            raw.reaction_mine_emoji,
        )?,
        reaction_mine_at_ms: raw.reaction_mine_at_ms,
        reaction_theirs_emoji: crate::open_text_with(
            dek,
            cells::OUTBOX_REACTION_THEIRS,
            raw.reaction_theirs_emoji,
        )?,
        reaction_theirs_at_ms: raw.reaction_theirs_at_ms,
        // MSGR-EDITDEL (v12): outbox_claim_due — pending → in-flight
        // path, edit/deleted state is irrelevant (we send the original).
        // Carried through for a consistent OutboxEntry shape.
        edit_content: None,
        edit_at_ms: raw.edit_at_ms,
        deleted_at_ms: raw.deleted_at_ms,
        // v17: claim_due — send replay; the attachment travels in the ready
        // `payload` (wire), separate fields are not needed (as edit_content).
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        image_size: None,
        file_size: None,
        expires_at_ms: None,
        // We do NOT clear the mark when an attempt is taken, though it is tempting.
        // Clearing it here would open a window between 'the attempt started' and
        // 'the offline leg refused again' — short, but the same kind of
        // lie that the slice fixes. It is cleared by exactly one transition:
        // hand-off assembled (`outbox_clear_waiting_peer`).
        waiting_peer_since_ms: raw.waiting_peer_since_ms,
        file_id: raw.file_id,
        voice: raw.voice,
        heard_at_ms: raw.heard_at_ms,
    })
}
