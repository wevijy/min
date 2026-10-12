// SPDX-License-Identifier: Apache-2.0
//! Propagation queue — store-and-forward for offline recipients (Step 4.5 MVP).
//!
//! MVP-scope: client→single-node delivery + client-pull. Node-to-node peering
//! (requires RNS Resource, gap-G6) is deferred. Dedup is by `transient_id`
//! (`full_hash(lxmf_bytes)`, natural PRIMARY KEY → `ON CONFLICT
//! (transient_id) DO NOTHING` is idempotent). TTL eviction by `received_at_ms`
//! (LXMF `MESSAGE_EXPIRY` 30d).
//!
//! Row lifecycle:
//!   store (ingestion from the client) → list_for_dest (pull by the recipient) →
//!   delete (ack after confirmed delivery) | gc (TTL expired).

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{cells, Result, Store};

/// `PROP-NODE-STATS-ABSENT`: a snapshot of the forwarding queue for the operator.
///
/// "Who uploads" is NOT included here and cannot be: the table
/// `propagation_queue` (migration `0004`) has no uploader column, and
/// adding one would mean keeping a log on the node of "who, when and to whom" — exactly
/// the metadata whose absence is why the node does not read envelopes at all.
/// The answer to the operator's third question is a refusal by construction, not a gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationStats {
    /// Rows in the queue.
    pub rows: i64,
    /// Sum of `msg_size` (open envelope length, not the size of the sealed blob).
    pub bytes: i64,
    /// Distinct recipients.
    pub dests: i64,
    /// Receipt time of the oldest row; `None` means the queue is empty.
    pub oldest_received_at_ms: Option<i64>,
}

/// One LXMF record queued for forwarding.
#[derive(Debug, Clone)]
pub struct PropagationEntry {
    /// `RNS.Identity.full_hash(lxmf_bytes)`, the dedup key.
    pub transient_id: Vec<u8>,
    /// Recipient's destination (16B).
    pub dest_hash: Vec<u8>,
    /// Raw LXMF message bytes (as received over the Link).
    pub payload: Vec<u8>,
    /// Local receipt time, epoch ms (the TTL base).
    pub received_at_ms: i64,
    /// Payload size in bytes.
    pub msg_size: i64,
    /// Stamp-PoW value; `None` if the stamp is absent (SEC-2: always stored).
    pub stamp_value: Option<i64>,
}

/// `PKT-F10d` G1: result of [`Store::propagation_index_for_dest`].
///
/// Skipped rows are returned as a count rather than swallowed: `min-store`
/// has no logger, and a silent zero in the list would read as "queue is empty"
/// instead of "sync does not address these rows".
///
/// `PROP-SYNC-LEGACY-TID`: after the cutover `0026_propagation_transient_id_cutover`
/// no foreign-width rows remain in the DB, so the counter that used to count "how many we
/// silently lose" has become an **alarm**: a non-zero value means that
/// a NEW producer of foreign width has appeared (e.g. the dead batch path
/// `min_lxmf::transient_id` came back to life), and that is a bug, not legacy.
#[derive(Debug, Clone, Default)]
pub struct PropagationIndex {
    /// `(transient_id, msg_size)`, smallest first.
    pub entries: Vec<(Vec<u8>, i64)>,
    /// How many rows were dropped due to a foreign `transient_id` width.
    pub skipped_foreign_width: usize,
}

impl Store {
    /// SEC-14: seal the propagation `payload` under the device DEK with a separate
    /// HKDF domain `min-store-prop-v1`. `dek=None && !locked` →
    /// passthrough (legacy plaintext, backward-compat). `locked=true` →
    /// `Err(Locked)` (mirrors `seal_col`).
    fn seal_propagation_payload(&self, plain: &[u8]) -> Result<Vec<u8>> {
        self.seal_col(cells::PROPAGATION_PAYLOAD, plain)
    }

    /// SEC-14: decrypt the propagation `payload`. A corrupt sealed blob, or an
    /// unsealed one under a DEK → `StoreError::Decrypt` (loud).
    fn open_propagation_payload(&self, stored: &[u8]) -> Result<Vec<u8>> {
        self.open_col(cells::PROPAGATION_PAYLOAD, stored)
    }

    /// Put a message into the forwarding queue. Idempotent by `transient_id`:
    /// redelivery of the same message is a no-op. Returns `true` if the
    /// row was actually added (new), `false` means a duplicate (already present).
    ///
    /// SEC-14: `payload` is sealed under the device DEK before INSERT (a separate
    /// HKDF domain from inbox/outbox). `msg_size` stays the SIZE OF THE OPEN
    /// payload (metadata for UI/throttle); the sealed blob is larger due to the header.
    pub fn propagation_store(
        &self,
        transient_id: &[u8],
        dest_hash: &[u8],
        payload: &[u8],
        received_at_ms: i64,
        stamp_value: Option<i64>,
    ) -> Result<bool> {
        let sealed_payload = self.seal_propagation_payload(payload)?;
        // `PROP-PEER-CURSOR`: a new row takes the next number of the receipt
        // counter, and the counter moves in the same transaction — a crash in
        // between would hand the next row the same number.
        //
        // `ON CONFLICT(transient_id) DO NOTHING` rather than `INSERT OR
        // IGNORE`: the latter also swallows a clash on the unique
        // `ingest_seq`, and a broken counter would read as "duplicate
        // envelope". Only a repeated `transient_id` is a legitimate no-op.
        let tx = self.conn.unchecked_transaction()?;
        let n = tx.execute(
            "INSERT INTO propagation_queue \
             (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value, ingest_seq) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, \
                     (SELECT last_seq + 1 FROM propagation_ingest_counter WHERE id = 1)) \
             ON CONFLICT(transient_id) DO NOTHING",
            rusqlite::params![
                transient_id,
                dest_hash,
                sealed_payload,
                received_at_ms,
                payload.len() as i64,
                stamp_value,
            ],
        )?;
        if n > 0 {
            tx.execute(
                "UPDATE propagation_ingest_counter SET last_seq = last_seq + 1 WHERE id = 1",
                [],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// `PROP-PEER-CURSOR`: queued rows received after `after_seq`, in receipt
    /// order, as `(ingest_seq, transient_id)`; `limit = 0` = no limit.
    ///
    /// The sync to a peer reads the page after that peer's cursor
    /// ([`Self::propagation_peer_cursor`]) and advances the cursor to the last
    /// `ingest_seq` it has dealt with. Receipt order is the counter's, not the
    /// wall clock's: a row stamped "in the past" still comes after the rows
    /// received before it.
    pub fn propagation_page_after(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<(i64, Vec<u8>)>> {
        // `0` ⇒ no limit: `LIMIT -1` is SQLite's form for "all".
        let sql_limit: i64 = if limit == 0 {
            -1
        } else {
            limit.try_into().unwrap_or(i64::MAX)
        };
        let mut stmt = self.conn.prepare(
            "SELECT ingest_seq, transient_id FROM propagation_queue \
             WHERE ingest_seq > ?1 ORDER BY ingest_seq ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![after_seq, sql_limit], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// `PROP-PEER-CURSOR`: the highest `ingest_seq` already dealt with for
    /// `peer_dest`; `0` for a peer never synced, so every row is after it.
    pub fn propagation_peer_cursor(&self, peer_dest: &[u8; ADDRESS_LEN]) -> Result<i64> {
        Ok(self
            .conn
            .query_row(
                "SELECT through_seq FROM propagation_peer_cursor WHERE peer_dest = ?1",
                [&peer_dest[..]],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// `PROP-PEER-CURSOR`: move the cursor of `peer_dest` to `through_seq`.
    /// The cursor is a high-water mark and never moves backwards: a caller
    /// finishing an older page late cannot rewind it.
    pub fn propagation_peer_cursor_advance(
        &self,
        peer_dest: &[u8; ADDRESS_LEN],
        through_seq: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO propagation_peer_cursor (peer_dest, through_seq) VALUES (?1, ?2) \
             ON CONFLICT(peer_dest) DO UPDATE SET \
             through_seq = MAX(through_seq, excluded.through_seq)",
            rusqlite::params![&peer_dest[..], through_seq],
        )?;
        Ok(())
    }

    /// All queued messages for the recipient, FIFO by receipt time
    /// (oldest first: the delivery order on pull).
    ///
    /// SEC-14: decrypts each row's payload via `open_propagation_payload`; an
    /// unsealed payload under a DEK is `StoreError::Decrypt`.
    pub fn propagation_list_for_dest(&self, dest_hash: &[u8]) -> Result<Vec<PropagationEntry>> {
        self.propagation_list_for_dest_limited(dest_hash, 0)
    }

    /// [`Self::propagation_list_for_dest`], but no more than `limit` rows
    /// (`0` = no limit).
    ///
    /// `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: the query has a `payload` column,
    /// so every extra row is an envelope body loaded
    /// into memory and decrypted. The `node_loop` caller needs no more of them than
    /// `max_concurrent_deliveries` allows, and the pickup tick runs
    /// every half second, so "read everything and take four"
    /// cost a whole queue on every tick.
    ///
    /// `LIMIT` is applied **inside the SQL**, not as a cut after collection: otherwise
    /// SQLite would still load all the blobs, and the change would be cosmetic.
    /// The order is unchanged (FIFO by receipt time), so the limit cuts
    /// the tail, not the middle, and the head of the queue is taken whole.
    pub fn propagation_list_for_dest_limited(
        &self,
        dest_hash: &[u8],
        limit: usize,
    ) -> Result<Vec<PropagationEntry>> {
        struct RawProp {
            transient_id: Vec<u8>,
            dest_hash: Vec<u8>,
            payload: Vec<u8>,
            received_at_ms: i64,
            msg_size: i64,
            stamp_value: Option<i64>,
        }
        // `0` ⇒ no limit: `LIMIT -1` is SQLite's standard form for "all".
        let sql_limit: i64 = if limit == 0 {
            -1
        } else {
            limit.try_into().unwrap_or(i64::MAX)
        };
        let raw: Vec<RawProp> = {
            let mut stmt = self.conn.prepare(
                "SELECT transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value \
                 FROM propagation_queue WHERE dest_hash = ?1 \
                 ORDER BY received_at_ms ASC, transient_id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![dest_hash, sql_limit], |r| {
                Ok(RawProp {
                    transient_id: r.get(0)?,
                    dest_hash: r.get(1)?,
                    payload: r.get(2)?,
                    received_at_ms: r.get(3)?,
                    msg_size: r.get(4)?,
                    stamp_value: r.get(5)?,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        self.keep_readable(raw, |r| {
            Ok(PropagationEntry {
                payload: self.open_propagation_payload(&r.payload)?,
                transient_id: r.transient_id,
                dest_hash: r.dest_hash,
                received_at_ms: r.received_at_ms,
                msg_size: r.msg_size,
                stamp_value: r.stamp_value,
            })
        })
    }

    /// `PKT-F10d` G1: the recipient's queue index — `(transient_id, msg_size)`
    /// **without decrypting bodies**. This is the answer to the client's `/get` list:
    /// [`Self::propagation_list_for_dest`] would have to decrypt the whole queue
    /// just to get two numbers per record.
    ///
    /// Order is by size **ascending** (port of `LXMRouter.py:1444`,
    /// `available_messages.sort(key=lambda e: e[1])`): small ones go first,
    /// so one heavy transfer does not block the whole sync. On equal
    /// size, it is ordered by `transient_id`, otherwise SQLite would decide the order.
    ///
    /// `limit = 0` ⇒ no limit. Rows whose `transient_id` is not the
    /// width the live ingest writes (16 bytes, the first bytes of
    /// `SHA-256(envelope)`) are **skipped**: the sync protocol encodes ids
    /// at a fixed width, and it could not send such a row anyway.
    /// Legacy 32-byte ids from the dead batch path (`min_lxmf::transient_id`)
    /// were recomputed by the one-shot `0026_propagation_transient_id_cutover`, so
    /// a non-zero `skipped_foreign_width` now means a new producer
    /// of foreign width, not an old DB.
    pub fn propagation_index_for_dest(
        &self,
        dest_hash: &[u8],
        transient_id_len: usize,
        limit: usize,
    ) -> Result<PropagationIndex> {
        // AUDIT-4: the width filter and the limit live in SQL, so SQLite sorts
        // into a bounded top-N instead of materialising the whole queue of the
        // recipient (up to `max_queue_bytes_per_dest` of small envelopes).
        // SQLite reads a negative LIMIT as "no limit".
        let sql_limit = if limit == 0 { -1 } else { limit as i64 };
        let width = transient_id_len as i64;
        let mut stmt = self.conn.prepare(
            "SELECT transient_id, msg_size FROM propagation_queue \
             WHERE dest_hash = ?1 AND length(transient_id) = ?2 \
             ORDER BY msg_size ASC, transient_id ASC LIMIT ?3",
        )?;
        let entries = stmt
            .query_map(params![dest_hash, width, sql_limit], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let skipped: i64 = self.conn.query_row(
            "SELECT count(*) FROM propagation_queue \
             WHERE dest_hash = ?1 AND length(transient_id) != ?2",
            params![dest_hash, width],
            |r| r.get(0),
        )?;
        Ok(PropagationIndex {
            entries,
            skipped_foreign_width: skipped as usize,
        })
    }

    /// `PKT-F10d` G1: fetch ONE envelope, but only if it is really
    /// addressed to `dest_hash`.
    ///
    /// The recipient check is **inside the SQL** (the same technique as
    /// `known_dest_forget_unverified` and `outbox_mark_dead_unless_queued`):
    /// otherwise a client naming a foreign `transient_id` would pull someone else's envelope,
    /// and forgetting the check would be possible in any of the callers.
    /// `Ok(None)` means there is no row or it belongs to someone else (we do not reveal which).
    pub fn propagation_get_for_dest(
        &self,
        transient_id: &[u8],
        dest_hash: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue \
                 WHERE transient_id = ?1 AND dest_hash = ?2",
                rusqlite::params![transient_id, dest_hash],
                |r| r.get(0),
            )
            .optional()?;
        match stored {
            None => Ok(None),
            Some(blob) => {
                let plain = self.open_propagation_payload(&blob)?;
                Ok(Some(plain))
            }
        }
    }

    /// `PROP-PEER-SYNC-DRIVER`: the whole envelope by its `transient_id`, for
    /// the push to a peer (design `PROP-PEER-SYNC`).
    ///
    /// No recipient argument, unlike [`Self::propagation_get_for_dest`], and
    /// that is deliberate rather than an oversight: there the id is named by a
    /// client over the wire, so the row has to be proved to be that client's;
    /// here the id comes from this node's own page of its own queue
    /// ([`Self::propagation_page_after`]) and there is no claimant to check.
    /// Nothing on the wire reaches this method.
    ///
    /// `Ok(None)` — the row went away between the page and the send (delivered
    /// and deleted by proof, evicted, or expired). The caller clears that row
    /// for the peer instead of sending it.
    pub fn propagation_body(&self, transient_id: &[u8]) -> Result<Option<Vec<u8>>> {
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue WHERE transient_id = ?1",
                [transient_id],
                |r| r.get(0),
            )
            .optional()?;
        match stored {
            None => Ok(None),
            Some(blob) => {
                let plain = self.open_propagation_payload(&blob)?;
                Ok(Some(plain))
            }
        }
    }

    /// Delete the row by `transient_id` (ack after confirmed delivery
    /// by the recipient — Explore D `have_transient_ids`). Returns `true` if
    /// the row was actually deleted.
    ///
    /// `PROP-SEEN-TABLE`: the deleted id is recorded in `propagation_seen` at
    /// `seen_at_ms` in the same transaction, so the same envelope uploaded
    /// again is recognised ([`Self::propagation_seen_contains`]). Only a row
    /// that was actually in the queue is recorded.
    pub fn propagation_delete(&self, transient_id: &[u8], seen_at_ms: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO propagation_seen (transient_id, seen_at_ms) \
             SELECT transient_id, ?2 FROM propagation_queue WHERE transient_id = ?1",
            rusqlite::params![transient_id, seen_at_ms],
        )?;
        let n = tx.execute(
            "DELETE FROM propagation_queue WHERE transient_id = ?1",
            [transient_id],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// `PROP-SEEN-TABLE`: has this envelope left the queue by the end of its
    /// life (delivered or expired) within the seen TTL. The live queue is a
    /// separate question ([`Self::propagation_contains`]); the ingest asks
    /// both.
    pub fn propagation_seen_contains(&self, transient_id: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM propagation_seen WHERE transient_id = ?1)",
            [transient_id],
            |r| r.get::<_, i64>(0),
        )? == 1)
    }

    /// `PROP-SEEN-TABLE`: forget seen ids older than `ttl_ms` relative to
    /// `now_ms`. Returns the number removed.
    pub fn propagation_seen_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        Ok(self.conn.execute(
            "DELETE FROM propagation_seen WHERE seen_at_ms < ?1",
            [cutoff],
        )?)
    }

    /// Whether the envelope is in the queue. Needed where insertion and eviction happen in
    /// one action (`PROP-EVICT-AFTER-ACCEPT-SILENT`): after
    /// [`Store::propagation_evict_to_fit`], "insert succeeded" no longer means
    /// "the envelope is stored" — the same call may have evicted it.
    pub fn propagation_contains(&self, transient_id: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM propagation_queue WHERE transient_id = ?1)",
            [transient_id],
            |r| r.get::<_, i64>(0),
        )? == 1)
    }

    /// TTL eviction: delete entries older than `ttl_ms` relative to `now_ms`
    /// (LXMF `MESSAGE_EXPIRY` = 30 days). Returns the number of deleted rows.
    ///
    /// `PROP-SEEN-TABLE`: the expired ids are recorded in `propagation_seen`
    /// at `now_ms` first, in the same transaction as the delete.
    pub fn propagation_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO propagation_seen (transient_id, seen_at_ms) \
             SELECT transient_id, ?2 FROM propagation_queue WHERE received_at_ms < ?1",
            rusqlite::params![cutoff, now_ms],
        )?;
        let n = tx.execute(
            "DELETE FROM propagation_queue WHERE received_at_ms < ?1",
            [cutoff],
        )?;
        tx.commit()?;
        Ok(n)
    }

    /// `PROP-NODE-STATS-ABSENT`: "how much is queued" in one query.
    ///
    /// Separate from [`Self::propagation_total_bytes`], not instead of it:
    /// that one counts ONE quantity and is called from the hot eviction path
    /// (`propagation_evict_to_fit`), this one counts four and is called from the GC tick.
    /// Merging them would mean running `COUNT(DISTINCT dest_hash)` on every
    /// envelope insert.
    ///
    /// `oldest_received_at_ms` = `None` on an empty queue (SQL `MIN` over
    /// zero rows is NULL), and this is different from "the oldest row arrived at
    /// epoch 0".
    pub fn propagation_stats(&self) -> Result<PropagationStats> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(msg_size), 0), COUNT(DISTINCT dest_hash), \
             MIN(received_at_ms) FROM propagation_queue",
            [],
            |r| {
                Ok(PropagationStats {
                    rows: r.get(0)?,
                    bytes: r.get(1)?,
                    dests: r.get(2)?,
                    oldest_received_at_ms: r.get(3)?,
                })
            },
        )?)
    }

    /// Total queue size in bytes (by the open `msg_size`, not by the sealed
    /// blobs — the operator sets the cap in terms of messages).
    pub fn propagation_total_bytes(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(SUM(msg_size), 0) FROM propagation_queue",
            [],
            |r| r.get(0),
        )?)
    }

    /// Evict the queue to fit the caps. Port of `LXMRouter.clean_message_store`
    /// (`LXMF/LXMRouter.py:1130-1170`): when the limit is exceeded, rows are sorted by
    /// **weight** `max(1, age_in_four_day_units) × size` and the heaviest are deleted
    /// until it fits. Old and large go first.
    ///
    /// Two deviations from the reference, both intentional:
    /// 1. **Per-recipient cap** (`max_per_dest_bytes`) is absent in LXMF.
    ///    Without it, a flood to ONE address evicts other messages across the whole queue;
    ///    with it, eviction stays inside the overflowing address.
    /// 2. `priority_weight` (LXMF `prioritised_list`) is not ported: we have no list
    ///    of priority addresses. If such a list appears, the multiplier comes back
    ///    here; the place for it in the formula is left open.
    ///
    /// Returns the number of deleted rows. `max_*_bytes <= 0` = cap disabled.
    pub fn propagation_evict_to_fit(
        &self,
        now_ms: i64,
        max_total_bytes: i64,
        max_per_dest_bytes: i64,
    ) -> Result<usize> {
        let mut removed = 0usize;

        // (1) Per-recipient cap — evict INSIDE the overflowing address.
        if max_per_dest_bytes > 0 {
            let over: Vec<Vec<u8>> = {
                let mut stmt = self.conn.prepare(
                    "SELECT dest_hash FROM propagation_queue \
                     GROUP BY dest_hash HAVING SUM(msg_size) > ?1",
                )?;
                let rows = stmt.query_map([max_per_dest_bytes], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for dest in over {
                removed += self.evict_heaviest(now_ms, max_per_dest_bytes, Some(&dest))?;
            }
        }

        // (2) Global cap — evict across the whole queue.
        if max_total_bytes > 0 {
            removed += self.evict_heaviest(now_ms, max_total_bytes, None)?;
        }
        Ok(removed)
    }

    /// Delete the heaviest rows (optionally only of one recipient),
    /// until the sum of `msg_size` is `<= budget_bytes`.
    fn evict_heaviest(
        &self,
        now_ms: i64,
        budget_bytes: i64,
        only_dest: Option<&[u8]>,
    ) -> Result<usize> {
        /// Four days in ms — the age unit in the LXMF weight
        /// (`(now - lxm_rcvd)/60/60/24/4`, seconds → days → four-day units).
        const AGE_UNIT_MS: f64 = 4.0 * 24.0 * 60.0 * 60.0 * 1000.0;

        // The sum first: this runs after every accepted envelope, and a queue
        // under its budget needs no rows read.
        let mut total: i64 = match only_dest {
            Some(d) => self.conn.query_row(
                "SELECT COALESCE(SUM(msg_size), 0) FROM propagation_queue WHERE dest_hash = ?1",
                [d],
                |r| r.get(0),
            )?,
            None => self.conn.query_row(
                "SELECT COALESCE(SUM(msg_size), 0) FROM propagation_queue",
                [],
                |r| r.get(0),
            )?,
        };
        if total <= budget_bytes {
            return Ok(0);
        }

        struct Row {
            tid: Vec<u8>,
            size: i64,
            weight: f64,
        }
        let mut rows: Vec<Row> = {
            let (sql, dest_param): (&str, Option<&[u8]>) = match only_dest {
                Some(d) => (
                    "SELECT transient_id, msg_size, received_at_ms FROM propagation_queue \
                     WHERE dest_hash = ?1",
                    Some(d),
                ),
                None => (
                    "SELECT transient_id, msg_size, received_at_ms FROM propagation_queue",
                    None,
                ),
            };
            let mut stmt = self.conn.prepare(sql)?;
            let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Row> {
                let size: i64 = r.get(1)?;
                let rcvd: i64 = r.get(2)?;
                let age_units = ((now_ms - rcvd) as f64 / AGE_UNIT_MS).max(1.0);
                Ok(Row {
                    tid: r.get(0)?,
                    size,
                    weight: age_units * size as f64,
                })
            };
            match dest_param {
                Some(d) => stmt
                    .query_map([d], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
                None => stmt
                    .query_map([], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            }
        };

        // Heaviest first; for equal weight by transient_id, otherwise the order
        // of deletion would depend on SQLite's output order (non-deterministic).
        rows.sort_by(|a, b| {
            b.weight
                .partial_cmp(&a.weight)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.tid.cmp(&b.tid))
        });

        let mut removed = 0usize;
        for row in rows {
            if total <= budget_bytes {
                break;
            }
            let n = self.conn.execute(
                "DELETE FROM propagation_queue WHERE transient_id = ?1",
                [&row.tid],
            )?;
            if n > 0 {
                total -= row.size;
                removed += 1;
            }
        }
        Ok(removed)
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

    /// Width of the live ingest (`ingest_propagation_envelope` — the first 16 bytes of
    /// `SHA-256(envelope)`); the sync protocol also addresses that width.
    fn tid16(byte: u8) -> Vec<u8> {
        vec![byte; 16]
    }

    /// TASK-303 STORE1-5: an envelope that does not decrypt no longer blocks
    /// its recipient's queue. It sat at the FIFO head, the listing failed,
    /// and the delivery tick gave up on the whole queue every time.
    #[test]
    fn an_unreadable_envelope_does_not_block_the_queue() {
        let path = std::env::temp_dir().join(format!(
            "min-store-t303-prop-{}-{:?}.db",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path, Some([0x3C; 32])).unwrap();
        assert!(s.propagation_store(&tid16(1), D1, b"bad", 1, None).unwrap());
        assert!(s
            .propagation_store(&tid16(2), D1, b"good", 2, None)
            .unwrap());
        s.conn
            .execute(
                "UPDATE propagation_queue SET payload = x'00' WHERE transient_id = ?1",
                [tid16(1)],
            )
            .unwrap();

        let head = s.propagation_list_for_dest_limited(D1, 2).unwrap();
        assert_eq!(head.len(), 1);
        assert_eq!(head[0].payload, b"good");
        assert_eq!(s.unreadable_rows_skipped(), 1);
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: the instrument is **a counter of bytes
    /// lifted across the API boundary**, not time.
    ///
    /// These are the very bytes the caller (`deliver_propagation_queue`, 500 ms tick)
    /// allocates and decrypts synchronously in `node_loop`; how many of them it then uses
    /// shows against the cap `max_concurrent_deliveries` = 4.
    /// The instrument boundary is stated: these are bytes leaving `Store`, not physical
    /// SQLite reads (pages may be in the page cache), but allocations and
    /// decryption are paid exactly here.
    #[test]
    fn limited_list_reads_only_the_head_of_the_queue() {
        const ENVELOPE_BYTES: usize = 256 * 1024;
        const QUEUED: usize = 5;
        const CAP: usize = 4;

        let s = Store::open_in_memory().unwrap();
        let body = vec![0x5A; ENVELOPE_BYTES];
        for i in 0..QUEUED {
            assert!(
                s.propagation_store(&tid16(i as u8), D1, &body, 1000 + i as i64, None)
                    .unwrap(),
                "scene: row {i} really landed in the queue"
            );
        }

        let whole = s.propagation_list_for_dest(D1).unwrap();
        let head = s.propagation_list_for_dest_limited(D1, CAP).unwrap();

        // Execution proof: both arms went through the query, not returned empty.
        assert_eq!(
            whole.len(),
            QUEUED,
            "without a limit the whole queue is read"
        );
        assert_eq!(head.len(), CAP, "with a limit — exactly the ceiling");

        let whole_bytes: usize = whole.iter().map(|e| e.payload.len()).sum();
        let head_bytes: usize = head.iter().map(|e| e.payload.len()).sum();
        assert_eq!(whole_bytes, QUEUED * ENVELOPE_BYTES);
        assert_eq!(head_bytes, CAP * ENVELOPE_BYTES);
        assert!(
            head_bytes < whole_bytes,
            "the limit must cut bytes, not only rows"
        );

        // The TAIL is cut: the FIFO head is taken whole and in the same order.
        assert_eq!(
            head.iter()
                .map(|e| e.transient_id.clone())
                .collect::<Vec<_>>(),
            whole
                .iter()
                .take(CAP)
                .map(|e| e.transient_id.clone())
                .collect::<Vec<_>>(),
            "the limited selection is a prefix of the full one, not another part of it"
        );

        // `0` stays "no limit" — the old caller relies on it.
        assert_eq!(
            s.propagation_list_for_dest_limited(D1, 0).unwrap().len(),
            QUEUED
        );
    }

    #[test]
    fn store_is_idempotent_by_transient_id() {
        let s = Store::open_in_memory().unwrap();
        assert!(s
            .propagation_store(&tid(1), D1, b"msg-1", 1000, Some(16))
            .unwrap());
        // Same transient_id — a duplicate, no-op.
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
        s.propagation_store(&tid(2), D1, b"second", 2000, None)
            .unwrap();
        s.propagation_store(&tid(1), D1, b"first", 1000, None)
            .unwrap();
        s.propagation_store(&tid(9), D2, b"other-dest", 1500, None)
            .unwrap();
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 2);
        // FIFO by received_at_ms.
        assert_eq!(list[0].payload, b"first");
        assert_eq!(list[1].payload, b"second");
        // D2 did not leak into D1's query result.
        assert_eq!(s.propagation_list_for_dest(D2).unwrap().len(), 1);
    }

    /// G1: the index returns the smallest first (port of LXMF's sort) and is cut
    /// by the limit. Bodies are not read — otherwise listing one queue would cost
    /// decryption of the whole queue.
    #[test]
    fn index_is_size_ascending_and_capped() {
        let s = Store::open_in_memory().unwrap();
        let big = vec![0u8; 3000];
        let mid = vec![0u8; 900];
        let small = vec![0u8; 50];
        s.propagation_store(&tid16(1), D1, &big, 1000, None)
            .unwrap();
        s.propagation_store(&tid16(2), D1, &small, 1001, None)
            .unwrap();
        s.propagation_store(&tid16(3), D1, &mid, 1002, None)
            .unwrap();
        s.propagation_store(&tid16(9), D2, &small, 1003, None)
            .unwrap();

        let idx = s.propagation_index_for_dest(D1, 16, 0).unwrap();
        assert_eq!(
            idx.entries.iter().map(|(_, sz)| *sz).collect::<Vec<_>>(),
            vec![50, 900, 3000],
            "small first"
        );
        assert_eq!(idx.entries[0].0, tid16(2));
        assert_eq!(idx.skipped_foreign_width, 0);
        // The other recipient's queue did not leak in.
        assert!(idx.entries.iter().all(|(t, _)| *t != tid16(9)));

        let capped = s.propagation_index_for_dest(D1, 16, 2).unwrap();
        assert_eq!(capped.entries.len(), 2);
        assert_eq!(capped.entries[0].0, tid16(2));
    }

    /// A row with a foreign `transient_id` width (the dead batch path wrote 32 bytes)
    /// does not reach sync: the protocol encodes ids at a fixed width.
    #[test]
    fn index_skips_foreign_transient_id_width() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(1), D1, b"legacy-32b-id", 1000, None)
            .unwrap();
        s.propagation_store(&tid16(2), D1, b"live-16b-id", 1001, None)
            .unwrap();
        let idx = s.propagation_index_for_dest(D1, 16, 0).unwrap();
        assert_eq!(idx.entries.len(), 1);
        assert_eq!(idx.entries[0].0, tid16(2));
        assert_eq!(
            idx.skipped_foreign_width, 1,
            "the skip is visible as a number, not as silence"
        );
    }

    /// `PROP-SYNC-LEGACY-TID`: migration 0026 recomputes the 32-byte
    /// `transient_id` of the dead batch path into the live 16 bytes, and the row becomes
    /// visible to sync.
    ///
    /// The expected id is computed HERE from the stored bytes by the live rule
    /// (`SHA-256(payload)[..16]`), not taken by truncating what was written —
    /// otherwise the check would be circular: it would only confirm that
    /// `substr` can cut. A match proves the migration's premise itself:
    /// the 32-byte id was the FULL hash of the same bytes, and the 16-byte one is its prefix.
    ///
    /// The control arm is [`index_skips_foreign_transient_id_width`] above: the same
    /// row placed into an already migrated DB (the migration is one-shot and is not
    /// re-run) stays invisible — `skipped_foreign_width = 1`,
    /// `entries = 1`. Here, after the recompute — `0` and `2`.
    #[test]
    fn migration_0026_recovers_legacy_transient_id_width() {
        use sha2::{Digest, Sha256};

        // Address of the post-0021 width: rows of another width were already removed
        // by the cutover 16→24.
        let dest = [0xC3u8; 24];
        let legacy_payload = b"legacy-batch-lxmf-wire".as_slice();
        let live_payload = b"live-envelope".as_slice();
        let legacy_tid_32 = Sha256::digest(legacy_payload).to_vec(); // min_lxmf::transient_id
        let live_tid_16 = Sha256::digest(live_payload)[..16].to_vec(); // live ingest
        let recovered_tid_16 = Sha256::digest(legacy_payload)[..16].to_vec();
        assert_eq!(legacy_tid_32.len(), 32);

        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-prop0026-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let _ = std::fs::remove_file(&path);

        // A DB left by the previous binary: schema is exactly v25, and the queue holds both
        // widths. The old schema is built from `MIGRATIONS`, not from a copy of the SQL —
        // a copy would silently drift from reality.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 25) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )
                .unwrap();
            }
            for (tid, payload) in [
                (&legacy_tid_32, legacy_payload),
                (&live_tid_16, live_payload),
            ] {
                conn.execute(
                    "INSERT INTO propagation_queue \
                     (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                     VALUES (?1, ?2, ?3, 1000, ?4, NULL)",
                    rusqlite::params![tid, dest, payload, payload.len() as i64],
                )
                .unwrap();
            }
        }

        // Opening with live code = running migration 0026.
        let store = Store::open(&path, None).unwrap();
        let idx = store.propagation_index_for_dest(&dest, 16, 0).unwrap();
        assert_eq!(
            idx.skipped_foreign_width, 0,
            "after recount no invisible rows remain in sync"
        );
        assert_eq!(
            idx.entries.len(),
            2,
            "BOTH records are visible, not only the live one"
        );
        let ids: Vec<Vec<u8>> = idx.entries.iter().map(|(t, _)| t.clone()).collect();
        assert!(
            ids.contains(&recovered_tid_16),
            "the restored id = SHA-256(stored bytes)[..16], as in the live ingest"
        );
        assert!(ids.contains(&live_tid_16));
        // The envelope is fetched by the recovered id — the id is not merely "the right
        // length"; it addresses the same row.
        assert_eq!(
            store
                .propagation_get_for_dest(&recovered_tid_16, &dest)
                .unwrap()
                .as_deref(),
            Some(legacy_payload)
        );
        let _ = std::fs::remove_file(&path);
    }

    /// The envelope can only be fetched by YOUR OWN address: naming a foreign
    /// `transient_id` is not enough (the check is in SQL).
    #[test]
    fn get_for_dest_refuses_someone_elses_envelope() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid16(1), D1, b"for-d1", 1000, None)
            .unwrap();
        assert_eq!(
            s.propagation_get_for_dest(&tid16(1), D1)
                .unwrap()
                .as_deref(),
            Some(&b"for-d1"[..])
        );
        assert!(
            s.propagation_get_for_dest(&tid16(1), D2).unwrap().is_none(),
            "a foreign address does not open the envelope"
        );
        assert!(s.propagation_get_for_dest(&tid16(7), D1).unwrap().is_none());
    }

    /// SEC-14: a single fetch decrypts the same way as a list fetch —
    /// otherwise sync would hand the recipient a sealed blob instead of the envelope.
    #[test]
    fn get_for_dest_opens_sealed_payload() {
        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-propget-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let store = Store::open(&path, Some([0x5A; 32])).unwrap();
        store
            .propagation_store(&tid16(1), D1, b"sealed-envelope", 1000, None)
            .unwrap();
        assert_eq!(
            store
                .propagation_get_for_dest(&tid16(1), D1)
                .unwrap()
                .as_deref(),
            Some(&b"sealed-envelope"[..])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delete_acks_one_and_reports_presence() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(1), D1, b"x", 1000, None).unwrap();
        assert!(s.propagation_delete(&tid(1), 2000).unwrap());
        assert!(s.propagation_list_for_dest(D1).unwrap().is_empty());
        // Repeated delete — nothing to delete.
        assert!(!s.propagation_delete(&tid(1), 3000).unwrap());
    }

    /// SEC-14: payload is sealed at rest when a DEK is present. Check that
    /// the raw SELECT returns the MNK1 marker (sealed format), while
    /// `propagation_list_for_dest` still returns the open plaintext.
    #[test]
    fn sec14_payload_sealed_at_rest_with_dek() {
        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-sec14-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let store = Store::open(&path, Some([0x88; 32])).unwrap();
        store
            .propagation_store(&tid(1), D1, b"secret-lxmf-bytes", 1000, None)
            .unwrap();
        // Read-back via the API — open.
        let list = store.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].payload, b"secret-lxmf-bytes");
        // Raw read-back from the DB — sealed (MNK1 marker).
        let raw_blob: Vec<u8> = store
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue WHERE transient_id = ?1",
                [tid(1)],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            min_crypto::at_rest::is_sealed(&raw_blob),
            "payload must be sealed (MNK1 marker), got {:?}",
            &raw_blob[..raw_blob.len().min(8)]
        );
        // msg_size — the size of the OPEN payload, not of the sealed blob.
        assert_eq!(list[0].msg_size, b"secret-lxmf-bytes".len() as i64);
        let _ = std::fs::remove_file(&path);
    }

    /// SEC-14: an unsealed payload under a DEK is refused, not migrated
    /// (TASK-174).
    #[test]
    fn sec14_unsealed_payload_under_a_dek_is_refused() {
        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-sec14-unsealed-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let store = Store::open(&path, Some([0x77; 32])).unwrap();
        store
            .propagation_store(&tid(1), D1, b"payload", 1000, None)
            .unwrap();
        assert_eq!(
            store.propagation_list_for_dest(D1).unwrap()[0].payload,
            b"payload",
            "control"
        );
        store
            .conn
            .execute(
                "UPDATE propagation_queue SET payload = ?1 WHERE transient_id = ?2",
                rusqlite::params![b"planted".to_vec(), tid(1)],
            )
            .unwrap();
        assert!(matches!(
            store.propagation_list_for_dest(D1),
            Err(crate::StoreError::Decrypt)
        ));
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gc_evicts_only_expired() {
        let s = Store::open_in_memory().unwrap();
        let now = 1_000_000i64;
        let ttl = 30 * 24 * 60 * 60 * 1000i64; // 30 days in ms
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

    #[test]
    fn caps_disabled_by_zero_keep_everything() {
        let s = Store::open_in_memory().unwrap();
        for i in 0..5u8 {
            s.propagation_store(&tid(i), D1, &vec![i; 1000], 1000 + i as i64, None)
                .unwrap();
        }
        assert_eq!(s.propagation_total_bytes().unwrap(), 5000);
        assert_eq!(s.propagation_evict_to_fit(2000, 0, 0).unwrap(), 0);
        assert_eq!(s.propagation_list_for_dest(D1).unwrap().len(), 5);
    }

    #[test]
    fn total_cap_evicts_heaviest_first() {
        // Same size ⇒ the weight decides: the oldest goes first
        // (port of `LXMRouter.get_weight` — age × size).
        let s = Store::open_in_memory().unwrap();
        let day = 24 * 60 * 60 * 1000i64;
        let now = 100 * day;
        s.propagation_store(&tid(1), D1, &vec![1; 1000], now - 40 * day, None)
            .unwrap(); // oldest
        s.propagation_store(&tid(2), D1, &vec![2; 1000], now - 20 * day, None)
            .unwrap();
        s.propagation_store(&tid(3), D1, &vec![3; 1000], now - day, None)
            .unwrap(); // newest

        let removed = s.propagation_evict_to_fit(now, 2000, 0).unwrap();
        assert_eq!(removed, 1, "one row was enough to fit under the ceiling");
        let left: Vec<_> = s
            .propagation_list_for_dest(D1)
            .unwrap()
            .into_iter()
            .map(|e| e.transient_id)
            .collect();
        assert!(!left.contains(&tid(1)), "the oldest was evicted");
        assert!(left.contains(&tid(2)) && left.contains(&tid(3)));
        assert!(s.propagation_total_bytes().unwrap() <= 2000);
    }

    #[test]
    fn size_outweighs_age_at_equal_age() {
        // With equal age the weight = size ⇒ the large one goes.
        let s = Store::open_in_memory().unwrap();
        let now = 10_000_000i64;
        s.propagation_store(&tid(1), D1, &vec![1; 5000], now - 1000, None)
            .unwrap();
        s.propagation_store(&tid(2), D1, &vec![2; 500], now - 1000, None)
            .unwrap();

        assert_eq!(s.propagation_evict_to_fit(now, 1000, 0).unwrap(), 1);
        let left = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(
            left[0].transient_id,
            tid(2),
            "the large one evicted, the small one alive"
        );
    }

    #[test]
    fn age_counts_in_four_day_units() {
        // TASK-263: LXMF weighs age in units of four days. A three-day-old
        // message is still at the floor weight 1, so a fresh one twice its
        // size is heavier; counted in days, the old one would be.
        let s = Store::open_in_memory().unwrap();
        let day = 24 * 60 * 60 * 1000i64;
        let now = 100 * day;
        s.propagation_store(&tid(1), D1, &vec![1; 1000], now - 3 * day, None)
            .unwrap();
        s.propagation_store(&tid(2), D1, &vec![2; 2000], now, None)
            .unwrap();

        assert_eq!(s.propagation_evict_to_fit(now, 2000, 0).unwrap(), 1);
        let left = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].transient_id, tid(1), "the fresh, larger one goes");
    }

    #[test]
    fn per_dest_cap_does_not_touch_other_recipients() {
        // A flood to ONE address must not evict another queue — exactly what
        // is absent in LXMF (there is only a global cap).
        let s = Store::open_in_memory().unwrap();
        let now = 10_000_000i64;
        for i in 0..4u8 {
            s.propagation_store(
                &tid(i),
                D1,
                &vec![i; 1000],
                now - 1000 * (i as i64 + 1),
                None,
            )
            .unwrap();
        }
        s.propagation_store(&tid(200), D2, b"victim", now - 500, None)
            .unwrap();

        let removed = s.propagation_evict_to_fit(now, 0, 2000).unwrap();
        assert_eq!(removed, 2, "the overfull address squeezed to the ceiling");
        assert_eq!(s.propagation_list_for_dest(D1).unwrap().len(), 2);
        assert_eq!(
            s.propagation_list_for_dest(D2).unwrap().len(),
            1,
            "a foreign queue untouched"
        );
    }

    /// `PROP-NODE-STATS-ABSENT`: the snapshot answers "how much is stored" and
    /// distinguishes an empty queue from a queue with epoch 0.
    #[test]
    fn stats_answer_how_much_is_queued() {
        use crate::propagation::PropagationStats;
        let store = Store::open_in_memory().unwrap();
        assert_eq!(
            store.propagation_stats().unwrap(),
            PropagationStats {
                rows: 0,
                bytes: 0,
                dests: 0,
                oldest_received_at_ms: None,
            },
            "on an empty queue `oldest` = None, not 0"
        );

        store
            .propagation_store(&tid16(1), D1, &[0u8; 100], 5_000, None)
            .unwrap();
        store
            .propagation_store(&tid16(2), D1, &[0u8; 30], 7_000, None)
            .unwrap();
        store
            .propagation_store(&tid16(3), D2, &[0u8; 7], 3_000, None)
            .unwrap();
        // A duplicate by transient_id is not counted twice.
        store
            .propagation_store(&tid16(3), D2, &[0u8; 7], 9_000, None)
            .unwrap();

        // Four quantities that are certainly different numbers — swapped
        // columns are visible, not masking each other.
        assert_eq!(
            store.propagation_stats().unwrap(),
            PropagationStats {
                rows: 3,
                bytes: 137,
                dests: 2,
                oldest_received_at_ms: Some(3_000),
            }
        );
    }

    /// `seen_at_ms` of one seen row, read by SQL: the API answers only
    /// "is it there", and these tests also check WHEN it was recorded.
    fn seen_at(s: &Store, transient_id: &[u8]) -> Option<i64> {
        use rusqlite::OptionalExtension;
        s.conn
            .query_row(
                "SELECT seen_at_ms FROM propagation_seen WHERE transient_id = ?1",
                [transient_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-{tag}-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }

    /// `PROP-SEEN-TABLE` risk R5: the table stores the id and a time, and
    /// nothing that says who sent it, to whom, or from which peer.
    #[test]
    fn seen_table_has_exactly_two_columns() {
        let s = Store::open_in_memory().unwrap();
        let columns: Vec<String> = {
            let mut stmt = s
                .conn
                .prepare("SELECT name FROM pragma_table_info('propagation_seen') ORDER BY cid")
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert_eq!(
            columns,
            vec!["transient_id".to_string(), "seen_at_ms".to_string()],
            "a new column here is provenance on disk — see risk R5 of the plan"
        );
    }

    #[test]
    fn delete_records_the_deleted_id_as_seen() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid16(1), D1, b"x", 1000, None)
            .unwrap();
        assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());

        assert!(s.propagation_delete(&tid16(1), 5_000).unwrap());
        assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
        assert_eq!(seen_at(&s, &tid16(1)), Some(5_000));

        // An id the queue never held is not recorded: seen means "left THIS
        // queue", not "someone mentioned it".
        assert!(!s.propagation_delete(&tid16(2), 6_000).unwrap());
        assert!(!s.propagation_seen_contains(&tid16(2)).unwrap());
    }

    #[test]
    fn gc_records_expired_ids_as_seen_and_leaves_fresh_ones_alone() {
        let s = Store::open_in_memory().unwrap();
        let now = 100_000_000i64;
        let ttl = 1_000_000i64;
        s.propagation_store(&tid16(1), D1, b"old", now - ttl - 1, None)
            .unwrap();
        s.propagation_store(&tid16(2), D1, b"fresh", now - 1, None)
            .unwrap();

        assert_eq!(s.propagation_gc(now, ttl).unwrap(), 1);
        assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
        assert_eq!(
            seen_at(&s, &tid16(1)),
            Some(now),
            "seen time is the moment the row left, not when it arrived"
        );
        assert!(
            !s.propagation_seen_contains(&tid16(2)).unwrap(),
            "a row still in the queue is not seen"
        );
    }

    /// The deviation from LXMF: the caps push a row out without recording it.
    #[test]
    fn eviction_records_nothing() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid16(1), D1, &[0u8; 100], 1000, None)
            .unwrap();
        assert_eq!(s.propagation_evict_to_fit(2000, 1, 0).unwrap(), 1);
        assert!(!s.propagation_contains(&tid16(1)).unwrap());
        assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());
    }

    #[test]
    fn seen_gc_forgets_older_than_ttl_and_keeps_younger() {
        let s = Store::open_in_memory().unwrap();
        let now = 100_000_000i64;
        let ttl = 1_000_000i64;
        for (byte, seen_at_ms) in [(1u8, now - ttl - 1), (2, now - ttl), (3, now - 1)] {
            s.propagation_store(&tid16(byte), D1, b"x", 1000, None)
                .unwrap();
            assert!(s.propagation_delete(&tid16(byte), seen_at_ms).unwrap());
        }

        assert_eq!(s.propagation_seen_gc(now, ttl).unwrap(), 1);
        assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());
        assert!(
            s.propagation_seen_contains(&tid16(2)).unwrap(),
            "exactly TTL old is kept, same boundary as the queue GC"
        );
        assert!(s.propagation_seen_contains(&tid16(3)).unwrap());
    }

    /// The reason for a durable table (decision 2026-09-08): an in-memory
    /// set would forget everything on restart.
    #[test]
    fn seen_survives_reopening_the_database() {
        let path = temp_db_path("prop-seen-reopen");
        {
            let s = Store::open(&path, None).unwrap();
            s.propagation_store(&tid16(1), D1, b"x", 1000, None)
                .unwrap();
            assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
        }
        let s = Store::open(&path, None).unwrap();
        assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
        assert_eq!(seen_at(&s, &tid16(1)), Some(2000));
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// Upgrade from v31: queued rows survive, the seen table starts empty.
    #[test]
    fn migration_0032_keeps_the_queue_and_starts_seen_empty() {
        let path = temp_db_path("prop0032");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 31) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO propagation_queue \
                 (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                 VALUES (?1, ?2, ?3, 1000, 3, NULL)",
                rusqlite::params![tid16(1), D1, b"old"],
            )
            .unwrap();
        }

        let s = Store::open(&path, None).unwrap();
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1, "the queued row survived the upgrade");
        assert_eq!(list[0].payload, b"old");
        let seen_rows: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM propagation_seen", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seen_rows, 0);
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    const PEER: [u8; min_identity::ADDRESS_LEN] = [0xE1; min_identity::ADDRESS_LEN];

    fn rowid_of(s: &Store, transient_id: &[u8]) -> i64 {
        s.conn
            .query_row(
                "SELECT rowid FROM propagation_queue WHERE transient_id = ?1",
                [transient_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn page_ids(page: &[(i64, Vec<u8>)]) -> Vec<Vec<u8>> {
        page.iter().map(|(_, t)| t.clone()).collect()
    }

    /// `PROP-PEER-CURSOR` (plan step 4, arm a): SQLite hands a new row the
    /// rowid of a deleted maximum row, so a rowid cursor would never offer it.
    /// The receipt sequence does not go back.
    #[test]
    fn a_row_inserted_after_the_maximum_is_deleted_is_after_the_cursor() {
        let s = Store::open_in_memory().unwrap();
        for byte in 1..=3u8 {
            assert!(s
                .propagation_store(&tid16(byte), D1, b"x", 1000 + byte as i64, None)
                .unwrap());
        }
        let page = s.propagation_page_after(0, 0).unwrap();
        assert_eq!(page_ids(&page), vec![tid16(1), tid16(2), tid16(3)]);
        let through = page.last().unwrap().0;
        s.propagation_peer_cursor_advance(&PEER, through).unwrap();

        let max_rowid = rowid_of(&s, &tid16(3));
        assert!(s.propagation_delete(&tid16(3), 2000).unwrap());
        assert!(s
            .propagation_store(&tid16(4), D1, b"y", 3000, None)
            .unwrap());
        assert_eq!(
            rowid_of(&s, &tid16(4)),
            max_rowid,
            "control: SQLite reused the deleted maximum's rowid — a rowid \
             cursor would skip this row"
        );

        let cursor = s.propagation_peer_cursor(&PEER).unwrap();
        assert_eq!(cursor, through);
        let after = s.propagation_page_after(cursor, 0).unwrap();
        assert_eq!(page_ids(&after), vec![tid16(4)]);
        assert!(after[0].0 > cursor);
    }

    /// Receipt order, not wall-clock order: a row stamped "in the past" (the
    /// clock jumped back) still comes after the rows received before it.
    #[test]
    fn page_after_follows_receipt_order_and_honours_the_limit() {
        let s = Store::open_in_memory().unwrap();
        for (byte, received_at_ms) in [(1u8, 5000i64), (2, 3000), (3, 1000)] {
            s.propagation_store(&tid16(byte), D1, b"x", received_at_ms, None)
                .unwrap();
        }
        // A repeat of a queued id is not a new receipt.
        assert!(!s
            .propagation_store(&tid16(1), D1, b"x", 6000, None)
            .unwrap());

        let all = s.propagation_page_after(0, 0).unwrap();
        assert_eq!(page_ids(&all), vec![tid16(1), tid16(2), tid16(3)]);
        assert!(all.windows(2).all(|w| w[0].0 < w[1].0));

        let head = s.propagation_page_after(0, 2).unwrap();
        assert_eq!(page_ids(&head), vec![tid16(1), tid16(2)]);
        let rest = s.propagation_page_after(head[1].0, 0).unwrap();
        assert_eq!(page_ids(&rest), vec![tid16(3)]);
    }

    #[test]
    fn cursor_starts_at_zero_and_never_moves_backwards() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 0);
        s.propagation_peer_cursor_advance(&PEER, 5).unwrap();
        s.propagation_peer_cursor_advance(&PEER, 3).unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 5);
        s.propagation_peer_cursor_advance(&PEER, 9).unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 9);
        let other = [0xE2; min_identity::ADDRESS_LEN];
        assert_eq!(
            s.propagation_peer_cursor(&other).unwrap(),
            0,
            "cursors are per peer"
        );
    }

    /// Plan step 4, arm b: the cursor and the counter are on disk.
    #[test]
    fn cursor_and_sequence_survive_reopening_the_database() {
        let path = temp_db_path("prop-cursor-reopen");
        let through = {
            let s = Store::open(&path, None).unwrap();
            s.propagation_store(&tid16(1), D1, b"x", 1000, None)
                .unwrap();
            let seq = s.propagation_page_after(0, 0).unwrap()[0].0;
            s.propagation_peer_cursor_advance(&PEER, seq).unwrap();
            // Delete the only row: after reopening, only the counter knows
            // which numbers were already handed out.
            assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
            seq
        };
        let s = Store::open(&path, None).unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), through);
        s.propagation_store(&tid16(2), D1, b"y", 3000, None)
            .unwrap();
        let after = s.propagation_page_after(through, 0).unwrap();
        assert_eq!(page_ids(&after), vec![tid16(2)]);
        assert!(after[0].0 > through);
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// Plan step 4, arm c: upgrade from v32 numbers the rows already queued,
    /// uniquely and in rowid order, and new rows continue after them.
    #[test]
    fn migration_0033_backfills_unique_increasing_sequence_numbers() {
        let path = temp_db_path("prop0033");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 32) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )
                .unwrap();
            }
            for byte in 1..=3u8 {
                conn.execute(
                    "INSERT INTO propagation_queue \
                     (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                     VALUES (?1, ?2, ?3, ?4, 1, NULL)",
                    rusqlite::params![tid16(byte), D1, b"x", 5000 - byte as i64],
                )
                .unwrap();
            }
            // A gap in the rowids, as a delivered row leaves behind.
            conn.execute(
                "DELETE FROM propagation_queue WHERE transient_id = ?1",
                [tid16(2)],
            )
            .unwrap();
        }

        let s = Store::open(&path, None).unwrap();
        let null_seq: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM propagation_queue WHERE ingest_seq IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(null_seq, 0, "every queued row got a number");
        let all = s.propagation_page_after(0, 0).unwrap();
        assert_eq!(page_ids(&all), vec![tid16(1), tid16(3)], "rowid order");
        assert!(all[0].0 < all[1].0, "unique and increasing");

        s.propagation_store(&tid16(4), D1, b"y", 1, None).unwrap();
        let after = s.propagation_page_after(all[1].0, 0).unwrap();
        assert_eq!(
            page_ids(&after),
            vec![tid16(4)],
            "a new row continues after the backfilled numbers"
        );
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// `PROP-PEER-SYNC-DRIVER`: the page gives ids, and the push needs the
    /// bytes those ids name — the same bytes that were stored, whatever the
    /// payload is sealed with at rest.
    #[test]
    fn a_body_comes_back_by_id_alone_and_vanishes_with_its_row() {
        let s = Store::open_in_memory().unwrap();
        let envelope = b"\xc0 an opaque envelope, byte for byte";
        s.propagation_store(&tid16(1), D1, envelope, 1000, None)
            .unwrap();
        s.propagation_store(&tid16(2), D2, b"another", 1001, None)
            .unwrap();

        assert_eq!(
            s.propagation_body(&tid16(1)).unwrap().as_deref(),
            Some(&envelope[..]),
            "the body of a queued row comes back whole"
        );
        assert_eq!(
            s.propagation_body(&tid16(2)).unwrap().as_deref(),
            Some(&b"another"[..]),
            "control: the other row answers too, so the miss below is the row \
             and not the method"
        );
        assert_eq!(
            s.propagation_body(&tid16(9)).unwrap(),
            None,
            "an id that was never queued has no body"
        );

        assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
        assert_eq!(
            s.propagation_body(&tid16(1)).unwrap(),
            None,
            "a row deleted between the page and the send has no body to push"
        );
    }

    /// TASK-262 (STORE1-3): a failed read of the queue size is an error, not
    /// an empty queue — the eviction budget is checked against this number.
    #[test]
    fn total_bytes_read_error_is_an_error_not_zero() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.propagation_total_bytes().unwrap(), 0);
        s.conn.execute("DROP TABLE propagation_queue", []).unwrap();
        assert!(s.propagation_total_bytes().is_err());
    }
}
