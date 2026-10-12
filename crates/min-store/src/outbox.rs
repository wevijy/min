// SPDX-License-Identifier: Apache-2.0
//! Outbox: outgoing messages with delivery tracking.
//!
//! States:
//! - `pending`           — waiting for the first or next attempt (`next_attempt_at_ms`).
//! - `in_flight`         — sent, waiting for PROOF.
//! - `delivered_packet`  — Packet-PROOF received (Layer-3).
//! - `delivered_lxmf`    — LXMF-PROOF received (app-level, the final 'delivered').
//! - `stored_on_node`    — propagation node accepted the envelope for STORAGE.
//!   (`PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`). Not a delivery: the recipient will pick up
//!   the envelope with its own sync, and the sender never learns that it did so at all:
//!   the node wipes the record by delete-on-proof, and there is no return channel to the
//!   uploader. Terminal in the sense of 'do not re-upload', and nothing more.
//! - `dead`              — MAX_ATTEMPTS exhausted, manual resurrect required.
//!
//! Transitions:
//!   pending → in_flight (claim_due)
//!   in_flight → pending (mark_failed with Some(next_attempt_at))
//!   in_flight → dead    (mark_failed with None)
//!   in_flight → delivered_packet → delivered_lxmf
//!   in_flight → stored_on_node (node verdict `Accepted`; the offline-upload branch,
//!               never mixes with delivered_* in either direction)

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{cells, ReactionSide, Result, Store};

/// Full list of outbox columns, in the order expected by [`row_to_raw`]
/// (indices 0..=27). Single source for all five full-read SELECTs
/// (`get`/`get_by_send_id`/`list`/`list_pending`/`claim_due`). Previously
/// the string was copied verbatim; adding a column meant editing 5 places
/// in sync with `row_to_raw`. The lite path (`row_to_raw_lite`) selects
/// `length(image_bytes/file_bytes)` instead of the blobs and stays separate.
const OUTBOX_COLS: &str = "id, dest_hash, payload, status, attempts, created_at_ms, \
    next_attempt_at_ms, last_error, send_id, content, title, reply_quote, lxmf_timestamp_f64, \
    read_at_ms, CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, edit_content, edit_at_ms, \
    deleted_at_ms, image_bytes, CAST(image_type AS BLOB), file_name, file_bytes, expires_at_ms, waiting_peer_since_ms, payload_kind";

/// Delivery state of an outbox row; the module header lists the transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Waiting for the first or next attempt at `next_attempt_at_ms`.
    Pending,
    /// Sent, waiting for a PROOF until the ACK deadline in `next_attempt_at_ms`.
    InFlight,
    /// Packet-level PROOF received.
    DeliveredPacket,
    /// LXMF-level PROOF received: the final "delivered".
    DeliveredLxmf,
    /// The envelope sits on a propagation node. See the module header: this is NOT delivery,
    /// and this row will never be promoted to `DeliveredLxmf`: the offline path
    /// has no proof of hand-over to the recipient on the sender's side, by construction.
    StoredOnNode,
    /// Given up: no further attempt is scheduled, and only an explicit resend
    /// can revive the row.
    Dead,
    /// Unit 12 ('Favorites'): the row was created on this device and did NOT
    /// travel over the wire: a note to self. A separate status, not
    /// `DeliveredLxmf`, precisely because there was no delivery: rewriting someone else's
    /// status to save an enum variant is exactly the data lie the cycle
    /// removed in units 9 and 10. No queue engine sees it: all of them
    /// filter on `pending`/`in_flight` by an explicit list.
    Local,
    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: the message was written when no
    /// transport was enabled, i.e. the node was not running at all. Such a row has no frame,
    /// and there was nowhere for one to come from: only `node_loop` can build it,
    /// and it did not exist at the time of writing.
    ///
    /// A separate status, not `Pending`, for the same reason as `Local`:
    /// `pending` means 'frame built, waiting for an attempt', and all queue engines
    /// read it exactly that way. A row without a frame, once in `pending`,
    /// would be marked dead by the first pass (`process_outbox_row`,
    /// the empty-payload branch), so 'saved' would turn into 'not
    /// delivered' at the next startup. Only one caller drains such rows:
    /// the node's startup drain, which runs them through the normal
    /// send path.
    AwaitingTransport,
}

impl Status {
    /// Text stored in the `status` column.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::InFlight => "in_flight",
            Status::DeliveredPacket => "delivered_packet",
            Status::DeliveredLxmf => "delivered_lxmf",
            Status::StoredOnNode => "stored_on_node",
            Status::Dead => "dead",
            Status::Local => "local",
            Status::AwaitingTransport => "awaiting_transport",
        }
    }

    /// Inverse of [`Status::as_str`]; `None` for unknown text.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "in_flight" => Self::InFlight,
            "delivered_packet" => Self::DeliveredPacket,
            "delivered_lxmf" => Self::DeliveredLxmf,
            "stored_on_node" => Self::StoredOnNode,
            "dead" => Self::Dead,
            "local" => Self::Local,
            "awaiting_transport" => Self::AwaitingTransport,
            _ => return None,
        })
    }
}

/// `OUTBOX-PAYLOAD-KIND`: stored value of [`PayloadKind::Empty`].
///
/// These integers are also written as literals by the v30 backfill
/// (`migrations/0030_outbox_payload_kind.sql`), which SQL cannot tie to Rust
/// constants; `migration_backfills_payload_kind_like_the_retired_sniff` in
/// `lib.rs` reads the backfilled rows back through [`PayloadKind::from_i64`]
/// and goes red if the two sides disagree.
const PAYLOAD_KIND_EMPTY: i64 = 0;
/// Stored value of [`PayloadKind::DataPacket`].
const PAYLOAD_KIND_DATA_PACKET: i64 = 1;
/// Stored value of [`PayloadKind::RawLxmf`].
const PAYLOAD_KIND_RAW_LXMF: i64 = 2;
/// Stored value of [`PayloadKind::PropagationEnvelope`].
const PAYLOAD_KIND_PROPAGATION_ENVELOPE: i64 = 3;
/// Stored value of [`PayloadKind::SignedLxmf`].
const PAYLOAD_KIND_SIGNED_LXMF: i64 = 4;

/// `OUTBOX-PAYLOAD-KIND`: what the `payload` BLOB of an outbox row holds.
///
/// The column carries three different wire formats plus "nothing yet", and
/// the replay dispatch used to tell them apart by sniffing the bytes
/// (`payload[..ADDRESS_LEN] == dest_hash`, `parse_envelope_outer`). The sniff
/// was patched twice (`7c652fc`, `f6e318a`), each time after a form it did not
/// know was broadcast as a garbage packet. The writer knows what it stores, so
/// the writer records it; readers match on this and never on the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    /// No replayable wire: a path-miss row before resolution, a secure 1-1
    /// queue row (its frame lives in `retry_frame`), an awaiting-transport row,
    /// a local note. Also every row the v30 backfill could not read (sealed
    /// under the device DEK) — see `0030_outbox_payload_kind.sql`.
    Empty,
    /// Opportunistic single-packet `DataPacket` wire, replayable by broadcast.
    DataPacket,
    /// Raw signed LXMF wire sent to the recipient as a Resource over a Link.
    RawLxmf,
    /// Propagation envelope uploaded to a propagation node as a Resource.
    PropagationEnvelope,
    /// Signed LXMF wire the pair funnel seals on every send (TASK-170 §7.1),
    /// a replay after a restart too: what goes on the wire depends on the
    /// pair at the time of the send, so the row keeps the message, not a
    /// packet.
    SignedLxmf,
}

impl PayloadKind {
    /// Integer stored in the `payload_kind` column.
    pub fn as_i64(self) -> i64 {
        match self {
            PayloadKind::Empty => PAYLOAD_KIND_EMPTY,
            PayloadKind::DataPacket => PAYLOAD_KIND_DATA_PACKET,
            PayloadKind::RawLxmf => PAYLOAD_KIND_RAW_LXMF,
            PayloadKind::PropagationEnvelope => PAYLOAD_KIND_PROPAGATION_ENVELOPE,
            PayloadKind::SignedLxmf => PAYLOAD_KIND_SIGNED_LXMF,
        }
    }

    /// Inverse of [`PayloadKind::as_i64`]; `None` for an unknown value.
    pub fn from_i64(v: i64) -> Option<Self> {
        Some(match v {
            PAYLOAD_KIND_EMPTY => Self::Empty,
            PAYLOAD_KIND_DATA_PACKET => Self::DataPacket,
            PAYLOAD_KIND_RAW_LXMF => Self::RawLxmf,
            PAYLOAD_KIND_PROPAGATION_ENVELOPE => Self::PropagationEnvelope,
            PAYLOAD_KIND_SIGNED_LXMF => Self::SignedLxmf,
            _ => return None,
        })
    }
}

/// Level of a received PROOF, passed to [`Store::outbox_mark_delivered`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    /// Packet-level PROOF: `in_flight` becomes `delivered_packet`.
    Packet,
    /// LXMF-level PROOF: `in_flight` or `delivered_packet` becomes
    /// `delivered_lxmf`.
    Lxmf,
}

/// MSGR-DELIVERY: a row that went out without acknowledgement for longer than the ACK deadline.
/// Plain columns only: the query works while the device DEK is locked (background
/// re-send). See [`Store::outbox_due_unacked`].
#[derive(Debug, Clone)]
pub struct UnackedRow {
    /// Row id in the `outbox` table.
    pub id: i64,
    /// Destination address of the message.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Times the row has gone in flight so far.
    pub attempts: u32,
    /// Unix milliseconds the row was queued (moved to the resend moment by a
    /// resend).
    pub created_at_ms: i64,
    /// Public send identifier; `None` for rows added before schema v2.
    pub send_id: Option<String>,
    /// Whether a stored MLS frame exists. `false` ⇒ a retry requires re-encrypt from
    /// `content`, i.e. an unlocked DEK (after a session rotate, or for
    /// rows queued before the session was established).
    pub has_retry_frame: bool,
    /// What the row's `payload` holds: a [`PayloadKind::SignedLxmf`] row is
    /// sent and resent by the pair funnel, not by the delivery tick.
    pub payload_kind: PayloadKind,
}

/// One outgoing message as read back from the `outbox` table, with sealed
/// columns already opened.
#[derive(Debug, Clone)]
pub struct OutboxEntry {
    /// Row id in the `outbox` table; the key for the per-row setters.
    pub id: i64,
    /// Destination address of the message.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Stored wire bytes, to be read according to `payload_kind`.
    pub payload: Vec<u8>,
    /// `OUTBOX-PAYLOAD-KIND` (v30): what `payload` holds, as its writer said.
    pub payload_kind: PayloadKind,
    /// Delivery state of the row.
    pub status: Status,
    /// Times the row has gone in flight so far.
    pub attempts: u32,
    /// Unix milliseconds the row was queued (moved to the resend moment by a
    /// resend).
    pub created_at_ms: i64,
    /// Unix milliseconds of the next attempt for a `pending` row, or the ACK
    /// deadline for an `in_flight` one.
    pub next_attempt_at_ms: i64,
    /// Error text of the last failed attempt; cleared by a resend.
    pub last_error: Option<String>,
    /// Public send identifier (Stage-4 Phase 3a). `None` for
    /// legacy rows added before schema v2.
    pub send_id: Option<String>,
    /// Plaintext content/title (schema v3). `None` for legacy rows (< v3):
    /// the payload is sealed, so the text cannot be recovered from them.
    pub content: Option<Vec<u8>>,
    /// Plaintext title; `None` when the message has none or the row is legacy
    /// (< v3).
    pub title: Option<Vec<u8>>,
    /// MSGR-REPLY-persist (v7): snapshot of the quote for history rehydrate.
    /// Sealed under device DEK (Tier-2), like content/title.
    pub reply_quote: Option<Vec<u8>>,
    /// MSGR-READ (v8): sender-set LXMF wire timestamp (seconds, f64):
    /// the same as in `min_lxmf::build_*(timestamp=…)`. Identical on both
    /// sides ⇒ the key for comparison with the read-receipt cursor
    /// (`outbox_mark_read_to`). `None` for legacy/unset rows
    /// (mark_read_to skips such rows).
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-READ (v8): wall-clock moment the receipt was applied
    /// (UI status 'read'). `None` = not read.
    pub read_at_ms: Option<i64>,
    /// MSGR-REACT (v9): my own self-reaction to my outbox message.
    /// `None` = did not react / removed.
    pub reaction_mine_emoji: Option<String>,
    /// Unix milliseconds `reaction_mine_emoji` was set; `None` with it.
    pub reaction_mine_at_ms: Option<i64>,
    /// MSGR-REACT (v9): the peer's reaction to my outbox message.
    /// `None` = the peer did not react / removed it.
    pub reaction_theirs_emoji: Option<String>,
    /// Unix milliseconds `reaction_theirs_emoji` was set; `None` with it.
    pub reaction_theirs_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): new text if the author (us) edited their message.
    /// Sealed under device DEK. UI shows it in the bubble plus a label.
    pub edit_content: Option<Vec<u8>>,
    /// Wall-clock milliseconds of the applied edit; a later edit wins.
    /// `None` = the original.
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ this message was deleted by its author.
    /// UI draws a placeholder; the original `content` is kept until tombstone-wipe.
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17, bug-2): bytes of the outgoing picture. Sealed
    /// (Tier-2). `None` = no picture. One at a time (UX).
    pub image_bytes: Option<Vec<u8>>,
    /// MSGR-ATTACH persist (v17): format tag ('png'/...). Plain TEXT.
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): name of the outgoing file. Sealed. `None` = none.
    pub file_name: Option<Vec<u8>>,
    /// MSGR-FILE persist (v17): bytes of the outgoing file. Sealed. `None` = none.
    pub file_bytes: Option<Vec<u8>>,
    /// PROD-ANDROID-ATTACH-RAM: picture size in bytes. The full list takes it
    /// from the loaded blob's length; the lite list uses `length(image_bytes)`
    /// instead, without reading the blob. `None` = no picture.
    /// See [`Store::outbox_get_attachment`].
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: file size in bytes. See `image_size`.
    pub file_size: Option<u32>,
    /// MSGR-EPHEMERAL: expiry moment of THIS copy. MSGR-DELIVERY reads it,
    /// so that a retry restores the original `ttl_secs` and builds a byte-identical
    /// wire (otherwise the hash would change, and the recipient would lose the
    /// time-to-live). `None` in the lite query and in claim_due, where it is not needed.
    pub expires_at_ms: Option<i64>,
    /// `OFFLINE-WAIT-NOT-DURABLE`: the moment when the offline leg FIRST refused
    /// to build a hand-off for this row ('the recipient is unreachable and there is no one
    /// to hand the message to'). `None` = no such refusal happened.
    ///
    /// Do not read it apart from [`Self::status`]: this is by design, not a caveat.
    /// The mark is NOT cleared when a row moves to a terminal state. A delivered row
    /// may keep a non-empty mark, which is why 'waiting for the peer' is derived from
    /// the PAIR (status is not terminal AND the mark is set), not from the mark alone.
    /// The only transition that must clear it in place is 'hand-off is now being built',
    /// and there is exactly one such transition.
    pub waiting_peer_since_ms: Option<i64>,
}

/// PROD-STORE-TX: arguments of [`Store::outbox_insert_full`] (RORO; one call
/// instead of `outbox_insert_with_send_id` + 4 setters). All send-path call sites
/// pass `send_id`, so it is required (not an `Option`).
pub struct OutboxInsertFull<'a> {
    /// Public send identifier of the message.
    pub send_id: &'a str,
    /// Destination address of the message.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Wire bytes to store, of the kind `payload_kind` names.
    pub payload: &'a [u8],
    /// `OUTBOX-PAYLOAD-KIND`: what `payload` is. No default on purpose — every
    /// writer states it, because the replay dispatch trusts it blindly.
    pub payload_kind: PayloadKind,
    /// Plaintext title, if any.
    pub title: Option<&'a [u8]>,
    /// Plaintext content.
    pub content: &'a [u8],
    /// epoch milliseconds (the moment it was queued).
    pub now_ms: i64,
    /// Absolute unix milliseconds after which the row is deleted (ephemeral
    /// TTL); `None` = kept.
    pub expires_at_ms: Option<i64>,
    /// Snapshot of the quote this message replies to; `None` = not a reply.
    pub reply_quote: Option<&'a [u8]>,
    /// LXMF wire timestamp (seconds, f64): cursor for receipts.
    pub lxmf_timestamp_f64: Option<f64>,
    /// Bytes of the attached picture; `None` = no picture.
    pub image_bytes: Option<&'a [u8]>,
    /// Picture format tag ("png"/"jpg"/"webp"); `None` = no picture.
    pub image_type: Option<&'a str>,
    /// Name of the attached file; `None` = no file.
    pub file_name: Option<&'a [u8]>,
    /// Bytes of the attached file; `None` = no file.
    pub file_bytes: Option<&'a [u8]>,
}

impl Store {
    /// Insert a new outgoing message. Returns the row id.
    ///
    /// `OUTBOX-PAYLOAD-KIND`: `payload` is an opportunistic `DataPacket` wire
    /// ([`PayloadKind::DataPacket`]). Only tests call it; the send path uses
    /// [`Store::outbox_insert_full`], and any other kind goes through it or
    /// [`Store::outbox_update_payload`].
    pub fn outbox_insert(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        payload: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, payload)?;
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms, payload_kind) \
             VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4)",
            params![
                &dest_hash[..],
                sealed_payload,
                now_ms,
                PayloadKind::DataPacket.as_i64()
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Insert a new outgoing message with an explicit `send_id`, the key that
    /// correlates `NodeCommand::SendLxmf { send_id }` with its `SendReceipt`
    /// events. Only tests call it; the send path uses [`Store::outbox_insert_full`].
    /// `payload` is a `DataPacket` wire, as for [`Store::outbox_insert`].
    pub fn outbox_insert_with_send_id(
        &self,
        send_id: &str,
        dest_hash: [u8; ADDRESS_LEN],
        payload: &[u8],
        title: Option<&[u8]>,
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        // SEC-9: pre-seal all three blobs: if the Store is locked, make no
        // INSERT at all (warn+drop). The alternative (lazy seal inside params!)
        // would require a fallible `map`, and the params! macro does not support `?`.
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, payload)?;
        let sealed_content = self.seal_col(cells::OUTBOX_CONTENT, content)?;
        let sealed_title: Option<Vec<u8>> = match title {
            Some(t) => Some(self.seal_col(cells::OUTBOX_TITLE, t)?),
            None => None,
        };
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms, send_id, content, title, payload_kind) \
             VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4, ?5, ?6, ?7)",
            params![
                &dest_hash[..],
                sealed_payload,
                now_ms,
                send_id,
                sealed_content,
                sealed_title,
                PayloadKind::DataPacket.as_i64(),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// PROD-STORE-TX: atomic insert of an outgoing message together with all
    /// derived fields (expiry / reply-quote / wire timestamp / attachment)
    /// in one `INSERT`. Previously the send path did `outbox_insert_with_send_id` plus up to
    /// 4 separate UPDATE setters (each one an auto-commit), so a crash between them
    /// left a partial row. One `INSERT` is atomic by SQLite's guarantee.
    /// SEC-9: `seal_col(payload)` goes first ⇒ `Err(Locked)` BEFORE any write
    /// (the caller warns and fails, exactly as with `outbox_insert_with_send_id`). The status
    /// transition `pending→in_flight` remains a separate step (`outbox_promote_
    /// to_in_flight`): this is the state machine, not part of the atomic row creation
    /// (a crash before promote ⇒ the row is pending, which retries safely). An oversized
    /// attachment is silently dropped (both columns NULL); the message stays.
    pub fn outbox_insert_full(&self, a: OutboxInsertFull) -> Result<i64> {
        self.outbox_insert_row(a, Status::Pending)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: the same insert, but with the status
    /// [`Status::AwaitingTransport`]: the message was written without a single
    /// enabled transport, so it has no frame and cannot have one.
    ///
    /// Called NOT from `node_loop` but store-direct from the FFI side: the node does not
    /// exist at that moment. The model path is `outbox_insert_local_note`
    /// ('Favorites'), which is store-direct for exactly that reason.
    ///
    /// `payload` must be empty: the column is `NOT NULL`, and a not-yet-written frame has no
    /// wire bytes. Building a 'frame as if' here is forbidden: assembling one
    /// requires the recipient's public key and a live path.
    pub fn outbox_insert_awaiting_transport(&self, a: OutboxInsertFull) -> Result<i64> {
        self.outbox_insert_row(a, Status::AwaitingTransport)
    }

    fn outbox_insert_row(&self, a: OutboxInsertFull, status: Status) -> Result<i64> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, a.payload)?;
        let sealed_content = self.seal_col(cells::OUTBOX_CONTENT, a.content)?;
        let sealed_title: Option<Vec<u8>> = match a.title {
            Some(t) => Some(self.seal_col(cells::OUTBOX_TITLE, t)?),
            None => None,
        };
        let sealed_quote: Option<Vec<u8>> = match a.reply_quote {
            Some(q) => Some(self.seal_col(cells::OUTBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        let attach_ok = crate::check_attach_size(a.image_bytes).is_ok()
            && crate::check_attach_size(a.file_bytes).is_ok();
        let (img_b, img_t, fname, fbytes) = if attach_ok {
            (a.image_bytes, a.image_type, a.file_name, a.file_bytes)
        } else {
            (None, None, None, None)
        };
        let sealed_img_t = self.seal_text(cells::OUTBOX_IMAGE_TYPE, img_t)?;
        let sealed_img: Option<Vec<u8>> = match img_b {
            Some(b) => Some(self.seal_col(cells::OUTBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let sealed_fname: Option<Vec<u8>> = match fname {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_NAME, b)?),
            None => None,
        };
        let sealed_fbytes: Option<Vec<u8>> = match fbytes {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_BYTES, b)?),
            None => None,
        };
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, send_id, content, title, expires_at_ms, reply_quote, \
             lxmf_timestamp_f64, image_bytes, image_type, file_name, file_bytes, payload_kind) \
             VALUES (?1, ?2, ?14, 0, ?3, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?15)",
            params![
                &a.dest_hash[..],
                sealed_payload,
                a.now_ms,
                a.send_id,
                sealed_content,
                sealed_title,
                a.expires_at_ms,
                sealed_quote,
                a.lxmf_timestamp_f64,
                sealed_img,
                sealed_img_t,
                sealed_fname,
                sealed_fbytes,
                status.as_str(),
                a.payload_kind.as_i64(),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Look up an outbox row by `send_id`. For legacy rows (send_id NULL)
    /// it never returns a match.
    pub fn outbox_get_by_send_id(&self, send_id: &str) -> Result<Option<OutboxEntry>> {
        let raw = self
            .conn
            .query_row(
                &format!("SELECT {OUTBOX_COLS} FROM outbox WHERE send_id = ?1"),
                params![send_id],
                row_to_raw,
            )
            .optional()?;
        Ok(self
            .finalize_outbox_rows(raw.into_iter().collect())?
            .into_iter()
            .next())
    }

    /// Write the generated send_id into an existing row. Idempotent with respect to
    /// state: does not overwrite an already-set send_id.
    pub fn outbox_set_send_id(&self, id: i64, send_id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET send_id = ?1 WHERE id = ?2 AND send_id IS NULL",
            params![send_id, id],
        )?;
        Ok(())
    }

    /// MSGR-EPHEMERAL (E1b): set/clear the TTL deadline of an outgoing row.
    /// The send path calls post-insert with `created_at_ms + ttl` (from-send,
    /// its own copy). `None` = clear (does not expire). No-ripple setter:
    /// the insert signatures are untouched (many call sites in min-node/FFI),
    /// one UPDATE is cheaper than changing the contract. A non-existent id =
    /// no-op (0 rows, `Ok`).
    pub fn outbox_set_expires(&self, id: i64, expires_at_ms: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET expires_at_ms = ?1 WHERE id = ?2",
            params![expires_at_ms, id],
        )?;
        Ok(())
    }

    /// MSGR-REPLY-persist (v7): set/clear the quote snapshot of an outgoing row.
    /// Send path calls post-`outbox_insert_with_send_id` with
    /// `cmd.reply_quote.as_deref()` (R3 UI long-press→DropdownMenu). No-ripple
    /// setter (mirror of `outbox_set_expires`). `None` = clear. SEC-1 Tier-2:
    /// sealed under device DEK. SEC-9: with a locked Store, seal_col returns
    /// Err(Locked). A non-existent id = no-op.
    pub fn outbox_set_reply_quote(&self, id: i64, quote: Option<&[u8]>) -> Result<()> {
        let sealed: Option<Vec<u8>> = match quote {
            Some(q) => Some(self.seal_col(cells::OUTBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE outbox SET reply_quote = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        Ok(())
    }

    /// MSGR-ATTACH/FILE persist (v17, bug-2): set the attachment of an outbox row
    /// post-`outbox_insert_with_send_id` (no-ripple, mirror
    /// `outbox_set_reply_quote`). The send path calls with `cmd.image`/
    /// `cmd.files.first()`. SEC-1 Tier-2: `image_bytes`/`file_name`/
    /// `file_bytes` sealed; `image_type` too (META-1). SEC-9: locked ⇒ Err(Locked).
    /// A non-existent id = no-op.
    pub fn outbox_set_attachment(
        &self,
        id: i64,
        image_bytes: Option<&[u8]>,
        image_type: Option<&str>,
        file_name: Option<&[u8]>,
        file_bytes: Option<&[u8]>,
    ) -> Result<()> {
        // PROD-STORE-RETENTION: reject an oversized blob BEFORE seal/UPDATE:
        // nothing is written to disk (protection against unbounded growth / OOM).
        crate::check_attach_size(image_bytes)?;
        crate::check_attach_size(file_bytes)?;
        let s_img: Option<Vec<u8>> = match image_bytes {
            Some(b) => Some(self.seal_col(cells::OUTBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let s_fname: Option<Vec<u8>> = match file_name {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_NAME, b)?),
            None => None,
        };
        let s_fbytes: Option<Vec<u8>> = match file_bytes {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_BYTES, b)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE outbox SET image_bytes = ?1, image_type = ?2, file_name = ?3, file_bytes = ?4 \
             WHERE id = ?5",
            params![
                s_img,
                self.seal_text(cells::OUTBOX_IMAGE_TYPE, image_type)?,
                s_fname,
                s_fbytes,
                id
            ],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): set the sender-set LXMF wire timestamp (seconds, f64).
    /// Called by the send path right after `outbox_insert_with_send_id` with the
    /// same value that goes into the LXMF as `timestamp`:
    /// so both sides see an identical cursor (no-ripple setter, mirror of
    /// `outbox_set_reply_quote`). NOT sealed (the cursor is a public send moment,
    /// compared by index). A non-existent id = no-op.
    pub fn outbox_set_lxmf_timestamp(&self, id: i64, ts_f64: f64) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
            params![ts_f64, id],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): apply an incoming read receipt: mark all
    /// outbox rows to `peer_hash` with `lxmf_timestamp_f64 <= read_to_f64` and
    /// without an already-set `read_at_ms` as read (`read_at_ms =
    /// now_ms`). A NULL `lxmf_timestamp_f64` (legacy / not set) is silently
    /// skipped, otherwise legacy rows would falsely fall under cursor=∞.
    /// Idempotent (re-marking does not overwrite: `read_at_ms IS NULL` guard).
    /// Returns the number of rows marked.
    pub fn outbox_mark_read_to(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        read_to_f64: f64,
        now_ms: i64,
    ) -> Result<u64> {
        let n = self.conn.execute(
            "UPDATE outbox SET read_at_ms = ?3 \
             WHERE dest_hash = ?1 \
               AND read_at_ms IS NULL \
               AND lxmf_timestamp_f64 IS NOT NULL \
               AND lxmf_timestamp_f64 <= ?2",
            params![&peer_hash[..], read_to_f64, now_ms],
        )?;
        Ok(n as u64)
    }

    /// MSGR-REACT (v9): set/clear an emoji reaction for an outbox row,
    /// identified by the pair `(dest_hash=peer_hash, lxmf_timestamp_f64=
    /// target_ts_f64)`. Mirror of `inbox_set_reaction` (see its doc).
    ///
    /// `emoji=""` ⇒ clear (NULL both columns of the slot, LWW). Returns the
    /// number of updated rows (0 = target not found).
    pub fn outbox_set_reaction(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        side: ReactionSide,
        emoji: &str,
        now_ms: i64,
    ) -> Result<u64> {
        let (emoji_cell, at_col) = match side {
            ReactionSide::Mine => (cells::OUTBOX_REACTION_MINE, "reaction_mine_at_ms"),
            ReactionSide::Theirs => (cells::OUTBOX_REACTION_THEIRS, "reaction_theirs_at_ms"),
        };
        let emoji_col = emoji_cell.column;
        let (emoji_val, at_val): (Option<&str>, Option<i64>) = if emoji.is_empty() {
            (None, None)
        } else {
            (Some(emoji), Some(now_ms))
        };
        let emoji_val = self.seal_text(emoji_cell, emoji_val)?;
        let sql = format!(
            "UPDATE outbox SET {emoji_col} = ?3, {at_col} = ?4 \
             WHERE dest_hash = ?1 AND lxmf_timestamp_f64 = ?2"
        );
        let n = self.conn.execute(
            &sql,
            params![&peer_hash[..], target_ts_f64, emoji_val, at_val],
        )?;
        Ok(n as u64)
    }

    /// Overwrite the payload of an outbox row. Used by the Phase 3b pathfinder:
    /// on a path miss the row is inserted with an empty payload; after AnnounceReceived
    /// the payload is restored by re-assembling the LXMF.
    ///
    /// `OUTBOX-PAYLOAD-KIND`: the kind is rewritten in the same statement —
    /// new bytes under the old kind are exactly the mismatch the column exists
    /// to rule out.
    pub fn outbox_update_payload(
        &self,
        id: i64,
        payload: &[u8],
        payload_kind: PayloadKind,
    ) -> Result<()> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, payload)?;
        self.conn.execute(
            "UPDATE outbox SET payload = ?1, payload_kind = ?3 WHERE id = ?2",
            params![sealed_payload, id, payload_kind.as_i64()],
        )?;
        Ok(())
    }

    /// Mark a row `dead` from any undelivered state.
    /// Unlike `outbox_mark_failed(id, None, _)`, it does not require
    /// `status='in_flight'`: needed for rows left in `pending`
    /// after the pathfinder retries are exhausted.
    ///
    /// AUDIT-4: a row the peer already proved (`delivered_*`) or one that
    /// never went on the wire (`local`) is left alone — a late verdict must
    /// not turn "delivered" into "not delivered".
    pub fn outbox_mark_dead(&self, id: i64, reason: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET status = 'dead', last_error = ?1 WHERE id = ?2 \
             AND status NOT IN ('delivered_packet', 'delivered_lxmf', 'local')",
            params![reason, id],
        )?;
        Ok(())
    }

    /// PKT-F9: mark a row `dead`, but ONLY if it does not belong to the
    /// long-lived 1-1 queue. Returns `true` if the row died.
    ///
    /// Needed by all places where ONE transmission attempt did not succeed (LinkProof did not
    /// arrive, the Resource link broke, the ADV did not assemble). For a one-shot
    /// send such an outcome is honestly terminal; for a queue row it is not: it has ahead
    /// of it `queue_ttl_secs` and the retries of the delivery tick, and `dead` cancelled them.
    /// This is exactly how enabling a propagation node LOWERED reliability: without a node
    /// the row waited seven days for the recipient to return, with a node it died after
    /// `RESOURCE_LINK_TTL` (10 s) from one lost `LinkProof`.
    ///
    /// The condition sits **in the SQL itself** (as in `known_dest_forget_unverified`):
    /// the method will not kill a queue row, whoever's code calls it. The queue's own
    /// verdict — expiry of its TTL — is still made unconditionally via
    /// [`Store::outbox_mark_dead`], and this is the only path for such a row into
    /// 'not delivered'.
    ///
    /// The membership marker of the queue is `msg_hash IS NOT NULL`
    /// (see `0020_delivery_retry.sql`): it is set as soon as the body is signed, and before
    /// successful encryption.
    pub fn outbox_mark_dead_unless_queued(&self, id: i64, reason: &str) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'dead', last_error = ?1 \
             WHERE id = ?2 AND msg_hash IS NULL",
            params![reason, id],
        )?;
        Ok(n > 0)
    }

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
    pub fn outbox_set_retry_frame(
        &self,
        id: i64,
        frame: &[u8],
        flags: u8,
        msg_hash: &[u8; 16],
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET retry_frame = ?1, retry_flags = ?2, msg_hash = ?3 WHERE id = ?4",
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

    /// Unit 12 ('Favorites'): a note to self. The row looks like an outgoing
    /// message (so `history`/`search_messages` show it without a single
    /// new query and without a new table), but the status is [`Status::Local`],
    /// so no queue engine picks it up: `outbox_list_pending`
    /// and `claim_due` filter on `status = 'pending'`, redrive/resurrect on
    /// `'in_flight'`, and `outbox_revive_for_resend` additionally requires
    /// `msg_hash IS NOT NULL` (a note has none, and there is nowhere for one to come from).
    ///
    /// `payload` is deliberately empty: the column is `NOT NULL`, and a note has no
    /// wire bytes — it was never sent anywhere. An empty blob is more honest than a
    /// stored 'as if a frame'.
    pub fn outbox_insert_local_note(
        &self,
        send_id: &str,
        dest_hash: [u8; ADDRESS_LEN],
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, &[])?;
        let sealed_content = self.seal_col(cells::OUTBOX_CONTENT, content)?;
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, send_id, content, payload_kind) \
             VALUES (?1, ?2, 'local', 0, ?3, ?3, ?4, ?5, ?6)",
            params![
                &dest_hash[..],
                sealed_payload,
                now_ms,
                send_id,
                sealed_content,
                PayloadKind::Empty.as_i64(),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Unit 12: delete a note by `send_id`. The `status = 'local'` gate is
    /// not an optimisation but a safety catch: this same call cannot wipe out
    /// a real message, even if a foreign `send_id` came in.
    pub fn outbox_delete_local(&self, send_id: &str) -> Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM outbox WHERE send_id = ?1 AND status = 'local'",
            params![send_id],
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
    /// instantly returning 'not delivered' for an expired message. Returns the `id` of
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
             created_at_ms = ?2, last_error = NULL \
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
        for raw in raws {
            let id = raw.id;
            // TASK-303 STORE1-5: a row that does not decrypt stays pending
            // and is skipped, as in `Store::keep_readable`; it used to fail
            // every claim, and it sits at the head of the queue.
            let entry = match claimed_entry(dek, raw) {
                Ok(entry) => entry,
                Err(crate::StoreError::Decrypt) => continue,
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
            return Err(crate::StoreError::Decrypt);
        }
        unreadable_rows.set(unreadable_rows.get() + skipped as u64);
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
    })
}

impl Store {
    /// PROD-STORE-RETENTION: keep only the `keep_last_n` most recent rows of the
    /// outbox (by `created_at_ms` DESC, tie-break by `id`), delete the rest.
    /// Globally — a simple cap on table growth. `keep_last_n <= 0` deletes everything
    /// except the queue.
    ///
    /// AUDIT-4: rows still waiting to go out (`pending`, `in_flight`,
    /// `awaiting_transport`) are never deleted here — the cap is for history.
    /// The queue is bounded by its own TTL verdict, which turns them `dead`.
    /// Returns the number of deleted rows. The FK `proof_index.outbox_id` cascades
    /// (ON DELETE CASCADE). Called by the node's retention tick
    /// (`node/ticks.rs`, `MESSAGE_RETENTION_KEEP_LAST`).
    pub fn outbox_gc(&self, keep_last_n: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "DELETE FROM outbox \
             WHERE status NOT IN ('pending', 'in_flight', 'awaiting_transport') \
               AND id NOT IN ( \
                 SELECT id FROM outbox ORDER BY created_at_ms DESC, id DESC LIMIT ?1 \
             )",
            params![keep_last_n.max(0)],
        )?;
        Ok(affected)
    }

    /// PROOF received — record the delivery level.
    pub fn outbox_mark_delivered(&self, id: i64, kind: ProofKind) -> Result<()> {
        let new_status = match kind {
            ProofKind::Packet => Status::DeliveredPacket,
            ProofKind::Lxmf => Status::DeliveredLxmf,
        };
        // Apex: only raise the level; do not roll back (e.g. LXMF after Packet — OK,
        // Packet after LXMF — ignored via the WHERE clause).
        let allowed_prev: &[&str] = match kind {
            ProofKind::Packet => &["in_flight"],
            ProofKind::Lxmf => &["in_flight", "delivered_packet"],
        };
        let placeholders = allowed_prev
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", i + 3))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "UPDATE outbox SET status = ?1 WHERE id = ?2 AND status IN ({})",
            placeholders
        );
        let mut p: Vec<rusqlite::types::Value> = vec![
            rusqlite::types::Value::Text(new_status.as_str().into()),
            rusqlite::types::Value::Integer(id),
        ];
        for s in allowed_prev {
            p.push(rusqlite::types::Value::Text((*s).into()));
        }
        let p_refs: Vec<&dyn rusqlite::ToSql> =
            p.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        self.conn.execute(&sql, p_refs.as_slice())?;
        Ok(())
    }

    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: the propagation node said
    /// `Accepted` — the envelope is in storage. A separate call, NOT a third
    /// `ProofKind`: there is no proof here at all, there is an application verdict, and
    /// mixing them would bring back the same lie under another name.
    ///
    /// `in_flight` is the only permitted previous status: a row that
    /// reached `delivered_*` by the direct path cannot be downgraded
    /// by the node's verdict (no cross scenes exist, but SQL keeps the invariant itself).
    /// Returns `true` if the row actually transitioned.
    pub fn outbox_mark_stored_on_node(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'stored_on_node' WHERE id = ?1 AND status = 'in_flight'",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// Send failed: return to pending for retry, or mark dead if `None`.
    pub fn outbox_mark_failed(
        &self,
        id: i64,
        next_attempt_at_ms: Option<i64>,
        error: &str,
    ) -> Result<()> {
        match next_attempt_at_ms {
            Some(t) => {
                self.conn.execute(
                    "UPDATE outbox SET status = 'pending', next_attempt_at_ms = ?1, last_error = ?2 \
                     WHERE id = ?3 AND status = 'in_flight'",
                    params![t, error, id],
                )?;
            }
            None => {
                self.conn.execute(
                    "UPDATE outbox SET status = 'dead', last_error = ?1 \
                     WHERE id = ?2 AND status = 'in_flight'",
                    params![error, id],
                )?;
            }
        }
        Ok(())
    }

    /// Row `id` with sealed columns opened; `None` if there is no such row.
    pub fn outbox_get(&self, id: i64) -> Result<Option<OutboxEntry>> {
        let raw = self
            .conn
            .query_row(
                &format!("SELECT {OUTBOX_COLS} FROM outbox WHERE id = ?1"),
                params![id],
                row_to_raw,
            )
            .optional()?;
        Ok(self
            .finalize_outbox_rows(raw.into_iter().collect())?
            .into_iter()
            .next())
    }

    /// All outgoing rows (any status), oldest → newest. For history readback
    /// on Android startup. Legacy rows without plaintext (`content IS NULL`,
    /// schema < v3) are excluded — their text cannot be recovered.
    pub fn outbox_list(&self, limit: usize) -> Result<Vec<OutboxEntry>> {
        // content sealed = a NON-NULL blob → `content IS NOT NULL` still
        // correctly excludes legacy <v3 (there content is really NULL).
        let raws: Vec<RawOutbox> = {
            // HISTORY-OUTBOX-CAP-KEEPS-OLDEST: the cap must keep the FRESHEST.
            // A flat `ORDER BY created_at_ms ASC LIMIT ?1` cut the table from the
            // other end than `inbox_list_lite` (`DESC`): with the cap hit, the
            // feed showed the first messages of the conversation, and the last
            // became invisible. The inner slice takes the fresh ones, the outer
            // returns them in the documented order 'oldest → newest' —
            // the function's contract is unchanged.
            let mut stmt = self.conn.prepare(&format!(
                "SELECT * FROM ( \
                     SELECT {OUTBOX_COLS} FROM outbox \
                     WHERE content IS NOT NULL \
                     ORDER BY created_at_ms DESC, id DESC \
                     LIMIT ?1 \
                 ) ORDER BY created_at_ms ASC, id ASC"
            ))?;
            let rows = stmt
                .query_map(params![limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// PROD-ANDROID-ATTACH-RAM: like [`Store::outbox_list`], but WITHOUT blob
    /// attachments — `image_bytes`/`file_bytes` stay `None`, `image_size`/
    /// `file_size` carry `length(...)`. `history()` (min-ffi) uses this
    /// variant: the bytes of outgoing pictures/files are no longer held in RAM,
    /// they are loaded lazily via [`Store::outbox_get_attachment`]. `payload`/
    /// `content`/`title` decrypt as in the full variant.
    pub fn outbox_list_lite(&self, limit: usize) -> Result<Vec<OutboxEntry>> {
        self.outbox_list_lite_older_than(crate::inbox::NEWEST, limit)
    }

    /// Like [`Store::outbox_list_lite`], but only the rows strictly older than
    /// `before` = `(created_at_ms, id)`: where a search page resumes after the
    /// previous one.
    pub(crate) fn outbox_list_lite_older_than(
        &self,
        before: (i64, i64),
        limit: usize,
    ) -> Result<Vec<OutboxEntry>> {
        let raws: Vec<RawOutbox> = {
            // HISTORY-OUTBOX-CAP-KEEPS-OLDEST — see `outbox_list`.
            let mut stmt = self.conn.prepare(
                "SELECT * FROM ( \
                 SELECT id, dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms, last_error, send_id, content, title, reply_quote, lxmf_timestamp_f64, read_at_ms, CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, edit_content, edit_at_ms, deleted_at_ms, CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes), waiting_peer_since_ms, payload_kind \
                 FROM outbox \
                 WHERE content IS NOT NULL AND (created_at_ms, id) < (?2, ?3) \
                 ORDER BY created_at_ms DESC, id DESC \
                 LIMIT ?1 \
             ) ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt
                .query_map(params![limit as i64, before.0, before.1], row_to_raw_lite)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// `OFFLINE-WAIT-NOT-DURABLE`: mark the row as waiting for the recipient.
    ///
    /// Idempotent, and it does NOT rewrite an already-set mark (`IS NULL` in the
    /// `WHERE`): the offline leg refuses on every tick, and a rewrite would turn
    /// 'waiting since 14:03' into 'waiting since now' — that is, into
    /// 'waiting for nothing', forever.
    pub fn outbox_mark_waiting_peer(&self, id: i64, now_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET waiting_peer_since_ms = ?1 \
             WHERE id = ?2 AND waiting_peer_since_ms IS NULL",
            params![now_ms, id],
        )?;
        Ok(n > 0)
    }

    /// `OFFLINE-WAIT-NOT-DURABLE`: clear the waiting mark.
    ///
    /// The only transition obliged to clear it is 'hand-off now
    /// being assembled': the row stays non-terminal, so a leftover mark would keep saying
    /// 'waiting for the recipient' about a letter that has already gone out. All other exits
    /// from waiting are terminal, and the read by the PAIR (status + mark) filters them out,
    /// not this function.
    pub fn outbox_clear_waiting_peer(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET waiting_peer_since_ms = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// PROD-ANDROID-ATTACH-RAM: lazily load the attachment bytes of ONE outbox
    /// row by the key `(dest_hash, lxmf_timestamp_f64)`. Mirror of
    /// [`Store::inbox_get_attachment`]. `None` if the row does not exist.
    pub fn outbox_get_attachment(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<crate::inbox::AttachmentRow>> {
        use rusqlite::OptionalExtension;
        let sealed = self
            .conn
            .query_row(
                "SELECT image_bytes, CAST(image_type AS BLOB), file_name, file_bytes FROM outbox \
                 WHERE dest_hash = ?1 AND lxmf_timestamp_f64 = ?2 LIMIT 1",
                params![&dest_hash[..], lxmf_ts],
                |r| {
                    Ok(crate::inbox::SealedAttach {
                        image_bytes: r.get(0)?,
                        image_type: r.get(1)?,
                        file_name: r.get(2)?,
                        file_bytes: r.get(3)?,
                    })
                },
            )
            .optional()?;
        match sealed {
            Some(s) => Ok(Some(self.open_attachment(cells::OUTBOX_ATTACH, s)?)),
            None => Ok(None),
        }
    }

    // ── SEC-1 Tier-2 S4b: outbox at-rest decrypt helpers ──────────

    /// Decrypt the sealed columns of a raw row. A corrupt sealed blob, or an
    /// unsealed one under a DEK → `StoreError::Decrypt` (loud, as S2/S3).
    fn decrypt_outbox(&self, raw: RawOutbox) -> Result<OutboxEntry> {
        let payload = self.open_col(cells::OUTBOX_PAYLOAD, &raw.payload)?;
        let content = match &raw.content {
            Some(c) => Some(self.open_col(cells::OUTBOX_CONTENT, c)?),
            None => None,
        };
        let title = match &raw.title {
            Some(t) => Some(self.open_col(cells::OUTBOX_TITLE, t)?),
            None => None,
        };
        let reply_quote = match &raw.reply_quote {
            Some(q) => Some(self.open_col(cells::OUTBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        // MSGR-EDITDEL (v12): edit_content is sealed under the same DEK; legacy
        // (pre-v12) → NULL, the distillation is trivial.
        let edit_content = match &raw.edit_content {
            Some(eb) => Some(self.open_col(cells::OUTBOX_EDIT_CONTENT, eb)?),
            None => None,
        };
        // MSGR-ATTACH/FILE persist (v17): sealed columns are unsealed like
        // edit_content — and they too are sealed (post-SEC-1 columns,
        // `STORE-ACCEPTS-UNSEALED-BLOBS`); we do not re-seal to disk.
        let image_bytes = match &raw.image_bytes {
            Some(b) => Some(self.open_col(cells::OUTBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let file_name = match &raw.file_name {
            Some(b) => Some(self.open_col(cells::OUTBOX_FILE_NAME, b)?),
            None => None,
        };
        let file_bytes = match &raw.file_bytes {
            Some(b) => Some(self.open_col(cells::OUTBOX_FILE_BYTES, b)?),
            None => None,
        };
        // PROD-ANDROID-ATTACH-RAM: the lite path gives the size from length(); the full path
        // — from the length of the loaded blob. Computed BEFORE the move into the literal.
        let image_size = raw
            .image_size
            .map(|n| n as u32)
            .or_else(|| image_bytes.as_ref().map(|b| b.len() as u32));
        let file_size = raw
            .file_size
            .map(|n| n as u32)
            .or_else(|| file_bytes.as_ref().map(|b| b.len() as u32));
        Ok(OutboxEntry {
            id: raw.id,
            dest_hash: raw.dest_hash,
            payload,
            payload_kind: raw.payload_kind,
            status: raw.status,
            attempts: raw.attempts,
            created_at_ms: raw.created_at_ms,
            next_attempt_at_ms: raw.next_attempt_at_ms,
            last_error: raw.last_error,
            send_id: raw.send_id,
            content,
            title,
            reply_quote,
            lxmf_timestamp_f64: raw.lxmf_timestamp_f64,
            read_at_ms: raw.read_at_ms,
            reaction_mine_emoji: self
                .open_text(cells::OUTBOX_REACTION_MINE, raw.reaction_mine_emoji)?,
            reaction_mine_at_ms: raw.reaction_mine_at_ms,
            reaction_theirs_emoji: self
                .open_text(cells::OUTBOX_REACTION_THEIRS, raw.reaction_theirs_emoji)?,
            reaction_theirs_at_ms: raw.reaction_theirs_at_ms,
            edit_content,
            edit_at_ms: raw.edit_at_ms,
            deleted_at_ms: raw.deleted_at_ms,
            image_bytes,
            image_type: self.open_text(cells::OUTBOX_IMAGE_TYPE, raw.image_type)?,
            file_name,
            file_bytes,
            image_size,
            file_size,
            expires_at_ms: raw.expires_at_ms,
            waiting_peer_since_ms: raw.waiting_peer_since_ms,
        })
    }

    /// Decrypt a set of raw rows. DRY for get/get_by_send_id/list/list_pending.
    /// A row that does not decrypt is skipped (TASK-303, [`Store::keep_readable`]).
    fn finalize_outbox_rows(&self, raws: Vec<RawOutbox>) -> Result<Vec<OutboxEntry>> {
        self.keep_readable(raws, |raw| self.decrypt_outbox(raw))
    }
}

/// Raw outbox row as stored in the DB (`payload`/`content`/`title` still
/// sealed/legacy, not unsealed). SEC-1 Tier-2 S4b: decryption is moved out
/// into [`Store::decrypt_outbox`] (needs `&self` for the DEK), `row_to_raw` is
/// a pure column extract without crypto (used by all 5 read methods).
struct RawOutbox {
    id: i64,
    dest_hash: [u8; ADDRESS_LEN],
    payload: Vec<u8>,
    payload_kind: PayloadKind,
    status: Status,
    attempts: u32,
    created_at_ms: i64,
    next_attempt_at_ms: i64,
    last_error: Option<String>,
    send_id: Option<String>,
    content: Option<Vec<u8>>,
    title: Option<Vec<u8>>,
    reply_quote: Option<Vec<u8>>,
    lxmf_timestamp_f64: Option<f64>,
    read_at_ms: Option<i64>,
    reaction_mine_emoji: Option<Vec<u8>>,
    reaction_mine_at_ms: Option<i64>,
    reaction_theirs_emoji: Option<Vec<u8>>,
    reaction_theirs_at_ms: Option<i64>,
    edit_content: Option<Vec<u8>>,
    edit_at_ms: Option<i64>,
    deleted_at_ms: Option<i64>,
    image_bytes: Option<Vec<u8>>,
    image_type: Option<Vec<u8>>,
    file_name: Option<Vec<u8>>,
    file_bytes: Option<Vec<u8>>,
    /// PROD-ANDROID-ATTACH-RAM: `length(image_bytes)`/`length(file_bytes)` —
    /// fills ONLY the lite closure (`row_to_raw_lite`); the full `row_to_raw`
    /// sets `None`, the size is derived from the blob in `decrypt_outbox`.
    image_size: Option<i64>,
    file_size: Option<i64>,
    /// MSGR-EPHEMERAL / MSGR-DELIVERY: the expiry moment of one's own copy. Read
    /// (index 25 — appended at the END of `OUTBOX_COLS`, earlier indices did not shift),
    /// so that a resend can restore the original `ttl_secs` and build a
    /// byte-identical wire.
    expires_at_ms: Option<i64>,
    /// `OFFLINE-WAIT-NOT-DURABLE`: see [`OutboxEntry::waiting_peer_since_ms`].
    waiting_peer_since_ms: Option<i64>,
}

fn row_to_raw(row: &rusqlite::Row) -> rusqlite::Result<RawOutbox> {
    let dest_blob: Vec<u8> = row.get(1)?;
    let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            format!("dest_hash: expected {ADDRESS_LEN} bytes, got {}", v.len()).into(),
        )
    })?;
    let status_str: String = row.get(3)?;
    let status = Status::parse(&status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown outbox status: {:?}", status_str).into(),
        )
    })?;
    Ok(RawOutbox {
        id: row.get(0)?,
        dest_hash,
        payload: row.get(2)?,
        status,
        attempts: row.get::<_, i64>(4)? as u32,
        created_at_ms: row.get(5)?,
        next_attempt_at_ms: row.get(6)?,
        last_error: row.get(7)?,
        send_id: row.get(8)?,
        content: row.get(9)?,
        title: row.get(10)?,
        reply_quote: row.get(11)?,
        lxmf_timestamp_f64: row.get(12)?,
        read_at_ms: row.get(13)?,
        reaction_mine_emoji: row.get(14)?,
        reaction_mine_at_ms: row.get(15)?,
        reaction_theirs_emoji: row.get(16)?,
        reaction_theirs_at_ms: row.get(17)?,
        edit_content: row.get(18)?,
        edit_at_ms: row.get(19)?,
        deleted_at_ms: row.get(20)?,
        image_bytes: row.get(21)?,
        image_type: row.get(22)?,
        file_name: row.get(23)?,
        file_bytes: row.get(24)?,
        image_size: None,
        file_size: None,
        expires_at_ms: row.get(25)?,
        waiting_peer_since_ms: row.get(26)?,
        payload_kind: payload_kind_at(row, 27)?,
    })
}

/// `OUTBOX-PAYLOAD-KIND`: decode the stored kind. An unknown integer is a
/// loud conversion error, exactly like an unknown `status` string — guessing a
/// kind is the defect this column exists to remove.
fn payload_kind_at(row: &rusqlite::Row, idx: usize) -> rusqlite::Result<PayloadKind> {
    let stored: i64 = row.get(idx)?;
    PayloadKind::from_i64(stored).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Integer,
            format!("unknown outbox payload_kind: {stored}").into(),
        )
    })
}

/// PROD-ANDROID-ATTACH-RAM: lite column extract — WITHOUT blob columns
/// `image_bytes`/`file_bytes` (the latter are not selected), instead of them
/// `length(...)` in `image_size`/`file_size`. `file_name`/`image_type`/
/// `payload`/`content` remain (small, or required for decrypt/migrate).
/// Columns 0..20 are identical to `row_to_raw`; 21=image_type, 22=file_name,
/// 23=length(image_bytes), 24=length(file_bytes), 25=waiting_peer_since_ms,
/// 26=payload_kind.
fn row_to_raw_lite(row: &rusqlite::Row) -> rusqlite::Result<RawOutbox> {
    let dest_blob: Vec<u8> = row.get(1)?;
    let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            format!("dest_hash: expected {ADDRESS_LEN} bytes, got {}", v.len()).into(),
        )
    })?;
    let status_str: String = row.get(3)?;
    let status = Status::parse(&status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown outbox status: {:?}", status_str).into(),
        )
    })?;
    Ok(RawOutbox {
        id: row.get(0)?,
        dest_hash,
        payload: row.get(2)?,
        status,
        attempts: row.get::<_, i64>(4)? as u32,
        created_at_ms: row.get(5)?,
        next_attempt_at_ms: row.get(6)?,
        last_error: row.get(7)?,
        send_id: row.get(8)?,
        content: row.get(9)?,
        title: row.get(10)?,
        reply_quote: row.get(11)?,
        lxmf_timestamp_f64: row.get(12)?,
        read_at_ms: row.get(13)?,
        reaction_mine_emoji: row.get(14)?,
        reaction_mine_at_ms: row.get(15)?,
        reaction_theirs_emoji: row.get(16)?,
        reaction_theirs_at_ms: row.get(17)?,
        edit_content: row.get(18)?,
        edit_at_ms: row.get(19)?,
        deleted_at_ms: row.get(20)?,
        image_type: row.get(21)?,
        file_name: row.get(22)?,
        image_bytes: None,
        file_bytes: None,
        image_size: row.get(23)?,
        file_size: row.get(24)?,
        // The lite path serves the history list and does not need the expiry moment
        // (only the resend reads it, and that goes through the full `outbox_get`).
        expires_at_ms: None,
        // But this mark IS needed on the lite path: it is exactly what serves the chat history,
        // for whose bubble the column was added.
        waiting_peer_since_ms: row.get(25)?,
        payload_kind: payload_kind_at(row, 26)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-303 STORE1-5, the outbox sites: a row that does not decrypt
    /// is skipped by the history and by the send queue. In the queue it sat
    /// at the head (oldest `next_attempt_at_ms`) and failed every claim, so
    /// nothing behind it was ever sent.
    #[test]
    fn an_unreadable_outbox_row_blocks_neither_history_nor_sending() {
        let path = std::env::temp_dir().join(format!(
            "min-store-t303-outbox-{}-{:?}.db",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut store = Store::open(&path, Some([0x5D; 32])).unwrap();
        let bad = store
            .outbox_insert([0x11; ADDRESS_LEN], b"bad", 1000)
            .unwrap();
        store
            .outbox_insert([0x22; ADDRESS_LEN], b"good", 1001)
            .unwrap();
        store
            .conn
            .execute("UPDATE outbox SET payload = x'00' WHERE id = ?1", [bad])
            .unwrap();

        assert_eq!(store.outbox_list_pending(2000, 10).unwrap().len(), 1);
        let due = store.outbox_claim_due(2000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].payload, b"good");
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn insert_and_get() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert([0x11; ADDRESS_LEN], b"hello", 1000)
            .unwrap();
        assert_eq!(id, 1);
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.dest_hash, [0x11; ADDRESS_LEN]);
        assert_eq!(e.payload, b"hello");
        assert_eq!(e.status, Status::Pending);
        assert_eq!(e.attempts, 0);
        assert_eq!(e.next_attempt_at_ms, 1000);
    }

    /// MSGR-DELIVERY: the core of background resend — the retry frame is stored and read
    /// while the device DEK is LOCKED. This is what distinguishes it from `payload`, which
    /// is sealed and unavailable with a locked Store (`Err(Locked)`).
    /// TASK-303 STORE1-9: a frame without its flags, or flags no `u8`
    /// holds, is a damaged row. It used to read as "no frame" (or as the
    /// low byte of the flags), and the caller could not tell.
    #[test]
    fn a_retry_frame_without_valid_flags_is_a_corrupt_row() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        store
            .outbox_set_retry_frame(id, b"ct", 2, &[0xAB; 16])
            .unwrap();
        for flags in ["NULL", "300"] {
            store
                .conn
                .execute(
                    &format!("UPDATE outbox SET retry_flags = {flags} WHERE id = ?1"),
                    [id],
                )
                .unwrap();
            let read = store.outbox_retry_frame(id);
            assert!(
                matches!(read, Err(crate::StoreError::CorruptRow { .. })),
                "flags {flags}: {read:?}"
            );
        }
    }

    #[test]
    fn retry_frame_roundtrips_while_store_locked() {
        let mut store = Store::open_in_memory().unwrap();
        store.unlock([7u8; 32]);
        let id = store
            .outbox_insert([1; ADDRESS_LEN], b"plain payload", 1000)
            .unwrap();
        store
            .outbox_set_retry_frame(id, b"mls-ciphertext", 0b0000_0010, &[0xAB; 16])
            .unwrap();

        store.lock();
        assert!(store.is_locked());
        // The sealed path really is closed when locked — a check that the test
        // verifies a real property, not a coincidence.
        assert!(matches!(
            store.outbox_get(id),
            Err(crate::StoreError::Locked)
        ));
        // …and the retry path works.
        let (frame, flags) = store.outbox_retry_frame(id).unwrap().unwrap();
        assert_eq!(frame, b"mls-ciphertext");
        assert_eq!(flags, 0b0000_0010);
        let (found, _) = store
            .outbox_by_msg_hash(&[0xAB; 16], &[1; ADDRESS_LEN])
            .unwrap()
            .unwrap();
        assert_eq!(found, id);
    }

    #[test]
    fn unacked_rows_surface_only_after_ack_deadline() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

        assert!(
            store.outbox_due_unacked(30_999, 10).unwrap().is_empty(),
            "before the deadline a row is not considered lost"
        );
        let due = store.outbox_due_unacked(31_000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);
        assert_eq!(due[0].attempts, 1);
        assert_eq!(due[0].created_at_ms, 1000);
        assert!(!due[0].has_retry_frame, "the frame was not saved");

        // Delivery acknowledgement removes the row from the query.
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        assert!(store.outbox_due_unacked(99_999, 10).unwrap().is_empty());
    }

    /// A duplicate delivery-ACK must neither change the status a second time, nor
    /// roll it back: `outbox_mark_delivered` suppresses the repeat with its own
    /// `WHERE status IN (...)`. The SIM-FIND-4 bug class (idempotency of duplicates).
    #[test]
    fn duplicate_delivery_ack_is_idempotent() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        let after_first = store.outbox_get(id).unwrap().unwrap();
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        let after_second = store.outbox_get(id).unwrap().unwrap();

        assert_eq!(after_first.status, Status::DeliveredLxmf);
        assert_eq!(after_second.status, Status::DeliveredLxmf);
        assert_eq!(after_second.attempts, after_first.attempts);
    }

    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: 'accepted by the node' is its own
    /// branch, not a step towards delivery. It also checks what must NOT be done:
    /// downgrading an already-delivered row by the node's verdict.
    #[test]
    fn stored_on_node_is_its_own_branch_and_never_touches_delivered() {
        let store = Store::open_in_memory().unwrap();

        let uploaded = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store
            .outbox_promote_to_in_flight_until(uploaded, 31_000)
            .unwrap();
        assert!(store.outbox_mark_stored_on_node(uploaded).unwrap());
        assert_eq!(
            store.outbox_get(uploaded).unwrap().unwrap().status,
            Status::StoredOnNode
        );
        // A repeated verdict (the node's retransmit) changes nothing.
        assert!(!store.outbox_mark_stored_on_node(uploaded).unwrap());

        // And the other way round: a row delivered by the direct path is not
        // downgraded by the node's verdict — otherwise a cross scene would erase the real ACK.
        let delivered = store.outbox_insert([2; ADDRESS_LEN], b"yo", 1000).unwrap();
        store
            .outbox_promote_to_in_flight_until(delivered, 31_000)
            .unwrap();
        store
            .outbox_mark_delivered(delivered, ProofKind::Lxmf)
            .unwrap();
        assert!(!store.outbox_mark_stored_on_node(delivered).unwrap());
        assert_eq!(
            store.outbox_get(delivered).unwrap().unwrap().status,
            Status::DeliveredLxmf
        );

        // A row on the node does NOT revive automatically on restart: `resurrect`
        // takes only `in_flight`, otherwise the accepted one would be uploaded again.
        assert_eq!(store.outbox_resurrect_in_flight(2000).unwrap(), 0);
        assert_eq!(
            store.outbox_get(uploaded).unwrap().unwrap().status,
            Status::StoredOnNode
        );
        // A manual retry by button is allowed: the envelope was not handed to the recipient.
        assert!(store
            .outbox_revive_for_resend("no-such-send-id", 3000)
            .unwrap()
            .is_none());
    }

    /// `ACK-MATCHES-ROW-WITHOUT-CHECKING-SENDER`: a delivery ACK is recognised by the
    /// `msg_hash` of the signed body, but it has the right to close only the row of
    /// ITS OWN recipient. Without a predicate on `dest_hash`, an acknowledgement from peer B
    /// would close a queue row to peer A — and the same non-adversarial case is caught by
    /// `LIMIT 1` when two rows share the same hash.
    #[test]
    fn msg_hash_lookup_is_scoped_to_dest() {
        let store = Store::open_in_memory().unwrap();
        let mine = store
            .outbox_insert([1; ADDRESS_LEN], b"to peer A", 1000)
            .unwrap();
        store
            .outbox_set_retry_frame(mine, b"ct", 2, &[0xAB; 16])
            .unwrap();
        // Its own ACK finds the row — a positive control that the predicate is not
        // just 'always None'.
        let (found, _) = store
            .outbox_by_msg_hash(&[0xAB; 16], &[1; ADDRESS_LEN])
            .unwrap()
            .unwrap();
        assert_eq!(found, mine);
        assert!(
            store
                .outbox_by_msg_hash(&[0xAB; 16], &[2; ADDRESS_LEN])
                .unwrap()
                .is_none(),
            "a row to peer A was found by confirmation from peer B"
        );
    }

    /// Rotation of a secure session (A-S4c2): the old ciphertext will not open under the
    /// new session, so frames to this peer are reset, and to others — not.
    #[test]
    fn clear_retry_frames_is_scoped_to_dest() {
        let store = Store::open_in_memory().unwrap();
        let mine = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let other = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        store
            .outbox_set_retry_frame(mine, b"frame-a", 2, &[0xA1; 16])
            .unwrap();
        store
            .outbox_set_retry_frame(other, b"frame-b", 2, &[0xB2; 16])
            .unwrap();

        assert_eq!(
            store.outbox_clear_retry_frames([1; ADDRESS_LEN]).unwrap(),
            1
        );
        assert!(store.outbox_retry_frame(mine).unwrap().is_none());
        assert!(store.outbox_retry_frame(other).unwrap().is_some());
        // msg_hash survives the reset — an ACK for a frame that already went out still
        // finds the row (the message could have arrived right before the rotate).
        let (found, _) = store
            .outbox_by_msg_hash(&[0xA1; 16], &[1; ADDRESS_LEN])
            .unwrap()
            .unwrap();
        assert_eq!(found, mine);
    }

    /// An application restart must not hand out rows of the secure queue to the
    /// opportunistic replay: they have an empty `payload`, and it would honestly but fatally
    /// mark them `dead`. This is how 'in transit' turned into 'not delivered'
    /// on the very first restart.
    #[test]
    fn resurrect_skips_delivery_queue_rows() {
        let store = Store::open_in_memory().unwrap();
        let queued = store.outbox_insert([1; ADDRESS_LEN], b"", 1000).unwrap();
        let plain = store
            .outbox_insert([2; ADDRESS_LEN], b"wire", 1000)
            .unwrap();
        store
            .outbox_set_retry_frame(queued, b"ct", 2, &[0xC3; 16])
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(queued, 5000)
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(plain, 5000)
            .unwrap();

        assert_eq!(store.outbox_resurrect_in_flight(9_000).unwrap(), 1);
        assert_eq!(
            store.outbox_get(queued).unwrap().unwrap().status,
            Status::InFlight,
            "the queue row stays for the delivery tick",
        );
        assert_eq!(
            store.outbox_get(plain).unwrap().unwrap().status,
            Status::Pending,
            "a normal row still resurrects",
        );
    }

    /// The peer is back ⇒ its rows are ready immediately, but the attempt counter does not
    /// grow (otherwise every announce would inflate the backoff), and other peers' rows
    /// are not touched.
    #[test]
    fn redrive_pulls_only_target_peer_without_bumping_attempts() {
        let store = Store::open_in_memory().unwrap();
        let mine = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let other = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        // `has_unacked` counts only rows of the secure queue (with `msg_hash`) —
        // ordinary outbox rows belong to the opportunistic path.
        store
            .outbox_set_retry_frame(mine, b"ct", 2, &[0xD4; 16])
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(mine, 3_600_000)
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(other, 3_600_000)
            .unwrap();
        let attempts_before = store.outbox_get(mine).unwrap().unwrap().attempts;

        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            1
        );
        let due = store.outbox_due_unacked(50_000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, mine);
        assert_eq!(
            due[0].attempts, attempts_before,
            "re-drive is not a new attempt"
        );
        assert!(store.outbox_has_unacked([1; ADDRESS_LEN]).unwrap());
        assert!(
            !store.outbox_has_unacked([2; ADDRESS_LEN]).unwrap(),
            "a normal outbox row does not count in the secure queue",
        );

        // A repeated re-drive on an already-ready row changes nothing.
        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            0
        );
    }

    /// `DELIVERY-REDRIVE-POLICY`: a narrow re-drive followed by a wide one give a
    /// split of the pulled-in rows with no remainder — it is in this order that the
    /// `node.redrive_*` metric holds, distinguishing the policy arms. Mix up the
    /// order and the wide one takes both rows while the narrow one gets nothing:
    /// the wide arm's cost becomes indistinguishable from zero, and nothing breaks.
    #[test]
    fn narrow_then_wide_redrive_splits_rows_without_remainder() {
        let store = Store::open_in_memory().unwrap();
        let fresh = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let retried = store.outbox_insert([1; ADDRESS_LEN], b"b", 1000).unwrap();
        store
            .outbox_promote_to_in_flight_until(fresh, 3_600_000)
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(retried, 3_600_000)
            .unwrap();
        // One row has already missed its deadline ⇒ attempts > 1, the ACK window is closed.
        store.outbox_reschedule_unacked(retried, 3_600_000).unwrap();

        assert_eq!(
            store
                .outbox_redrive_retried([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            1,
            "the narrow arm takes only a row with a closed ACK window"
        );
        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            1,
            "the wide one gets exactly the remainder — the row in the open window"
        );
        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            0,
            "nothing more to pull"
        );
        let due: Vec<i64> = store
            .outbox_due_unacked(50_000, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(due.contains(&fresh) && due.contains(&retried));
    }

    #[test]
    fn reschedule_keeps_row_in_flight_and_grows_attempts() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        store.outbox_promote_to_in_flight_until(id, 5_000).unwrap();

        assert!(store.outbox_reschedule_unacked(id, 65_000).unwrap());
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::InFlight, "we do not go into pending");
        assert_eq!(e.attempts, 2);
        assert_eq!(e.next_attempt_at_ms, 65_000);
        assert!(store.outbox_due_unacked(64_999, 10).unwrap().is_empty());

        // A delivered row has nothing left to carry over.
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        assert!(!store.outbox_reschedule_unacked(id, 99_000).unwrap());
    }

    #[test]
    fn claim_due_promotes_to_in_flight() {
        let mut store = Store::open_in_memory().unwrap();
        store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        store.outbox_insert([2; ADDRESS_LEN], b"b", 1500).unwrap();
        let due = store.outbox_claim_due(1200, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(due[0].status, Status::InFlight);
        assert_eq!(due[0].attempts, 1);
        // Second call — no pending in due-window
        let due2 = store.outbox_claim_due(1200, 10).unwrap();
        assert!(due2.is_empty());
    }

    #[test]
    fn mark_failed_returns_to_pending() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store
            .outbox_mark_failed(id, Some(5000), "tcp closed")
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Pending);
        assert_eq!(e.next_attempt_at_ms, 5000);
        assert_eq!(e.last_error.as_deref(), Some("tcp closed"));
        // Re-claim at t=5000 increments attempts.
        let due = store.outbox_claim_due(5000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].attempts, 2);
    }

    #[test]
    fn mark_failed_none_marks_dead() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store.outbox_mark_failed(id, None, "max attempts").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Dead);
    }

    #[test]
    fn proof_packet_then_lxmf() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();

        store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredPacket
        );

        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredLxmf
        );
    }

    #[test]
    fn insert_with_send_id_roundtrip() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id(
                "sid-1",
                [0x22; ADDRESS_LEN],
                b"payload",
                Some(b"subj"),
                b"hello",
                1000,
            )
            .unwrap();
        let by_id = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(by_id.send_id.as_deref(), Some("sid-1"));
        assert_eq!(by_id.content.as_deref(), Some(b"hello".as_ref()));
        assert_eq!(by_id.title.as_deref(), Some(b"subj".as_ref()));
        let by_sid = store.outbox_get_by_send_id("sid-1").unwrap().unwrap();
        assert_eq!(by_sid.id, id);
        assert_eq!(by_sid.dest_hash, [0x22; ADDRESS_LEN]);
        assert_eq!(by_sid.content.as_deref(), Some(b"hello".as_ref()));
        assert!(store.outbox_get_by_send_id("missing").unwrap().is_none());
    }

    /// PROD-STORE-TX: `outbox_insert_full` writes all derived fields in one
    /// atomic INSERT (previously — insert_with_send_id + 4 setters).
    #[test]
    fn insert_full_roundtrips_all_fields() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "sid-full",
                dest_hash: [0x33; ADDRESS_LEN],
                payload: b"wire-bytes",
                payload_kind: PayloadKind::RawLxmf,
                title: Some(b"subj"),
                content: b"body",
                now_ms: 2000,
                expires_at_ms: Some(7000),
                reply_quote: Some(b"quoted"),
                lxmf_timestamp_f64: Some(1750000000.25),
                image_bytes: Some(b"\x89PNGx"),
                image_type: Some("png"),
                file_name: Some(b"a.bin"),
                file_bytes: Some(b"\x00\x01\x02"),
            })
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.send_id.as_deref(), Some("sid-full"));
        assert_eq!(e.dest_hash, [0x33; ADDRESS_LEN]);
        assert_eq!(e.payload, b"wire-bytes");
        assert_eq!(e.payload_kind, PayloadKind::RawLxmf);
        assert_eq!(e.content.as_deref(), Some(b"body".as_ref()));
        assert_eq!(e.title.as_deref(), Some(b"subj".as_ref()));
        assert_eq!(e.status, Status::Pending);
        assert_eq!(e.attempts, 0);
        assert_eq!(e.reply_quote.as_deref(), Some(b"quoted".as_ref()));
        assert_eq!(e.lxmf_timestamp_f64, Some(1750000000.25));
        assert_eq!(e.image_bytes.as_deref(), Some(b"\x89PNGx".as_ref()));
        assert_eq!(e.image_type.as_deref(), Some("png"));
        assert_eq!(e.file_name.as_deref(), Some(b"a.bin".as_ref()));
        assert_eq!(e.file_bytes.as_deref(), Some(b"\x00\x01\x02".as_ref()));
        // expires_at_ms (not in OutboxEntry — read the column directly).
        let exp: Option<i64> = store
            .conn
            .query_row(
                "SELECT expires_at_ms FROM outbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exp, Some(7000));
    }

    // ── PROD-ANDROID-ATTACH-RAM: lite-list + lazy get_attachment ─────────

    /// `outbox_list_lite` does NOT carry attachment bytes, but gives size + metadata;
    /// full `outbox_list` carries the bytes AND the sizes.
    #[test]
    fn outbox_list_lite_omits_bytes_keeps_size() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "sid-lite",
                dest_hash: [6; ADDRESS_LEN],
                payload: b"wire",
                payload_kind: PayloadKind::DataPacket,
                title: None,
                content: b"body",
                now_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(50.0),
                image_bytes: Some(b"\x89PNG-12byte"), // 11
                image_type: Some("png"),
                file_name: Some(b"x.bin"),
                file_bytes: Some(b"%PDF-data!"), // 10
            })
            .unwrap();

        let lite = &store.outbox_list_lite(10).unwrap()[0];
        assert!(lite.image_bytes.is_none(), "lite does not load image_bytes");
        assert!(lite.file_bytes.is_none(), "lite does not load file_bytes");
        assert_eq!(lite.image_size, Some(11));
        assert_eq!(lite.file_size, Some(10));
        assert_eq!(lite.image_type.as_deref(), Some("png"));
        assert_eq!(lite.file_name.as_deref(), Some(&b"x.bin"[..]));
        assert_eq!(lite.content.as_deref(), Some(&b"body"[..]));

        let full = &store.outbox_list(10).unwrap()[0];
        assert_eq!(full.image_bytes.as_deref(), Some(&b"\x89PNG-12byte"[..]));
        assert_eq!(full.file_bytes.as_deref(), Some(&b"%PDF-data!"[..]));
        assert_eq!(full.image_size, Some(11), "full derives size from the blob");
        assert_eq!(full.file_size, Some(10));
    }

    /// `outbox_get_attachment` loads the bytes by (dest, lxmf_ts); None for a miss.
    #[test]
    fn outbox_get_attachment_roundtrip_and_missing() {
        let store = Store::open_in_memory().unwrap();
        let dest = [0xDD; ADDRESS_LEN];
        store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "sid-att",
                dest_hash: dest,
                payload: b"wire",
                payload_kind: PayloadKind::DataPacket,
                title: None,
                content: b"c",
                now_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(3.25),
                image_bytes: Some(b"img-bytes"),
                image_type: Some("jpg"),
                file_name: Some(b"a.bin"),
                file_bytes: Some(b"file-bytes"),
            })
            .unwrap();

        let got = store.outbox_get_attachment(dest, 3.25).unwrap().unwrap();
        assert_eq!(got.image_bytes.as_deref(), Some(&b"img-bytes"[..]));
        assert_eq!(got.image_type.as_deref(), Some("jpg"));
        assert_eq!(got.file_name.as_deref(), Some(&b"a.bin"[..]));
        assert_eq!(got.file_bytes.as_deref(), Some(&b"file-bytes"[..]));
        assert!(store.outbox_get_attachment(dest, 9.9).unwrap().is_none());
        assert!(store
            .outbox_get_attachment([0xEE; ADDRESS_LEN], 3.25)
            .unwrap()
            .is_none());
    }

    #[test]
    fn insert_with_duplicate_send_id_fails() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_with_send_id("sid-dup", [1; ADDRESS_LEN], b"a", None, b"a", 1000)
            .unwrap();
        let err = store
            .outbox_insert_with_send_id("sid-dup", [2; ADDRESS_LEN], b"b", None, b"b", 1001)
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("UNIQUE") || msg.contains("constraint"),
            "expected UNIQUE constraint failure, got: {msg}"
        );
    }

    #[test]
    fn legacy_insert_has_null_send_id_and_can_be_filled_in() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert([3; ADDRESS_LEN], b"legacy", 500)
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert!(e.send_id.is_none());
        store.outbox_set_send_id(id, "sid-late").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.send_id.as_deref(), Some("sid-late"));
        // A repeated set_send_id with a different value is ignored (idempotency guard).
        store.outbox_set_send_id(id, "sid-other").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.send_id.as_deref(), Some("sid-late"));
    }

    #[test]
    fn update_payload_replaces_bytes() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id("sid-x", [5; ADDRESS_LEN], b"", None, b"draft", 1000)
            .unwrap();
        store
            .outbox_update_payload(id, b"refilled wire", PayloadKind::PropagationEnvelope)
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.payload, b"refilled wire");
        // `OUTBOX-PAYLOAD-KIND`: the kind moves together with the bytes.
        assert_eq!(e.payload_kind, PayloadKind::PropagationEnvelope);
        // We do not touch the status — it must remain pending.
        assert_eq!(e.status, Status::Pending);
    }

    /// `OUTBOX-PAYLOAD-KIND`: every reader carries the kind the writer stated,
    /// and every insert path states one. Non-default kinds are used where the
    /// API allows, so a reader that silently fell back to the column default
    /// (`Empty`) or to the legacy meaning (`DataPacket`) would be caught.
    #[test]
    fn payload_kind_is_what_the_writer_said_on_every_read_path() {
        let mut store = Store::open_in_memory().unwrap();
        let dest = [0x5C; ADDRESS_LEN];
        let full = |send_id, kind| OutboxInsertFull {
            send_id,
            dest_hash: dest,
            payload: b"bytes",
            payload_kind: kind,
            title: None,
            content: b"body",
            now_ms: 1000,
            expires_at_ms: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
        };
        let raw = store
            .outbox_insert_full(full("sid-raw", PayloadKind::RawLxmf))
            .unwrap();
        let envelope = store
            .outbox_insert_full(full("sid-env", PayloadKind::PropagationEnvelope))
            .unwrap();
        let legacy = store.outbox_insert(dest, b"wire", 1000).unwrap();
        let with_send_id = store
            .outbox_insert_with_send_id("sid-legacy", dest, b"wire", None, b"c", 1000)
            .unwrap();
        let note = store
            .outbox_insert_local_note("sid-note", dest, b"note", 1000)
            .unwrap();
        store
            .outbox_insert_awaiting_transport(full("sid-wait", PayloadKind::Empty))
            .unwrap();

        let expected = [
            (raw, PayloadKind::RawLxmf),
            (envelope, PayloadKind::PropagationEnvelope),
            (legacy, PayloadKind::DataPacket),
            (with_send_id, PayloadKind::DataPacket),
            (note, PayloadKind::Empty),
        ];
        for (id, kind) in expected {
            assert_eq!(store.outbox_get(id).unwrap().unwrap().payload_kind, kind);
        }
        assert_eq!(
            store
                .outbox_get_by_send_id("sid-env")
                .unwrap()
                .unwrap()
                .payload_kind,
            PayloadKind::PropagationEnvelope
        );
        let by_id = |rows: Vec<OutboxEntry>| -> Vec<(i64, PayloadKind)> {
            rows.into_iter().map(|e| (e.id, e.payload_kind)).collect()
        };
        let lite = by_id(store.outbox_list_lite(10).unwrap());
        let list = by_id(store.outbox_list(10).unwrap());
        // `content IS NOT NULL` keeps legacy `outbox_insert` out of both lists.
        assert_eq!(lite.len(), 5, "feed: {lite:?}");
        assert_eq!(lite, list, "lite and full read kind from different indices");
        assert!(lite.contains(&(envelope, PayloadKind::PropagationEnvelope)));
        assert_eq!(
            by_id(store.outbox_list_awaiting_transport(10).unwrap())[0].1,
            PayloadKind::Empty
        );
        let pending = by_id(store.outbox_list_pending(2000, 10).unwrap());
        assert!(
            pending.contains(&(raw, PayloadKind::RawLxmf)),
            "{pending:?}"
        );
        let claimed = by_id(store.outbox_claim_due(2000, 10).unwrap());
        assert!(claimed.contains(&(envelope, PayloadKind::PropagationEnvelope)));
        assert_eq!(claimed.len(), 4, "claim_due: {claimed:?}");
    }

    #[test]
    fn payload_kind_roundtrips_through_its_stored_integer() {
        for kind in [
            PayloadKind::Empty,
            PayloadKind::DataPacket,
            PayloadKind::RawLxmf,
            PayloadKind::PropagationEnvelope,
            PayloadKind::SignedLxmf,
        ] {
            assert_eq!(PayloadKind::from_i64(kind.as_i64()), Some(kind));
        }
        assert_eq!(PayloadKind::from_i64(-1), None);
    }

    #[test]
    fn resurrect_in_flight_moves_rows_back_to_pending() {
        let mut store = Store::open_in_memory().unwrap();
        store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        store.outbox_insert([3; ADDRESS_LEN], b"c", 1000).unwrap();
        // Promote the first two to in_flight via claim_due (the old path).
        let due = store.outbox_claim_due(1000, 2).unwrap();
        assert_eq!(due.len(), 2);
        // Resurrect must return them to pending; the third (already pending) is untouched.
        let n = store.outbox_resurrect_in_flight(5000).unwrap();
        assert_eq!(n, 2);
        for id in [1, 2, 3] {
            let e = store.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.status, Status::Pending);
            // Resurrected rows get next_attempt = now (5000); the third — 1000 (original).
            let expected = if id == 3 { 1000 } else { 5000 };
            assert_eq!(e.next_attempt_at_ms, expected, "row {id}");
        }
    }

    #[test]
    fn list_pending_returns_due_rows_ordered() {
        let store = Store::open_in_memory().unwrap();
        // next_attempt_at_ms is set = created_at_ms.
        store
            .outbox_insert([1; ADDRESS_LEN], b"early", 1000)
            .unwrap();
        store
            .outbox_insert([2; ADDRESS_LEN], b"later", 2000)
            .unwrap();
        store
            .outbox_insert([3; ADDRESS_LEN], b"toolate", 5000)
            .unwrap();
        // now=2500: id=1 and id=2 must come back, in next_attempt_at_ms ASC order.
        let rows = store.outbox_list_pending(2500, 10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(rows[1].dest_hash, [2; ADDRESS_LEN]);
        // Limit cap.
        let rows = store.outbox_list_pending(2500, 1).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].dest_hash, [1; ADDRESS_LEN]);
    }

    #[test]
    fn outbox_list_returns_all_ordered_skips_null_content() {
        let store = Store::open_in_memory().unwrap();
        // Two v3 rows with plaintext (different created_at_ms) + one legacy without content.
        store
            .outbox_insert_with_send_id("s2", [2; ADDRESS_LEN], b"w2", None, b"second", 2000)
            .unwrap();
        store
            .outbox_insert_with_send_id("s1", [1; ADDRESS_LEN], b"w1", Some(b"t"), b"first", 1000)
            .unwrap();
        store
            .outbox_insert([9; ADDRESS_LEN], b"legacy-wire", 1500)
            .unwrap();
        let rows = store.outbox_list(10).unwrap();
        // legacy (content NULL) is excluded; order created_at_ms ASC.
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].content.as_deref(), Some(b"first".as_ref()));
        assert_eq!(rows[0].title.as_deref(), Some(b"t".as_ref()));
        assert_eq!(rows[1].content.as_deref(), Some(b"second".as_ref()));
        assert_eq!(rows[1].title, None);
        // Limit cap. HISTORY-OUTBOX-CAP-KEEPS-OLDEST: before the fix this was
        // `"first"` — the test recorded the defect itself as the expected behaviour.
        // The history cap must keep the FRESHEST, so with limit=1 the
        // last message survives, not the first.
        let one = store.outbox_list(1).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].content.as_deref(), Some(b"second".as_ref()));
    }

    /// `HISTORY-OUTBOX-CAP-KEEPS-OLDEST`: both history feeds must cut the
    /// table from ONE end — the fresh stays, the old falls off.
    /// Before the fix, `outbox_*` cut from the opposite end relative to
    /// `inbox_*`, and with the cap hit the user saw the beginning of the conversation
    /// instead of its end.
    ///
    /// Both variants are checked (`outbox_list` and `outbox_list_lite`): this is one
    /// defect class at two sites, not a single function.
    #[test]
    fn history_cap_keeps_newest_in_both_feeds() {
        let store = Store::open_in_memory().unwrap();
        for i in 1..=5i64 {
            store
                .outbox_insert_with_send_id(
                    &format!("s{i}"),
                    [i as u8; ADDRESS_LEN],
                    b"wire",
                    None,
                    format!("msg{i}").as_bytes(),
                    i * 1000,
                )
                .unwrap();
            store
                .inbox_insert(
                    [i as u8; ADDRESS_LEN],
                    None,
                    format!("in{i}").as_bytes(),
                    i * 1000,
                )
                .unwrap();
        }

        let full = store.outbox_list(2).unwrap();
        let lite = store.outbox_list_lite(2).unwrap();
        for (label, rows) in [("outbox_list", &full), ("outbox_list_lite", &lite)] {
            let texts: Vec<_> = rows
                .iter()
                .map(|r| String::from_utf8(r.content.clone().unwrap()).unwrap())
                .collect();
            assert_eq!(
                texts,
                vec!["msg4".to_string(), "msg5".to_string()],
                "{label}: the cap must keep the fresh ones and return them oldest→newest"
            );
        }

        // Control for the second end of the class: inbox already cut correctly, and this
        // row guards that the outbox fix did not split the feeds again.
        let inbox = store.inbox_list_lite(2).unwrap();
        let inbox_texts: Vec<_> = inbox
            .iter()
            .map(|r| String::from_utf8(r.content.clone()).unwrap())
            .collect();
        assert_eq!(
            inbox_texts,
            vec!["in5".to_string(), "in4".to_string()],
            "inbox_list_lite returns the fresh ones (DESC order is its own contract)"
        );
    }

    #[test]
    fn promote_to_in_flight_targeted() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        // Pending → in_flight, attempts++.
        assert!(store.outbox_promote_to_in_flight(id).unwrap());
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::InFlight);
        assert_eq!(e.attempts, 1);
        // A repeated promote does not work (status is already in_flight).
        assert!(!store.outbox_promote_to_in_flight(id).unwrap());
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.attempts, 1, "attempts must not double-increment");
        // A non-existent id → false without an error.
        assert!(!store.outbox_promote_to_in_flight(9999).unwrap());
    }

    #[test]
    fn mark_dead_works_from_pending() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        // The row stays pending — outbox_mark_failed(_, None, _) will not fire
        // here (guard on in_flight), but outbox_mark_dead must fire.
        store.outbox_mark_dead(id, "NoPath exhausted").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Dead);
        assert_eq!(e.last_error.as_deref(), Some("NoPath exhausted"));
    }

    /// PKT-F9: one failed transmission attempt buries a one-shot send,
    /// but NOT a row of the long-lived queue — that one waits for its TTL and retries.
    #[test]
    fn mark_dead_unless_queued_spares_the_delivery_queue() {
        let store = Store::open_in_memory().unwrap();

        // A one-shot send (no msg_hash) dies, as before.
        let one_shot = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        assert!(store
            .outbox_mark_dead_unless_queued(one_shot, "LinkProof timeout")
            .unwrap());
        let e = store.outbox_get(one_shot).unwrap().unwrap();
        assert_eq!(e.status, Status::Dead);
        assert_eq!(e.last_error.as_deref(), Some("LinkProof timeout"));

        // A queue row (msg_hash present, in_flight with an ACK deadline) survives:
        // neither the status, nor the deadline, nor last_error is touched.
        let queued = store.outbox_insert([2; ADDRESS_LEN], b"y", 1000).unwrap();
        store.outbox_set_msg_hash(queued, &[7u8; 16]).unwrap();
        store
            .outbox_promote_to_in_flight_until(queued, 31_000)
            .unwrap();
        assert!(!store
            .outbox_mark_dead_unless_queued(queued, "LinkProof timeout")
            .unwrap());
        let e = store.outbox_get(queued).unwrap().unwrap();
        assert_eq!(
            e.status,
            Status::InFlight,
            "the queue row survived the refusal"
        );
        assert_eq!(e.last_error, None);
        assert_eq!(
            store.outbox_due_unacked(31_000, 10).unwrap().len(),
            1,
            "the delivery tick still sees it as awaiting ACK"
        );

        // The queue's own verdict (TTL) remains unconditional.
        store
            .outbox_mark_dead(queued, "истёк срок ожидания")
            .unwrap();
        assert_eq!(
            store.outbox_get(queued).unwrap().unwrap().status,
            Status::Dead
        );
    }

    #[test]
    fn packet_proof_does_not_downgrade_lxmf() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        // Out-of-order: Packet-PROOF arrived after LXMF-PROOF — ignored.
        store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredLxmf
        );
    }

    // ── PROD-STORE-RETENTION: outbox_gc + attachment size cap ────────────

    #[test]
    fn outbox_gc_keeps_newest_n() {
        let mut store = Store::open_in_memory().unwrap();
        // 4 rows, created_at_ms = 100..400, all delivered.
        let mut ids = Vec::new();
        for i in 1..=4 {
            ids.push(
                store
                    .outbox_insert(
                        [i as u8; ADDRESS_LEN],
                        format!("p{i}").as_bytes(),
                        (i as i64) * 100,
                    )
                    .unwrap(),
            );
        }
        store.outbox_claim_due(9_999, 10).unwrap();
        for id in &ids {
            store.outbox_mark_delivered(*id, ProofKind::Lxmf).unwrap();
        }
        // Keep the 1 freshest → delete 3.
        let removed = store.outbox_gc(1).unwrap();
        assert_eq!(removed, 3);
        // Only p4 (created_at=400) is left.
        assert!(store.outbox_get(ids[3]).unwrap().is_some());
        assert!(store.outbox_get(ids[2]).unwrap().is_none());
        assert_eq!(store.outbox_gc(1).unwrap(), 0, "repeated GC — no-op");
        assert_eq!(store.outbox_gc(0).unwrap(), 1);
    }

    /// AUDIT-4: the retention cap is for history, not for the queue. A row
    /// still waiting to go out survives however many newer rows push it past
    /// `keep`; its own way out is the queue's TTL verdict (`dead`).
    #[test]
    fn outbox_gc_spares_rows_not_yet_sent() {
        let mut store = Store::open_in_memory().unwrap();
        let mut newer = Vec::new();
        for i in 3..=6u8 {
            let id = store
                .outbox_insert([i; ADDRESS_LEN], b"newer", i as i64 * 100)
                .unwrap();
            newer.push(id);
        }
        store.outbox_claim_due(9_999, 10).unwrap();
        for id in &newer {
            store.outbox_mark_delivered(*id, ProofKind::Lxmf).unwrap();
        }
        let pending = store
            .outbox_insert([1; ADDRESS_LEN], b"pending", 100)
            .unwrap();
        let in_flight = store
            .outbox_insert([2; ADDRESS_LEN], b"flight", 200)
            .unwrap();
        assert!(store.outbox_promote_to_in_flight(in_flight).unwrap());
        assert_eq!(
            store.outbox_get(pending).unwrap().unwrap().status,
            Status::Pending
        );

        assert_eq!(store.outbox_gc(1).unwrap(), 3, "three delivered rows go");
        assert!(
            store.outbox_get(pending).unwrap().is_some(),
            "pending survives"
        );
        assert!(
            store.outbox_get(in_flight).unwrap().is_some(),
            "in_flight survives"
        );
        assert!(store.outbox_get(newer[3]).unwrap().is_some(), "newest kept");
    }

    /// AUDIT-4: `dead` is a verdict on a row that never got through. A late
    /// verdict (queue TTL, an exhausted pathfinder) on a row the peer already
    /// proved must not turn "delivered" into "not delivered".
    #[test]
    fn mark_dead_leaves_a_delivered_row_alone() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
        store.outbox_mark_dead(id, "истёк срок ожидания").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::DeliveredPacket);
        assert_eq!(e.last_error, None);
    }

    #[test]
    fn outbox_set_attachment_rejects_oversized_blob() {
        use crate::{StoreError, MAX_ATTACH_BYTES};
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"w", None, b"body", 1000)
            .unwrap();
        let big = vec![0u8; MAX_ATTACH_BYTES + 1];
        let err = store
            .outbox_set_attachment(id, Some(&big), Some("png"), None, None)
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::AttachmentTooLarge { size, max }
                if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
        ));
        // The attachment is not written, the text is intact.
        let e = store.outbox_get(id).unwrap().unwrap();
        assert!(e.image_bytes.is_none());
        assert_eq!(e.content.as_deref(), Some(b"body".as_ref()));
        // file_bytes is checked too.
        let err2 = store
            .outbox_set_attachment(id, None, None, Some(b"f.bin"), Some(&big))
            .unwrap_err();
        assert!(matches!(err2, StoreError::AttachmentTooLarge { .. }));
        assert!(store.outbox_get(id).unwrap().unwrap().file_bytes.is_none());
        // At the limit — OK.
        let ok = vec![0u8; MAX_ATTACH_BYTES];
        store
            .outbox_set_attachment(id, Some(&ok), Some("png"), None, None)
            .unwrap();
        assert_eq!(
            store
                .outbox_get(id)
                .unwrap()
                .unwrap()
                .image_bytes
                .as_deref()
                .map(|b| b.len()),
            Some(MAX_ATTACH_BYTES)
        );
    }

    // ── SEC-1 Tier-2 S4b (outbox at-rest) ─────────────────────────────────

    fn tmpdb() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-ob-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }
    fn dek() -> [u8; 32] {
        [0x3E; 32]
    }
    fn raw_payload(s: &Store, id: i64) -> Vec<u8> {
        s.conn
            .query_row("SELECT payload FROM outbox WHERE id=?1", params![id], |r| {
                r.get(0)
            })
            .unwrap()
    }

    #[test]
    fn sealed_roundtrip_disk_is_ciphertext() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            let id = s
                .outbox_insert_with_send_id(
                    "sid",
                    [7; ADDRESS_LEN],
                    b"wire-bytes",
                    Some(b"subj"),
                    b"body-text",
                    1000,
                )
                .unwrap();
            let raw = raw_payload(&s, id);
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "payload sealed on disk"
            );
            assert!(!raw.windows(10).any(|w| w == b"wire-bytes"));
            // get / get_by_send_id / list decrypt byte-exact.
            let e = s.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.payload, b"wire-bytes");
            assert_eq!(e.content.as_deref(), Some(b"body-text".as_ref()));
            assert_eq!(e.title.as_deref(), Some(b"subj".as_ref()));
            assert_eq!(
                s.outbox_get_by_send_id("sid").unwrap().unwrap().payload,
                b"wire-bytes"
            );
            assert_eq!(
                s.outbox_list(10).unwrap()[0].content.as_deref(),
                Some(b"body-text".as_ref())
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn claim_due_hot_path_decrypts_and_keeps_sealed() {
        let path = tmpdb();
        {
            let mut s = Store::open(&path, Some(dek())).unwrap();
            s.outbox_insert([1; ADDRESS_LEN], b"due-wire", 1000)
                .unwrap();
            let due = s.outbox_claim_due(1500, 10).unwrap();
            assert_eq!(due.len(), 1);
            assert_eq!(
                due[0].payload, b"due-wire",
                "claim_due decrypted the payload"
            );
            assert_eq!(due[0].status, Status::InFlight);
            assert_eq!(due[0].attempts, 1);
            // On disk the payload remains sealed (the claim did not unseal it).
            assert!(min_crypto::at_rest::is_sealed(&raw_payload(&s, due[0].id)));
        }
        let _ = std::fs::remove_file(&path);
    }

    /// An unsealed payload under a DEK is refused on both read paths — the
    /// `&self` one and the transaction of `outbox_claim_due` — and is not
    /// migrated (TASK-174).
    #[test]
    fn unsealed_payload_under_a_dek_is_refused() {
        let path = tmpdb();
        let mut s = Store::open(&path, Some(dek())).unwrap();
        let id = s
            .outbox_insert_with_send_id("s", [2; ADDRESS_LEN], b"w", Some(b"t"), b"c", 500)
            .unwrap();
        assert_eq!(s.outbox_get(id).unwrap().unwrap().payload, b"w", "control");
        s.conn
            .execute(
                "UPDATE outbox SET payload = ?1 WHERE id = ?2",
                params![b"planted".to_vec(), id],
            )
            .unwrap();
        assert!(matches!(s.outbox_get(id), Err(crate::StoreError::Decrypt)));
        assert!(matches!(
            s.outbox_claim_due(i64::MAX, 10),
            Err(crate::StoreError::Decrypt)
        ));
        assert_eq!(raw_payload(&s, id), b"planted", "left as it was");
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn wrong_dek_errs_loud() {
        let path = tmpdb();
        let id = {
            let s = Store::open(&path, Some(dek())).unwrap();
            // With content (otherwise outbox_list filters content IS NOT NULL);
            // checked via outbox_get — without the content filter.
            s.outbox_insert_with_send_id("s", [1; ADDRESS_LEN], b"x", None, b"c", 1)
                .unwrap()
        };
        // META-1: a foreign DEK no longer opens the SQLCipher file at all;
        // the loud Decrypt now comes from Store::open, before any column.
        assert!(matches!(
            Store::open(&path, Some([0x99; 32])),
            Err(crate::StoreError::Decrypt)
        ));
        // The row itself is intact under the right key.
        let s = Store::open(&path, Some(dek())).unwrap();
        assert_eq!(s.outbox_get(id).unwrap().unwrap().payload, b"x");
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-EPHEMERAL E1b: outbox_set_expires ───────────────────────────

    #[test]
    fn set_expires_then_purge_removes_only_expired() {
        let store = Store::open_in_memory().unwrap();
        let a = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let b = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        store.outbox_set_expires(a, Some(500)).unwrap(); // expired by now=1000
                                                         // b — no TTL (NULL) → eternal.
        assert_eq!(store.purge_expired(1000).unwrap(), 1);
        assert!(
            store.outbox_get(a).unwrap().is_none(),
            "expired one removed"
        );
        assert!(store.outbox_get(b).unwrap().is_some(), "NULL-TTL survived");
    }

    #[test]
    fn set_expires_none_clears_ttl() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        store.outbox_set_expires(id, Some(100)).unwrap();
        store.outbox_set_expires(id, None).unwrap(); // clear the TTL
        assert_eq!(store.purge_expired(9_999).unwrap(), 0);
        assert!(store.outbox_get(id).unwrap().is_some());
    }

    #[test]
    fn set_expires_nonexistent_is_noop() {
        let store = Store::open_in_memory().unwrap();
        store.outbox_set_expires(999, Some(1)).unwrap(); // no row → Ok
    }

    // ── MSGR-REPLY-persist (v7): outbox_set_reply_quote ──────────────────

    #[test]
    fn set_reply_quote_outbox_roundtrip_via_list_and_get() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"my reply", 1000)
            .unwrap();
        assert!(store.outbox_get(id).unwrap().unwrap().reply_quote.is_none());
        store
            .outbox_set_reply_quote(id, Some(b"quoted bit"))
            .unwrap();
        assert_eq!(
            store
                .outbox_get(id)
                .unwrap()
                .unwrap()
                .reply_quote
                .as_deref(),
            Some(&b"quoted bit"[..])
        );
        assert_eq!(
            store.outbox_list(10).unwrap()[0].reply_quote.as_deref(),
            Some(&b"quoted bit"[..])
        );
        // Clear.
        store.outbox_set_reply_quote(id, None).unwrap();
        assert!(store.outbox_get(id).unwrap().unwrap().reply_quote.is_none());
    }

    #[test]
    fn outbox_reply_quote_sealed_at_rest_and_survives_claim_due() {
        let path = tmpdb();
        {
            let mut s = Store::open(&path, Some(dek())).unwrap();
            let id = s
                .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"body", 1000)
                .unwrap();
            s.outbox_set_reply_quote(id, Some(b"original-snippet"))
                .unwrap();
            // On disk: ciphertext.
            let raw: Vec<u8> = s
                .conn
                .query_row(
                    "SELECT reply_quote FROM outbox WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw));
            assert!(!raw.windows(16).any(|w| w == b"original-snippet"));
            // claim_due decrypts reply_quote.
            let due = s.outbox_claim_due(1500, 10).unwrap();
            assert_eq!(due.len(), 1);
            assert_eq!(
                due[0].reply_quote.as_deref(),
                Some(&b"original-snippet"[..])
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-ATTACH/FILE persist (v17, bug-2): outbox_set_attachment ─────

    #[test]
    fn outbox_set_attachment_roundtrip_and_sealed() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            let id = s
                .outbox_insert_with_send_id(
                    "sid",
                    [1; ADDRESS_LEN],
                    b"wire",
                    None,
                    b"caption",
                    1000,
                )
                .unwrap();
            assert!(s.outbox_get(id).unwrap().unwrap().image_bytes.is_none());
            s.outbox_set_attachment(
                id,
                Some(b"my-image"),
                Some("jpg"),
                Some(b"a.pdf"),
                Some(b"file-data"),
            )
            .unwrap();
            // get/list decrypt byte-exact.
            let e = s.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.image_bytes.as_deref(), Some(&b"my-image"[..]));
            assert_eq!(e.image_type.as_deref(), Some("jpg"));
            assert_eq!(e.file_name.as_deref(), Some(&b"a.pdf"[..]));
            assert_eq!(e.file_bytes.as_deref(), Some(&b"file-data"[..]));
            assert_eq!(
                s.outbox_list(10).unwrap()[0].image_bytes.as_deref(),
                Some(&b"my-image"[..])
            );
            // On disk image_bytes is ciphertext; image_type and the reaction too
            // (META-1).
            let raw_img: Vec<u8> = s
                .conn
                .query_row(
                    "SELECT image_bytes FROM outbox WHERE id=?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw_img));
            assert!(!raw_img.windows(8).any(|w| w == b"my-image"));
            s.outbox_set_lxmf_timestamp(id, 1.5).unwrap();
            s.outbox_set_reaction([1; ADDRESS_LEN], 1.5, ReactionSide::Theirs, "👍", 2_000)
                .unwrap();
            for col in ["image_type", "reaction_theirs_emoji"] {
                let (kind, raw): (String, Vec<u8>) = s
                    .conn
                    .query_row(
                        &format!(
                            "SELECT typeof({col}), CAST({col} AS BLOB) FROM outbox WHERE id=?1"
                        ),
                        params![id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(kind, "blob", "{col} sealed blob");
                assert!(min_crypto::at_rest::is_sealed(&raw), "{col} sealed");
            }
            let e = s.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.reaction_theirs_emoji.as_deref(), Some("👍"));
            let lite = &s.outbox_list_lite(10).unwrap()[0];
            assert_eq!(lite.image_type.as_deref(), Some("jpg"));
            assert_eq!(lite.reaction_theirs_emoji.as_deref(), Some("👍"));
            let att = s
                .outbox_get_attachment([1; ADDRESS_LEN], 1.5)
                .unwrap()
                .unwrap();
            assert_eq!(att.image_type.as_deref(), Some("jpg"));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mark_read_to_marks_only_le_cursor_and_known_timestamp() {
        // MSGR-READ S2: cursor cmp + NULL-skip + does not touch a foreign peer.
        let store = Store::open_in_memory().unwrap();
        let peer = [0xAA; ADDRESS_LEN];
        let other = [0xBB; ADDRESS_LEN];
        let id1 = store.outbox_insert(peer, b"a", 1000).unwrap();
        let id2 = store.outbox_insert(peer, b"b", 1100).unwrap();
        let id3 = store.outbox_insert(peer, b"c", 1200).unwrap();
        let id_other = store.outbox_insert(other, b"x", 1000).unwrap();
        store.outbox_set_lxmf_timestamp(id1, 100.0).unwrap();
        store.outbox_set_lxmf_timestamp(id2, 200.0).unwrap();
        // id3 without lxmf_timestamp ⇒ must be skipped.
        store.outbox_set_lxmf_timestamp(id_other, 50.0).unwrap();

        let marked = store.outbox_mark_read_to(peer, 150.0, 9999).unwrap();
        assert_eq!(marked, 1, "exactly id1 (ts=100 <= 150)");
        assert_eq!(
            store.outbox_get(id1).unwrap().unwrap().read_at_ms,
            Some(9999)
        );
        assert_eq!(
            store.outbox_get(id2).unwrap().unwrap().read_at_ms,
            None,
            "id2 ts=200 > cursor"
        );
        assert_eq!(
            store.outbox_get(id3).unwrap().unwrap().read_at_ms,
            None,
            "NULL ts is skipped"
        );
        assert_eq!(
            store.outbox_get(id_other).unwrap().unwrap().read_at_ms,
            None,
            "a foreign peer untouched",
        );
    }

    #[test]
    fn mark_read_to_is_idempotent_does_not_overwrite() {
        // MSGR-READ S2: re-mark with the same or a larger cursor does not
        // update read_at_ms (read_at_ms IS NULL guard).
        let store = Store::open_in_memory().unwrap();
        let peer = [0xAA; ADDRESS_LEN];
        let id = store.outbox_insert(peer, b"a", 1000).unwrap();
        store.outbox_set_lxmf_timestamp(id, 100.0).unwrap();
        let first = store.outbox_mark_read_to(peer, 200.0, 5000).unwrap();
        assert_eq!(first, 1);
        let again = store.outbox_mark_read_to(peer, 200.0, 7777).unwrap();
        assert_eq!(again, 0, "already read — ignored");
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().read_at_ms,
            Some(5000),
            "original read_at_ms not overwritten",
        );
    }

    // ── MSGR-REACT (v9): outbox_set_reaction ─────────────────────────────

    #[test]
    fn outbox_set_reaction_both_slots_independent_and_clear() {
        // mine/theirs are written to different columns; empty emoji = clear.
        let store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        let id = store.outbox_insert(peer, b"hi", 1_000).unwrap();
        store.outbox_set_lxmf_timestamp(id, 1.5).unwrap();

        let n = store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Theirs, "👍", 2_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("👍"));
        assert_eq!(row.reaction_theirs_at_ms, Some(2_000));
        assert!(row.reaction_mine_emoji.is_none());

        // Add mine separately.
        let n = store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "🔥", 2_500)
            .unwrap();
        assert_eq!(n, 1);
        let row = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(
            row.reaction_theirs_emoji.as_deref(),
            Some("👍"),
            "theirs untouched"
        );
        assert_eq!(row.reaction_mine_emoji.as_deref(), Some("🔥"));

        // Clear theirs (empty emoji).
        let n = store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Theirs, "", 3_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = store.outbox_get(id).unwrap().unwrap();
        assert!(row.reaction_theirs_emoji.is_none());
        assert!(row.reaction_theirs_at_ms.is_none());
        assert_eq!(
            row.reaction_mine_emoji.as_deref(),
            Some("🔥"),
            "mine survived"
        );
    }

    #[test]
    fn outbox_set_reaction_no_match_returns_zero() {
        // Not matched by peer OR ts ⇒ 0 affected, not an error.
        let store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        let id = store.outbox_insert(peer, b"hi", 1_000).unwrap();
        // Without set_lxmf_timestamp the column is NULL ≠ 1.5
        assert_eq!(
            store
                .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "👍", 1)
                .unwrap(),
            0
        );
        store.outbox_set_lxmf_timestamp(id, 1.5).unwrap();
        // Another peer.
        let other = [0xCC; ADDRESS_LEN];
        assert_eq!(
            store
                .outbox_set_reaction(other, 1.5, ReactionSide::Mine, "👍", 1)
                .unwrap(),
            0
        );
        // The target is OK.
        assert_eq!(
            store
                .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "👍", 1)
                .unwrap(),
            1
        );
    }

    // ------------------------------------------------------------------
    // Unit 12 ('Favorites'): a note to self lives in outbox with status
    // `local`. Measured with three arms on ONE scene (one store, one address):
    // the 'before' arm — the note as a send; the 'after' arm — the note as `local`;
    // the control arm — an ordinary message, which must stay in the
    // send queue, otherwise 'after' breaks the product rather than fixing it.
    // ------------------------------------------------------------------

    /// 'BEFORE' ARM: the only way to 'save to oneself' available today is
    /// to send a message to one's own address. The row becomes `pending`,
    /// i.e. it goes out on the air at the nearest delivery tick.
    #[test]
    fn arm_before_note_to_self_goes_into_the_send_queue() {
        let store = Store::open_in_memory().unwrap();
        let me = [0x5A; ADDRESS_LEN];
        store
            .outbox_insert_with_send_id("snd-1", me, b"wire", None, "заметка".as_bytes(), 1000)
            .unwrap();
        let pending = store.outbox_list_pending(2000, 10).unwrap();
        assert_eq!(
            pending.len(),
            1,
            "'before' arm: the note is in the send queue"
        );
        assert_eq!(pending[0].status, Status::Pending);
    }

    /// 'AFTER' ARM: the same note, the same address — but no queue engine sees it,
    /// while it is present in the feed (`outbox_list_lite`).
    #[test]
    fn arm_after_local_note_is_invisible_to_every_queue_engine() {
        let mut store = Store::open_in_memory().unwrap();
        let me = [0x5A; ADDRESS_LEN];
        store
            .outbox_insert_local_note("note-1", me, "заметка".as_bytes(), 1000)
            .unwrap();

        assert!(
            store.outbox_list_pending(2000, 10).unwrap().is_empty(),
            "the sender must not see the note"
        );
        assert!(
            store.outbox_claim_due(2000, 10).unwrap().is_empty(),
            "claim_due must not see the note"
        );
        assert_eq!(
            store.outbox_resurrect_in_flight(2000).unwrap(),
            0,
            "resurrect must not touch the note"
        );
        assert_eq!(
            store.outbox_revive_for_resend("note-1", 2000).unwrap(),
            None,
            "a manual retry must not resurrect the note"
        );
        assert!(
            !store.outbox_has_unacked(me).unwrap(),
            "the note is not an unconfirmed message"
        );

        let feed = store.outbox_list_lite(10).unwrap();
        assert_eq!(feed.len(), 1, "but it is in the feed");
        assert_eq!(feed[0].status, Status::Local);
        assert_eq!(feed[0].content.as_deref(), Some("заметка".as_bytes()));
    }

    /// CONTROL ARM: an ordinary message to a neighbour still goes into the
    /// queue. Without it, 'nothing in pending' would mean both 'notes are not sent'
    /// and 'sending is broken altogether'.
    #[test]
    fn control_arm_ordinary_message_still_queues() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_local_note("note-1", [0x5A; ADDRESS_LEN], "заметка".as_bytes(), 1000)
            .unwrap();
        store
            .outbox_insert_with_send_id(
                "snd-1",
                [0xBB; ADDRESS_LEN],
                b"wire",
                None,
                "письмо".as_bytes(),
                1000,
            )
            .unwrap();
        let pending = store.outbox_list_pending(2000, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].dest_hash, [0xBB; ADDRESS_LEN]);
    }

    /// Deleting a note cannot wipe out a real message, even if its
    /// `send_id` came in foreign: the `status = 'local'` gate is in the DELETE itself.
    #[test]
    fn delete_local_refuses_a_real_message() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_with_send_id(
                "snd-1",
                [0xBB; ADDRESS_LEN],
                b"wire",
                None,
                "письмо".as_bytes(),
                1000,
            )
            .unwrap();
        store
            .outbox_insert_local_note("note-1", [0x5A; ADDRESS_LEN], "заметка".as_bytes(), 1000)
            .unwrap();

        assert!(
            !store.outbox_delete_local("snd-1").unwrap(),
            "foreign send_id"
        );
        assert_eq!(store.outbox_list_lite(10).unwrap().len(), 2);

        assert!(store.outbox_delete_local("note-1").unwrap());
        let left = store.outbox_list_lite(10).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].send_id.as_deref(), Some("snd-1"));
    }

    /// The status survives a 'row → row' round trip: if `parse` does not know
    /// `local`, reading the feed fails rather than silently losing the note.
    #[test]
    fn local_status_roundtrips_through_text() {
        assert_eq!(Status::parse(Status::Local.as_str()), Some(Status::Local));
    }

    // ------------------------------------------------------------------
    // `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: the 'awaiting transport' queue.
    // ------------------------------------------------------------------

    fn awaiting<'a>(
        send_id: &'a str,
        dest: [u8; ADDRESS_LEN],
        body: &'a str,
    ) -> OutboxInsertFull<'a> {
        OutboxInsertFull {
            send_id,
            dest_hash: dest,
            payload: &[],
            payload_kind: PayloadKind::Empty,
            title: None,
            content: body.as_bytes(),
            now_ms: 1000,
            expires_at_ms: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
        }
    }

    /// No queue engine sees a row without a frame — otherwise the first pass would
    /// mark it dead (empty payload), and 'saved' would become
    /// 'not delivered'.
    #[test]
    fn awaiting_transport_row_is_invisible_to_every_queue_engine() {
        let mut store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        store
            .outbox_insert_awaiting_transport(awaiting("snd-off", peer, "письмо в тишину"))
            .unwrap();

        assert!(store.outbox_list_pending(2000, 10).unwrap().is_empty());
        assert!(store.outbox_claim_due(2000, 10).unwrap().is_empty());
        assert_eq!(store.outbox_resurrect_in_flight(2000).unwrap(), 0);
        assert_eq!(
            store.outbox_revive_for_resend("snd-off", 2000).unwrap(),
            None
        );
        assert!(!store.outbox_has_unacked(peer).unwrap());

        let feed = store.outbox_list_lite(10).unwrap();
        assert_eq!(
            feed.len(),
            1,
            "but it is in the feed — otherwise this is a loss"
        );
        assert_eq!(feed[0].status, Status::AwaitingTransport);
        assert_eq!(
            feed[0].content.as_deref(),
            Some("письмо в тишину".as_bytes())
        );
    }

    /// Startup drain takes rows in the order of writing and removes them from waiting.
    #[test]
    fn awaiting_transport_rows_are_drained_oldest_first() {
        let store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        let mut first = awaiting("snd-1", peer, "первое");
        first.now_ms = 1000;
        store.outbox_insert_awaiting_transport(first).unwrap();
        let mut second = awaiting("snd-2", peer, "второе");
        second.now_ms = 2000;
        store.outbox_insert_awaiting_transport(second).unwrap();

        let queued = store.outbox_list_awaiting_transport(10).unwrap();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].send_id.as_deref(), Some("snd-1"));
        assert_eq!(queued[1].send_id.as_deref(), Some("snd-2"));

        assert!(store.outbox_drop_awaiting_transport("snd-1").unwrap());
        assert_eq!(store.outbox_list_awaiting_transport(10).unwrap().len(), 1);
    }

    /// Dropping from the waiting list cannot wipe out a real queue row: the status gate
    /// sits in the DELETE itself, as it does for a note.
    #[test]
    fn drop_awaiting_refuses_a_real_message() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_with_send_id(
                "snd-real",
                [0xBB; ADDRESS_LEN],
                b"wire",
                None,
                "письмо".as_bytes(),
                1000,
            )
            .unwrap();
        assert!(!store.outbox_drop_awaiting_transport("snd-real").unwrap());
        assert_eq!(store.outbox_list_lite(10).unwrap().len(), 1);
    }

    /// A regular insert after the status change is still `pending`: otherwise
    /// parameterising the status would have quietly moved the whole send into waiting.
    #[test]
    fn control_arm_insert_full_still_lands_in_pending() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "snd-ok",
                dest_hash: [0xBB; ADDRESS_LEN],
                payload: b"wire",
                payload_kind: PayloadKind::DataPacket,
                title: None,
                content: "письмо".as_bytes(),
                now_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
            })
            .unwrap();
        let pending = store.outbox_list_pending(2000, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].status, Status::Pending);
    }

    #[test]
    fn awaiting_transport_status_roundtrips_through_text() {
        assert_eq!(
            Status::parse(Status::AwaitingTransport.as_str()),
            Some(Status::AwaitingTransport)
        );
    }
}
