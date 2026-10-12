// SPDX-License-Identifier: Apache-2.0
//! Inbox — incoming messages that passed decrypt + LXMF parse.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::cells::{self, AttachCells};
use crate::{ReactionSide, Result, Store};

/// A `(timestamp, id)` bound past every row: a list that starts here starts
/// at the newest row. Both columns are `NOT NULL`, so the row-value
/// comparison never drops a row.
pub(crate) const NEWEST: (i64, i64) = (i64::MAX, i64::MAX);

/// One incoming message as read back from the `inbox` table, with sealed
/// columns already opened.
#[derive(Debug, Clone)]
pub struct InboxEntry {
    /// Row id in the `inbox` table; the key for the per-row setters.
    pub id: i64,
    /// LXMF source address of the sender.
    pub from_hash: [u8; ADDRESS_LEN],
    /// LXMF title bytes, if the message carried one.
    pub title: Option<Vec<u8>>,
    /// LXMF content bytes as received.
    pub content: Vec<u8>,
    /// Unix milliseconds the message was received (the recipient's clock).
    pub received_at_ms: i64,
    /// Set by [`Store::inbox_mark_read`]; `false` on insert.
    pub read: bool,
    /// MSGR-REPLY-persist (v7): snapshot of the quote this message replies to.
    /// It already travels over the LXMF wire as `fields[0xFD]={"min:reply": …}`
    /// (R1 codec, cap 120 chars / 512 bytes). `None` = not a reply.
    pub reply_quote: Option<Vec<u8>>,
    /// MSGR-READ (v8): sender-set LXMF wire timestamp (seconds, f64) from
    /// `LxmfMessage.timestamp`. Identical on both sides. The receiver
    /// uses MAX per peer to build the read-receipt cursor
    /// (`inbox_max_lxmf_timestamp`). NOT sealed.
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-REACT (v9): emoji reaction of the CURRENT device to this row
    /// (my reaction to the peer's message). `None` = did not react / cleared.
    pub reaction_mine_emoji: Option<String>,
    /// Unix milliseconds `reaction_mine_emoji` was set; `None` with it.
    pub reaction_mine_at_ms: Option<i64>,
    /// MSGR-REACT (v9): the peer's emoji self-react to its own message
    /// (the peer left a reaction on its own incoming row to us). `None` —
    /// the trivial case.
    pub reaction_theirs_emoji: Option<String>,
    /// Unix milliseconds `reaction_theirs_emoji` was set; `None` with it.
    pub reaction_theirs_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): new text if the author edited it. UI:
    /// when present, replace the display and add the label "(edited)". `None` —
    /// the original. Sealed under the device DEK (Tier-2).
    pub edit_content: Option<Vec<u8>>,
    /// Wall-clock milliseconds of the applied edit; a later edit wins.
    /// `None` = the original.
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ deleted; UI shows a placeholder
    /// "(deleted)". The original `content` is kept (carry — a tombstone
    /// wipe is possible later).
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17, bug-2): bytes of the attached picture. Sealed
    /// under the device DEK (Tier-2). `None` = no picture. One at a time (UX).
    pub image_bytes: Option<Vec<u8>>,
    /// MSGR-ATTACH persist (v17): format tag ("png"/"jpg"/"webp"). Plain
    /// TEXT (not sensitive). `None` if there is no picture.
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): name of the attached file. Sealed (may reveal
    /// content). `None` = no file.
    pub file_name: Option<Vec<u8>>,
    /// MSGR-FILE persist (v17): bytes of the attached file. Sealed. `None` = none.
    pub file_bytes: Option<Vec<u8>>,
    /// PROD-ANDROID-ATTACH-RAM: picture size in bytes (`length(image_bytes)`
    /// — without decrypting the blob). Always populated (in lite and full lists).
    /// The UI draws a placeholder/chip by size and loads the bytes lazily via
    /// [`Store::inbox_get_attachment`]. `None` = no picture.
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: file size in bytes. See `image_size`.
    pub file_size: Option<u32>,
}

/// PROD-ANDROID-ATTACH-RAM: decrypted attachment bytes of one row,
/// loaded lazily by the key `(peer, lxmf_timestamp_f64)`. Returned
/// from [`Store::inbox_get_attachment`] / [`Store::outbox_get_attachment`].
#[derive(Debug, Clone)]
pub struct AttachmentRow {
    /// Bytes of the attached picture, decrypted; `None` = no picture.
    pub image_bytes: Option<Vec<u8>>,
    /// Picture format tag ("png"/"jpg"/"webp"); `None` = no picture.
    pub image_type: Option<String>,
    /// Name of the attached file, decrypted; `None` = no file.
    pub file_name: Option<Vec<u8>>,
    /// Bytes of the attached file, decrypted; `None` = no file.
    pub file_bytes: Option<Vec<u8>>,
}

/// Sealed view of an attachment as it sits in the DB (blobs not yet opened). The gap
/// between `query_row` and decrypt — shared by inbox/outbox get_attachment.
pub(crate) struct SealedAttach {
    pub image_bytes: Option<Vec<u8>>,
    pub image_type: Option<Vec<u8>>,
    pub file_name: Option<Vec<u8>>,
    pub file_bytes: Option<Vec<u8>>,
}

impl Store {
    /// Decrypt the sealed blob columns of an attachment (image_bytes/file_name/
    /// file_bytes) and image_type (META-1).
    /// Post-SEC-1 columns ⇒ unsealed data is rejected
    /// (`STORE-ACCEPTS-UNSEALED-BLOBS`).
    pub(crate) fn open_attachment(
        &self,
        at: AttachCells,
        s: SealedAttach,
    ) -> Result<AttachmentRow> {
        let image_bytes = match &s.image_bytes {
            Some(b) => Some(self.open_col(at.image_bytes, b)?),
            None => None,
        };
        let file_name = match &s.file_name {
            Some(b) => Some(self.open_col(at.file_name, b)?),
            None => None,
        };
        let file_bytes = match &s.file_bytes {
            Some(b) => Some(self.open_col(at.file_bytes, b)?),
            None => None,
        };
        Ok(AttachmentRow {
            image_bytes,
            image_type: self.open_text(at.image_type, s.image_type)?,
            file_name,
            file_bytes,
        })
    }
}

/// Raw row as it sits in the DB (BLOBs still sealed/legacy, not opened).
struct RawInbox {
    id: i64,
    from_hash: [u8; ADDRESS_LEN],
    title: Option<Vec<u8>>,
    content: Vec<u8>,
    received_at_ms: i64,
    read: bool,
    reply_quote: Option<Vec<u8>>,
    lxmf_timestamp_f64: Option<f64>,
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
    image_size: Option<i64>,
    file_size: Option<i64>,
}

/// PROD-STORE-TX: arguments of [`Store::inbox_insert_full`] (RORO — mirrors
/// `EncodePayloadArgs` from REFACTOR-1; 11 fields in one call instead of
/// `inbox_insert` + 4 setters). The `Option` fields correspond to derived
/// LXMF data (ttl / reply / wire-ts / attach) that the receive path used to
/// write in separate UPDATEs.
pub struct InboxInsertFull<'a> {
    /// LXMF source address of the sender.
    pub from_hash: [u8; ADDRESS_LEN],
    /// LXMF title bytes, if any.
    pub title: Option<&'a [u8]>,
    /// LXMF content bytes.
    pub content: &'a [u8],
    /// epoch milliseconds (the recipient's copy).
    pub received_at_ms: i64,
    /// Absolute unix milliseconds after which the row is deleted (ephemeral
    /// TTL); `None` = kept.
    pub expires_at_ms: Option<i64>,
    /// Snapshot of the quote this message replies to; `None` = not a reply.
    pub reply_quote: Option<&'a [u8]>,
    /// LXMF wire timestamp (seconds, f64) — identical on both sides.
    pub lxmf_timestamp_f64: Option<f64>,
    /// Bytes of the attached picture; `None` = no picture.
    pub image_bytes: Option<&'a [u8]>,
    /// Picture format tag ("png"/"jpg"/"webp"); `None` = no picture.
    pub image_type: Option<&'a str>,
    /// Name of the attached file; `None` = no file.
    pub file_name: Option<&'a [u8]>,
    /// Bytes of the attached file; `None` = no file.
    pub file_bytes: Option<&'a [u8]>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the dedup key is
    /// `truncated_hash(signed LXMF wire)`, the same one the sender stores
    /// in `outbox.msg_hash` and waits for back in the delivery ACK. `Some` ⇒ a repeat
    /// delivery of the same message (a resend after a lost ACK; a direct
    /// delivery plus an offline envelope via a propagation node) silently collapses into
    /// one row. `None` ⇒ the row is outside dedup (a partial index does not group
    /// NULLs together).
    pub msg_hash: Option<&'a [u8; min_identity::TRUNCATED_HASH_LEN]>,
}

impl Store {
    /// Insert without dedup — a test/legacy helper. **The receive path must call
    /// [`Store::inbox_insert_full`]**: only it carries `msg_hash`, and without it
    /// a repeat delivery of the same message yields a second row in the chat.
    pub fn inbox_insert(
        &self,
        from_hash: [u8; ADDRESS_LEN],
        title: Option<&[u8]>,
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        // SEC-1 Tier-2: sensitive columns sealed under the device DEK
        // (passthrough if no DEK is set — legacy backward-compat).
        // SEC-9: with a locked Store, seal_col returns Err(Locked) → the caller
        // warns and drops (higher-layer retransmit covers it).
        let sealed_title: Option<Vec<u8>> = match title {
            Some(t) => Some(self.seal_col(cells::INBOX_TITLE, t)?),
            None => None,
        };
        let sealed_content = self.seal_col(cells::INBOX_CONTENT, content)?;
        self.conn.execute(
            "INSERT INTO inbox (from_hash, title, content, received_at_ms, read) \
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![&from_hash[..], sealed_title, sealed_content, now_ms],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// PROD-STORE-TX: atomic insert of an incoming message together with all its
    /// derived fields (expiry / reply-quote / wire timestamp / attachment) in one
    /// `INSERT`. Previously the receive path did `inbox_insert` plus up to 4 separate
    /// UPDATE setters, each its own auto-commit ⇒ a crash between them left a partial row
    /// (a message without quote/ts/picture).
    /// One `INSERT` is atomic by the SQLite guarantee — no wrapping transaction is needed.
    /// SEC-9: `seal_col(content)` runs first ⇒ `Err(Locked)` BEFORE any write
    /// (the caller spools/drops — exactly as for `inbox_insert`). An oversized attachment
    /// (> `MAX_ATTACH_BYTES`) is silently dropped (both blob columns → NULL) while
    /// the message is kept — mirrors the earlier `inbox_set_attachment` warn+keep
    /// (the observability of the loss = PROD-OBS-CRASH).
    ///
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `ON CONFLICT DO NOTHING` on the partial
    /// UNIQUE index on `msg_hash` ⇒ `Ok(None)` = this message is already in the
    /// inbox, no second row appeared. The type is `Option`, not "id = 0" as in
    /// `roster_post_insert`: a zero sentinel makes it too easy to forget the check and
    /// slip into a setter on a nonexistent row. **`Ok(None)` does not mean
    /// "loss"** — the caller must still acknowledge receipt (otherwise
    /// the sender keeps resending until the queue TTL expires).
    pub fn inbox_insert_full(&self, a: InboxInsertFull) -> Result<Option<i64>> {
        let sealed_content = self.seal_col(cells::INBOX_CONTENT, a.content)?;
        let sealed_title: Option<Vec<u8>> = match a.title {
            Some(t) => Some(self.seal_col(cells::INBOX_TITLE, t)?),
            None => None,
        };
        let sealed_quote: Option<Vec<u8>> = match a.reply_quote {
            Some(q) => Some(self.seal_col(cells::INBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        // Oversized ⇒ drop BOTH attachments (mirrors `inbox_set_attachment`,
        // which rejected the pair); the message is kept.
        let attach_ok = crate::check_attach_size(a.image_bytes).is_ok()
            && crate::check_attach_size(a.file_bytes).is_ok();
        let (img_b, img_t, fname, fbytes) = if attach_ok {
            (a.image_bytes, a.image_type, a.file_name, a.file_bytes)
        } else {
            (None, None, None, None)
        };
        let sealed_img_t = self.seal_text(cells::INBOX_IMAGE_TYPE, img_t)?;
        let sealed_img: Option<Vec<u8>> = match img_b {
            Some(b) => Some(self.seal_col(cells::INBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let sealed_fname: Option<Vec<u8>> = match fname {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_NAME, b)?),
            None => None,
        };
        let sealed_fbytes: Option<Vec<u8>> = match fbytes {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_BYTES, b)?),
            None => None,
        };
        let changes = self.conn.execute(
            // TASK-303 STORE1-2: only the dedup index counts as "already
            // here". `OR IGNORE` read every constraint violation as a dupe.
            "INSERT INTO inbox (from_hash, title, content, received_at_ms, read, \
             expires_at_ms, reply_quote, lxmf_timestamp_f64, \
             image_bytes, image_type, file_name, file_bytes, msg_hash) \
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT (msg_hash) WHERE msg_hash IS NOT NULL DO NOTHING",
            params![
                &a.from_hash[..],
                sealed_title,
                sealed_content,
                a.received_at_ms,
                a.expires_at_ms,
                sealed_quote,
                a.lxmf_timestamp_f64,
                sealed_img,
                sealed_img_t,
                sealed_fname,
                sealed_fbytes,
                a.msg_hash.map(|h| &h[..]),
            ],
        )?;
        // `last_insert_rowid()` on an ignored INSERT would return the id of the PREVIOUS
        // insert — i.e. someone else's row. Only the change counter decides.
        if changes == 0 {
            return Ok(None);
        }
        Ok(Some(self.conn.last_insert_rowid()))
    }

    /// Returns the last `limit` messages (newest first). Decrypts
    /// sealed columns; an unsealed value under a DEK is `StoreError::Decrypt`.
    pub fn inbox_list(&self, limit: usize) -> Result<Vec<InboxEntry>> {
        self.inbox_list_inner(limit, true, NEWEST)
    }

    /// PROD-ANDROID-ATTACH-RAM: like [`Store::inbox_list`], but WITHOUT decrypting
    /// large blob attachments — `image_bytes`/`file_bytes` stay `None`,
    /// and `image_size`/`file_size` carry `length(...)`. `history()` (min-ffi)
    /// uses this variant: bytes of ≤500 rows are no longer held in RAM,
    /// they are loaded lazily via [`Store::inbox_get_attachment`]. The other sealed
    /// columns (content/title/reply_quote/edit/file_name) are decrypted as
    /// usual (they are small).
    pub fn inbox_list_lite(&self, limit: usize) -> Result<Vec<InboxEntry>> {
        self.inbox_list_inner(limit, false, NEWEST)
    }

    /// Like [`Store::inbox_list_lite`], but only the rows strictly older than
    /// `before` = `(received_at_ms, id)` in the list order: where a search
    /// page resumes after the previous one.
    pub(crate) fn inbox_list_lite_older_than(
        &self,
        before: (i64, i64),
        limit: usize,
    ) -> Result<Vec<InboxEntry>> {
        self.inbox_list_inner(limit, false, before)
    }

    fn inbox_list_inner(
        &self,
        limit: usize,
        load_bytes: bool,
        before: (i64, i64),
    ) -> Result<Vec<InboxEntry>> {
        // Blob columns (image_bytes/file_bytes) are selected ONLY with load_bytes
        // (last — the indices of the fixed columns do not depend on the mode).
        // Sizes via length() — cheap, without reading the blob into memory.
        let sql = if load_bytes {
            "SELECT id, from_hash, title, content, received_at_ms, read, reply_quote, lxmf_timestamp_f64, \
                    CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
                    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, \
                    edit_content, edit_at_ms, deleted_at_ms, \
                    CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes), \
                    image_bytes, file_bytes \
             FROM inbox WHERE (received_at_ms, id) < (?2, ?3) \
             ORDER BY received_at_ms DESC, id DESC LIMIT ?1"
        } else {
            "SELECT id, from_hash, title, content, received_at_ms, read, reply_quote, lxmf_timestamp_f64, \
                    CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
                    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, \
                    edit_content, edit_at_ms, deleted_at_ms, \
                    CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes) \
             FROM inbox WHERE (received_at_ms, id) < (?2, ?3) \
             ORDER BY received_at_ms DESC, id DESC LIMIT ?1"
        };
        let raw: Vec<RawInbox> = {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt
                .query_map(params![limit as i64, before.0, before.1], |row| {
                    let from_blob: Vec<u8> = row.get(1)?;
                    let from_hash: [u8; ADDRESS_LEN] =
                        from_blob.try_into().map_err(|v: Vec<u8>| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Blob,
                                format!("from_hash: expected {ADDRESS_LEN} bytes, got {}", v.len())
                                    .into(),
                            )
                        })?;
                    Ok(RawInbox {
                        id: row.get(0)?,
                        from_hash,
                        title: row.get(2)?,
                        content: row.get(3)?,
                        received_at_ms: row.get(4)?,
                        read: row.get::<_, i64>(5)? != 0,
                        reply_quote: row.get(6)?,
                        lxmf_timestamp_f64: row.get(7)?,
                        reaction_mine_emoji: row.get(8)?,
                        reaction_mine_at_ms: row.get(9)?,
                        reaction_theirs_emoji: row.get(10)?,
                        reaction_theirs_at_ms: row.get(11)?,
                        edit_content: row.get(12)?,
                        edit_at_ms: row.get(13)?,
                        deleted_at_ms: row.get(14)?,
                        image_type: row.get(15)?,
                        file_name: row.get(16)?,
                        image_size: row.get(17)?,
                        file_size: row.get(18)?,
                        image_bytes: if load_bytes { row.get(19)? } else { None },
                        file_bytes: if load_bytes { row.get(20)? } else { None },
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };

        self.keep_readable(raw, |r| {
            let content = self.open_col(cells::INBOX_CONTENT, &r.content)?;
            let title = match &r.title {
                Some(tb) => Some(self.open_col(cells::INBOX_TITLE, tb)?),
                None => None,
            };
            let reply_quote = match &r.reply_quote {
                Some(qb) => Some(self.open_col(cells::INBOX_REPLY_QUOTE, qb)?),
                None => None,
            };
            let edit_content = match &r.edit_content {
                Some(eb) => Some(self.open_col(cells::INBOX_EDIT_CONTENT, eb)?),
                None => None,
            };
            // MSGR-ATTACH/FILE persist (v17): the sealed columns are unsealed like
            // edit_content — and likewise require a seal (post-SEC-1 columns).
            // image_type and the reactions are sealed as TEXT columns (META-1).
            let image_bytes = match &r.image_bytes {
                Some(b) => Some(self.open_col(cells::INBOX_IMAGE_BYTES, b)?),
                None => None,
            };
            let file_name = match &r.file_name {
                Some(b) => Some(self.open_col(cells::INBOX_FILE_NAME, b)?),
                None => None,
            };
            let file_bytes = match &r.file_bytes {
                Some(b) => Some(self.open_col(cells::INBOX_FILE_BYTES, b)?),
                None => None,
            };
            Ok(InboxEntry {
                id: r.id,
                from_hash: r.from_hash,
                title,
                content,
                received_at_ms: r.received_at_ms,
                read: r.read,
                reply_quote,
                lxmf_timestamp_f64: r.lxmf_timestamp_f64,
                reaction_mine_emoji: self
                    .open_text(cells::INBOX_REACTION_MINE, r.reaction_mine_emoji)?,
                reaction_mine_at_ms: r.reaction_mine_at_ms,
                reaction_theirs_emoji: self
                    .open_text(cells::INBOX_REACTION_THEIRS, r.reaction_theirs_emoji)?,
                reaction_theirs_at_ms: r.reaction_theirs_at_ms,
                edit_content,
                edit_at_ms: r.edit_at_ms,
                deleted_at_ms: r.deleted_at_ms,
                image_bytes,
                image_type: self.open_text(cells::INBOX_IMAGE_TYPE, r.image_type)?,
                file_name,
                file_bytes,
                image_size: r.image_size.map(|n| n as u32),
                file_size: r.file_size.map(|n| n as u32),
            })
        })
    }

    /// PROD-ANDROID-ATTACH-RAM: lazily load the attachment bytes of ONE inbox
    /// row by the key `(peer=from_hash, lxmf_timestamp_f64)` — the same primary
    /// resolver as MSGR-REACT/READ/EDITDEL. Decrypts the sealed blobs
    /// (mirrors the `inbox_list` decrypt block). `None` if there is no row (pre-v17 /
    /// NULL lxmf_ts / wrong peer). We do not re-seal to disk (read-only).
    pub fn inbox_get_attachment(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<AttachmentRow>> {
        use rusqlite::OptionalExtension;
        let sealed = self
            .conn
            .query_row(
                "SELECT image_bytes, CAST(image_type AS BLOB), file_name, file_bytes FROM inbox \
                 WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2 LIMIT 1",
                params![&peer_hash[..], lxmf_ts],
                |r| {
                    Ok(SealedAttach {
                        image_bytes: r.get(0)?,
                        image_type: r.get(1)?,
                        file_name: r.get(2)?,
                        file_bytes: r.get(3)?,
                    })
                },
            )
            .optional()?;
        match sealed {
            Some(s) => Ok(Some(self.open_attachment(cells::INBOX_ATTACH, s)?)),
            None => Ok(None),
        }
    }

    /// MSGR-ATTACH/FILE persist (v17, bug-2): set the attachment of an inbox row
    /// after `inbox_insert` (a no-ripple setter, mirrors `inbox_set_reply_quote`).
    /// The receiver calls it with `lxmf.image`/`lxmf.files.first()`. SEC-1 Tier-2:
    /// `image_bytes`/`file_name`/`file_bytes` are sealed under the device DEK;
    /// `image_type` too (META-1). SEC-9: a locked Store ⇒ seal_col returns Err(Locked).
    /// All `None` = no-op-friendly (it simply writes NULL). A nonexistent id = no-op.
    pub fn inbox_set_attachment(
        &self,
        id: i64,
        image_bytes: Option<&[u8]>,
        image_type: Option<&str>,
        file_name: Option<&[u8]>,
        file_bytes: Option<&[u8]>,
    ) -> Result<()> {
        // PROD-STORE-RETENTION: reject an oversized blob BEFORE seal/UPDATE —
        // we write nothing to disk (guard against unbounded growth / OOM).
        crate::check_attach_size(image_bytes)?;
        crate::check_attach_size(file_bytes)?;
        let s_img: Option<Vec<u8>> = match image_bytes {
            Some(b) => Some(self.seal_col(cells::INBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let s_fname: Option<Vec<u8>> = match file_name {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_NAME, b)?),
            None => None,
        };
        let s_fbytes: Option<Vec<u8>> = match file_bytes {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_BYTES, b)?),
            None => None,
        };
        let s_type = self.seal_text(cells::INBOX_IMAGE_TYPE, image_type)?;
        self.conn.execute(
            "UPDATE inbox SET image_bytes = ?1, image_type = ?2, file_name = ?3, file_bytes = ?4 \
             WHERE id = ?5",
            params![s_img, s_type, s_fname, s_fbytes, id],
        )?;
        Ok(())
    }

    /// PROD-STORE-RETENTION: keep only the `keep_last_n` newest rows of the
    /// inbox (by `received_at_ms` DESC, tie-break by `id`) and delete the rest.
    /// Global (not per-peer) — a simple cap on table growth. `keep_last_n <= 0`
    /// deletes everything. Returns the number of deleted rows. Called by the
    /// node's retention tick (`node/ticks.rs`, `MESSAGE_RETENTION_KEEP_LAST`).
    pub fn inbox_gc(&self, keep_last_n: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "DELETE FROM inbox WHERE id NOT IN ( \
                 SELECT id FROM inbox ORDER BY received_at_ms DESC, id DESC LIMIT ?1 \
             )",
            params![keep_last_n.max(0)],
        )?;
        Ok(affected)
    }

    /// Mark row `id` read; a nonexistent id is a no-op.
    pub fn inbox_mark_read(&self, id: i64) -> Result<()> {
        self.conn
            .execute("UPDATE inbox SET read = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// MSGR-EPHEMERAL (E2): set/clear the TTL deadline of an incoming row.
    /// The recipient calls it with `received_at_ms + ttl` (from the receive time —
    /// mesh delay must not expire it before delivery), having decoded
    /// `fields[0xFD]={"min:ttl_s":…}` from LXMF. `None` = clear. No-ripple
    /// (the insert signature is untouched); a nonexistent id = no-op.
    pub fn inbox_set_expires(&self, id: i64, expires_at_ms: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE inbox SET expires_at_ms = ?1 WHERE id = ?2",
            params![expires_at_ms, id],
        )?;
        Ok(())
    }

    /// MSGR-REPLY-persist (v7): set/clear the quote snapshot of an incoming row.
    /// The recipient calls it after `inbox_insert` with `lxmf.reply_quote.as_deref()`
    /// (LXMF wire `fields[0xFD]={"min:reply": …}`, the R1 codec capped it at 120
    /// chars / 512 bytes). `None` = clear. No-ripple setter (mirrors
    /// `inbox_set_expires`): the insert signature is untouched — one UPDATE
    /// is cheaper than changing the contract. A nonexistent id = no-op.
    /// SEC-1 Tier-2: sealed under the device DEK (a fragment of someone else's message).
    /// SEC-9: with a locked Store, seal_col returns Err(Locked).
    pub fn inbox_set_reply_quote(&self, id: i64, quote: Option<&[u8]>) -> Result<()> {
        let sealed: Option<Vec<u8>> = match quote {
            Some(q) => Some(self.seal_col(cells::INBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE inbox SET reply_quote = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): set the sender-set LXMF wire timestamp for an inbox row
    /// (`LxmfMessage.timestamp` of the parsed payload). The receiver calls it after
    /// `inbox_insert` with the same value as `lxmf.timestamp` (f64 seconds).
    /// No-ripple setter (mirrors `inbox_set_reply_quote`); NOT sealed.
    pub fn inbox_set_lxmf_timestamp(&self, id: i64, ts_f64: f64) -> Result<()> {
        self.conn.execute(
            "UPDATE inbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
            params![ts_f64, id],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): the maximum sender-set wire timestamp over incoming rows
    /// from `peer_hash`. The receiver uses this value as the cursor for
    /// sending a read-receipt to the peer (`min:read_to = max_ts`). `None` if
    /// there are no messages from the peer, or none has lxmf_timestamp_f64.
    pub fn inbox_max_lxmf_timestamp(&self, peer_hash: [u8; ADDRESS_LEN]) -> Result<Option<f64>> {
        let v: Option<f64> = self.conn.query_row(
            "SELECT MAX(lxmf_timestamp_f64) FROM inbox WHERE from_hash = ?1",
            params![&peer_hash[..]],
            |row| row.get(0),
        )?;
        Ok(v)
    }

    /// MSGR-REACT (v9): set/clear the emoji reaction for an inbox row,
    /// identified by the pair `(from_hash=peer_hash, lxmf_timestamp_f64=
    /// target_ts_f64)`. Returns the number of updated rows (0 = target
    /// not found — pre-v9 / NULL lxmf_ts; the UI usually shows the reaction
    /// optimistically, but the wire side is a no-op).
    ///
    /// `emoji` empty (`""`) ⇒ NULL both columns of the slot (clear,
    /// equivalent to "remove the reaction"). Non-empty ⇒ write + at_ms.
    /// LWW semantics per slot (mine/theirs do not overlap).
    pub fn inbox_set_reaction(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        side: ReactionSide,
        emoji: &str,
        now_ms: i64,
    ) -> Result<u64> {
        let (emoji_cell, at_col) = match side {
            ReactionSide::Mine => (cells::INBOX_REACTION_MINE, "reaction_mine_at_ms"),
            ReactionSide::Theirs => (cells::INBOX_REACTION_THEIRS, "reaction_theirs_at_ms"),
        };
        let emoji_col = emoji_cell.column;
        let (emoji_val, at_val): (Option<&str>, Option<i64>) = if emoji.is_empty() {
            (None, None)
        } else {
            (Some(emoji), Some(now_ms))
        };
        let emoji_val = self.seal_text(emoji_cell, emoji_val)?;
        // The SQL is built from an enum map (a column whitelist), NOT from user
        // input — injection is impossible (only two constant pairs).
        let sql = format!(
            "UPDATE inbox SET {emoji_col} = ?3, {at_col} = ?4 \
             WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2"
        );
        let n = self.conn.execute(
            &sql,
            params![&peer_hash[..], target_ts_f64, emoji_val, at_val],
        )?;
        Ok(n as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreError;

    #[test]
    fn insert_and_list_newest_first() {
        let store = Store::open_in_memory().unwrap();
        store
            .inbox_insert([1; ADDRESS_LEN], Some(b"t1"), b"old", 1000)
            .unwrap();
        store
            .inbox_insert([2; ADDRESS_LEN], None, b"new", 2000)
            .unwrap();
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].content, b"new");
        assert_eq!(list[0].from_hash, [2; ADDRESS_LEN]);
        assert!(list[0].title.is_none());
        assert_eq!(list[1].content, b"old");
        assert_eq!(list[1].title.as_deref(), Some(&b"t1"[..]));
    }

    #[test]
    fn mark_read_flips_flag() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"hi", 1000)
            .unwrap();
        assert!(!store.inbox_list(1).unwrap()[0].read);
        store.inbox_mark_read(id).unwrap();
        assert!(store.inbox_list(1).unwrap()[0].read);
    }

    // ── PROD-STORE-TX (atomic insert_full) ─────────────────────────────

    /// `inbox_insert_full` writes all derived fields in one INSERT, and they
    /// round-trip through `inbox_list` (previously: insert + 4 setters).
    #[test]
    fn insert_full_roundtrips_all_fields() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert_full(InboxInsertFull {
                from_hash: [7; ADDRESS_LEN],
                title: Some(b"ttl"),
                content: b"hello",
                received_at_ms: 5000,
                expires_at_ms: Some(9000),
                reply_quote: Some(b"quoted"),
                lxmf_timestamp_f64: Some(1750000000.5),
                image_bytes: Some(b"\x89PNGdata"),
                image_type: Some("png"),
                file_name: Some(b"doc.pdf"),
                file_bytes: Some(b"%PDF-1.4"),
                msg_hash: None,
            })
            .unwrap()
            .expect("a fresh row is not a duplicate");
        let e = &store.inbox_list(10).unwrap()[0];
        assert_eq!(e.id, id);
        assert_eq!(e.from_hash, [7; ADDRESS_LEN]);
        assert_eq!(e.content, b"hello");
        assert_eq!(e.title.as_deref(), Some(&b"ttl"[..]));
        assert!(!e.read);
        assert_eq!(e.reply_quote.as_deref(), Some(&b"quoted"[..]));
        assert_eq!(e.lxmf_timestamp_f64, Some(1750000000.5));
        assert_eq!(e.image_bytes.as_deref(), Some(&b"\x89PNGdata"[..]));
        assert_eq!(e.image_type.as_deref(), Some("png"));
        assert_eq!(e.file_name.as_deref(), Some(&b"doc.pdf"[..]));
        assert_eq!(e.file_bytes.as_deref(), Some(&b"%PDF-1.4"[..]));
        // expires_at_ms (not in InboxEntry — read the column directly).
        let exp: Option<i64> = store
            .conn
            .query_row(
                "SELECT expires_at_ms FROM inbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exp, Some(9000));
    }

    // ── PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: dedup by msg_hash ──────────

    fn dedup_row(
        content: &'static [u8],
        hash: Option<&'static [u8; 16]>,
    ) -> InboxInsertFull<'static> {
        InboxInsertFull {
            from_hash: [3; ADDRESS_LEN],
            title: None,
            content,
            received_at_ms: 1000,
            expires_at_ms: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: hash,
        }
    }

    /// A repeat delivery of the same message (the same `msg_hash`) does not create
    /// a second row, and the second call honestly reports this as `Ok(None)`.
    #[test]
    fn same_msg_hash_inserts_once() {
        let store = Store::open_in_memory().unwrap();
        let h = &[0xAB; 16];
        let first = store
            .inbox_insert_full(dedup_row(b"hello", Some(h)))
            .unwrap();
        assert!(first.is_some(), "the first delivery puts a row in");
        // Byte-identical repeat: the same wire ⇒ the same hash. The content is
        // deliberately DIFFERENT on repeat — the dedup arbiter is one thing: the index.
        let second = store
            .inbox_insert_full(dedup_row(b"hello-again", Some(h)))
            .unwrap();
        assert_eq!(second, None, "the duplicate was collapsed");
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);
        assert_eq!(store.inbox_list(10).unwrap()[0].content, b"hello");
    }

    /// Different messages (different hash) — two rows. A counterfactual to the test above:
    /// without it, "dedup" could collapse everything from one peer.
    #[test]
    fn different_msg_hash_inserts_twice() {
        let store = Store::open_in_memory().unwrap();
        assert!(store
            .inbox_insert_full(dedup_row(b"one", Some(&[1; 16])))
            .unwrap()
            .is_some());
        assert!(store
            .inbox_insert_full(dedup_row(b"two", Some(&[2; 16])))
            .unwrap()
            .is_some());
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// `msg_hash = NULL` (rows before migration 0022 and paths without a hash) stay
    /// OUTSIDE dedup: a partial index does not group NULLs together. Otherwise the first
    /// message without a hash would block all subsequent ones.
    #[test]
    fn null_msg_hash_rows_are_not_deduped() {
        let store = Store::open_in_memory().unwrap();
        assert!(store
            .inbox_insert_full(dedup_row(b"a", None))
            .unwrap()
            .is_some());
        assert!(store
            .inbox_insert_full(dedup_row(b"b", None))
            .unwrap()
            .is_some());
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// SEC-9: a locked Store ⇒ `inbox_insert_full` returns Err(Locked) BEFORE
    /// any write (atomicity: neither a partial nor a full row).
    #[test]
    fn insert_full_locked_writes_nothing() {
        let path = tmpdb();
        {
            let mut store = Store::open(&path, Some(dek())).unwrap();
            store.lock();
            let r = store.inbox_insert_full(InboxInsertFull {
                from_hash: [1; ADDRESS_LEN],
                title: None,
                content: b"x",
                received_at_ms: 1,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                msg_hash: None,
            });
            assert!(matches!(r, Err(StoreError::Locked)));
            let n: i64 = store
                .conn
                .query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "under Locked nothing was written");
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── SEC-1 Tier-2 S4a (inbox at-rest) ──────────────────────────────────

    fn tmpdb() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec1-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }
    fn dek() -> [u8; 32] {
        [0x7C; 32]
    }

    /// Raw BLOB of the row's `content` column (bypassing decryption) — to verify
    /// that the disk really holds ciphertext, not plaintext.
    fn raw_content(store: &Store, id: i64) -> Vec<u8> {
        store
            .conn
            .query_row(
                "SELECT content FROM inbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn sealed_roundtrip_and_disk_is_ciphertext() {
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert(
                    [9; ADDRESS_LEN],
                    Some(b"secret-title"),
                    b"secret-body",
                    1000,
                )
                .unwrap();
            // On disk — ciphertext (MNK1), NOT plaintext.
            let raw = raw_content(&store, id);
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "content sealed on disk"
            );
            assert!(!raw.windows(11).any(|w| w == b"secret-body"));
            // list decrypts back byte-exact.
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list[0].content, b"secret-body");
            assert_eq!(list[0].title.as_deref(), Some(&b"secret-title"[..]));
        }
        let _ = std::fs::remove_file(&path);
    }

    /// An unsealed `content`/`title` under a DEK is refused, not migrated:
    /// nothing writes plaintext under a DEK, so it is a foreign write (TASK-174).
    #[test]
    fn unsealed_content_under_a_dek_is_refused() {
        let path = tmpdb();
        let store = Store::open(&path, Some(dek())).unwrap();
        let id = store
            .inbox_insert([3; ADDRESS_LEN], Some(b"t"), b"sealed-msg", 500)
            .unwrap();
        assert_eq!(
            store.inbox_list(10).unwrap()[0].content,
            b"sealed-msg",
            "control"
        );
        for col in ["content", "title"] {
            store
                .conn
                .execute(
                    &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                    params![b"planted".to_vec(), id],
                )
                .unwrap();
            assert!(
                matches!(store.inbox_list(10), Err(StoreError::Decrypt)),
                "{col}"
            );
            assert_eq!(
                raw_cell(&store, col, id).1,
                b"planted",
                "{col} left as it was"
            );
            store
                .conn
                .execute(
                    &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                    params![
                        crate::seal_with(
                            Some(&dek()),
                            if col == "content" {
                                cells::INBOX_CONTENT
                            } else {
                                cells::INBOX_TITLE
                            },
                            b"x"
                        ),
                        id
                    ],
                )
                .unwrap();
        }
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    /// TASK-303 STORE1-5: one row that does not decrypt is skipped, the
    /// rest of the history is still listed. It used to fail the listing.
    #[test]
    fn one_unreadable_row_does_not_hide_the_rest() {
        let path = tmpdb();
        let s = Store::open(&path, Some(dek())).unwrap();
        let bad = s.inbox_insert([1; ADDRESS_LEN], None, b"bad", 1).unwrap();
        s.inbox_insert([2; ADDRESS_LEN], None, b"good", 2).unwrap();
        s.conn
            .execute("UPDATE inbox SET content = x'00' WHERE id = ?1", [bad])
            .unwrap();

        let list = s.inbox_list(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].content, b"good");
        assert_eq!(s.inbox_list_lite(10).unwrap().len(), 1);
        assert_eq!(s.unreadable_rows_skipped(), 2, "one skip per listing");
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// The other half of STORE1-5: when no row opens, that is a key
    /// problem, not a damaged row, and it stays an error.
    #[test]
    fn a_listing_where_no_row_opens_is_an_error() {
        let path = tmpdb();
        let s = Store::open(&path, Some(dek())).unwrap();
        let id = s.inbox_insert([1; ADDRESS_LEN], None, b"x", 1).unwrap();
        s.conn
            .execute("UPDATE inbox SET content = x'00' WHERE id = ?1", [id])
            .unwrap();
        assert!(matches!(s.inbox_list(10), Err(StoreError::Decrypt)));
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn wrong_dek_errs_loud() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            s.inbox_insert([1; ADDRESS_LEN], None, b"x", 1).unwrap();
        }
        // META-1: a foreign DEK no longer opens the SQLCipher file at all;
        // the loud Decrypt now comes from Store::open, before any column.
        assert!(matches!(
            Store::open(&path, Some([0x11; 32])),
            Err(StoreError::Decrypt)
        ));
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-EPHEMERAL E2 primitive: inbox_set_expires ─────────────────────

    #[test]
    fn set_expires_then_purge_removes_inbox_row() {
        let store = Store::open_in_memory().unwrap();
        let a = store
            .inbox_insert([1; ADDRESS_LEN], None, b"a", 1000)
            .unwrap();
        store
            .inbox_insert([2; ADDRESS_LEN], None, b"b", 1000)
            .unwrap(); // NULL ttl
        store.inbox_set_expires(a, Some(500)).unwrap();
        assert_eq!(store.purge_expired(1000).unwrap(), 1);
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].content, b"b", "NULL-TTL row survived");
    }

    // ── MSGR-REPLY-persist (v7): inbox_set_reply_quote ───────────────────

    #[test]
    fn set_reply_quote_roundtrip_through_list() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"answer", 1000)
            .unwrap();
        // Before set: None.
        assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
        store
            .inbox_set_reply_quote(id, Some(b"orig msg snippet"))
            .unwrap();
        assert_eq!(
            store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
            Some(&b"orig msg snippet"[..])
        );
        // Clear via None.
        store.inbox_set_reply_quote(id, None).unwrap();
        assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
    }

    #[test]
    fn inbox_reply_quote_sealed_at_rest() {
        // SEC-1 Tier-2: a fragment of someone else's message = sensitive content,
        // ciphertext on disk.
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert([1; ADDRESS_LEN], None, b"reply", 1000)
                .unwrap();
            store
                .inbox_set_reply_quote(id, Some(b"sensitive-quote"))
                .unwrap();
            let raw: Vec<u8> = store
                .conn
                .query_row(
                    "SELECT reply_quote FROM inbox WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "reply_quote sealed on disk"
            );
            assert!(!raw.windows(15).any(|w| w == b"sensitive-quote"));
            // list decrypts back.
            assert_eq!(
                store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
                Some(&b"sensitive-quote"[..])
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-ATTACH/FILE persist (v17, bug-2): inbox_set_attachment ──────

    #[test]
    fn inbox_set_attachment_roundtrip_through_list() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"caption", 1000)
            .unwrap();
        // Before set: everything None.
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.image_bytes.is_none());
        assert!(row.file_bytes.is_none());

        store
            .inbox_set_attachment(id, Some(b"\x89PNG-bytes"), Some("png"), None, None)
            .unwrap();
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(row.image_bytes.as_deref(), Some(&b"\x89PNG-bytes"[..]));
        assert_eq!(row.image_type.as_deref(), Some("png"));
        assert!(row.file_name.is_none());

        // File (name + bytes), clear the picture (None).
        store
            .inbox_set_attachment(id, None, None, Some(b"doc.pdf"), Some(b"%PDF-data"))
            .unwrap();
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.image_bytes.is_none());
        assert_eq!(row.file_name.as_deref(), Some(&b"doc.pdf"[..]));
        assert_eq!(row.file_bytes.as_deref(), Some(&b"%PDF-data"[..]));
    }

    // ── PROD-ANDROID-ATTACH-RAM: lite-list + lazy get_attachment ─────────

    /// `inbox_list_lite` does NOT carry attachment bytes (image_bytes/file_bytes=None),
    /// but gives `image_size`/`file_size` (length) + image_type/file_name.
    /// `inbox_list` (full) still carries both the bytes AND the sizes.
    #[test]
    fn inbox_list_lite_omits_bytes_keeps_size() {
        let store = Store::open_in_memory().unwrap();
        store
            .inbox_insert_full(InboxInsertFull {
                from_hash: [5; ADDRESS_LEN],
                title: None,
                content: b"caption",
                received_at_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(42.0),
                image_bytes: Some(b"\x89PNG-12byte"), // 11 bytes
                image_type: Some("png"),
                file_name: Some(b"doc.pdf"),
                file_bytes: Some(b"%PDF-data!"), // 10 bytes
                msg_hash: None,
            })
            .unwrap();

        // lite: no bytes, but sizes and metadata are present.
        let lite = &store.inbox_list_lite(10).unwrap()[0];
        assert!(lite.image_bytes.is_none(), "lite does not load image_bytes");
        assert!(lite.file_bytes.is_none(), "lite does not load file_bytes");
        assert_eq!(lite.image_size, Some(11));
        assert_eq!(lite.file_size, Some(10));
        assert_eq!(lite.image_type.as_deref(), Some("png"));
        assert_eq!(lite.file_name.as_deref(), Some(&b"doc.pdf"[..]));
        assert_eq!(lite.content, b"caption");

        // full: both bytes AND sizes.
        let full = &store.inbox_list(10).unwrap()[0];
        assert_eq!(full.image_bytes.as_deref(), Some(&b"\x89PNG-12byte"[..]));
        assert_eq!(full.file_bytes.as_deref(), Some(&b"%PDF-data!"[..]));
        assert_eq!(full.image_size, Some(11));
        assert_eq!(full.file_size, Some(10));
    }

    /// `inbox_get_attachment` loads the bytes by (peer, lxmf_ts); None for a
    /// nonexistent row (wrong ts / peer).
    #[test]
    fn inbox_get_attachment_roundtrip_and_missing() {
        let store = Store::open_in_memory().unwrap();
        let peer = [0xAB; ADDRESS_LEN];
        store
            .inbox_insert_full(InboxInsertFull {
                from_hash: peer,
                title: None,
                content: b"c",
                received_at_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(7.5),
                image_bytes: Some(b"img-bytes"),
                image_type: Some("jpg"),
                file_name: Some(b"a.bin"),
                file_bytes: Some(b"file-bytes"),
                msg_hash: None,
            })
            .unwrap();

        let got = store.inbox_get_attachment(peer, 7.5).unwrap().unwrap();
        assert_eq!(got.image_bytes.as_deref(), Some(&b"img-bytes"[..]));
        assert_eq!(got.image_type.as_deref(), Some("jpg"));
        assert_eq!(got.file_name.as_deref(), Some(&b"a.bin"[..]));
        assert_eq!(got.file_bytes.as_deref(), Some(&b"file-bytes"[..]));

        // Wrong ts → None; wrong peer → None.
        assert!(store.inbox_get_attachment(peer, 9.9).unwrap().is_none());
        assert!(store
            .inbox_get_attachment([0xCC; ADDRESS_LEN], 7.5)
            .unwrap()
            .is_none());
    }

    #[test]
    fn inbox_attachment_sealed_at_rest() {
        // SEC-1 Tier-2: the bytes of the picture/file + name = ciphertext on disk;
        // image_type sealed too since META-1 (checked in
        // `inbox_reactions_and_image_type_sealed_at_rest`).
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert([1; ADDRESS_LEN], None, b"c", 1000)
                .unwrap();
            store
                .inbox_set_attachment(
                    id,
                    Some(b"secret-image"),
                    Some("png"),
                    Some(b"secret.pdf"),
                    Some(b"secret-file"),
                )
                .unwrap();
            let raw_img: Vec<u8> = store
                .conn
                .query_row(
                    "SELECT image_bytes FROM inbox WHERE id=?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                min_crypto::at_rest::is_sealed(&raw_img),
                "image_bytes sealed"
            );
            assert!(!raw_img.windows(12).any(|w| w == b"secret-image"));
            // list decrypts byte-exact.
            let row = &store.inbox_list(1).unwrap()[0];
            assert_eq!(row.image_bytes.as_deref(), Some(&b"secret-image"[..]));
            assert_eq!(row.file_name.as_deref(), Some(&b"secret.pdf"[..]));
            assert_eq!(row.file_bytes.as_deref(), Some(&b"secret-file"[..]));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn inbox_set_expires_none_clears() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"x", 1000)
            .unwrap();
        store.inbox_set_expires(id, Some(100)).unwrap();
        store.inbox_set_expires(id, None).unwrap(); // clear
        assert_eq!(store.purge_expired(9_999).unwrap(), 0);
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);
    }

    // ── MSGR-REACT (v9): inbox_set_reaction ──────────────────────────────

    #[test]
    fn inbox_set_reaction_mine_then_theirs_independent_slots() {
        // Two slots in one row are independent: mine vs theirs are written into
        // different columns, LWW per slot.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();

        // mine = 👍
        let n = store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
        assert_eq!(row.reaction_mine_at_ms, Some(2_000));
        assert!(row.reaction_theirs_emoji.is_none());

        // theirs = ❤️
        let n = store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Theirs, "❤️", 3_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(
            row.reaction_mine_emoji.as_deref(),
            Some("👍"),
            "mine is not affected"
        );
        assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
        assert_eq!(row.reaction_theirs_at_ms, Some(3_000));
    }

    #[test]
    fn inbox_set_reaction_empty_emoji_clears_slot() {
        // Empty emoji (wire unreact) ⇒ NULL both columns of the slot.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
        store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap();
        // clear:
        let n = store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "", 4_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.reaction_mine_emoji.is_none(), "emoji NULL");
        assert!(row.reaction_mine_at_ms.is_none(), "at_ms NULL (paired)");
    }

    #[test]
    fn inbox_set_reaction_no_match_returns_zero() {
        // Target_ts/peer not found ⇒ 0 affected, not an error. For example,
        // a legacy row without lxmf_timestamp_f64 (NULL) or a wrong peer.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        let _ = id; // namespace_kl
                    // ts not set ⇒ NULL ≠ 1.5
        assert_eq!(
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap(),
            0
        );
        // correct ts, but another peer:
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
        let other = [0xBB; ADDRESS_LEN];
        assert_eq!(
            store
                .inbox_set_reaction(other, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap(),
            0
        );
        // target OK:
        assert_eq!(
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap(),
            1
        );
    }

    // ── PROD-STORE-RETENTION: inbox_gc + attachment size cap ─────────────

    #[test]
    fn inbox_gc_keeps_newest_n() {
        let store = Store::open_in_memory().unwrap();
        // 5 rows, received_at_ms = 100..500.
        for i in 1..=5 {
            store
                .inbox_insert(
                    [i as u8; ADDRESS_LEN],
                    None,
                    format!("m{i}").as_bytes(),
                    (i as i64) * 100,
                )
                .unwrap();
        }
        // Keep the 2 newest → delete 3.
        let removed = store.inbox_gc(2).unwrap();
        assert_eq!(removed, 3);
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 2);
        // The newest are m5 (500) and m4 (400), DESC.
        assert_eq!(list[0].content, b"m5");
        assert_eq!(list[1].content, b"m4");
        // Repeat GC with the same N — no-op.
        assert_eq!(store.inbox_gc(2).unwrap(), 0);
        // keep_last_n=0 → everything.
        assert_eq!(store.inbox_gc(0).unwrap(), 2);
        assert!(store.inbox_list(10).unwrap().is_empty());
    }

    #[test]
    fn inbox_set_attachment_rejects_oversized_blob() {
        use crate::{StoreError, MAX_ATTACH_BYTES};
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"caption", 1000)
            .unwrap();
        let big = vec![0u8; MAX_ATTACH_BYTES + 1];
        // image_bytes oversized → rejected, nothing written.
        let err = store
            .inbox_set_attachment(id, Some(&big), Some("png"), None, None)
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::AttachmentTooLarge { size, max }
                if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
        ));
        // No attachment on disk (the message text is intact).
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.image_bytes.is_none());
        assert_eq!(row.content, b"caption");
        // file_bytes is checked too.
        let err2 = store
            .inbox_set_attachment(id, None, None, Some(b"f.bin"), Some(&big))
            .unwrap_err();
        assert!(matches!(err2, StoreError::AttachmentTooLarge { .. }));
        assert!(store.inbox_list(1).unwrap()[0].file_bytes.is_none());
        // Exactly at the limit — OK.
        let ok = vec![0u8; MAX_ATTACH_BYTES];
        store
            .inbox_set_attachment(id, Some(&ok), Some("png"), None, None)
            .unwrap();
        assert_eq!(
            store.inbox_list(1).unwrap()[0]
                .image_bytes
                .as_deref()
                .map(|b| b.len()),
            Some(MAX_ATTACH_BYTES)
        );
    }

    #[test]
    fn inbox_max_lxmf_timestamp_returns_max_per_peer() {
        // MSGR-READ S2: helper for the receiver cursor — MAX(lxmf_ts) by
        // peer; NULL/other-peer rows are not counted.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let bob = [0xBB; ADDRESS_LEN];
        let id1 = store.inbox_insert(alice, None, b"hi", 1000).unwrap();
        let id2 = store.inbox_insert(alice, None, b"hi2", 2000).unwrap();
        let id3 = store.inbox_insert(alice, None, b"hi3", 3000).unwrap();
        let id_bob = store.inbox_insert(bob, None, b"bob", 4000).unwrap();
        store.inbox_set_lxmf_timestamp(id1, 1.5).unwrap();
        store.inbox_set_lxmf_timestamp(id2, 2.5).unwrap();
        // id3 without a timestamp — must not affect it.
        store.inbox_set_lxmf_timestamp(id_bob, 9.9).unwrap();
        let _ = id3;

        assert_eq!(store.inbox_max_lxmf_timestamp(alice).unwrap(), Some(2.5));
        assert_eq!(store.inbox_max_lxmf_timestamp(bob).unwrap(), Some(9.9));
        let other = [0xCC; ADDRESS_LEN];
        assert_eq!(store.inbox_max_lxmf_timestamp(other).unwrap(), None);
    }

    // ── STORE-ACCEPTS-UNSEALED-BLOBS ──────────────────────────────────────

    /// Columns added AFTER SEC-1 (`edit_content` v12,
    /// `image_bytes`/`file_name`/`file_bytes` v17) cannot contain legacy plaintext
    /// **by construction**: pre-SEC-1 DBs do not have them at all — this is recorded
    /// in the code above itself ("edit_content is absent in pre-v12 DBs"). So an
    /// unsealed blob there is not legacy data but a foreign write to the DB file, and
    /// it must not be accepted.
    ///
    /// BEFORE the fix, `inbox_list` handed the planted plaintext up as genuine content,
    /// and so did `inbox_get_attachment`.
    ///
    /// A control arm is required on both sides: (a) an untouched row must read
    /// correctly, or the refusal would fail everything; (b) legacy mode without a DEK
    /// still passes through, otherwise the change would break pre-SEC-1 DBs.
    #[test]
    fn post_sec1_columns_refuse_unsealed_blobs() {
        let path = tmpdb();
        let peer = [9u8; ADDRESS_LEN];
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store.inbox_insert(peer, Some(b"t"), b"body", 700).unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
                    params![7.0f64, id],
                )
                .unwrap();
            store
                .inbox_set_attachment(id, Some(b"PNGDATA"), Some("png"), Some(b"f.pdf"), None)
                .unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET edit_content = ?1 WHERE id = ?2",
                    params![
                        store
                            .seal_col(cells::INBOX_EDIT_CONTENT, b"edited")
                            .unwrap(),
                        id
                    ],
                )
                .unwrap();

            // (a) scene control: everything is sealed — the row reads back.
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list.len(), 1, "note: scene assembled");
            assert_eq!(list[0].edit_content.as_deref(), Some(&b"edited"[..]));
            assert_eq!(list[0].file_name.as_deref(), Some(&b"f.pdf"[..]));

            // Tampering: a foreign write plants PLAINTEXT into each of the three
            // post-SEC-1 columns. Counting the tampered ones: zero without a counter
            // would mean "not visible", not "none".
            let mut planted = 0usize;
            for col in ["edit_content", "image_bytes", "file_name"] {
                planted += store
                    .conn
                    .execute(
                        &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                        params![&b"forged-plaintext"[..], id],
                    )
                    .unwrap();
            }
            assert_eq!(planted, 3, "columns planted: {planted}");

            assert!(
                matches!(store.inbox_list(10).unwrap_err(), StoreError::Decrypt),
                "an unsealed blob in a post-SEC-1 column must be rejected"
            );
            assert!(
                matches!(
                    store.inbox_get_attachment(peer, 7.0).unwrap_err(),
                    StoreError::Decrypt
                ),
                "the same refusal on lazy loading of an attachment"
            );
        }
        let _ = std::fs::remove_file(&path);
        // (b) control: without a DEK (pre-SEC-1 mode) passthrough is preserved.
        // META-1: the keyed file above is SQLCipher-encrypted and does not
        // open without its key, so the control runs on a plain database.
        {
            let store = Store::open(&path, None).unwrap();
            let id = store.inbox_insert(peer, Some(b"t"), b"body", 700).unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET edit_content = ?1 WHERE id = ?2",
                    params![&b"forged-plaintext"[..], id],
                )
                .unwrap();
            let list = store.inbox_list(10).unwrap();
            assert_eq!(
                list[0].edit_content.as_deref(),
                Some(&b"forged-plaintext"[..]),
                "legacy mode without DEK reads the columns as is"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// META-1 item 2: reactions and the image MIME tag are content, not
    /// query keys, so they are sealed at rest like the text they annotate.
    fn raw_cell(store: &Store, col: &str, id: i64) -> (String, Vec<u8>) {
        store
            .conn
            .query_row(
                &format!("SELECT typeof({col}), CAST({col} AS BLOB) FROM inbox WHERE id=?1"),
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn inbox_reactions_and_image_type_sealed_at_rest() {
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let alice = [0xAA; ADDRESS_LEN];
            let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
            store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap();
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Theirs, "❤️", 3_000)
                .unwrap();
            store
                .inbox_set_attachment(id, Some(b"img"), Some("png"), None, None)
                .unwrap();
            for col in ["reaction_mine_emoji", "reaction_theirs_emoji", "image_type"] {
                let (kind, bytes) = raw_cell(&store, col, id);
                assert_eq!(kind, "blob", "{col} stored as a sealed blob");
                assert!(min_crypto::at_rest::is_sealed(&bytes), "{col} sealed");
            }
            let row = &store.inbox_list(1).unwrap()[0];
            assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
            assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
            assert_eq!(row.image_type.as_deref(), Some("png"));
            let lite = &store.inbox_list_lite(1).unwrap()[0];
            assert_eq!(lite.image_type.as_deref(), Some("png"));
            let att = store.inbox_get_attachment(alice, 1.5).unwrap().unwrap();
            assert_eq!(att.image_type.as_deref(), Some("png"));
        }
        let _ = std::fs::remove_file(&path);
    }

    /// META-1 TEXT columns: plain text under a DEK is refused on read, not
    /// resealed on open (TASK-174).
    #[test]
    fn plain_reactions_and_image_type_under_a_dek_are_refused() {
        let path = tmpdb();
        let alice = [0xAA; ADDRESS_LEN];
        let store = Store::open(&path, Some(dek())).unwrap();
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        assert!(store.inbox_list(1).is_ok(), "control");
        for col in ["reaction_mine_emoji", "reaction_theirs_emoji", "image_type"] {
            let (_, planted) = {
                store
                    .conn
                    .execute(
                        &format!("UPDATE inbox SET {col} = 'png' WHERE id = ?1"),
                        params![id],
                    )
                    .unwrap();
                raw_cell(&store, col, id)
            };
            assert!(
                matches!(store.inbox_list(1), Err(StoreError::Decrypt)),
                "{col}"
            );
            // Reopening does not reseal it either.
            drop(Store::open(&path, Some(dek())).unwrap());
            assert_eq!(raw_cell(&store, col, id).1, planted, "{col} left as it was");
            store
                .conn
                .execute(
                    &format!("UPDATE inbox SET {col} = NULL WHERE id = ?1"),
                    params![id],
                )
                .unwrap();
        }
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
