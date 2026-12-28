// SPDX-License-Identifier: Apache-2.0
//! Inbox — incoming messages that passed decrypt + LXMF parse.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::cells::{self, AttachCells};
use crate::reply::ReplyTo;
use crate::{ReactionSide, Result, Store};

/// A `(timestamp, id)` bound past every row: a list that starts here starts
/// at the newest row. Both columns are `NOT NULL`, so the row-value
/// comparison never drops a row.
pub(crate) const NEWEST: (i64, i64) = (i64::MAX, i64::MAX);

/// TASK-508 (1): an inbox row is listed unless a tombstone names it. Such a
/// row is a message erased while the store was locked, kept only until
/// [`Store::erase_pending`] runs after the unlock.
pub(crate) const INBOX_NOT_ERASED: &str = "NOT EXISTS (SELECT 1 FROM direct_tombstones t \
     WHERE t.peer = inbox.from_hash AND t.mine = 0 AND t.lxmf_ts = inbox.lxmf_timestamp_f64)";

/// The same for an outbox row.
pub(crate) const OUTBOX_NOT_ERASED: &str = "NOT EXISTS (SELECT 1 FROM direct_tombstones t \
     WHERE t.peer = outbox.dest_hash AND t.mine = 1 AND t.lxmf_ts = outbox.lxmf_timestamp_f64)";

/// TASK-512: a filter on the ids of one side's rows (`mine`: the outbox)
/// among the last `?2` messages of each chat, both sides counted together.
///
/// Why per chat: the list of chats takes each chat's last message from the
/// history, and a chat shows both sides over one stretch of time. Two caps
/// across all chats, one per side, broke both: a busy chat pushed another's
/// incoming rows out while our older ones stayed, and a chat older than
/// both caps was not listed at all.
pub(crate) fn last_of_each_chat(mine: bool) -> String {
    format!(
        "id IN (SELECT id FROM ({}) WHERE side = {} AND nth <= ?2)",
        numbered_from_newest(),
        u8::from(mine)
    )
}

/// Every message of both sides with its chat (`peer`), side, id and place
/// (`nth`, 1 = the newest of its chat).
fn numbered_from_newest() -> String {
    format!(
        "SELECT side, id, peer, ROW_NUMBER() OVER ( \
             PARTITION BY peer ORDER BY at_ms DESC, side DESC, id DESC) AS nth \
         FROM ( \
             SELECT 0 AS side, id, from_hash AS peer, received_at_ms AS at_ms \
             FROM inbox WHERE {INBOX_NOT_ERASED} \
             UNION ALL \
             SELECT 1, id, dest_hash, created_at_ms FROM outbox \
             WHERE content IS NOT NULL AND {OUTBOX_NOT_ERASED})"
    )
}

/// TASK-537: a filter on the ids of one side's rows (`mine`: the outbox)
/// among the last `?4` messages of the chat with `?2` dated `?3` or earlier,
/// both sides counted together, in the order of [`last_of_each_chat`].
pub(crate) fn last_of_chat_before(mine: bool) -> String {
    format!(
        "id IN (SELECT id FROM ( \
             SELECT 0 AS side, id, received_at_ms AS at_ms FROM inbox \
             WHERE from_hash = ?2 AND received_at_ms <= ?3 AND {INBOX_NOT_ERASED} \
             UNION ALL \
             SELECT 1, id, created_at_ms FROM outbox \
             WHERE dest_hash = ?2 AND created_at_ms <= ?3 \
                 AND content IS NOT NULL AND {OUTBOX_NOT_ERASED} \
             ORDER BY at_ms DESC, side DESC, id DESC LIMIT ?4) \
         WHERE side = {})",
        u8::from(mine)
    )
}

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
    /// Set by [`Store::inbox_mark_peer_read`] (or per row by
    /// [`Store::inbox_mark_read`]); `false` on insert.
    pub read: bool,
    /// MSGR-REPLY-persist (v7): snapshot of the quote this message replies to.
    /// It already travels over the LXMF wire as `fields[0xFD]={"min:reply": …}`
    /// (R1 codec, cap 120 chars / 512 bytes). `None` = not a reply, or a
    /// reply that names its target ([`Self::reply_to`]).
    pub reply_quote: Option<Vec<u8>>,
    /// TASK-433 (v58): the message this one replies to. Its quote is read
    /// from this device's copy ([`Store::reply_target_text`]).
    pub reply_to: Option<ReplyTo>,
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
    /// TASK-331: the file this message carries by reference (`files`).
    pub file_id: Option<[u8; min_crypto::file_seal::FILE_ID_LEN]>,
    /// TASK-332: the one file attachment is a voice note, as the sender
    /// marked it (`min:voice`).
    pub voice: bool,
    /// TASK-426 (v60): when the user first started this voice note here.
    /// `None` on a voice ⇒ not heard yet (TASK-446: the "not heard" dot).
    pub heard_at_ms: Option<i64>,
    /// TASK-751 (v77): how many attachments the parse dropped
    /// (`LxmfMessage::attachments_dropped`); `0` on rows before v77.
    pub attachments_dropped: u32,
    /// TASK-812 (v78): how this copy reached the phone; `None` when not
    /// known (rows before v78, a message drained from the sealed spool).
    pub arrival: Option<Arrival>,
    /// When this copy is erased (`inbox.expires_at_ms`), Unix ms; `None` for
    /// a message that stays.
    pub expires_at_ms: Option<i64>,
}

/// TASK-812: the kind of interface an incoming message's last packet came
/// over, as the receiving node saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrivalLink {
    /// Bluetooth LE.
    Ble,
    /// AutoInterface over the local network (Wi-Fi).
    Wifi,
    /// A TCP connection to a node.
    Tcp,
}

/// Codes of [`ArrivalLink`] inside the sealed `inbox.arrival` value:
/// stored, so never renumbered.
const ARRIVAL_LINK_BLE: u8 = 1;
const ARRIVAL_LINK_WIFI: u8 = 2;
const ARRIVAL_LINK_TCP: u8 = 3;

/// Flag bit of the sealed value: a mail (storage) node handed the message over.
const ARRIVAL_FLAG_MAIL_NODE: u8 = 0b1;

/// Length of the value sealed into `inbox.arrival`: link code, hops, flags.
const ARRIVAL_LEN: usize = 3;

impl ArrivalLink {
    fn code(self) -> u8 {
        match self {
            Self::Ble => ARRIVAL_LINK_BLE,
            Self::Wifi => ARRIVAL_LINK_WIFI,
            Self::Tcp => ARRIVAL_LINK_TCP,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        match code {
            ARRIVAL_LINK_BLE => Some(Self::Ble),
            ARRIVAL_LINK_WIFI => Some(Self::Wifi),
            ARRIVAL_LINK_TCP => Some(Self::Tcp),
            _ => None,
        }
    }
}

/// TASK-812: how an incoming message reached this phone — the interface and
/// the Reticulum header hops of the packet that delivered it (`0` = straight
/// from the sender). Local only: nothing of it goes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arrival {
    /// The interface kind.
    pub link: ArrivalLink,
    /// Header hops as received.
    pub hops: u8,
    /// A mail (storage) node handed it over: the hops then count to that
    /// node, not to the sender, and "Message info" says so instead.
    pub mail_node: bool,
}

impl Arrival {
    /// The same arrival, handed over by a mail node.
    pub fn from_mail_node(self) -> Self {
        Self {
            mail_node: true,
            ..self
        }
    }

    fn to_bytes(self) -> [u8; ARRIVAL_LEN] {
        let flags = if self.mail_node {
            ARRIVAL_FLAG_MAIL_NODE
        } else {
            0
        };
        [self.link.code(), self.hops, flags]
    }

    /// `None` for a value of another length or an unknown link code.
    fn of_bytes(bytes: &[u8]) -> Option<Self> {
        let [code, hops, flags] = <[u8; ARRIVAL_LEN]>::try_from(bytes).ok()?;
        Some(Self {
            link: ArrivalLink::of_code(code)?,
            hops,
            mail_node: flags & ARRIVAL_FLAG_MAIL_NODE != 0,
        })
    }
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
    reply_to: Option<ReplyTo>,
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
    file_id: Option<[u8; min_crypto::file_seal::FILE_ID_LEN]>,
    voice: bool,
    heard_at_ms: Option<i64>,
    attachments_dropped: u32,
    /// TASK-812: the sealed `inbox.arrival` value.
    arrival: Option<Vec<u8>>,
    expires_at_ms: Option<i64>,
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
    /// Not kept when [`Self::reply_to`] names the target: the quote is then
    /// read from this device's copy of it.
    pub reply_quote: Option<&'a [u8]>,
    /// TASK-433: the message this one replies to, as this device keys it.
    pub reply_to: Option<ReplyTo>,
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
    /// TASK-331: the large file this message carries by reference (a row in
    /// `files`). The message is the reference: while it lives and is not
    /// deleted, `Store::files_gc` keeps the file.
    pub file_id: Option<&'a [u8; min_crypto::file_seal::FILE_ID_LEN]>,
    /// TASK-332: the one file attachment is a voice note (`min:voice`).
    pub voice: bool,
    /// TASK-751: how many attachments the parse dropped
    /// (`LxmfMessage::attachments_dropped`), so a reread history tells the
    /// attachment did not come as the live bubble did.
    pub attachments_dropped: u32,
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

    /// TASK-490: whether [`Self::inbox_insert_full`] will refuse `a` without
    /// writing a row: an oversized attachment, a message erased here
    /// (TASK-417), or a copy already stored (the `msg_hash` dedup). A
    /// receive path asks before it writes what the row is to name, the
    /// file a reference brings, so a refused copy leaves nothing behind.
    /// Reads only, so a locked store answers too.
    pub fn inbox_refuses(&self, a: &InboxInsertFull) -> Result<bool> {
        if crate::check_attach_size(a.image_bytes).is_err()
            || crate::check_attach_size(a.file_bytes).is_err()
            || self.inbox_erased(a)?
        {
            return Ok(true);
        }
        self.inbox_holds_copy(a)
    }

    /// Whether the inbox already holds the message `a` by its dedup key
    /// (`msg_hash`). A read, so a locked store answers it too. TASK-756: so
    /// does a message spooled under this lock ([`Store::spool_note_copy`]).
    fn inbox_holds_copy(&self, a: &InboxInsertFull) -> Result<bool> {
        use rusqlite::OptionalExtension;
        let Some(hash) = a.msg_hash else {
            return Ok(false);
        };
        if self.spooled_copies.borrow().contains(hash) {
            return Ok(true);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM inbox WHERE msg_hash = ?1",
                params![&hash[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// TASK-417: whether the message `a` was erased here.
    fn inbox_erased(&self, a: &InboxInsertFull) -> Result<bool> {
        match a.lxmf_timestamp_f64 {
            Some(ts) => self.direct_tombstoned(a.from_hash, false, ts),
            None => Ok(false),
        }
    }

    /// PROD-STORE-TX: atomic insert of an incoming message together with all its
    /// derived fields (expiry / reply-quote / wire timestamp / attachment) in one
    /// `INSERT`. Previously the receive path did `inbox_insert` plus up to 4 separate
    /// UPDATE setters, each its own auto-commit ⇒ a crash between them left a partial row
    /// (a message without quote/ts/picture).
    /// One `INSERT` is atomic by the SQLite guarantee — no wrapping transaction is needed.
    /// SEC-9: `seal_col(content)` runs first ⇒ `Err(Locked)` BEFORE any write
    /// (the caller spools/drops — exactly as for `inbox_insert`). An oversized attachment
    /// (> `MAX_ATTACH_BYTES`) is `Err(AttachmentTooLarge)` and no row is written
    /// (TASK-331): keeping the text without its file showed the user a message
    /// whose attachment had silently vanished. The check runs before any seal,
    /// so an oversized message is never spooled either.
    ///
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `ON CONFLICT DO NOTHING` on the partial
    /// UNIQUE index on `msg_hash` ⇒ `Ok(None)` = this message is already in the
    /// inbox, no second row appeared. A message erased here (TASK-417, a
    /// tombstone of `from_hash` and its stamp) is `Ok(None)` too. The type is `Option`, not "id = 0" as in
    /// `roster_post_insert`: a zero sentinel makes it too easy to forget the check and
    /// slip into a setter on a nonexistent row. **`Ok(None)` does not mean
    /// "loss"** — the caller must still acknowledge receipt (otherwise
    /// the sender keeps resending until the queue TTL expires).
    pub fn inbox_insert_full(&self, a: InboxInsertFull) -> Result<Option<i64>> {
        crate::check_attach_size(a.image_bytes)?;
        crate::check_attach_size(a.file_bytes)?;
        // TASK-417: a message erased here stays erased, whenever a copy of
        // it arrives (a resend, a propagation copy, or the message itself
        // after the peer's request to delete it). A read, so a locked store
        // answers it too and the copy is acknowledged, not spooled.
        if self.inbox_erased(&a)? {
            return Ok(None);
        }
        // TASK-506: so does a copy already stored, before any seal: a locked
        // store refused it as `Locked`, and the receive path spooled it and
        // raised a notification of a message that is not new.
        if self.inbox_holds_copy(&a)? {
            return Ok(None);
        }
        let sealed_content = self.seal_col(cells::INBOX_CONTENT, a.content)?;
        let sealed_title: Option<Vec<u8>> = match a.title {
            Some(t) => Some(self.seal_col(cells::INBOX_TITLE, t)?),
            None => None,
        };
        // TASK-433: the sender's text of a quote that names its target is
        // never kept. It may be a message erased here, or words the peer
        // never wrote.
        let sealed_quote: Option<Vec<u8>> = match a.reply_quote.filter(|_| a.reply_to.is_none()) {
            Some(q) => Some(self.seal_col(cells::INBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        let sealed_img_t = self.seal_text(cells::INBOX_IMAGE_TYPE, a.image_type)?;
        let sealed_img: Option<Vec<u8>> = match a.image_bytes {
            Some(b) => Some(self.seal_col(cells::INBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let sealed_fname: Option<Vec<u8>> = match a.file_name {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_NAME, b)?),
            None => None,
        };
        let sealed_fbytes: Option<Vec<u8>> = match a.file_bytes {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_BYTES, b)?),
            None => None,
        };
        // TASK-436: an edit that outran its message was held for it, and the
        // message is stored edited. The held edit goes with the insert, in
        // one transaction.
        let held = match a.lxmf_timestamp_f64 {
            Some(ts) => self.held_edit_for_inbox(a.from_hash, ts)?,
            None => None,
        };
        // TASK-836: so is a reaction that outran it.
        let held_reaction = match a.lxmf_timestamp_f64 {
            Some(ts) => self.held_reaction_for_inbox(a.from_hash, ts)?,
            None => None,
        };
        let tx = self.conn.unchecked_transaction()?;
        let changes = tx.execute(
            // TASK-303 STORE1-2: only the dedup index counts as "already
            // here". `OR IGNORE` read every constraint violation as a dupe.
            "INSERT INTO inbox (from_hash, title, content, received_at_ms, read, \
             expires_at_ms, reply_quote, lxmf_timestamp_f64, \
             image_bytes, image_type, file_name, file_bytes, msg_hash, file_id, voice, \
             reply_to_ts, reply_to_mine, edit_content, edit_at_ms, edit_ts, \
             attachments_dropped, reaction_theirs_emoji, reaction_theirs_at_ms) \
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
             ?17, ?18, ?19, ?20, ?21, ?22) \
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
                a.file_id.map(|id| &id[..]),
                a.voice,
                a.reply_to.map(|r| r.lxmf_ts),
                a.reply_to.map(|r| r.mine),
                held.as_ref().map(|h| &h.0),
                // Applied now, with the message.
                held.as_ref().map(|_| a.received_at_ms),
                held.as_ref().map(|h| h.1),
                a.attachments_dropped,
                held_reaction.as_ref().and_then(|h| h.0.as_ref()),
                held_reaction.as_ref().map(|h| h.1),
            ],
        )?;
        // `last_insert_rowid()` on an ignored INSERT would return the id of the PREVIOUS
        // insert — i.e. someone else's row. Only the change counter decides.
        if changes == 0 {
            return Ok(None);
        }
        let id = tx.last_insert_rowid();
        if let (Some(_), Some(ts)) = (&held, a.lxmf_timestamp_f64) {
            tx.execute(
                "DELETE FROM direct_held_edits WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&a.from_hash[..], ts],
            )?;
        }
        if let (Some(_), Some(ts)) = (&held_reaction, a.lxmf_timestamp_f64) {
            tx.execute(
                "DELETE FROM direct_held_reactions WHERE peer = ?1 AND lxmf_ts = ?2",
                params![&a.from_hash[..], ts],
            )?;
        }
        tx.commit()?;
        Ok(Some(id))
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

    /// TASK-512: the incoming rows among the last `per_chat` messages of
    /// each chat, both sides counted together (see [`last_of_each_chat`]),
    /// newest first and without the attachment bytes, as
    /// [`Store::inbox_list_lite`]. The other half is
    /// [`Store::outbox_list_lite_per_chat`].
    pub fn inbox_list_lite_per_chat(&self, per_chat: usize) -> Result<Vec<InboxEntry>> {
        // `LIMIT -1`: no cap on the list itself, the window caps each chat.
        self.inbox_select(
            false,
            &last_of_each_chat(false),
            params![-1_i64, per_chat as i64],
        )
    }

    /// TASK-668: the incoming rows of the chat with `peer` received in
    /// `from_ms..=to_ms`, newest first and without the attachment bytes, as
    /// [`Store::inbox_list_lite`]: the stretch a search hit older than the
    /// loaded part of the chat needs. The other half is
    /// [`Store::outbox_list_lite_chat_between`].
    pub fn inbox_list_lite_chat_between(
        &self,
        peer: [u8; ADDRESS_LEN],
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<InboxEntry>> {
        self.inbox_select(
            false,
            "from_hash = ?2 AND received_at_ms BETWEEN ?3 AND ?4",
            params![-1_i64, &peer[..], from_ms, to_ms],
        )
    }

    /// TASK-537: the incoming rows among the last `limit` messages of the
    /// chat with `peer` received at `before_ms` or earlier, both sides counted
    /// together, newest first and without the attachment bytes: the page a
    /// reader scrolling back needs next. The other half is
    /// [`Store::outbox_list_lite_chat_before`].
    pub fn inbox_list_lite_chat_before(
        &self,
        peer: [u8; ADDRESS_LEN],
        before_ms: i64,
        limit: usize,
    ) -> Result<Vec<InboxEntry>> {
        self.inbox_select(
            false,
            &last_of_chat_before(false),
            params![-1_i64, &peer[..], before_ms, limit as i64],
        )
    }

    /// TASK-537: how many unread incoming messages of each chat are older
    /// than its last `per_chat` messages, so not among the rows of
    /// [`Store::inbox_list_lite_per_chat`]. Chats with none are left out.
    pub fn inbox_unread_older_per_chat(
        &self,
        per_chat: usize,
    ) -> Result<Vec<([u8; ADDRESS_LEN], u64)>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT n.peer, COUNT(*) FROM ({}) n JOIN inbox i ON i.id = n.id \
             WHERE n.side = 0 AND n.nth > ?1 AND i.read = 0 AND i.deleted_at_ms IS NULL \
             GROUP BY n.peer",
            numbered_from_newest()
        ))?;
        let rows = stmt.query_map(params![per_chat as i64], |row| {
            Ok((row.get::<_, [u8; ADDRESS_LEN]>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.map(|r| r.map(|(peer, n)| (peer, n as u64)).map_err(Into::into))
            .collect()
    }

    fn inbox_list_inner(
        &self,
        limit: usize,
        load_bytes: bool,
        before: (i64, i64),
    ) -> Result<Vec<InboxEntry>> {
        self.inbox_select(
            load_bytes,
            "(received_at_ms, id) < (?2, ?3)",
            params![limit as i64, before.0, before.1],
        )
    }

    /// The rows `filter` selects, at most `?1` of them, newest first. A row
    /// whose erase waits for the unlock is not listed (TASK-508).
    fn inbox_select(
        &self,
        load_bytes: bool,
        filter: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<InboxEntry>> {
        // Blob columns (image_bytes/file_bytes) are selected ONLY with load_bytes
        // (last — the indices of the fixed columns do not depend on the mode).
        // Sizes via length() — cheap, without reading the blob into memory.
        let blobs = if load_bytes {
            ", image_bytes, file_bytes"
        } else {
            ""
        };
        let sql = format!(
            "SELECT id, from_hash, title, content, received_at_ms, read, reply_quote, lxmf_timestamp_f64, \
                    CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
                    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, \
                    edit_content, edit_at_ms, deleted_at_ms, \
                    CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes), \
                    file_id, voice, reply_to_ts, reply_to_mine, heard_at_ms, \
                    attachments_dropped, arrival, expires_at_ms{blobs} \
             FROM inbox WHERE ({filter}) AND {INBOX_NOT_ERASED} \
             ORDER BY received_at_ms DESC, id DESC LIMIT ?1"
        );
        let raw: Vec<RawInbox> = {
            let mut stmt = self.conn.prepare(&sql)?;
            let rows = stmt
                .query_map(args, |row| {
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
                        file_id: crate::files::file_id_at(row, 19)?,
                        voice: row.get(20)?,
                        reply_to: ReplyTo::from_columns(row.get(21)?, row.get(22)?),
                        heard_at_ms: row.get(23)?,
                        attachments_dropped: row.get(24)?,
                        arrival: row.get(25)?,
                        expires_at_ms: row.get(26)?,
                        image_bytes: if load_bytes { row.get(27)? } else { None },
                        file_bytes: if load_bytes { row.get(28)? } else { None },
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
                reply_to: r.reply_to,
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
                file_id: r.file_id,
                voice: r.voice,
                heard_at_ms: r.heard_at_ms,
                attachments_dropped: r.attachments_dropped,
                // TASK-812: a label that does not open is not known; it
                // must not take the message itself out of the list.
                arrival: r.arrival.and_then(|sealed| {
                    let plain = self.open_col(cells::INBOX_ARRIVAL, &sealed).ok()?;
                    Arrival::of_bytes(&plain)
                }),
                expires_at_ms: r.expires_at_ms,
            })
        })
    }

    /// TASK-812: record how the incoming row `id` reached the phone, sealed
    /// under the device DEK. Called by the receiving node right after the
    /// insert; a missing id is a no-op, a locked store is `Err(Locked)`.
    pub fn inbox_set_arrival(&self, id: i64, arrival: Arrival) -> Result<()> {
        let sealed = self.seal_col(cells::INBOX_ARRIVAL, &arrival.to_bytes())?;
        self.conn.execute(
            "UPDATE inbox SET arrival = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        Ok(())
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

    /// TASK-427: mark every incoming row of `peer_hash` read — the user has
    /// the chat on screen, so everything stored from the peer so far is seen.
    /// One statement, not a call per row; a row stored after it stays unread.
    /// Returns the number of rows that changed.
    pub fn inbox_mark_peer_read(&self, peer_hash: [u8; ADDRESS_LEN]) -> Result<usize> {
        let changed = self.conn.execute(
            "UPDATE inbox SET read = 1 WHERE from_hash = ?1 AND read = 0",
            params![&peer_hash[..]],
        )?;
        Ok(changed)
    }

    /// TASK-426 (v60): the user started the peer's voice note stamped
    /// `voice_ts`; its row gets `heard_at_ms = now_ms` the first time only.
    /// With `report` (read receipts on) it is also marked reported
    /// (TASK-415, v71), once in its life. `true` = this call marked it
    /// reported — the one moment a "heard" receipt may go, so the peer
    /// learns of a voice heard once, not of every replay; a voice heard
    /// with receipts off is reported when it is heard again with them on.
    /// `false`: nothing to report — already reported, `report` off, no such
    /// voice of the peer, or a row that is not a voice.
    pub fn inbox_mark_heard(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        voice_ts: f64,
        now_ms: i64,
        report: bool,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE inbox SET heard_at_ms = COALESCE(heard_at_ms, ?3), \
                              heard_reported = MAX(heard_reported, ?4) \
             WHERE from_hash = ?1 \
               AND voice = 1 \
               AND lxmf_timestamp_f64 = ?2 \
               AND (heard_at_ms IS NULL OR heard_reported < ?4)",
            params![&peer_hash[..], voice_ts, now_ms, i64::from(report)],
        )?;
        Ok(report && changed > 0)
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

    /// TASK-508 (3): apply the peer's reaction `emoji` (`""` removes it) to
    /// the message of the chat with `peer` stamped `target_ts_f64`: ours
    /// first, then the peer's own (a self-react).
    ///
    /// The later change by its own stamp wins, not the later to arrive, as
    /// edits since TASK-436: the pair channel and the storage node bring a
    /// peer's reactions in any order. `stamp_ms` is the reaction's LXMF stamp
    /// in milliseconds; it stays in `reaction_theirs_at_ms` after a removal
    /// too, so an older reaction that arrives later is refused.
    ///
    /// TASK-836: a reaction whose message is not here yet, and was not
    /// erased, is held for it (`crate::held_reactions`, bounded) and laid
    /// into its row by [`Store::inbox_insert_full`]. `now_ms` is this
    /// device's time, which the hold is bounded by.
    pub fn apply_their_reaction(
        &self,
        peer: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        emoji: &str,
        stamp_ms: i64,
        now_ms: i64,
    ) -> Result<TheirReaction> {
        let sides = [
            ("outbox", "dest_hash", cells::OUTBOX_REACTION_THEIRS),
            ("inbox", "from_hash", cells::INBOX_REACTION_THEIRS),
        ];
        for (table, peer_col, cell) in sides {
            let sealed = self.seal_text(cell, (!emoji.is_empty()).then_some(emoji))?;
            // Table and column names come from the constant list above.
            let applied = self.conn.execute(
                &format!(
                    "UPDATE {table} SET {} = ?3, reaction_theirs_at_ms = ?4 \
                     WHERE {peer_col} = ?1 AND lxmf_timestamp_f64 = ?2 \
                       AND (reaction_theirs_at_ms IS NULL OR reaction_theirs_at_ms < ?4)",
                    cell.column
                ),
                params![&peer[..], target_ts_f64, sealed, stamp_ms],
            )?;
            if applied > 0 {
                return Ok(TheirReaction::Applied(applied as u64));
            }
            let held: bool = self.conn.query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM {table} \
                     WHERE {peer_col} = ?1 AND lxmf_timestamp_f64 = ?2)"
                ),
                params![&peer[..], target_ts_f64],
                |r| r.get(0),
            )?;
            if held {
                return Ok(TheirReaction::Stale);
            }
        }
        if self.direct_tombstoned(peer, false, target_ts_f64)?
            || self.direct_tombstoned(peer, true, target_ts_f64)?
        {
            return Ok(TheirReaction::NotFound);
        }
        if self.hold_reaction(peer, target_ts_f64, emoji, stamp_ms, now_ms)? {
            return Ok(TheirReaction::Held);
        }
        Ok(TheirReaction::NotFound)
    }
}

/// TASK-508 (3): what became of a peer's reaction
/// ([`Store::apply_their_reaction`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TheirReaction {
    /// Applied to this many rows.
    Applied(u64),
    /// A later change by its stamp is already applied; nothing changed.
    Stale,
    /// No message of the chat carries the stamp it names, and none will: it
    /// was erased, or its stamp is past the hold's window. Nothing is held.
    NotFound,
    /// TASK-836: no message of the chat carries the stamp yet; the
    /// reaction is held for it.
    Held,
}

#[cfg(test)]
mod tests;
