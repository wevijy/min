// SPDX-License-Identifier: Apache-2.0
//! History: message statuses, the history and search rows handed to the app, attachment blobs, and the store status mapping.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

/// Status of an outgoing message for history readback. Mirrors the Android
/// `MsgStatus` (Kotlin maps it as it already does for `SendStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MsgStatus {
    /// Queued or in flight; no delivery confirmation yet.
    Sending,
    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: the envelope was accepted by the
    /// propagation node FOR STORAGE. Between `Sending` and `Delivered`, and in no case
    /// `Delivered`: the addressee has not received the envelope yet, and the sender has no way
    /// to learn this while offline. Drawing it as a separate mark ("one tick") is a 📱-leftover;
    /// the UI currently shows it as `Sending`.
    StoredOnNode,
    /// The addressee confirmed receipt. Also the placeholder status of every
    /// incoming row.
    Delivered,
    /// Delivery was given up; the message will not be retried.
    Failed,
    /// Item 12 ("Favourites"): a note to self. It did not travel over the wire, so
    /// it has NO delivery state — the UI must draw neither ticks nor clocks. A separate value,
    /// not `Delivered`: overwriting someone else's status would be a lie in the data of exactly the
    /// class that items 9 and 10 removed.
    Local,
    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: the message was written while transports
    /// are disabled and sits in the queue until they are enabled. Not `Sending`: nothing
    /// is going anywhere and there is nothing to fly over — the node is not running. Not
    /// `Failed`: the mail is alive and will go out by itself as soon as
    /// any transport is up.
    AwaitingTransport,
    /// `OFFLINE-WAIT-NOT-DURABLE`: the addressee is unreachable and there is no one to hand
    /// the mail to — neither a pre-key nor a propagation node. A mirror of the live
    /// [`SendStatus::WaitingForPeer`], but restored from the DB rather than from an event.
    ///
    /// It was introduced because until now this state existed ONLY in the live event:
    /// the chat history is assembled from `outbox`, where a waiting row is
    /// indistinguishable from one being sent (both `in_flight`), and after a restart the bubble
    /// showed "sending" for the whole remainder of the backoff — up to an hour.
    ///
    /// It is derived from the PAIR (status is not terminal AND `waiting_peer_since_ms`
    /// is set), not from a single mark: a delivered row is entitled to carry the mark with it, and
    /// reading a single column would give a wrong answer for it.
    WaitingForPeer,
}

/// F5-group-history-ffi: one row of group history from `group_inbox`
/// (incoming MLS app-msg + outgoing SendGroupMessage in one table,
/// `mine` discriminator). Android maps it to `GroupChatMsg` (mine→right,
/// !mine→left). Sender = LXMF dest_hash of the sender (`ADDRESS_LEN` bytes, hex).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupHistoryItem {
    /// The group this message belongs to, hex.
    pub group_id_hex: String,
    /// LXMF address of the message author, hex; `None` while no binding
    /// names it (TASK-317) — the UI shows "group member".
    pub sender_hex: Option<String>,
    /// The MLS sender's credential, hex; `None` on rows that have none (a
    /// post of our own still waiting for a transport, rows before TASK-170).
    pub sender_key_hex: Option<String>,
    /// `true` = own outgoing (after a successful SendGroupMessage);
    /// `false` = incoming (decrypt from mls_app_msg).
    pub mine: bool,
    /// UTF-8 plaintext of the message (the same one emitted in
    /// `NodeEvent::GroupMessageReceived.plaintext`).
    pub text: String,
    /// Local time the row was stored on this device, Unix milliseconds; the
    /// history is ordered by it.
    pub ts_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ the message was written
    /// while transports were off and has not yet gone out to the network. The UI must
    /// distinguish it from the sent ones: the bubble stands in the chat, but "delivered"
    /// would lie about it.
    pub pending: bool,
    /// TASK-417: the row's id in this device's store, the handle
    /// `delete_group_message_for_me` takes.
    pub row_id: i64,
}

/// TASK-417: which message of a 1:1 chat `delete_message` deletes.
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum ChatMessageRef {
    /// Our message, by the send id `send_lxmf` returned. It names the
    /// message from the moment it is sent, before its timestamp is known.
    Sent {
        /// The send id.
        send_id: String,
    },
    /// Our message, by its LXMF timestamp (`HistoryItem.lxmf_timestamp_f64`).
    SentAt {
        /// The LXMF timestamp.
        lxmf_timestamp_f64: f64,
    },
    /// The peer's message, by its LXMF timestamp.
    Received {
        /// The LXMF timestamp.
        lxmf_timestamp_f64: f64,
    },
}

impl From<ChatMessageRef> for min_store::erase::ChatMessage {
    fn from(message: ChatMessageRef) -> Self {
        match message {
            ChatMessageRef::Sent { send_id } => Self::SentId(send_id),
            ChatMessageRef::SentAt { lxmf_timestamp_f64 } => Self::SentAt(lxmf_timestamp_f64),
            ChatMessageRef::Received { lxmf_timestamp_f64 } => Self::ReceivedAt(lxmf_timestamp_f64),
        }
    }
}

/// One row of chat history (inbox or outbox) from the on-device `messages.db`.
/// Android groups by `peer_hash_hex` and restores the chats on startup.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HistoryItem {
    /// outbox.dest_hash / inbox.from_hash, hex (LXMF dest = `ADDRESS_LEN`
    /// = 24 bytes ⇒ 48 characters).
    pub peer_hash_hex: String,
    /// true = sent (outbox), false = received (inbox).
    pub mine: bool,
    /// Original message body (UTF-8, lossy). If `edit_content` is set, show
    /// that instead.
    pub text: String,
    /// LXMF title, if the message carried one (UTF-8, lossy).
    pub title: Option<String>,
    /// Unix milliseconds: when the message was received (incoming) or
    /// created (outgoing). The list is sorted by it.
    pub timestamp_ms: i64,
    /// Meaningful only when `mine=true`; for inbox = `Delivered` (placeholder).
    pub status: MsgStatus,
    /// Local id of an outgoing message, the same `send_id` that send events
    /// carry. Always `None` for incoming rows.
    pub send_id: Option<String>,
    /// Inbox is always verified (only verified rows get inserted, handlers.rs).
    pub verified: bool,
    /// Whether the incoming message is marked read on this device. Always
    /// `true` for outgoing rows.
    pub read: bool,
    /// MSGR-REPLY-persist (v7): snapshot of the quote this message replies to.
    /// `None` = not a reply. Wire/store byte-symmetric with
    /// `NodeEvent::LxmfReceived.reply_quote` (live-rx) — Android maps it
    /// uniformly into `ChatMsg.replyQuote`.
    pub reply_quote: Option<String>,
    /// TASK-433: the message this one replies to. When set, `reply_quote`
    /// is this device's copy of the target, and `None` there means the
    /// target is gone (erased, or never received): the UI says so instead
    /// of quoting. `None` = not a reply, or a reply in the old format.
    pub reply_to: Option<crate::ReplyRef>,
    /// MSGR-READ (v8): wall-clock moment the incoming read receipt was applied
    /// (`outbox.read_at_ms`). `Some` ⇒ the UI draws ✓✓ blue. `None` ⇒
    /// unread. Inbox rows are always `None` (Min treats incoming messages
    /// as read when the chat is first opened locally, without a standard
    /// `inbox.read` column in HistoryItem).
    pub read_at_ms: Option<i64>,
    /// TASK-426 (v60): when the peer's "heard" receipt for this voice note
    /// of ours was applied (`outbox.heard_at_ms`). `None` on a voice of
    /// ours ⇒ the bubble shows the "not heard" dot. TASK-446, inbox rows:
    /// when the user first started the peer's voice note here
    /// (`inbox.heard_at_ms`); `None` on a voice ⇒ the dot, too.
    pub heard_at_ms: Option<i64>,
    /// MSGR-REACT (v9): sender-set LXMF wire timestamp (seconds, f64) —
    /// the row identifier for wire reactions. The UI passes it to `send_reaction`
    /// as `target_ts_f64`. `None` = legacy/pre-v8 row (cannot
    /// react). Identical on both sides (see MSGR-READ S2).
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-REACT (v9): emoji of the reaction of the CURRENT device (mine). `None`
    /// if I did not react or removed it. The UI draws a chip under the bubble.
    pub reaction_mine_emoji: Option<String>,
    /// MSGR-REACT (v9): emoji of the peer's reaction. `None` if the peer did not
    /// react or removed it. The UI draws a chip under the bubble.
    pub reaction_theirs_emoji: Option<String>,
    /// MSGR-EDITDEL (v12): new text after the edit (UTF-8). The UI replaces
    /// `text` in the Bubble and draws an "(edited)" label. `None` = not edited.
    pub edit_content: Option<String>,
    /// When the last edit was applied, Unix milliseconds. `None` = not edited.
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ deleted, the UI shows a placeholder.
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17): format tag ("png"/"jpg"). `ChatMsg.imageType`.
    /// Presence ⇒ the row has an image (bytes are loaded lazily — see below).
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): attachment file name (UTF-8 lossy). `ChatMsg.fileName`.
    pub file_name: Option<String>,
    /// PROD-ANDROID-ATTACH-RAM: image size in bytes (without reading the blob).
    /// `history()` NO LONGER carries the bytes themselves (OOM on ≤500 rows) — the UI
    /// draws a placeholder by `image_type`/`image_size` and loads the bytes lazily via
    /// [`NodeApi::attachment_for`]. `None` = no image.
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: file size in bytes. See `image_size`.
    pub file_size: Option<u32>,
    /// TASK-332: the referenced file, hex; its name and size come from
    /// [`NodeApi::file_info`]. `None` = no file by reference.
    pub file_id_hex: Option<String>,
    /// TASK-332: the one inline file is a voice note, stated by the
    /// sender's `min:voice` mark, not guessed from its name.
    pub voice: bool,
    /// TASK-728: why our send failed, when `status` is `Failed` and the row
    /// keeps a named reason (`outbox.last_error`). `None` for every other
    /// row, and for one buried before reasons were stored.
    #[uniffi(default = None)]
    pub failure: Option<crate::SendFailReason>,
    /// TASK-751: how many attachments of an incoming message the parse
    /// dropped (`inbox.attachments_dropped`), as `LxmfReceived` tells it
    /// live; the bubble with no text says the attachment did not come.
    /// Always `0` for outgoing rows.
    #[uniffi(default = 0)]
    pub attachments_dropped: u32,
    /// TASK-812: how an incoming message reached this phone
    /// (`inbox.arrival_*`); `None` for outgoing rows and when not known.
    #[uniffi(default = None)]
    pub arrival: Option<crate::MessageArrival>,
    /// TASK-892: this copy has a time it is erased at; the bubble's mark.
    #[uniffi(default = false)]
    pub disappears: bool,
}

/// MSGR-SEARCH: one match of the global search over message bodies. Android
/// groups/pages by `peer_hash_hex` and opens the chat on tap; `text` is the
/// decrypted body of the matched message for the preview.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SearchHit {
    /// inbox.from_hash / outbox.dest_hash, hex (the chat key, like `HistoryItem`).
    pub peer_hash_hex: String,
    /// true = mine (outbox), false = incoming (inbox).
    pub mine: bool,
    /// Decrypted body of the matched message (UTF-8 lossy) — for the preview.
    pub text: String,
    /// received_at_ms / created_at_ms — the UI sorts and shows the time.
    pub timestamp_ms: i64,
    /// Row identifier in the chat (`MSGR-READ/REACT`) for navigating to the
    /// specific message. `None` = legacy row without a wire ts.
    pub lxmf_timestamp_f64: Option<f64>,
}

/// Where one table's scan resumes. Part of [`SearchCursor`]; the app does not
/// read it, it only passes the cursor back.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct SearchScanPosition {
    /// received_at_ms / created_at_ms of the bound.
    pub timestamp_ms: i64,
    /// Row id of the bound.
    pub row_id: i64,
}

/// Continuation of a message search past one page: pass it back as `cursor`
/// to search the older messages. Opaque to the app.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct SearchCursor {
    /// Resume point in incoming messages; `None` = nothing left there.
    pub inbox: Option<SearchScanPosition>,
    /// Resume point in outgoing messages; `None` = nothing left there.
    pub outbox: Option<SearchScanPosition>,
}

/// One page of a message search: each page scans at most the store's page
/// size of the newest not yet searched messages.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SearchPage {
    /// Matches of this page, freshest first.
    pub hits: Vec<SearchHit>,
    /// How many messages in scope this page searched; summed over pages it is
    /// the N of "results over the last N messages".
    pub scanned: u32,
    /// `Some` = older messages are left unsearched (the UI offers to go on);
    /// `None` = everything kept has been searched.
    pub next: Option<SearchCursor>,
}

impl From<min_store::ScanPosition> for SearchScanPosition {
    fn from(p: min_store::ScanPosition) -> Self {
        Self {
            timestamp_ms: p.timestamp_ms,
            row_id: p.row_id,
        }
    }
}

impl From<SearchScanPosition> for min_store::ScanPosition {
    fn from(p: SearchScanPosition) -> Self {
        Self {
            timestamp_ms: p.timestamp_ms,
            row_id: p.row_id,
        }
    }
}

impl From<min_store::SearchCursor> for SearchCursor {
    fn from(c: min_store::SearchCursor) -> Self {
        Self {
            inbox: c.inbox.map(Into::into),
            outbox: c.outbox.map(Into::into),
        }
    }
}

impl From<SearchCursor> for min_store::SearchCursor {
    fn from(c: SearchCursor) -> Self {
        Self {
            inbox: c.inbox.map(Into::into),
            outbox: c.outbox.map(Into::into),
        }
    }
}

impl From<min_store::SearchPage> for SearchPage {
    fn from(page: min_store::SearchPage) -> Self {
        Self {
            hits: page
                .hits
                .into_iter()
                .map(|h| SearchHit {
                    peer_hash_hex: hex::encode(h.peer_hash),
                    mine: h.mine,
                    text: String::from_utf8_lossy(&h.text).into_owned(),
                    timestamp_ms: h.timestamp_ms,
                    lxmf_timestamp_f64: h.lxmf_timestamp_f64,
                })
                .collect(),
            scanned: u32::try_from(page.scanned).unwrap_or(u32::MAX),
            next: page.next.map(Into::into),
        }
    }
}

/// PROD-ANDROID-ATTACH-RAM: lazily loaded attachment bytes of one row
/// (`NodeApi::attachment_for`). An image OR a file (one at a time per UX).
#[derive(Debug, Clone, uniffi::Record)]
pub struct AttachmentBlob {
    /// Encoded image bytes, if the row has an image.
    pub image_bytes: Option<Vec<u8>>,
    /// Image format tag ("png"/"jpg"), set together with `image_bytes`.
    pub image_type: Option<String>,
    /// Attachment file name (UTF-8, lossy), if the row has a file.
    pub file_name: Option<String>,
    /// Raw file bytes, if the row has a file.
    pub file_bytes: Option<Vec<u8>>,
}

/// TASK-728: the named reason a dead `outbox` row keeps in `last_error`.
/// Only a dead row has one: a row waiting for its next try keeps the last
/// attempt's error there, which is no reason to show.
pub(super) fn map_failure(
    s: min_store::outbox::Status,
    last_error: Option<&str>,
) -> Option<crate::SendFailReason> {
    if s != min_store::outbox::Status::Dead {
        return None;
    }
    last_error
        .and_then(min_node::SendFailReason::from_code)
        .map(Into::into)
}

/// `min_store::outbox::Status` → FFI `MsgStatus`. delivered_packet and
/// delivered_lxmf collapse into Delivered (as the live receipt in NodeViewModel).
///
/// `OFFLINE-WAIT-NOT-DURABLE`: takes a PAIR, not a single status. "Waiting for the addressee"
/// is not recorded in `outbox.status` and cannot be; the row is honestly
/// `in_flight`/`pending`; the `waiting_peer_since_ms` mark distinguishes it.
/// The pair is required in both directions: without the status, a delivered row with a
/// leftover mark would claim waiting; without the mark, a waiting row is indistinguishable
/// from one being sent — that is, exactly the original defect.
pub(super) fn map_status(
    s: min_store::outbox::Status,
    waiting_peer_since_ms: Option<i64>,
) -> MsgStatus {
    use min_store::outbox::Status;
    match s {
        Status::Pending | Status::InFlight if waiting_peer_since_ms.is_some() => {
            MsgStatus::WaitingForPeer
        }
        Status::Pending | Status::InFlight => MsgStatus::Sending,
        Status::DeliveredPacket | Status::DeliveredLxmf => MsgStatus::Delivered,
        Status::StoredOnNode => MsgStatus::StoredOnNode,
        Status::Dead => MsgStatus::Failed,
        Status::Local => MsgStatus::Local,
        Status::AwaitingTransport => MsgStatus::AwaitingTransport,
    }
}
