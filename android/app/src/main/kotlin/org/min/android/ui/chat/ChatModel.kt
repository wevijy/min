// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Immutable
import uniffi.min_ffi.ChatMessageRef

/**
 * Status of an outgoing message (collapsed from SendReceipt).
 *
 * `WAITING` — `PREKEY-NO-USER-SURFACE`: the direct path did not come together, the offline leg
 * did not assemble, the letter waits for the addressee to come back (up to 7 days). Kept apart from
 * `SENDING` because both states used to be drawn with the same clock: the user could not tell
 * "sending right now" from "waiting a week". TASK-374: a message undelivered for an hour
 * (`[outbox] waiting_status_after_secs`) reads `WAITING` too, whatever the legs do, until it
 * is delivered or the queue TTL turns it `FAILED`.
 *
 * It survives a restart: the node marks the row (`waiting_peer_since_ms`,
 * `OFFLINE-WAIT-NOT-DURABLE`) and history maps the mark to `WAITING`.
 */
/**
 * `LOCAL` (unit 12) — a note in "Favourites". It did not travel over the wire,
 * it has NO delivery state, so the bubble draws neither a clock nor
 * ticks: any badge from this row would be a lie about delivery.
 *
 * `AWAITING_TRANSPORT` (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`) — the message was
 * written when no transport was enabled: the node did not run, and there was
 * nothing and nowhere to send it. The letter lies in `messages.db` and goes by itself
 * as soon as a transport appears. Kept apart from `SENDING` because "sending
 * right now" and "no network at all" are different things, and it survives a restart (unlike
 * `WAITING`).
 */
/**
 * State of a sent message.
 *
 * `STORED_ON_NODE` (UI-STORED-ON-NODE-GLYPH) — the envelope was accepted by a
 * propagation node, but the addressee has NOT yet picked it up. This is a separate state, and
 * not a shade of "in transit": Rust distinguished it from the start, while Kotlin collapsed it into
 * `SENDING`, and the user could not tell "the letter is in my queue" from
 * "the letter is already on the node and waiting for the addressee".
 */
enum class MsgStatus { SENDING, WAITING, AWAITING_TRANSPORT, STORED_ON_NODE, DELIVERED, FAILED, LOCAL }

/**
 * One chat message (in-memory, Phase 4e — not persisted between launches).
 * `@Immutable` — guarantees Compose stability of the list element (skips
 * recomposition when the instance is unchanged); contractually all fields are val/stable.
 */
@Immutable
data class ChatMsg(
    val id: String,
    val mine: Boolean,
    val text: String,
    val timeMs: Long,
    val sendId: String? = null,
    val status: MsgStatus = MsgStatus.SENDING,
    // TASK-711: why the node gave up on this send, from its `Failed` receipt;
    // `null` while the send is not failed or the node named nothing. Live
    // only: history does not carry the node's reason.
    val failure: SendFailure? = null,
    val verified: Boolean = true,
    // MSGR-REPLY R3+persist: the quote snapshot (self-contained, not a reply-to id).
    // Persisted: history backfill restores it from messages.db v7
    // (HistoryItem.reply_quote → ChatMsg.replyQuote).
    val replyQuote: String? = null,
    // TASK-433: the message this one replies to. When set, `replyQuote` is
    // this device's copy of the target as the core read it (`null` = gone),
    // and the bubble quotes the target from the chat when it is loaded.
    val replyTo: ReplyTarget? = null,
    // MSGR-ATTACH R4c: image attachment (P1). `imageType` —
    // "png"/"jpg"/"webp" (LXMF FIELD_IMAGE). Persisted (messages.db v17):
    // history() returns `imageType`/`imageSize`; the bytes themselves are lazy.
    val imageBytes: ByteArray? = null,
    val imageType: String? = null,
    // MSGR-FILE R4d (P2): an arbitrary file (LXMF FIELD_FILE_
    // ATTACHMENTS 0x05). `fileName` = the name; `fileBytes` = the content.
    // Persisted the same way as a picture. The UX takes one file at a time; the wire
    // supports a list (R4b-wire).
    val fileName: String? = null,
    val fileBytes: ByteArray? = null,
    // PROD-ANDROID-ATTACH-RAM: attachment size in bytes (without the bytes themselves).
    // history() gives the size but does NOT load the bytes — the Bubble draws a placeholder / chip
    // by size and pulls the bytes lazily via MessageActions.loadAttachment
    // (OOM fix: bytes of ≤500 rows no longer hang in the messages StateFlow).
    // live rx/send still carry imageBytes/fileBytes (recent, bounded).
    val imageSize: Int? = null,
    val fileSize: Int? = null,
    // TASK-332: the one file is a voice note, stated by the sender's
    // `min:voice` mark — never guessed from the name.
    val voice: Boolean = false,
    // TASK-332: a file sent by reference (hex id); its name and size come
    // from `fileInfo`. The content is pulled on demand (stage S4).
    val fileIdHex: String? = null,
    // TASK-442: a picked file still being sealed on this device; the bubble
    // shows it "preparing" until `fileIdHex` is set. Transient.
    val preparing: Boolean = false,
    // MSGR-READ (v8): the wall-clock moment the read receipt was applied
    // (outbox.read_at_ms). `null` ⇒ grey ✓✓ "delivered". Non-`null` ⇒
    // blue ✓✓ "read". Inbox messages are always null (they do not show a
    // receipt on the recipient's side).
    val readAtMs: Long? = null,
    // TASK-426 (v60): the wall-clock moment the peer's "heard" receipt for
    // this voice note of ours was applied (outbox.heard_at_ms). `null` on our
    // voice ⇒ the "not heard" dot. TASK-446, inbox rows: when the user first
    // started the peer's voice note here (inbox.heard_at_ms); `null` on
    // theirs ⇒ the dot, too.
    val heardAtMs: Long? = null,
    // MSGR-REACT (v9): the sender-set LXMF wire timestamp — an identifier for
    // wire reactions. PeerSignals.react passes it to send_reaction as
    // target_ts. `null` = legacy / pre-v8 row (long press → React is
    // disabled, there is nothing to target).
    val lxmfTimestampF64: Double? = null,
    // MSGR-REACT (v9): the emoji reaction of the current device. `null` =
    // did not react / removed it. The Bubble draws a chip under the text.
    val reactionMineEmoji: String? = null,
    // MSGR-REACT (v9): the emoji reaction of the peer. `null` = the peer did not react.
    val reactionTheirsEmoji: String? = null,
    // MSGR-EDITDEL (v12): new text after an edit (if there was one).
    // The UI draws editContent in the Bubble + an "(edited)" label. `null` ⇒ the original.
    val editContent: String? = null,
    val editAtMs: Long? = null,
    // MSGR-ATTACH-progress receiver bar: `!= null` ⇒ this inbound message
    // arrived via Resource-over-Link (a large attachment). Matches
    // `NodeEvent::ResourceReceiveProgress.rhash_hex` → ChatScreen takes
    // `ui.receiveProgress[msg.rhashHex]` for the progress bar on a non-mine
    // bubble. Transient (unlike replyQuote / imageType): meaningful only
    // while receiving is in progress; it is not restored in history.
    val rhashHex: String? = null,
    // UX-D-3 (2026-05-28): the packet went through relays (transport hops > 0).
    // The Bubble draws a small "↔↔" icon next to the timestamp. Source —
    // NodeEvent::LxmfReceived.viaRelay (FFI mirror). Transient, like rhashHex.
    val viaRelay: Boolean = false,
    // SCRSEC-2 M3: a service row (not a bubble), e.g. "N took a screenshot".
    // Rendered as a centred grey row; `mine` / `status` do not apply.
    // Transient (in-memory, like the rest of the chat state before persist-carry).
    val system: Boolean = false,
    // TASK-700 (4): attachments the sender attached and the core dropped
    // (past the receive cap, or malformed). NodeEvent::LxmfReceived only:
    // the history does not keep it, so a reread row comes with 0.
    val attachmentsDropped: Int = 0,
    // TASK-812: how an incoming message reached this phone, for «Сведения о
    // сообщении»; null for one's own and when the core does not know it.
    val arrival: MsgArrival? = null,
    // TASK-892: this very message has a time it is erased at, whatever the
    // chat's timer says now. The Bubble draws the clock mark by it.
    val disappears: Boolean = false,
)

/**
 * TASK-417: how `delete_message` names this 1:1 row, `null` when it cannot.
 * Ours goes by its send id, which it has from the moment it is sent (no
 * waiting for `OutboxLxmfTimestampSet`), else by its stamp; the peer's by its
 * stamp. The chat offers "Delete" exactly when this is not `null`.
 */
fun ChatMsg.deleteRef(): ChatMessageRef? = when {
    system -> null
    mine && sendId != null -> ChatMessageRef.Sent(sendId)
    else -> lxmfTimestampF64?.let { ts ->
        if (mine) ChatMessageRef.SentAt(ts) else ChatMessageRef.Received(ts)
    }
}

/**
 * TASK-719 (design audit №2): the text the bubble shows — the edit when there
 * is one, else the original. The bubble, the message sheet and Copy read
 * this one, so the sheet never shows or copies a text the bubble replaced.
 */
fun ChatMsg.shownText(): String = editContent ?: text

/**
 * TASK-686: a received, verified message with nothing to show — no text, no
 * picture, no file. The core keeps such a row for a message whose
 * `min:need` names a feature this version does not know (it is emptied on
 * receipt and nothing it asked for is applied), and a message that carried
 * only fields this version does not know arrives the same way. The bubble
 * says "needs a newer version of Min" instead of staying empty. An
 * unverified message is empty for another reason (its body is withheld) and
 * keeps its own mark. TASK-700: so is one whose attachment the core dropped
 * ([ChatMsg.attachmentsDropped]); its bubble says the attachment did not come.
 */
fun ChatMsg.needsNewerApp(): Boolean =
    !mine && !system && verified && !preparing &&
        (editContent ?: text).isBlank() &&
        imageBytes == null && imageType == null &&
        fileName == null && fileIdHex == null &&
        attachmentsDropped == 0

/**
 * TASK-855: the picture inside this message was freed on this device from
 * "Data and storage": the message keeps its picture type, the bytes went,
 * so the history gives no size and nothing can load them.
 */
fun ChatMsg.pictureFreed(): Boolean = imageType != null && imageBytes == null && imageSize == null

/**
 * TASK-855: the file or voice note inside this message was freed the same
 * way ([pictureFreed]); a file by reference ([ChatMsg.fileIdHex]) shows
 * its own state instead.
 */
fun ChatMsg.fileFreed(): Boolean =
    fileName != null && fileBytes == null && fileSize == null && fileIdHex == null && !preparing

/** Chat preview for the list. */
@Immutable
data class ChatPreview(
    val peerHashHex: String,
    val name: String,
    val lastText: String,
    val lastMs: Long,
    val unread: Int,
)

/**
 * The chat list's words for a message without text, in the user's language.
 * [needsNewerApp] is the stub of a message this version cannot show
 * (TASK-700), the words its bubble says.
 */
internal data class PreviewLabels(val voice: String, val photo: String, val needsNewerApp: String)

/**
 * TASK-415: the chat list's line for a message — its text, else what it
 * carries. A voice note goes by the sender's mark ([ChatMsg.voice]), as its
 * bubble does, not by its file name: the generated "voice_<ts>.ogg" says
 * nothing.
 */
internal fun chatPreviewText(
    text: String,
    image: Boolean,
    fileName: String?,
    voice: Boolean,
    labels: PreviewLabels,
): String = text.ifBlank {
    when {
        voice -> "🎤 ${labels.voice}"
        image -> "📷 ${labels.photo}"
        fileName != null -> "📎 $fileName"
        else -> ""
    }
}

/**
 * The chat list's line for this message, on arrival, from the history, and
 * when it becomes the last one again (the one after it was deleted): the
 * edit wins over the original text, and a message without text goes by what
 * it carries. TASK-700: one this version cannot show ([needsNewerApp]) says
 * what its bubble says.
 */
internal fun ChatMsg.previewText(labels: PreviewLabels): String =
    if (needsNewerApp()) {
        labels.needsNewerApp
    } else {
        chatPreviewText(editContent ?: text, imageType != null, fileName, voice, labels)
    }
