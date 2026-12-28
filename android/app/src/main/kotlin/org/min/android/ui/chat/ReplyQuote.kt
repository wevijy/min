// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Immutable
import org.json.JSONObject
import org.min.android.ui.draft.ReplyCodec

/**
 * TASK-433: the 1:1 message a reply answers, as this device keys it: its
 * LXMF timestamp and whose it is. The core names the same pair
 * (`uniffi.min_ffi.ReplyRef`).
 */
@Immutable
data class ReplyTarget(val lxmfTimestampF64: Double, val mine: Boolean)

/**
 * The reply being composed: the quote shown above the field and its target.
 * TASK-667: [media] is what the quoted message carries, so the strip shows
 * its thumbnail or icon; a picture without a caption has no text to quote.
 */
@Immutable
data class PendingReply(val quote: String, val target: ReplyTarget?, val media: QuoteMedia? = null)

/** The reply [this] message gets when "Reply" is chosen on it. */
fun ChatMsg.pendingReply(): PendingReply = PendingReply(editContent ?: text, asReplyTarget(), quoteMedia())

/** What the strip above the input field shows for [this] reply. */
fun PendingReply.quoteView(): QuoteView.Text = QuoteView.Text(quote, media)

/**
 * TASK-553: a [PendingReply] in a saved draft, as JSON. A stored reply that
 * no longer reads is dropped, not shown half-filled.
 */
object PendingReplyCodec : ReplyCodec<PendingReply> {
    private const val QUOTE = "q"
    private const val STAMP = "t"
    private const val MINE = "m"
    private const val KIND = "k"
    private const val REF = "i"
    private const val NAME = "n"
    private const val PHOTO = "photo"
    private const val VOICE = "voice"
    private const val FILE_REF = "file-ref"
    private const val FILE = "file"

    override fun encode(reply: PendingReply): String = JSONObject().apply {
        put(QUOTE, reply.quote)
        reply.target?.let {
            put(STAMP, it.lxmfTimestampF64)
            put(MINE, it.mine)
        }
        when (val media = reply.media) {
            is QuoteMedia.Photo -> put(KIND, PHOTO).put(REF, media.targetId)
            QuoteMedia.Voice -> put(KIND, VOICE)
            is QuoteMedia.FileRef -> put(KIND, FILE_REF).put(REF, media.fileIdHex).putOpt(NAME, media.name)
            is QuoteMedia.File -> put(KIND, FILE).put(NAME, media.name)
            null -> Unit
        }
    }.toString()

    override fun decode(stored: String): PendingReply? = runCatching {
        val json = JSONObject(stored)
        val target = if (json.has(STAMP)) ReplyTarget(json.getDouble(STAMP), json.getBoolean(MINE)) else null
        val media = when (json.optString(KIND)) {
            PHOTO -> QuoteMedia.Photo(json.getString(REF))
            VOICE -> QuoteMedia.Voice
            FILE_REF -> QuoteMedia.FileRef(json.getString(REF), if (json.has(NAME)) json.getString(NAME) else null)
            FILE -> QuoteMedia.File(json.getString(NAME))
            else -> null
        }
        PendingReply(json.getString(QUOTE), target, media)
    }.getOrNull()
}

/**
 * TASK-667: what a quoted message carries besides its text. The quote names
 * it — "Photo", "Video", the file's name — where the message has no caption,
 * and shows its thumbnail or icon beside the text.
 */
sealed interface QuoteMedia {
    /** A picture; [targetId] finds the message, whose bytes make the thumbnail. */
    data class Photo(val targetId: String) : QuoteMedia

    /** A voice note. */
    data object Voice : QuoteMedia

    /** A file sent by reference; a video among them shows its frame (`fileInfo`). */
    data class FileRef(val fileIdHex: String, val name: String?) : QuoteMedia

    /** A file carried in the message itself. */
    data class File(val name: String) : QuoteMedia
}

/** What [this] message carries for its quote; `null` = text only. */
fun ChatMsg.quoteMedia(): QuoteMedia? = when {
    voice -> QuoteMedia.Voice
    imageType != null || imageBytes != null -> QuoteMedia.Photo(id)
    fileIdHex != null -> QuoteMedia.FileRef(fileIdHex, fileName)
    fileName != null -> QuoteMedia.File(fileName)
    else -> null
}

/** What a reply's quote strip shows. */
sealed interface QuoteView {
    /** The target's text (its caption, or blank) and what it carries (TASK-667). */
    data class Text(val text: String, val media: QuoteMedia? = null) : QuoteView

    /** The target is gone from this device: erased, or never received. */
    data object Gone : QuoteView
}

/** The target a reply to this message names; `null` before it has a wire stamp. */
fun ChatMsg.asReplyTarget(): ReplyTarget? =
    if (system) null else lxmfTimestampF64?.let { ReplyTarget(it, mine) }

/** Index of [target] in [chat], or -1 when the loaded window does not hold it. */
fun indexOfReplyTarget(chat: List<ChatMsg>, target: ReplyTarget): Int =
    chat.indexOfFirst { m ->
        !m.system && m.mine == target.mine && m.lxmfTimestampF64 != null &&
            kotlin.math.abs(m.lxmfTimestampF64 - target.lxmfTimestampF64) < 1e-9
    }

/**
 * The quote of [msg]. A reply that names its target quotes the target as
 * this chat holds it now (edited text, and what it carries), and otherwise
 * keeps what the core resolved from the store, which is `null` (gone) when
 * the store no longer holds the target; deleting the target clears it too
 * ([org.min.android.service.NodeStateReducer.withoutMessage]). A reply
 * in the old format shows the snippet it came with. `null` = not a reply.
 */
fun quoteView(msg: ChatMsg, chat: List<ChatMsg>): QuoteView? {
    val target = msg.replyTo ?: return msg.replyQuote?.let(QuoteView::Text)
    val i = indexOfReplyTarget(chat, target)
    if (i < 0) return msg.replyQuote?.let(QuoteView::Text) ?: QuoteView.Gone
    val t = chat[i]
    return QuoteView.Text(t.editContent ?: t.text, t.quoteMedia())
}

/**
 * The message a tap on [msg]'s quote leads to, or `null` when there is none:
 * not a reply, or the target is gone from this device. A target older than
 * the loaded part of [chat] is reached by loading it ([reachReplyTarget]).
 */
fun replyScroll(msg: ChatMsg, chat: List<ChatMsg>, scrollTo: (ReplyTarget) -> Unit): (() -> Unit)? {
    val target = msg.replyTo ?: return null
    if (msg.replyQuote == null && indexOfReplyTarget(chat, target) < 0) return null
    return { scrollTo(target) }
}
