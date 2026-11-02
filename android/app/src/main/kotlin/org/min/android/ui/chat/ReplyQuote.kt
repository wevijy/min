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

/** The reply being composed: the quote shown above the field and its target. */
@Immutable
data class PendingReply(val quote: String, val target: ReplyTarget?)

/**
 * TASK-553: a [PendingReply] in a saved draft, as JSON. A stored reply that
 * no longer reads is dropped, not shown half-filled.
 */
object PendingReplyCodec : ReplyCodec<PendingReply> {
    private const val QUOTE = "q"
    private const val STAMP = "t"
    private const val MINE = "m"

    override fun encode(reply: PendingReply): String = JSONObject().apply {
        put(QUOTE, reply.quote)
        reply.target?.let {
            put(STAMP, it.lxmfTimestampF64)
            put(MINE, it.mine)
        }
    }.toString()

    override fun decode(stored: String): PendingReply? = runCatching {
        val json = JSONObject(stored)
        val target = if (json.has(STAMP)) ReplyTarget(json.getDouble(STAMP), json.getBoolean(MINE)) else null
        PendingReply(json.getString(QUOTE), target)
    }.getOrNull()
}

/** What a reply's quote strip shows. */
sealed interface QuoteView {
    /** The target's text. */
    data class Text(val text: String) : QuoteView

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
 * this chat holds it now (edited text, or its file name), and otherwise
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
    val text = (t.editContent ?: t.text).ifBlank { t.fileName.orEmpty() }
    return QuoteView.Text(text)
}

/**
 * The tap on [msg]'s quote: scroll to the target's index in [chat], or
 * `null` when the target is not loaded (or was deleted).
 */
fun replyScroll(msg: ChatMsg, chat: List<ChatMsg>, scrollTo: (Int) -> Unit): (() -> Unit)? {
    val target = msg.replyTo ?: return null
    val i = indexOfReplyTarget(chat, target)
    if (i < 0) return null
    return { scrollTo(i) }
}
