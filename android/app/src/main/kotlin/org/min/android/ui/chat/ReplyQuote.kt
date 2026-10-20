// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Immutable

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
 * this chat holds it now (edited text, or its file name), says it is gone
 * once it is deleted, and otherwise keeps what the core resolved from the
 * store, which is `null` when the store no longer holds the target. A reply
 * in the old format shows the snippet it came with. `null` = not a reply.
 */
fun quoteView(msg: ChatMsg, chat: List<ChatMsg>): QuoteView? {
    val target = msg.replyTo ?: return msg.replyQuote?.let(QuoteView::Text)
    val i = indexOfReplyTarget(chat, target)
    if (i < 0) return msg.replyQuote?.let(QuoteView::Text) ?: QuoteView.Gone
    val t = chat[i]
    if (t.deletedAtMs != null) return QuoteView.Gone
    val text = (t.editContent ?: t.text).ifBlank { t.fileName.orEmpty() }
    return QuoteView.Text(text)
}

/**
 * The tap on [msg]'s quote: scroll to the target's index in [chat], or
 * `null` when the target is not loaded or was deleted.
 */
fun replyScroll(msg: ChatMsg, chat: List<ChatMsg>, scrollTo: (Int) -> Unit): (() -> Unit)? {
    val target = msg.replyTo ?: return null
    val i = indexOfReplyTarget(chat, target)
    if (i < 0 || chat[i].deletedAtMs != null) return null
    return { scrollTo(i) }
}
