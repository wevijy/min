// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Test

/**
 * TASK-433: a reply quotes its target as this device holds it, says the
 * target is gone once it is deleted, never shows the sender's text in its
 * place, and a tap on the quote scrolls to the target when it is loaded.
 */
class ReplyQuoteTest {

    private val target = ChatMsg(
        id = "t",
        mine = false,
        text = "the code is 0412",
        timeMs = 1_000,
        lxmfTimestampF64 = 10.0,
    )
    private val ref = ReplyTarget(10.0, mine = false)

    private fun reply(quote: String?, to: ReplyTarget?) = ChatMsg(
        id = "r",
        mine = true,
        text = "what code?",
        timeMs = 2_000,
        replyQuote = quote,
        replyTo = to,
        lxmfTimestampF64 = 12.0,
    )

    @Test
    fun a_reply_quotes_the_target_as_this_chat_holds_it() {
        val edited = target.copy(editContent = "the code is 9999")
        val chat = listOf(edited, reply("the code is 0412", ref))
        assertEquals(QuoteView.Text("the code is 9999"), quoteView(chat[1], chat))
    }

    @Test
    fun a_reply_to_a_deleted_target_says_it_is_gone() {
        val deleted = target.copy(deletedAtMs = 1_500)
        val chat = listOf(deleted, reply("the code is 0412", ref))
        assertEquals(QuoteView.Gone, quoteView(chat[1], chat))
        assertNull("no scroll to a deleted target", replyScroll(chat[1], chat) {})
    }

    @Test
    fun a_reply_whose_target_the_core_did_not_find_says_it_is_gone() {
        val chat = listOf(reply(null, ref))
        assertEquals(QuoteView.Gone, quoteView(chat[0], chat))
    }

    @Test
    fun a_reply_to_a_target_outside_the_window_keeps_the_cores_quote() {
        val chat = listOf(reply("the code is 0412", ref))
        assertEquals(QuoteView.Text("the code is 0412"), quoteView(chat[0], chat))
        assertNull(replyScroll(chat[0], chat) {})
    }

    @Test
    fun an_old_format_reply_shows_its_snippet() {
        val chat = listOf(target, reply("snippet", null))
        assertEquals(QuoteView.Text("snippet"), quoteView(chat[1], chat))
        assertNull(replyScroll(chat[1], chat) {})
    }

    @Test
    fun a_tap_on_the_quote_scrolls_to_the_target() {
        val other = target.copy(id = "o", mine = true)
        val chat = listOf(other, target, reply("x", ref))
        var scrolled = -1
        val tap = replyScroll(chat[2], chat) { scrolled = it }
        assertNotNull(tap)
        tap!!.invoke()
        assertEquals("the side tells same-stamp messages apart", 1, scrolled)
    }

    @Test
    fun replying_names_the_target_by_its_stamp_and_side() {
        assertEquals(ref, target.asReplyTarget())
        assertNull("no stamp yet", target.copy(lxmfTimestampF64 = null).asReplyTarget())
    }
}
