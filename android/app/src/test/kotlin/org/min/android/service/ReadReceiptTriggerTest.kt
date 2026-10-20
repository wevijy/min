// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-418: a read receipt went only when a chat was opened, so a message
 * read in a chat already open was acknowledged the next time the chat was
 * opened — an hour later on the phone round. It goes now whenever a message
 * lands in the chat on screen and whenever that chat comes back on screen.
 */
class ReadReceiptTriggerTest {

    private companion object {
        const val ANYA = "a0a0a0a0"
        const val MISHA = "b0b0b0b0"
    }

    private var enabled = true
    private val sent = mutableListOf<String>()
    private val marked = mutableListOf<String>()
    private val trigger = ReadReceiptTrigger(enabled = { enabled }) { peer, receipt ->
        marked += peer
        if (receipt) sent += peer
    }

    @Test
    fun opening_a_chat_acknowledges_it() {
        trigger.onChatVisible(ANYA)
        assertEquals(listOf(ANYA), sent)
    }

    @Test
    fun a_message_into_the_chat_on_screen_is_acknowledged_at_once() {
        trigger.onChatVisible(ANYA)
        trigger.onMessageReceived(ANYA)
        assertEquals(listOf(ANYA, ANYA), sent)
    }

    @Test
    fun a_message_from_another_peer_is_not_acknowledged() {
        trigger.onChatVisible(ANYA)
        trigger.onMessageReceived(MISHA)
        assertEquals(listOf(ANYA), sent)
    }

    @Test
    fun a_message_while_the_app_is_in_the_background_waits_for_the_return() {
        trigger.onChatVisible(ANYA)
        trigger.onChatHidden(ANYA)
        trigger.onMessageReceived(ANYA)
        assertEquals("sent while hidden", listOf(ANYA), sent)
        // The app comes back to the foreground on the same chat.
        trigger.onChatVisible(ANYA)
        assertEquals(listOf(ANYA, ANYA), sent)
    }

    @Test
    fun a_message_after_the_chat_was_closed_is_not_acknowledged() {
        trigger.onChatVisible(ANYA)
        trigger.onChatHidden(ANYA)
        trigger.onMessageReceived(ANYA)
        trigger.onMessageReceived(MISHA)
        assertEquals(listOf(ANYA), sent)
    }

    @Test
    fun hiding_another_chat_leaves_the_visible_one_alone() {
        trigger.onChatVisible(ANYA)
        trigger.onChatHidden(MISHA)
        trigger.onMessageReceived(ANYA)
        assertEquals(listOf(ANYA, ANYA), sent)
    }

    @Test
    fun with_receipts_off_nothing_goes() {
        enabled = false
        trigger.onChatVisible(ANYA)
        trigger.onMessageReceived(ANYA)
        trigger.onChatHidden(ANYA)
        trigger.onChatVisible(ANYA)
        assertEquals("receipts sent with the setting off", 0, sent.size)
        // Control: the same steps with the setting on do send.
        enabled = true
        trigger.onMessageReceived(ANYA)
        assertEquals(listOf(ANYA), sent)
    }

    /**
     * TASK-427: the read mark is written to the store at the same moments,
     * with receipts off as well; a restart then keeps the chat read.
     */
    @Test
    fun with_receipts_off_the_chat_is_still_marked_read() {
        enabled = false
        trigger.onChatVisible(ANYA)
        trigger.onMessageReceived(ANYA)
        trigger.onMessageReceived(MISHA)
        trigger.onChatHidden(ANYA)
        trigger.onMessageReceived(ANYA)
        assertEquals("marks", listOf(ANYA, ANYA), marked)
        assertEquals("receipts sent with the setting off", 0, sent.size)
    }
}
