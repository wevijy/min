// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.ui.chat.ChatPreview

/**
 * TASK-392: an imported intro card (QR or NFC) gives a chat row at once,
 * named from the card. Before, the row was born only from the peer's
 * announce or a message, so a scanned contact was nowhere to be found.
 */
class IntroducedChatTest {

    private val bob = "b0b0".repeat(8)

    @Test
    fun the_row_exists_after_import_without_announce_or_message() {
        // The map the view model holds: nothing announced, nothing received.
        val chats = mutableMapOf<String, ChatPreview>()

        assertTrue(seedIntroducedChat(chats, bob, "Bob", blocked = false))

        assertEquals(setOf(bob), chats.keys)
        assertEquals(ChatPreview(bob, "Bob", "", 0L, 0), chats[bob])
    }

    @Test
    fun a_row_already_there_keeps_its_last_message() {
        val talked = ChatPreview(bob, "Bob", "see you", 1_700_000_000_000L, 2)
        val chats = mutableMapOf(bob to talked)

        assertFalse(seedIntroducedChat(chats, bob, "Robert", blocked = false))

        assertEquals(talked, chats[bob])
    }

    @Test
    fun a_blocked_peer_gets_no_row() {
        val chats = mutableMapOf<String, ChatPreview>()

        assertFalse(seedIntroducedChat(chats, bob, "Bob", blocked = true))

        assertTrue(chats.isEmpty())
    }
}
