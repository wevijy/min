// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.media.VoiceChat

/**
 * TASK-665: which voice of the chat plays after this one — the next later
 * voice of the peer that the user has not started yet — and that the chain
 * goes on from there.
 */
class ChatVoiceQueueTest {

    private fun msg(id: String, voice: Boolean = true, mine: Boolean = false, heard: Boolean = false) =
        ChatMsg(id = id, mine = mine, text = "", timeMs = 0, voice = voice, heardAtMs = if (heard) 1L else null)

    private val chat = VoiceChat("ab".repeat(16), "Alexandra")

    @Test
    fun the_next_unheard_voice_of_the_peer_is_chosen() {
        val list = listOf(
            msg("a"),
            msg("text", voice = false),
            msg("ours", mine = true),
            msg("heard", heard = true),
            msg("b"),
            msg("c"),
        )
        assertEquals(4, nextVoiceIndex(list, "a"))
        assertEquals(5, nextVoiceIndex(list, "b"))
        assertNull("the last voice has no next", nextVoiceIndex(list, "c"))
        assertNull("an unknown row has no next", nextVoiceIndex(list, "gone"))
    }

    @Test
    fun the_queue_loads_marks_and_chains() = runTest {
        val list = listOf(msg("a"), msg("broken"), msg("b"), msg("c"))
        val started = mutableListOf<String>()
        val queue = ChatVoiceQueue(
            messages = { list },
            chat = chat,
            load = { m -> if (m.id == "broken") null else m.id.toByteArray() },
            onStart = { m -> started += m.id },
        )
        val b = queue.after("a")!!
        assertEquals("a row whose bytes do not load is passed over", "b", b.messageId)
        assertEquals("Alexandra", b.title)
        assertEquals(chat, b.chat)
        b.onStart()
        assertEquals(listOf("b"), started)
        val c = b.next!!.invoke()!!
        assertEquals("c", c.messageId)
        assertNull(c.next!!.invoke())
    }
}
