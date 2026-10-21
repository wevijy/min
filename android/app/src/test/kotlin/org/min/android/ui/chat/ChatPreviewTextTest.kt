// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-415, the emulator run of 2026-10-21: a voice note's line in the chat
 * list was its file name, "📎 voice_….ogg". It reads as Telegram's does:
 * "🎤 Voice message", by the sender's mark, whatever the file is called.
 */
class ChatPreviewTextTest {

    private val label = "Voice message"

    @Test
    fun a_voice_note_reads_as_a_voice_message_not_its_file_name() {
        assertEquals(
            "🎤 Voice message",
            chatPreviewText("", image = false, fileName = "voice_1792580941.ogg", voice = true, voiceLabel = label),
        )
    }

    @Test
    fun a_voice_note_with_a_caption_shows_the_caption() {
        assertEquals("hi", chatPreviewText("hi", image = false, fileName = "voice_1.ogg", voice = true, voiceLabel = label))
    }

    @Test
    fun an_ogg_sent_as_a_file_stays_a_file() {
        // Control: the mark decides, not the extension (TASK-332).
        assertEquals(
            "📎 voice_1.ogg",
            chatPreviewText("", image = false, fileName = "voice_1.ogg", voice = false, voiceLabel = label),
        )
    }

    @Test
    fun pictures_text_and_nothing_keep_their_lines() {
        assertEquals("📷 Image", chatPreviewText("", image = true, fileName = null, voice = false, voiceLabel = label))
        assertEquals("text", chatPreviewText("text", image = false, fileName = null, voice = false, voiceLabel = label))
        assertEquals("", chatPreviewText("", image = false, fileName = null, voice = false, voiceLabel = label))
    }
}
