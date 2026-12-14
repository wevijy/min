// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-415, the emulator run of 2026-10-21: a voice note's line in the chat
 * list was its file name, "📎 voice_….ogg". It reads as Telegram's does:
 * "🎤 Голосовое сообщение", by the sender's mark, whatever the file is called.
 */
class ChatPreviewTextTest {

    private val labels = PreviewLabels("Голосовое сообщение", "Фото", "Нужна новая версия Min")

    @Test
    fun a_voice_note_reads_as_a_voice_message_not_its_file_name() {
        assertEquals(
            "🎤 Голосовое сообщение",
            chatPreviewText("", image = false, fileName = "voice_1792580941.ogg", voice = true, labels = labels),
        )
    }

    @Test
    fun a_voice_note_with_a_caption_shows_the_caption() {
        assertEquals("hi", chatPreviewText("hi", image = false, fileName = "voice_1.ogg", voice = true, labels = labels))
    }

    @Test
    fun an_ogg_sent_as_a_file_stays_a_file() {
        // Control: the mark decides, not the extension (TASK-332).
        assertEquals(
            "📎 voice_1.ogg",
            chatPreviewText("", image = false, fileName = "voice_1.ogg", voice = false, labels = labels),
        )
    }

    @Test
    fun pictures_text_and_nothing_keep_their_lines() {
        assertEquals("📷 Фото", chatPreviewText("", image = true, fileName = null, voice = false, labels = labels))
        assertEquals("text", chatPreviewText("text", image = false, fileName = null, voice = false, labels = labels))
        assertEquals("", chatPreviewText("", image = false, fileName = null, voice = false, labels = labels))
    }

    // The emulator run's second finding: deleting the last message wrote the
    // next one's raw text, so a voice note or a picture became an empty line.
    @Test
    fun a_message_that_becomes_the_last_again_reads_as_on_arrival() {
        val voice = ChatMsg(id = "v", mine = false, text = "", timeMs = 1, fileName = "voice_1.ogg", voice = true)
        val photo = ChatMsg(id = "p", mine = true, text = "", timeMs = 2, imageType = "image/webp")
        val edited = ChatMsg(id = "e", mine = true, text = "old", timeMs = 3, editContent = "new")
        assertEquals("🎤 Голосовое сообщение", voice.previewText(labels))
        assertEquals("📷 Фото", photo.previewText(labels))
        assertEquals("new", edited.previewText(labels))
    }
}
