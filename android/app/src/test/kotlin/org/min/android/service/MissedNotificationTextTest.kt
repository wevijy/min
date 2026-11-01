// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.min_ffi.Attachment
import uniffi.min_ffi.NodeEvent

/**
 * TASK-428 AC#4 (decision 2026-10-20): a missed-messages notification
 * says "New message" by default; the chat's name and its last message only
 * at the level chosen in "Privacy"; nothing at any level behind the app lock.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class MissedNotificationTextTest {

    private val ctx = ApplicationProvider.getApplicationContext<Application>()
    private val asked = mutableListOf<String>()
    private val nameOf: (String) -> String = { key -> asked += key; NAMES.getValue(key) }

    private fun render(level: NotificationContent, chats: List<MissedChat>, lock: Boolean = false) =
        MissedNotificationText.render(ctx, level, lock, chats, nameOf)

    private companion object {
        const val ANNA = "aa11"
        const val BOB = "bb22"
        val NAMES = mapOf(ANNA to "Anna", BOB to "Bob")
        val HI = MissedPreview.Text("hi")
    }

    @Test
    fun nothing_says_new_message_and_never_asks_a_name() {
        val one = render(NotificationContent.NOTHING, listOf(MissedChat(ANNA, 1, HI)))
        assertEquals(MissedText("Min", "New message", emptyList()), one)
        val many = render(NotificationContent.NOTHING, listOf(MissedChat(ANNA, 2, HI), MissedChat(BOB, 1, null)))
        assertEquals(MissedText("Min", "New messages: 3", emptyList()), many)
        assertEquals("no name looked up", emptyList<String>(), asked)
    }

    @Test
    fun name_only_shows_the_chat_but_not_its_text() {
        val one = render(NotificationContent.NAME, listOf(MissedChat(ANNA, 1, HI)))
        assertEquals(MissedText("Anna", "New message", emptyList()), one)
        assertEquals("control: this level asks the name", listOf(ANNA), asked)
        val many = render(NotificationContent.NAME, listOf(MissedChat(ANNA, 2, HI), MissedChat(BOB, 1, HI)))
        assertEquals(MissedText("Min", "New messages: 3", listOf("Anna (2)", "Bob (1)")), many)
    }

    @Test
    fun name_and_text_shows_the_last_message_and_labels_media() {
        assertEquals(
            MissedText("Anna", "hi", emptyList()),
            render(NotificationContent.NAME_AND_TEXT, listOf(MissedChat(ANNA, 1, HI))),
        )
        assertEquals(
            "Voice message",
            render(NotificationContent.NAME_AND_TEXT, listOf(MissedChat(ANNA, 1, MissedPreview.Voice))).text,
        )
        assertEquals(
            "Photo",
            render(NotificationContent.NAME_AND_TEXT, listOf(MissedChat(ANNA, 1, MissedPreview.Photo))).text,
        )
        val many = render(
            NotificationContent.NAME_AND_TEXT,
            listOf(MissedChat(ANNA, 1, MissedPreview.Voice), MissedChat(BOB, 2, null)),
        )
        assertEquals(listOf("Anna: Voice message", "Bob (2)"), many.lines)
    }

    /** A message spooled while the store was locked carries no content. */
    @Test
    fun name_and_text_without_content_falls_back_to_the_name() {
        assertEquals(
            MissedText("Anna", "New message", emptyList()),
            render(NotificationContent.NAME_AND_TEXT, listOf(MissedChat(ANNA, 1, null))),
        )
    }

    @Test
    fun the_app_lock_says_nothing_at_every_level() {
        val chats = listOf(MissedChat(ANNA, 1, HI))
        for (level in NotificationContent.entries) {
            assertEquals(level.name, MissedText("Min", "New message", emptyList()), render(level, chats, lock = true))
        }
        assertEquals("no name looked up behind the lock", emptyList<String>(), asked)
    }

    @Test
    @Config(qualifiers = "ru")
    fun russian_texts() {
        assertEquals("Новое сообщение", render(NotificationContent.NOTHING, listOf(MissedChat(ANNA, 1, HI))).text)
        assertEquals(
            "Голосовое сообщение",
            render(NotificationContent.NAME_AND_TEXT, listOf(MissedChat(ANNA, 1, MissedPreview.Voice))).text,
        )
    }

    private fun lxmf(
        content: String = "",
        image: Attachment? = null,
        files: List<Attachment> = emptyList(),
        voice: Boolean = false,
    ) = NodeEvent.LxmfReceived(
        sourceHashHex = ANNA,
        timestampUnix = 1.0,
        title = "",
        content = content,
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = image,
        files = files,
        fileIdHex = null,
        fileName = null,
        voice = voice,
        resourceRhashHex = null,
        viaRelay = false,
        receivedAtMs = 0L,
    )

    @Test
    fun the_preview_an_event_carries() {
        val clip = Attachment("voice.ogg", ByteArray(1))
        assertEquals(MissedPreview.Text("hi"), MissedPreview.of(lxmf(content = "  hi ")))
        assertEquals(MissedPreview.Voice, MissedPreview.of(lxmf(files = listOf(clip), voice = true)))
        assertEquals(MissedPreview.Photo, MissedPreview.of(lxmf(content = "caption", image = Attachment("jpg", ByteArray(1)))))
        assertEquals(MissedPreview.File, MissedPreview.of(lxmf(files = listOf(clip))))
        assertNull("nothing to show", MissedPreview.of(lxmf()))
        assertNull("spooled: no content", MissedPreview.of(NodeEvent.BackgroundMessageSpooled(ANNA)))
        val long = MissedPreview.of(lxmf(content = "x".repeat(500))) as MissedPreview.Text
        assertTrue(long.text.length == MissedPreview.MAX_CHARS)
    }
}
