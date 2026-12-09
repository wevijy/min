// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-428 AC#4 (decision 2026-10-20): a missed-messages notification
 * says "New message" by default; the chat's name only at the level chosen in
 * "Notifications"; nothing at any level behind the app lock. TASK-674
 * (decision 2): no level shows what was written.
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
    }

    @Test
    fun nothing_says_new_message_and_never_asks_a_name() {
        val one = render(NotificationContent.NOTHING, listOf(MissedChat(ANNA, 1)))
        assertEquals(MissedText("Min", "New message", emptyList()), one)
        val many = render(NotificationContent.NOTHING, listOf(MissedChat(ANNA, 2), MissedChat(BOB, 1)))
        assertEquals(MissedText("Min", "New messages: 3", emptyList()), many)
        assertEquals("no name looked up", emptyList<String>(), asked)
    }

    @Test
    fun name_only_shows_the_chat_but_not_its_text() {
        val one = render(NotificationContent.NAME, listOf(MissedChat(ANNA, 1)))
        assertEquals(MissedText("Anna", "New message", emptyList()), one)
        assertEquals("control: this level asks the name", listOf(ANNA), asked)
        val many = render(NotificationContent.NAME, listOf(MissedChat(ANNA, 2), MissedChat(BOB, 1)))
        assertEquals(MissedText("Min", "New messages: 3", listOf("Anna (2)", "Bob (1)")), many)
    }

    /**
     * TASK-674: whatever the level, a notification is made of the app's
     * name, a chat's name and a count — the tracker the service feeds keeps
     * nothing else, so there is no text a level could show.
     */
    @Test
    fun no_level_shows_what_was_written() {
        val tracker = MissedTracker()
        tracker.record(ANNA, messageTs = 1.0)
        tracker.record(ANNA, messageTs = 2.0)
        tracker.record(BOB, messageTs = 3.0)
        val counts = setOf("New message", "New messages: 2", "New messages: 3")
        val line = Regex("""^(Anna|Bob) \(\d+\)$""")
        for (lock in listOf(false, true)) {
            for (level in NotificationContent.entries) {
                val many = render(level, tracker.snapshot(), lock)
                assertTrue("$level lock=$lock: ${many.title}", many.title in setOf("Min", "Anna", "Bob"))
                assertTrue("$level lock=$lock: ${many.text}", many.text in counts)
                assertTrue("$level lock=$lock: ${many.lines}", many.lines.all { line.matches(it) })
                val one = render(level, tracker.snapshot().take(1), lock)
                assertTrue("$level lock=$lock: ${one.text}", one.text in counts)
            }
        }
        assertEquals("execution proof: four renders of two chats", listOf(MissedChat(ANNA, 2), MissedChat(BOB, 1)), tracker.snapshot())
    }

    @Test
    fun the_app_lock_says_nothing_at_every_level() {
        val chats = listOf(MissedChat(ANNA, 1))
        for (level in NotificationContent.entries) {
            assertEquals(level.name, MissedText("Min", "New message", emptyList()), render(level, chats, lock = true))
        }
        assertEquals("no name looked up behind the lock", emptyList<String>(), asked)
    }

    @Test
    @Config(qualifiers = "ru")
    fun russian_texts() {
        assertEquals("Новое сообщение", render(NotificationContent.NOTHING, listOf(MissedChat(ANNA, 1))).text)
        assertEquals(
            "Новые сообщения: 3",
            render(NotificationContent.NAME, listOf(MissedChat(ANNA, 2), MissedChat(BOB, 1))).text,
        )
    }
}
