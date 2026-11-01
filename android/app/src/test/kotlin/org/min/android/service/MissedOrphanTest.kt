// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import androidx.core.app.NotificationCompat
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-531: a missed-messages notification outlives the process that posted
 * it, and the tracker that could take a message's text out of it
 * ([MissedTracker.forget]) does not. A message that expired or was erased
 * while the process was dead kept its text in the shade until Min was opened.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class MissedOrphanTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val nm = app.getSystemService(NotificationManager::class.java)

    /** Every text a notification carries, the expanded lines included. */
    private fun Notification.texts(): List<String> {
        val keys = listOf(
            NotificationCompat.EXTRA_TITLE,
            NotificationCompat.EXTRA_TEXT,
            NotificationCompat.EXTRA_SUB_TEXT,
            NotificationCompat.EXTRA_SUMMARY_TEXT,
            NotificationCompat.EXTRA_BIG_TEXT,
            NotificationCompat.EXTRA_TITLE_BIG,
        )
        val lines = extras.getCharSequenceArray(NotificationCompat.EXTRA_TEXT_LINES).orEmpty().toList()
        return (keys.mapNotNull { extras.getCharSequence(it) } + lines + listOfNotNull(tickerText)).map { it.toString() }
    }

    /** The notification the last life posted: two chats at the "name and text" level, as the service renders it. */
    private fun lastLifeNotice(): Notification {
        val tracker = MissedTracker()
        tracker.record("aa".repeat(16), MissedPreview.Text("meet at six, then delete this"), messageTs = 1.0e9)
        tracker.record("bb".repeat(16), MissedPreview.Text("the door code is 4711"), messageTs = 1.0e9 + 1)
        val names = mapOf("aa".repeat(16) to "Anna", "bb".repeat(16) to "Boris")
        val texts = MissedNotificationText.render(app, NotificationContent.NAME_AND_TEXT, false, tracker.snapshot()) { names.getValue(it) }
        val style = NotificationCompat.InboxStyle().setSummaryText(texts.text)
        texts.lines.forEach(style::addLine)
        return MinNotifications.messagesBuilder(app).setContentTitle(texts.title).setContentText(texts.text).setStyle(style).build()
    }

    @Test
    fun a_notification_of_a_message_gone_while_dead_is_cleared() {
        MinNotifications.ensureChannels(app)
        nm.notify(ID, lastLifeNotice())
        val before = nm.activeNotifications.single { it.id == ID }.notification.texts()
        assertTrue("control: the probe sees the text $before", before.any { "door code" in it })

        // The process died; the messages expired meanwhile and their
        // MessageExpired reached no tracker. A new service starts:
        MissedOrphan.clearOnStart(app, ID)

        val shown = nm.activeNotifications.singleOrNull { it.id == ID }
        assertNotNull("the signal stays: there are missed messages", shown)
        val after = shown!!.notification.texts()
        val leaked = after.filter { t -> listOf("meet at six", "door code", "Anna", "Boris").any { it in t } }
        assertEquals("no text and no name survive the dead process: $after", emptyList<String>(), leaked)
        assertTrue("it says there are new messages: $after", after.contains(app.getString(org.min.android.R.string.notif_missed_unknown)))

        // The service does this at every start, before any event is read.
        val service = MainSourceTree.file("service/MinService.kt").readText()
        val onCreate = service.substringAfter("override fun onCreate()").substringBefore("eventsJob = scope.launch")
        assertEquals(1, Regex("""MissedOrphan\.clearOnStart\(this, MSGR_NOTIF_ID\)""").findAll(onCreate).count())
    }

    @Test
    fun with_no_notification_shown_a_start_posts_none() {
        MinNotifications.ensureChannels(app)
        MissedOrphan.clearOnStart(app, ID)
        assertEquals(0, nm.activeNotifications.count { it.id == ID })
    }

    private companion object {
        const val ID = 2
    }
}
