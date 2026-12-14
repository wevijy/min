// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import androidx.core.app.NotificationCompat
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.R
import org.min.android.store.ContactPrefs
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.min_ffi.Attachment
import uniffi.min_ffi.FileTransferStatus
import uniffi.min_ffi.NodeEvent

/**
 * TASK-527: a file the node pulls whole while Min is in the background
 * (TASK-484: under the lock too) tells the person so; the notification
 * names the sender by the "Privacy" level and never the file.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class FileDoneNoticeTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val nm = app.getSystemService(NotificationManager::class.java)

    @Before
    fun channels() = MinNotifications.ensureChannels(app)

    private fun notice(
        level: NotificationContent = NotificationContent.NAME,
        lockOn: Boolean = false,
        silenced: (String) -> Boolean = { false },
        offers: ContactPrefs = MemoryPrefs(),
        toldAsMessage: (String) -> Boolean = { false },
    ) = FileDoneNotice(app, ID, { level }, { lockOn }, silenced, offers, toldAsMessage) { if (it == SRC) "Anna" else it.take(8) }

    /** The sealed prefs the service hands in; outlive a [FileDoneNotice] as the file outlives the process. */
    private class MemoryPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private fun offer(fileId: String = FILE) = NodeEvent.LxmfReceived(
        sourceHashHex = SRC,
        timestampUnix = 1.0e9,
        title = "",
        content = "",
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList<Attachment>(),
        resourceRhashHex = null,
        viaRelay = false,
        fileIdHex = fileId,
        fileName = FILE_NAME,
        voice = false,
        receivedAtMs = 0L,
        attachmentsDropped = 0u,
    )

    private fun done(fileId: String = FILE) = NodeEvent.FileTransfer(fileId, FileTransferStatus.Done)

    private fun shown(): Notification? = nm.activeNotifications.singleOrNull { it.id == ID }?.notification

    private fun Notification.texts(): List<String> =
        listOf(NotificationCompat.EXTRA_TITLE, NotificationCompat.EXTRA_TEXT, NotificationCompat.EXTRA_BIG_TEXT)
            .mapNotNull { extras.getCharSequence(it)?.toString() } + listOfNotNull(tickerText?.toString())

    @Test
    fun a_file_finished_in_background_is_notified() {
        val files = notice()
        // The message came while Min was open; the pull ends after it went to the background.
        files.onEvent(offer(), backgrounded = false)
        assertEquals("control: an offer alone posts nothing", null, shown())

        files.onEvent(done(), backgrounded = true)

        val n = shown()
        assertTrue("a file pulled in the background is told", n != null)
        assertEquals(MinNotifications.MESSAGES_CHANNEL, n!!.channelId)
        assertEquals(listOf("Anna", app.getString(R.string.notif_file_done)), n.texts())
        assertTrue("never the file's name: ${n.texts()}", n.texts().none { "passport" in it })

        // The service feeds it every event, with whether Min is in the
        // background, and takes it down when Min comes to the front.
        val service = MainSourceTree.file("service/MinService.kt").readText()
        val sites = mapOf(
            "feed" to Regex("""fileDone\.onEvent\(ev, AppContainer\.binder\.value == null, AppContainer\.openChat\.value\)"""),
            "clear" to Regex("""fileDone\.clear\(returned, chat\)"""),
        )
        assertEquals(mapOf("feed" to 1, "clear" to 1), sites.mapValues { (_, re) -> re.findAll(service).count() })
    }

    @Test
    fun the_name_follows_the_privacy_level_and_the_lock() {
        val locked = notice(NotificationContent.NAME, lockOn = true)
        locked.onEvent(offer(), backgrounded = true)
        locked.onEvent(done(), backgrounded = true)
        assertEquals(listOf("Min", app.getString(R.string.notif_file_done)), shown()?.texts())
        nm.cancelAll()
        val named = notice(NotificationContent.NAME)
        named.onEvent(offer(), backgrounded = true)
        named.onEvent(done(), backgrounded = true)
        assertEquals("Anna", shown()?.texts()?.first())
    }

    /**
     * TASK-540, decided 2026-11-01: at the "Nothing" level a finished file
     * shows no notification at all. Control: the same scene at "Name" does.
     */
    @Test
    fun at_level_nothing_a_finished_file_shows_nothing() {
        val quiet = notice(NotificationContent.NOTHING)
        quiet.onEvent(offer(), backgrounded = true)
        quiet.onEvent(done(), backgrounded = true)
        assertEquals(null, shown())
        val named = notice(NotificationContent.NAME)
        named.onEvent(offer(), backgrounded = true)
        named.onEvent(done(), backgrounded = true)
        assertEquals("Anna", shown()?.texts()?.first())
    }

    @Test
    fun no_notice_in_the_foreground_for_a_muted_chat_or_before_the_end() {
        val files = notice(silenced = { it == SRC })
        files.onEvent(offer(), backgrounded = true)
        files.onEvent(NodeEvent.FileTransfer(FILE, FileTransferStatus.Queued(0uL, 10uL)), backgrounded = true)
        files.onEvent(done(), backgrounded = true)
        assertEquals("muted", null, shown())

        val open = notice()
        open.onEvent(offer(OTHER), backgrounded = false, openChat = SRC)
        open.onEvent(done(OTHER), backgrounded = false, openChat = SRC)
        assertEquals("Min is open on the chat: the bubble shows it", null, shown())
    }

    /**
     * TASK-749 (decided 2026-12-14): with Min open a finished file follows the
     * message rule. A file in a chat that is not on screen, or with the list
     * on screen, is told; one in the chat on screen is not. Opening that
     * chat takes its file down, opening another leaves it.
     */
    @Test
    fun a_finished_file_notifies_while_the_app_is_open() {
        val files = notice()
        files.onEvent(offer(), backgrounded = false, openChat = SRC)
        files.onEvent(done(), backgrounded = false, openChat = SRC)
        assertEquals("the chat on screen: its bubble shows the file", null, shown())

        files.onEvent(offer(OTHER), backgrounded = false, openChat = ANOTHER_CHAT)
        files.onEvent(done(OTHER), backgrounded = false, openChat = ANOTHER_CHAT)
        assertEquals(
            "another chat on screen: the file is told",
            listOf("Anna", app.getString(R.string.notif_file_done)),
            shown()?.texts(),
        )
        files.clear(returned = false, openChat = ANOTHER_CHAT)
        assertTrue("opening another chat leaves it", shown() != null)
        files.clear(returned = false, openChat = SRC)
        assertEquals("opening the file's chat takes it down", null, shown())

        val list = notice()
        list.onEvent(offer(), backgrounded = false, openChat = null)
        list.onEvent(done(), backgrounded = false, openChat = null)
        assertTrue("the chat list on screen: the file is told", shown() != null)
    }

    /**
     * TASK-749 AC#2 (emulator 2026-12-14: "New message" and "File downloaded"
     * side by side for one message): a file whose chat the message
     * notification still names is not told again, open or in the
     * background; once that chat was opened, a later file is told.
     */
    @Test
    fun a_file_is_not_told_twice_with_its_message() {
        val missed = MissedTracker()
        val told = { sender: String -> missed.snapshot().any { MissedSource.isChat(it.key, sender) } }
        for (backgrounded in listOf(false, true)) {
            missed.record(SRC)
            val files = notice(toldAsMessage = told)
            files.onEvent(offer(), backgrounded = backgrounded, openChat = null)
            files.onEvent(done(), backgrounded = backgrounded, openChat = null)
            assertEquals("backgrounded=$backgrounded: the message notification names the chat", null, shown())

            missed.forgetChats { MissedSource.isChat(it, SRC) }
            files.onEvent(offer(OTHER), backgrounded = backgrounded, openChat = null)
            files.onEvent(done(OTHER), backgrounded = backgrounded, openChat = null)
            assertTrue("backgrounded=$backgrounded: after the chat was seen the file is told", shown() != null)
            files.clear()
        }

        // The service asks its own missed-message tracker.
        val service = MainSourceTree.file("service/MinService.kt").readText()
        assertTrue(
            "the service hands the tracker in",
            "toldAsMessage = { sender -> missed.snapshot().any { MissedSource.isChat(it.key, sender) } }" in service,
        )
    }

    @Test
    fun several_files_are_counted_and_a_sender_unknown_to_this_process_is_not_named() {
        val files = notice()
        files.onEvent(offer(), backgrounded = true)
        files.onEvent(done(), backgrounded = true)
        // Offered in an earlier life of the process: the sender is not known here.
        files.onEvent(done(OTHER), backgrounded = true)
        assertEquals(listOf("Min", app.getString(R.string.notif_files_done, 2)), shown()?.texts())

        files.clear()
        assertEquals("Min came to the front", null, shown())
    }

    /**
     * TASK-539: the sender of a file offered before the process restarted
     * was known only to the process that heard the offer; the file was told
     * without a name and past the sender's mute. Control: the same restart
     * with the sender not muted names it, and the lock still hides it.
     */
    @Test
    fun a_file_offered_before_a_restart_respects_the_mute() {
        val disk = MemoryPrefs()
        notice(offers = disk).onEvent(offer(), backgrounded = true)
        // The process restarts: a new notice over the same prefs.
        notice(silenced = { it == SRC }, offers = disk).onEvent(done(), backgrounded = true)
        assertEquals("the muted sender's file says nothing after a restart", null, shown())

        val disk2 = MemoryPrefs()
        notice(offers = disk2).onEvent(offer(), backgrounded = true)
        val reborn = notice(offers = disk2)
        reborn.onEvent(done(), backgrounded = true)
        assertEquals("control: named as without the restart", listOf("Anna", app.getString(R.string.notif_file_done)), shown()?.texts())
        assertEquals("the pull ended: nothing kept for it", null, disk2.map.values.singleOrNull()?.takeIf { FILE in it })
        reborn.clear()

        val disk3 = MemoryPrefs()
        notice(offers = disk3).onEvent(offer(), backgrounded = true)
        assertEquals(
            "one key whose name says nothing (the sealing decorator seals values, not names)",
            setOf("files.offered"),
            disk3.map.keys,
        )
        notice(lockOn = true, offers = disk3).onEvent(done(), backgrounded = true)
        assertEquals("control: the lock still hides the name", "Min", shown()?.texts()?.first())
    }

    private companion object {
        const val ID = 3
        const val SRC = "00112233445566778899aabbccddeeff"
        const val FILE = "0f0e0d0c0b0a09080706050403020100"
        const val OTHER = "ffeeddccbbaa99887766554433221100"
        const val ANOTHER_CHAT = "99887766554433221100ffeeddccbbaa"
        const val FILE_NAME = "passport-scan.pdf"
    }
}
