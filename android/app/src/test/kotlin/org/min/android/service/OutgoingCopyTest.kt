// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

/**
 * TASK-713: the stripped copy of an original lives in the cache only while
 * its send runs. It is the photo, so a copy left behind is a photo kept
 * where nobody looks for it. The sends below go through the real
 * [PickedFileSends], wired the way `MessageActions.sendFile` wires it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class OutgoingCopyTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val peer = "a".repeat(48)
    private val bytes = ByteArray(10_000) { it.toByte() }
    private val events = mutableListOf<String>()

    private val ui = object : PickedFileSends.Ui<File, String> {
        override fun showPreparing(peerHashHex: String, pick: OpenedPick<File>, send: String) = "b${events.size}"
        override fun sealed(peerHashHex: String, bubbleId: String, fileIdHex: String, send: String) {
            events += "sealed"
        }
        override fun dropped(peerHashHex: String, bubbleId: String, cause: Exception, size: Long) {
            events += "dropped"
        }
        override fun stillShown(peerHashHex: String, bubbleId: String) = true
        override fun discarded(peerHashHex: String, bubbleId: String, fileIdHex: String?, send: String) {
            events += "discarded"
        }
        override fun refused(why: PickRefusal) {
            events += "refused $why"
        }
    }

    private fun TestScope.sends() = PickedFileSends(this, StandardTestDispatcher(testScheduler), ui)

    /** One send of a copy: [open] decides how the open goes, [seal] reads what it is given. */
    private fun PickedFileSends<File, String>.send(
        dir: File,
        open: (File) -> PickOpening<File> = { PickOpening.Opened(OpenedPick("content://p/1", "IMG.jpg", "image/jpeg", it.length(), it)) },
        seal: suspend (File) -> String,
    ) {
        val copy = OutgoingCopy(dir, bytes)
        val job = start(peer, "caption", open = { open(copy.file()) }, seal = { seal(it.handle) }, close = {})
        copy.deleteWhenDone(job)
    }

    private fun left(dir: File) = dir.listFiles()?.size ?: 0

    @Test
    fun the_copy_is_gone_after_the_send() = runTest {
        val dir = tmp.newFolder()
        var read: ByteArray? = null
        sends().send(dir) { f -> read = f.readBytes(); "f0" }
        runCurrent()
        assertArrayEquals("the seal read the copy", bytes, read)
        assertEquals(listOf("sealed"), events)
        assertEquals(0, left(dir))
    }

    @Test
    fun the_copy_is_gone_after_a_failed_seal() = runTest {
        val dir = tmp.newFolder()
        sends().send(dir) { throw IOException("disk") }
        runCurrent()
        assertEquals(listOf("dropped"), events)
        assertEquals(0, left(dir))
    }

    @Test
    fun the_copy_is_gone_after_a_refusal() = runTest {
        val dir = tmp.newFolder()
        sends().send(dir, open = { PickOpening.OverLimit }) { error("not sealed") }
        runCurrent()
        assertEquals(listOf("refused OVER_LIMIT"), events)
        assertEquals(0, left(dir))
    }

    /** The same photo picked again while the first is sealed: the second copy goes at once, the first with its seal. */
    @Test
    fun a_repeat_pick_leaves_no_copy_either() = runTest {
        val dir = tmp.newFolder()
        val sends = sends()
        val first = CompletableDeferred<String>()
        sends.send(dir) { first.await() }
        runCurrent()
        assertEquals("the first copy is on disk while it is sealed", 1, left(dir))
        sends.send(dir) { error("a repeat is not sealed") }
        runCurrent()
        assertEquals(listOf("refused ALREADY_PREPARING"), events)
        assertEquals(1, left(dir))
        first.complete("f0")
        runCurrent()
        assertEquals(0, left(dir))
    }

    /** No identity: `sendFile` returns before the send starts, and nothing was written. */
    @Test
    fun no_send_writes_no_copy() {
        val dir = tmp.newFolder()
        OutgoingCopy(dir, bytes).deleteWhenDone(null)
        assertEquals(0, left(dir))
    }

    /** A process killed mid-seal leaves its copy; the next start's sweep takes it. */
    @Test
    fun a_copy_left_by_a_dead_process_is_swept() {
        val dir = tmp.newFolder()
        File(dir, "original-left-by-a-dead-process").writeBytes(bytes)
        assertEquals(1, OutgoingCopy.sweep(dir))
        assertEquals(0, left(dir))
        assertEquals("no directory, nothing to sweep", 0, OutgoingCopy.sweep(File(dir, "absent")))
    }

    /**
     * The sweep runs off the main thread without being waited for, so a send
     * may already be writing its copy: that copy stays, a stale one next to
     * it goes.
     */
    @Test
    fun a_copy_of_a_live_send_survives_the_sweep() {
        val dir = tmp.newFolder()
        val stale = File(dir, "original-stale").apply { writeBytes(bytes) }
        val copy = OutgoingCopy(dir, bytes)
        val live = copy.file()
        assertEquals("only the stale copy went", 1, OutgoingCopy.sweep(dir))
        assertEquals(false, stale.exists())
        assertArrayEquals("the live copy is whole", bytes, live.readBytes())
        copy.deleteWhenDone(null)
        assertEquals(0, left(dir))
    }

    /** The sweep is wired into the app's start, off the main thread. */
    @Test
    fun the_app_start_sweeps_the_copies() {
        val text = org.min.android.MainSourceTree.masked(
            org.min.android.MainSourceTree.file("MinApp.kt").readText(),
        )
        val onCreate = Regex("""override\s+fun\s+onCreate\s*\(\s*\)""").find(text)
        assertTrue("no onCreate in MinApp — the probe looks at the wrong shape", onCreate != null)
        val open = text.indexOf('{', onCreate!!.range.last)
        val body = text.substring(open, org.min.android.MainSourceTree.matching(text, open) + 1)
        val call = body.indexOf("OutgoingCopy.sweep(")
        assertTrue("MinApp.onCreate does not sweep the outgoing copies", call >= 0)
        val io = Regex("""launch\s*\(\s*Dispatchers\.IO\s*\)\s*\{""").findAll(body).any { m ->
            val close = org.min.android.MainSourceTree.matching(body, m.range.last)
            call in m.range.last..close
        }
        assertTrue("the sweep runs on the main thread", io)
    }
}
