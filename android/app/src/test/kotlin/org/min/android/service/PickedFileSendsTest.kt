// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-442: a 198 MB video picked in a chat showed nothing while the core
 * sealed it, and every pick the user repeated meanwhile went out as its
 * own copy (four on the phones). The seal here is a stub that hangs until
 * the test lets it go, the way a long `fileImportFd` does.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PickedFileSendsTest {

    private val peer = "a".repeat(48)
    private val events = mutableListOf<String>()
    private val seals = mutableListOf<CompletableDeferred<String>>()
    private val closed = mutableListOf<Int>()

    // TASK-518 (1): what each failed seal handed to the chat.
    private val dropCauses = mutableListOf<Exception>()

    // TASK-491: bubbles taken out of their chat while their file is sealed.
    private val gone = mutableSetOf<String>()

    private val ui = object : PickedFileSends.Ui<Int, String> {
        private var next = 0
        override fun showPreparing(peerHashHex: String, pick: OpenedPick<Int>, send: String): String {
            val id = "b${next++}"
            events += "shown $id ${pick.name} ${pick.size}"
            assertEquals("caption", send)
            return id
        }
        override fun sealed(peerHashHex: String, bubbleId: String, fileIdHex: String, send: String) {
            events += "sealed $bubbleId $fileIdHex $send"
        }
        override fun dropped(peerHashHex: String, bubbleId: String, cause: Exception, size: Long) {
            events += "dropped $bubbleId"
            dropCauses += cause
        }
        override fun stillShown(peerHashHex: String, bubbleId: String): Boolean = bubbleId !in gone
        override fun discarded(peerHashHex: String, bubbleId: String, fileIdHex: String?, send: String) {
            events += "discarded $bubbleId $fileIdHex"
        }
        override fun refused(why: PickRefusal) {
            events += "refused $why"
        }
    }

    private fun TestScope.sends() = PickedFileSends(this, StandardTestDispatcher(testScheduler), ui)

    private fun opened(uri: String, name: String = "clip.mp4", size: Long = 198_000_000, handle: Int = 0) =
        PickOpening.Opened(OpenedPick(uri, name, "video/mp4", size, handle))

    private fun PickedFileSends<Int, String>.pick(chat: String, opening: PickOpening<Int>) =
        start(
            chat,
            "caption",
            open = { opening },
            seal = { CompletableDeferred<String>().also { seals += it }.await() },
            close = { closed += it },
        )

    @Test
    fun theBubbleShowsBeforeTheSealEnds() = runTest {
        val sends = sends()
        sends.pick(peer, opened("content://v/1"))
        runCurrent()
        assertEquals(listOf("shown b0 clip.mp4 198000000"), events)
        assertEquals(1, seals.size)

        seals[0].complete("f0")
        runCurrent()
        assertEquals(listOf("shown b0 clip.mp4 198000000", "sealed b0 f0 caption"), events)
    }

    @Test
    fun aSecondPickWhileTheFirstIsSealedIsNotASecondSend() = runTest {
        val sends = sends()
        sends.pick(peer, opened("content://v/1", handle = 1))
        runCurrent()
        // The same URI, then the same file under another URI (name and size).
        sends.pick(peer, opened("content://v/1", handle = 2))
        sends.pick(peer, opened("content://other/9", handle = 3))
        runCurrent()

        assertEquals(1, seals.size)
        assertEquals(listOf(2, 3), closed)
        assertEquals(
            listOf(
                "shown b0 clip.mp4 198000000",
                "refused ${PickRefusal.ALREADY_PREPARING}",
                "refused ${PickRefusal.ALREADY_PREPARING}",
            ),
            events,
        )
        seals[0].complete("f0")
        runCurrent()
    }

    @Test
    fun theSameFileAfterItsSealIsAnOrdinaryNewSend() = runTest {
        val sends = sends()
        sends.pick(peer, opened("content://v/1"))
        runCurrent()
        seals[0].complete("f0")
        runCurrent()

        sends.pick(peer, opened("content://v/1"))
        runCurrent()
        assertEquals(2, seals.size)
        seals[1].complete("f1")
        runCurrent()
        assertEquals(
            listOf(
                "shown b0 clip.mp4 198000000", "sealed b0 f0 caption",
                "shown b1 clip.mp4 198000000", "sealed b1 f1 caption",
            ),
            events,
        )
    }

    @Test
    fun anotherChatSendsTheSameFileOnItsOwn() = runTest {
        val sends = sends()
        sends.pick(peer, opened("content://v/1"))
        sends.pick("b".repeat(48), opened("content://v/1"))
        runCurrent()
        assertEquals(2, seals.size)
        seals.forEach { it.complete("f") }
        runCurrent()
    }

    @Test
    fun aFailedSealDropsTheBubbleAndFreesThePick() = runTest {
        val sends = sends()
        sends.pick(peer, opened("content://v/1"))
        runCurrent()
        seals[0].completeExceptionally(IllegalStateException("import failed"))
        runCurrent()
        sends.pick(peer, opened("content://v/1"))
        runCurrent()

        assertEquals(
            listOf("shown b0 clip.mp4 198000000", "dropped b0", "shown b1 clip.mp4 198000000"),
            events,
        )
        // TASK-518 (1): the chat gets the seal's own failure to name.
        assertEquals(listOf("import failed"), dropCauses.map { it.message })
        seals[1].complete("f1")
        runCurrent()
    }

    /**
     * TASK-491: the chat was forgotten (or blocked, or the bubble cancelled)
     * while a big file was sealed. The send went anyway once the seal ended
     * and its outbox row brought part of the forgotten chat back. Now nothing
     * goes and the sealed file is let go; a seal that failed meanwhile says
     * nothing either.
     */
    @Test
    fun a_file_sealed_after_its_chat_is_gone_is_not_sent() = runTest {
        val sends = sends()
        sends.pick(peer, opened("content://v/1"))
        sends.pick(peer, opened("content://v/2", name = "other.mp4"))
        runCurrent()
        gone += listOf("b0", "b1")
        seals[0].complete("f0")
        seals[1].completeExceptionally(IllegalStateException("import failed"))
        runCurrent()

        assertEquals(
            listOf(
                "shown b0 clip.mp4 198000000",
                "shown b1 other.mp4 198000000",
                "discarded b0 f0",
                "discarded b1 null",
            ),
            events,
        )
    }

    @Test
    fun aRefusedOpenShowsNoBubble() = runTest {
        val sends = sends()
        sends.pick(peer, PickOpening.OverLimit)
        sends.pick(peer, PickOpening.Unreadable)
        runCurrent()
        assertEquals(
            listOf("refused ${PickRefusal.OVER_LIMIT}", "refused ${PickRefusal.UNREADABLE}"),
            events,
        )
        assertEquals(0, seals.size)
    }
}
