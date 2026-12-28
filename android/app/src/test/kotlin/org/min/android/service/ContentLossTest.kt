// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.voiceRow
import org.min.android.ui.chat.PreviewLabels
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.PeerLink
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-536: the parking of [EventFanout] gives up announces and progress
 * first (TASK-508), but more than its capacity of events about content with
 * no subscriber still lost the oldest, and the live model applied the rest to
 * its lists without reading the history again: a lost deletion left the
 * bubble on screen. Now a lost content event is counted, the model reads the
 * history again when the count moved, and the read rebuilds the chats from
 * the store instead of doubling them.
 */
class ContentLossTest {

    private val alice = "a".repeat(32)
    private val bob = "b".repeat(32)
    private val labels = PreviewLabels("Voice message", "Photo", "Needs a newer Min")

    private fun received(ts: Double) = NodeEvent.LxmfReceived(
        sourceHashHex = alice,
        timestampUnix = ts,
        title = "",
        content = "m$ts",
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList(),
        fileIdHex = null,
        fileName = null,
        voice = false,
        resourceRhashHex = null,
        viaRelay = false,
        receivedAtMs = ts.toLong(),
        attachmentsDropped = 0u,
    )

    private fun announce(i: Int) = NodeEvent.AnnounceReceived(
        destinationHashHex = "%032x".format(i),
        identityHashHex = null,
        appData = "node-$i",
        statusText = "",
        endpoint = null,
        hops = 1u,
        heardFrom = "tcp://192.0.2.1:4242",
        link = PeerLink.TCP,
    )

    private fun row(peer: String, ts: Long, mine: Boolean = false) = HistoryItem(
        peerHashHex = peer,
        mine = mine,
        text = "m$ts",
        title = null,
        timestampMs = ts,
        status = FfiMsgStatus.DELIVERED,
        sendId = if (mine) "snd-$ts" else null,
        verified = true,
        read = false,
        replyQuote = null,
        replyTo = null,
        readAtMs = null,
        heardAtMs = null,
        lxmfTimestampF64 = ts.toDouble(),
        reactionMineEmoji = null,
        reactionTheirsEmoji = null,
        editContent = null,
        editAtMs = null,
        deletedAtMs = null,
        imageType = null,
        fileName = null,
        imageSize = null,
        fileSize = null,
        fileIdHex = null,
        voice = false,
    )

    @Test
    fun a_lost_content_event_rereads_the_history() = runTest {
        val capacity = MinService.EVENT_BACKLOG_CAPACITY
        val fanout = EventFanout(capacity, ::parkingKeyOf, ::expendableWhenParked)
        repeat(capacity + 10) { fanout.emit(announce(it)) }
        assertEquals("execution proof: the parking overflowed", 10, fanout.dropped)
        assertEquals("control: announces lost are no loss of content", 0, fanout.lost.value)
        val seen = fanout.lost.value

        fanout.emit(NodeEvent.DeleteApplied(alice, 2.0, 3L, 1uL, false))
        repeat(capacity) { fanout.emit(received(100.0 + it)) }
        assertEquals("the deletion was evicted", 1, fanout.lost.value)
        assertTrue("the live model sees the loss", contentLostSince(seen, fanout.lost.value))
        assertFalse("control: the first look only takes the count", contentLostSince(null, fanout.lost.value))
        assertFalse("control: no new loss", contentLostSince(fanout.lost.value, fanout.lost.value))

        // The chats the model held when the deletion was lost: Alice's two
        // messages read from the history, a service row and a file still
        // being sealed (only here); Bob's one message.
        val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
        val chatMap = linkedMapOf<String, ChatPreview>()
        mergeHistory(listOf(row(alice, 1), row(bob, 1), row(alice, 2)), msgMap, chatMap, emptySet(), { it }, labels)
        msgMap.getValue(alice) += ChatMsg(id = "ss-9", mine = false, text = "screenshot", timeMs = 9, system = true)
        msgMap.getValue(alice) += ChatMsg(id = "b0", mine = true, text = "clip", timeMs = 10, preparing = true)
        assertEquals("control: two unread", 2, chatMap.getValue(alice).unread)

        // The store after the lost deletion of Alice's second message and of Bob's only one.
        rereadHistory(listOf(row(alice, 1)), msgMap, chatMap, emptySet(), { it }, labels)

        assertEquals(
            "the erased message is gone, nothing doubled, what only this device holds stays",
            listOf("m1", "screenshot", "clip"),
            msgMap.getValue(alice).map { it.text },
        )
        assertEquals("unread counted once, from the store", 1, chatMap.getValue(alice).unread)
        assertEquals("the line shows what is left", "m1", chatMap.getValue(alice).lastText)
        assertEquals("a chat the store holds nothing of is empty", emptyList<String>(), msgMap.getValue(bob).map { it.text })
        assertEquals("and its line too", "", chatMap.getValue(bob).lastText)
        assertEquals(0, chatMap.getValue(bob).unread)
    }

    /** TASK-902: the voice that plays keeps its bubble when the history is read again. */
    @Test
    fun a_row_keeps_its_name_for_the_player_over_a_reread() {
        val live = ChatMsg(id = "rx-live", mine = false, text = "m2", timeMs = 2, lxmfTimestampF64 = 2.0)
        val msgMap = linkedMapOf(alice to mutableListOf(live))
        val rows = listOf(row(alice, 1, mine = true), row(alice, 2))
        rereadHistory(rows, msgMap, linkedMapOf(), emptySet(), { it }, labels)
        val (ours, theirs) = msgMap.getValue(alice)
        assertFalse("control: the feed id did change", theirs.id == live.id)
        assertEquals(live.voiceRow(), theirs.voiceRow())
        assertEquals("snd-1", ours.voiceRow())
    }

    /**
     * TASK-544: before the first binder nothing listens, and the parking can
     * lose an event the history read of init did not hold yet. The first look
     * only took the count, so nothing read it again. Now a count above zero
     * at the first look rereads once, after the init read is applied: its
     * older rows applied after the reread would bring the erased back and
     * count unread again.
     */
    @Test
    fun a_loss_before_the_first_binder_rereads_once() = runTest {
        val capacity = MinService.EVENT_BACKLOG_CAPACITY
        val fanout = EventFanout(capacity, ::parkingKeyOf, ::expendableWhenParked)
        fanout.emit(NodeEvent.DeleteApplied(alice, 2.0, 3L, 1uL, false))
        repeat(capacity) { fanout.emit(received(100.0 + it)) }
        assertEquals("execution proof: the deletion was lost before any binder", 1, fanout.lost.value)

        // The model: init read Alice's two messages before the deletion; the
        // read is still being applied when the first binder comes.
        val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
        val chatMap = linkedMapOf<String, ChatPreview>()
        val initRead = CompletableDeferred<Unit>()
        val initLoad = launch {
            initRead.await()
            mergeHistory(listOf(row(alice, 1), row(alice, 2)), msgMap, chatMap, emptySet(), { it }, labels)
        }
        var rereads = 0
        val looks = ContentLossLooks(this, { initLoad }) {
            rereads++
            // The store after the deletion.
            rereadHistory(listOf(row(alice, 1)), msgMap, chatMap, emptySet(), { it }, labels)
        }

        looks.look(fanout.lost.value)
        runCurrent()
        assertEquals("not before the init read is applied", 0, rereads)
        initRead.complete(Unit)
        advanceUntilIdle()
        assertEquals("the loss before the first binder rereads", 1, rereads)
        assertEquals("the erased message is gone", listOf("m1"), msgMap.getValue(alice).map { it.text })
        assertEquals("unread counted once", 1, chatMap.getValue(alice).unread)

        looks.look(fanout.lost.value)
        advanceUntilIdle()
        assertEquals("a new binder with the same count: once", 1, rereads)
        looks.look(fanout.lost.value + 1)
        assertEquals("control (TASK-536): a later loss rereads again", 2, rereads)

        var quiet = 0
        ContentLossLooks(this, { null }) { quiet++ }.look(0)
        advanceUntilIdle()
        assertEquals("control: no loss before the first binder, no reread", 0, quiet)
    }
}
