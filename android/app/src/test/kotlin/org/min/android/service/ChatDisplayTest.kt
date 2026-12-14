// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.shownStatus
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-515: what the chat and the chat list show — the delivery state, the
 * preview line, the unread count, a sealed file's place, a channel's posts.
 */
class ChatDisplayTest {

    private val peer = "a".repeat(48)
    private val labels = PreviewLabels("Voice message", "Photo", "Needs a newer Min")

    private fun incoming(id: String, timeMs: Long = 1L) =
        ChatMsg(id = id, mine = false, text = id, timeMs = timeMs)

    private fun row(ts: Long, text: String, edit: String?) = HistoryItem(
        peerHashHex = peer,
        mine = false,
        text = text,
        title = null,
        timestampMs = ts,
        status = FfiMsgStatus.DELIVERED,
        sendId = null,
        verified = true,
        read = true,
        replyQuote = null,
        replyTo = null,
        readAtMs = null,
        heardAtMs = null,
        lxmfTimestampF64 = ts.toDouble(),
        reactionMineEmoji = null,
        reactionTheirsEmoji = null,
        editContent = edit,
        editAtMs = edit?.let { ts + 1 },
        deletedAtMs = null,
        imageType = null,
        fileName = null,
        imageSize = null,
        fileSize = null,
        fileIdHex = null,
        voice = false,
    )

    private fun post(id: String, source: String, ts: Double, timeMs: Long) = ChannelPost(
        id = id,
        rosterIdHex = "r1",
        sourceHashHex = source,
        timestampUnix = ts,
        content = id,
        timeMs = timeMs,
        relayedFromHex = null,
    )

    /** P.1: "delivered" is the end of a bubble's way; a read message was delivered. */
    @Test
    fun stored_on_node_does_not_regress_delivered() {
        assertEquals(
            "a node's late \"stored\" stepped a delivered bubble back",
            MsgStatus.DELIVERED,
            NodeStateReducer.receiptStatus(MsgStatus.DELIVERED, MsgStatus.STORED_ON_NODE),
        )
        assertEquals(
            MsgStatus.DELIVERED,
            NodeStateReducer.receiptStatus(MsgStatus.DELIVERED, MsgStatus.SENDING),
        )
        // Controls: in transit the receipts move the bubble either way, and a
        // retry takes a failed one back to "sending".
        assertEquals(
            MsgStatus.STORED_ON_NODE,
            NodeStateReducer.receiptStatus(MsgStatus.SENDING, MsgStatus.STORED_ON_NODE),
        )
        assertEquals(
            MsgStatus.SENDING,
            NodeStateReducer.receiptStatus(MsgStatus.STORED_ON_NODE, MsgStatus.SENDING),
        )
        assertEquals(
            MsgStatus.SENDING,
            NodeStateReducer.receiptStatus(MsgStatus.FAILED, MsgStatus.SENDING),
        )
        val read = ChatMsg(
            id = "m", mine = true, text = "t", timeMs = 1L,
            status = MsgStatus.STORED_ON_NODE, readAtMs = 5L,
        )
        assertEquals(
            "the peer read it, so the bubble cannot say it waits on a node",
            MsgStatus.DELIVERED,
            read.shownStatus(),
        )
        assertEquals("control: not read, the status stands", MsgStatus.STORED_ON_NODE, read.copy(readAtMs = null).shownStatus())
        assertEquals("control: a failure stands", MsgStatus.FAILED, read.copy(status = MsgStatus.FAILED).shownStatus())
    }

    /** P.2: the chat-list line shows an edit; deleting an unread message takes it off the count. */
    @Test
    fun preview_follows_edit_and_unread_follows_delete() {
        val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
        val chatMap = linkedMapOf<String, ChatPreview>()
        mergeHistory(listOf(row(1, "first", null), row(2, "typo", "fixed")), msgMap, chatMap, emptySet(), { it }, labels)
        assertEquals("the history line ignored the edit", "fixed", chatMap.getValue(peer).lastText)

        val list = listOf(incoming("a"), incoming("b"))
        val prev = ChatPreview(peer, "n", "b", 2L, 0)
        val lastEdited = list.map { if (it.id == "b") it.copy(editContent = "b2") else it }
        assertEquals(
            "the live edit of the last message left the old line",
            "b2",
            NodeStateReducer.previewAfterEdit(prev, lastEdited, "b", labels).lastText,
        )
        val earlierEdited = list.map { if (it.id == "a") it.copy(editContent = "a2") else it }
        assertEquals(
            "control: an edit of an earlier message leaves the line",
            "b",
            NodeStateReducer.previewAfterEdit(prev, earlierEdited, "a", labels).lastText,
        )

        // Two unread: the last two incoming, "y" and "z".
        val chat = listOf(incoming("x"), incoming("y"), incoming("z"))
        assertEquals(
            "an unread message deleted stayed on the count",
            1,
            NodeStateReducer.unreadAfterDrop(2, chat, chat.filterNot { it.id == "z" }),
        )
        assertEquals(
            "control: deleting a read one leaves the count",
            2,
            NodeStateReducer.unreadAfterDrop(2, chat, chat.filterNot { it.id == "x" }),
        )
        val withMine = chat + ChatMsg(id = "m", mine = true, text = "m", timeMs = 1L)
        assertEquals(
            "control: deleting a message of mine leaves the count",
            2,
            NodeStateReducer.unreadAfterDrop(2, withMine, chat),
        )
    }

    /** P.3: a file sealed after texts typed meanwhile goes out after them, as the store and the receiver place it. */
    @Test
    fun a_sealed_file_takes_its_place_at_send_time() {
        val bubble = ChatMsg(
            id = "snd-1", mine = true, text = "", timeMs = 1_000L,
            preparing = true, fileName = "v.mp4",
        )
        val typed = ChatMsg(id = "snd-2", mine = true, text = "hi", timeMs = 2_000L, sendId = "snd-2")
        val out = NodeStateReducer.sealedFileSent(listOf(bubble, typed), "snd-1", "ff00", 9_000L)
        assertEquals("the file kept the place of its pick", listOf("snd-2", "snd-1"), out.map { it.id })
        val file = out.last()
        assertEquals(9_000L, file.timeMs)
        assertEquals("snd-1", file.sendId)
        assertEquals("ff00", file.fileIdHex)
        assertFalse(file.preparing)
    }

    /** P.4: a load of a channel's posts keeps what arrived while the store was read. */
    @Test
    fun roster_posts_load_keeps_live_posts() {
        val stored = post("cp-hist-1.0-aa-0", "aa", 1.0, 1_000L)
        val shownStored = post("cp-1.0-aa-0", "aa", 1.0, 1_000L)
        val oldEcho = post("cp-mine-500-1", "", 0.5, 500L)
        val arrived = post("cp-3.0-bb-2", "bb", 3.0, 3_000L)
        val newEcho = post("cp-mine-3500-3", "", 3.5, 3_500L)
        val out = NodeStateReducer.mergeRosterPosts(
            hist = listOf(stored),
            live = listOf(oldEcho, shownStored, arrived, newEcho),
            readStartMs = 2_000L,
        )
        assertEquals(
            listOf("cp-hist-1.0-aa-0", "cp-3.0-bb-2", "cp-mine-3500-3"),
            out.map { it.id },
        )
    }

    /** P.4: rosters whose posts the feed has not read get their last post read. */
    @Test
    fun fresh_rosters_are_hydrated_for_the_feed() {
        assertEquals(
            listOf("r2"),
            NodeStateReducer.rostersToHydrate(listOf("r1", "r2"), mapOf("r1" to emptyList())),
        )
    }
}
