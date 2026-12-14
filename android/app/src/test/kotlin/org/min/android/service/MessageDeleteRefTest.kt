// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.deleteRef
import uniffi.min_ffi.ChatMessageRef
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-417 AC#3: the chat offers "Delete" on a row exactly when
 * [deleteRef] names it. The rows here come the ways the app gets them: a
 * fresh send, its stamp from `OutboxLxmfTimestampSet`, and the history
 * after a restart; no stamp is set by hand on a row.
 */
class MessageDeleteRefTest {

    private val peer = "a".repeat(48)

    /** The row `MessageActions.send` adds: send id, no stamp yet. */
    private fun fresh(sendId: String) = ChatMsg(
        id = sendId,
        mine = true,
        text = "hi",
        timeMs = 1L,
        sendId = sendId,
        status = MsgStatus.SENDING,
    )

    private fun historyRow(mine: Boolean, sendId: String?, lxmfTs: Double?) = HistoryItem(
        peerHashHex = peer,
        mine = mine,
        text = "m",
        title = null,
        timestampMs = 5L,
        status = FfiMsgStatus.DELIVERED,
        sendId = sendId,
        verified = true,
        read = true,
        replyQuote = null,
        replyTo = null,
        readAtMs = null,
        heardAtMs = null,
        lxmfTimestampF64 = lxmfTs,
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

    private fun loaded(vararg rows: HistoryItem): List<ChatMsg> {
        val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
        mergeHistory(rows.toList(), msgMap, linkedMapOf<String, ChatPreview>(), emptySet(), { it }, PreviewLabels("Voice message", "Photo", "Needs a newer Min"))
        return msgMap.getValue(peer)
    }

    @Test
    fun own_message_offers_delete_before_and_after_its_stamp() {
        val sent = listOf(fresh("snd-1"))
        assertEquals(ChatMessageRef.Sent("snd-1"), sent[0].deleteRef())
        val stamped = NodeStateReducer.applyOutboxTimestamp(sent, "snd-1", 1_700_000_000.25)
        assertEquals(1_700_000_000.25, stamped[0].lxmfTimestampF64!!, 0.0)
        assertEquals(ChatMessageRef.Sent("snd-1"), stamped[0].deleteRef())
    }

    @Test
    fun own_message_from_history_offers_delete() {
        val rows = loaded(
            historyRow(mine = true, sendId = "snd-2", lxmfTs = 20.0),
            historyRow(mine = true, sendId = null, lxmfTs = 21.0),
        )
        assertEquals(ChatMessageRef.Sent("snd-2"), rows[0].deleteRef())
        assertEquals(ChatMessageRef.SentAt(21.0), rows[1].deleteRef())
    }

    @Test
    fun incoming_message_offers_delete_by_its_stamp() {
        val rows = loaded(
            historyRow(mine = false, sendId = null, lxmfTs = 30.0),
            historyRow(mine = false, sendId = null, lxmfTs = null),
        )
        assertEquals(ChatMessageRef.Received(30.0), rows[0].deleteRef())
        assertNull("an incoming row before stamps has nothing to name", rows[1].deleteRef())
    }

    @Test
    fun a_soft_deleted_history_row_shows_no_bubble() {
        val gone = historyRow(mine = false, sendId = null, lxmfTs = 40.0).copy(deletedAtMs = 9L)
        val kept = historyRow(mine = false, sendId = null, lxmfTs = 41.0)
        assertEquals(listOf(41.0), loaded(gone, kept).map { it.lxmfTimestampF64 })
    }

    @Test
    fun a_service_row_offers_no_delete() {
        val line = ChatMsg(id = "ss", mine = false, text = "x", timeMs = 1L, system = true)
        assertNull(line.deleteRef())
    }
}
