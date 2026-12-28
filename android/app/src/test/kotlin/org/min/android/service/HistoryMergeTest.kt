// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.needsNewerApp
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * UNBLOCK-DUPLICATES-HISTORY: unblocking a contact reloads history; that
 * reload must leave other chats as they were and not double its own.
 */
class HistoryMergeTest {

    private val alice = "a".repeat(48)
    private val bob = "b".repeat(48)
    private val labels = PreviewLabels("Voice message", "Photo", "Needs a newer Min")

    private fun row(
        peer: String,
        ts: Long,
        mine: Boolean = false,
        read: Boolean = false,
        lxmfTs: Double? = null,
        voice: Boolean = false,
        fileIdHex: String? = null,
        attachmentsDropped: UInt = 0u,
    ) =
        HistoryItem(
            peerHashHex = peer,
            mine = mine,
            text = "m$ts",
            title = null,
            timestampMs = ts,
            status = FfiMsgStatus.DELIVERED,
            sendId = if (mine) "snd-$ts" else null,
            verified = true,
            read = read,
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
            fileIdHex = fileIdHex,
            voice = voice,
            attachmentsDropped = attachmentsDropped,
        )

    // Alice: one unread incoming + one of mine; Bob: two unread incoming.
    private val history = listOf(
        row(alice, 1),
        row(bob, 2),
        row(alice, 3, mine = true),
        row(bob, 4),
    )

    private val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
    private val chatMap = linkedMapOf<String, ChatPreview>()

    /** TASK-537: a name costs reads of the sealed prefs on the main thread. */
    @Test
    fun a_name_is_looked_up_once_per_chat() {
        val asked = mutableListOf<String>()
        mergeHistory(history, msgMap, chatMap, emptySet(), { asked += it; it.take(4) }, labels)
        assertEquals(listOf(alice, bob), asked)
        assertEquals(listOf("aaaa", "bbbb"), chatMap.values.map { it.name })
    }

    private fun merge(blocked: Set<String>, only: String? = null) =
        mergeHistory(history, msgMap, chatMap, blocked, { it.take(4) }, labels, only)

    /** Block Bob, unblock him: the reload is what `setContactBlocked` does. */
    private fun blockThenUnblockBob() {
        merge(blocked = emptySet())
        msgMap.remove(bob); chatMap.remove(bob)
        merge(blocked = emptySet(), only = bob)
    }

    @Test
    fun unblock_leaves_other_chats_untouched() {
        blockThenUnblockBob()
        assertEquals(2, msgMap.getValue(alice).size)
        assertEquals(1, chatMap.getValue(alice).unread)
    }

    @Test
    fun unblock_restores_the_unblocked_chat_once() {
        blockThenUnblockBob()
        assertEquals(2, msgMap.getValue(bob).size)
        assertEquals(2, chatMap.getValue(bob).unread)
    }

    /** A peer already in the maps is replaced by its rows, not appended to. */
    @Test
    fun reload_of_one_peer_replaces_what_it_already_holds() {
        merge(blocked = emptySet())
        merge(blocked = emptySet(), only = bob)
        assertEquals(2, msgMap.getValue(bob).size)
        assertEquals(2, chatMap.getValue(bob).unread)
        assertEquals(2, msgMap.getValue(alice).size)
    }

    @Test
    fun blocked_peer_stays_out_of_a_full_load() {
        merge(blocked = setOf(bob))
        assertEquals(setOf(alice), msgMap.keys)
        assertEquals(setOf(alice), chatMap.keys)
    }

    /**
     * TASK-291: a parked `LxmfReceived` reached the new view model before its
     * history did; the history row of the same wire timestamp adds no bubble.
     */
    @Test
    fun a_received_message_already_shown_live_is_one_bubble() {
        msgMap[alice] = mutableListOf(
            ChatMsg(id = "rx-live", mine = false, text = "m1", timeMs = 1L, lxmfTimestampF64 = 1.5),
        )
        mergeHistory(listOf(row(alice, 1, lxmfTs = 1.5)), msgMap, chatMap, emptySet(), { it.take(4) }, labels)
        assertEquals(1, msgMap.getValue(alice).size)
    }

    /**
     * TASK-510: a live message reached the new view model before its history
     * did. It keeps its place in time — after the earlier history, not above
     * it — and the chat list shows it, not the message before it.
     */
    @Test
    fun history_merged_after_a_live_message_keeps_time_order() {
        msgMap[alice] = mutableListOf(
            ChatMsg(id = "rx-live", mine = false, text = "X", timeMs = 3L, lxmfTimestampF64 = 3.0),
        )
        val history = listOf(
            row(alice, 1, lxmfTs = 1.0).copy(text = "A"),
            row(alice, 3, lxmfTs = 3.0).copy(text = "X"),
        )
        mergeHistory(history, msgMap, chatMap, emptySet(), { it.take(4) }, labels)
        assertEquals(listOf("A", "X"), msgMap.getValue(alice).map { it.text })
        assertEquals("X", chatMap.getValue(alice).lastText)
    }

    /**
     * TASK-510: a live message the history does not hold came after it; it
     * stays last, and the chat list keeps the preview it set.
     */
    @Test
    fun a_live_message_newer_than_the_history_stays_last_and_shown() {
        msgMap[alice] = mutableListOf(
            ChatMsg(id = "rx-live", mine = false, text = "Y", timeMs = 9L, lxmfTimestampF64 = 9.0),
        )
        chatMap[alice] = ChatPreview(alice, "a", "Y", 9L, 1)
        mergeHistory(listOf(row(alice, 1, lxmfTs = 1.0).copy(text = "A")), msgMap, chatMap, emptySet(), { it.take(4) }, labels)
        assertEquals(listOf("A", "Y"), msgMap.getValue(alice).map { it.text })
        assertEquals("Y", chatMap.getValue(alice).lastText)
        assertEquals(9L, chatMap.getValue(alice).lastMs)
        assertEquals(2, chatMap.getValue(alice).unread)
    }

    /**
     * TASK-332: the bubble shows a player by the sender's voice mark and a
     * file by its reference; both reach the chat model from the history row.
     */
    @Test
    fun the_voice_mark_and_the_file_reference_reach_the_bubble() {
        val id = "c".repeat(64)
        mergeHistory(
            listOf(row(alice, 1, voice = true), row(alice, 2, fileIdHex = id)),
            msgMap, chatMap, emptySet(), { it.take(4) }, labels,
        )
        val shown = msgMap.getValue(alice).map { it.voice to it.fileIdHex }
        assertEquals(listOf(true to null, false to id), shown)
    }

    /**
     * TASK-751: a message with no text whose attachment the core dropped
     * reads back from the history as such: the bubble says the attachment
     * did not come, not "needs a newer version of Min", and so does the
     * chat list. The control is a row with nothing dropped, the stub.
     */
    @Test
    fun a_dropped_attachment_from_history_is_not_the_newer_version_stub() {
        mergeHistory(
            listOf(
                row(alice, 1, attachmentsDropped = 1u).copy(text = ""),
                row(bob, 2).copy(text = ""),
            ),
            msgMap, chatMap, emptySet(), { it.take(4) }, labels,
        )
        val alices = msgMap.getValue(alice).single()
        val bobs = msgMap.getValue(bob).single()
        assertEquals(
            listOf(1 to false, 0 to true),
            listOf(alices, bobs).map { it.attachmentsDropped to it.needsNewerApp() },
        )
        assertEquals("Needs a newer Min", chatMap.getValue(bob).lastText)
        assertNotEquals("Needs a newer Min", chatMap.getValue(alice).lastText)
    }

    /**
     * TASK-415: after a restart the chat list names a voice note by its
     * mark, as the live send and receive do, not with an empty line.
     */
    @Test
    fun a_voice_note_from_history_reads_as_a_voice_message_in_the_list() {
        val voice = row(alice, 1, voice = true).copy(text = "", fileName = "voice_1.ogg")
        mergeHistory(listOf(voice), msgMap, chatMap, emptySet(), { it.take(4) }, labels)
        assertEquals("🎤 Voice message", chatMap.getValue(alice).lastText)
    }

    /**
     * TASK-668: the older stretch read for a search hit goes in front of the
     * chat, oldest first; the row on its newest edge, which the chat already
     * shows, is not doubled, and another chat's row is not taken.
     */
    @Test
    fun older_history_goes_in_front_without_doubling_the_edge() {
        mergeHistory(listOf(row(alice, 10, lxmfTs = 10.5), row(alice, 11, mine = true)), msgMap, chatMap, emptySet(), { it }, labels)
        val older = listOf(
            row(alice, 5, lxmfTs = 5.5),
            row(bob, 6, lxmfTs = 6.5),
            row(alice, 7, mine = true),
            row(alice, 10, lxmfTs = 10.5),
        )
        prependHistory(older, msgMap, alice)
        val chat = msgMap.getValue(alice)
        assertEquals(listOf(5L, 7L, 10L, 11L), chat.map { it.timeMs })
        assertEquals("ids stay unique", chat.size, chat.map { it.id }.toSet().size)
    }

    /** TASK-537: a chat's badge counts the unread messages before the loaded ones too. */
    @Test
    fun unread_messages_before_the_window_are_on_the_badge() {
        val older = mapOf(bob to 150)
        mergeHistory(history, msgMap, chatMap, emptySet(), { it.take(4) }, labels, unreadOlder = older)
        assertEquals(listOf(1, 152), listOf(alice, bob).map { chatMap.getValue(it).unread })
        rereadHistory(history, msgMap, chatMap, emptySet(), { it.take(4) }, labels, older)
        assertEquals("a second read does not add them again", 152, chatMap.getValue(bob).unread)
        assertEquals("one with nothing new says so", false, prependHistory(listOf(row(alice, 1)), msgMap, alice))
    }
}
