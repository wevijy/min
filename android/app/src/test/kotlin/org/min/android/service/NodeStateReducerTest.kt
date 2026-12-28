// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.ReactionSide
import uniffi.min_ffi.SendFailReason
import uniffi.min_ffi.SendStatus

/**
 * DEBT-3: a regression net for the pure core [NodeStateReducer]. It hits the
 * extracted transitions of [NodeUiState] and the pure list helpers without
 * constructing [NodeViewModel] / the Android environment.
 */
class NodeStateReducerTest {

    private companion object {
        const val NOW = 1_700_000_000_000L
        const val PEER = "aa11bb22"
        const val GID = "ff00ff00"
        const val MEMBER = "ccddeeff"
        const val EIGHT_HOURS_MS = 8 * 3_600_000L
    }

    private fun mine(ts: Double, read: Long? = null) = ChatMsg(
        id = "m-$ts",
        mine = true,
        text = "out-$ts",
        timeMs = 1L,
        lxmfTimestampF64 = ts,
        readAtMs = read,
    )

    private fun theirs(ts: Double) = ChatMsg(
        id = "i-$ts",
        mine = false,
        text = "in-$ts",
        timeMs = 1L,
        lxmfTimestampF64 = ts,
    )

    // --- pure NodeUiState transitions -------------------------------------

    /**
     * TASK-428: the set of links is the service's ([LivePeersTest]); a set the
     * reducer built from events outlived a stopped node.
     */
    @Test
    fun peer_events_set_running_and_leave_the_links_to_the_service() {
        val connected = NodeStateReducer.reduce(NodeUiState(), NodeEvent.PeerConnected(PEER), NOW)
        assertTrue(connected.running)
        assertEquals(emptySet<String>(), connected.peers)
        val start = NodeUiState(peers = setOf(PEER))
        assertSame(start, NodeStateReducer.reduce(start, NodeEvent.PeerDisconnected(PEER), NOW))
    }

    @Test
    fun secure_session_established_moves_pending_to_established() {
        val start = NodeUiState(securePending = setOf(PEER))
        val next = NodeStateReducer.reduce(
            start,
            NodeEvent.SecureSessionEstablished(PEER, uniffi.min_ffi.LinkRole.INITIATOR),
            NOW,
        )
        assertEquals(setOf(PEER), next.secureSessions)
        assertTrue(next.securePending.isEmpty())
    }

    @Test
    fun pq_bundle_bound_marks_the_peer() {
        val next = NodeStateReducer.reduce(NodeUiState(), NodeEvent.PqBundleBound(PEER), NOW)
        assertEquals(setOf(PEER), next.pqBoundPeers)
    }

    @Test
    fun contact_card_taken_marks_the_peer() {
        val next = NodeStateReducer.reduce(NodeUiState(), NodeEvent.ContactCardTaken(PEER), NOW)
        assertEquals(setOf(PEER), next.cardTakenPeers)
    }

    @Test
    fun resource_receive_progress_clears_entry_on_complete() {
        val start = NodeUiState(receiveProgress = mapOf("rh" to 0.4f))
        val mid = NodeStateReducer.reduce(start, NodeEvent.ResourceReceiveProgress("rh", 0.7f), NOW)
        assertEquals(0.7f, mid.receiveProgress["rh"])
        val done = NodeStateReducer.reduce(mid, NodeEvent.ResourceReceiveProgress("rh", 1.0f), NOW)
        assertNull(done.receiveProgress["rh"])
    }

    /**
     * TASK-511: a post handed on hours after it was stored shows the stored
     * time, as the hydrated history does (`roster_posts.received_at_ms`).
     */
    @Test
    fun channel_post_received_appends_with_the_stored_time() {
        val stored = NOW - EIGHT_HOURS_MS
        val ev = NodeEvent.ChannelPostReceived(GID, "src1234567890", 1234.5, "hello", null, stored)
        val next = NodeStateReducer.reduce(NodeUiState(), ev, NOW)
        val posts = next.channelPosts[GID]!!
        assertEquals(1, posts.size)
        assertEquals(stored, posts[0].timeMs)
        assertEquals("hello", posts[0].content)
    }

    /**
     * TASK-511: a direct message handed on eight hours after its row was
     * stored (the Activity was stopped) shows the stored time, and its chat
     * takes its place by it — under a chat that got a message since.
     */
    @Test
    fun a_late_received_message_keeps_the_stored_time_and_place() {
        val stored = NOW - EIGHT_HOURS_MS
        val msg = NodeStateReducer.receivedMessage(received(stored), NOW, index = 0)
        assertEquals(stored, msg.timeMs)
        val row = NodeStateReducer.receivedPreview(null, msg, PEER, "Anna", "hi", open = false)
        assertEquals(stored, row.lastMs)
        val since = ChatPreview("bb", "Bob", "later", stored + 60_000L, 0)
        val order = listOf(row, since).sortedByDescending { it.lastMs }.map { it.peerHashHex }
        assertEquals(listOf("bb", PEER), order)
    }

    /**
     * TASK-514: the user renamed a nearby contact who announces itself
     * "Olga" to "Мама"; every screen goes by the alias. Without one the
     * live announce still wins over the stored name.
     */
    @Test
    fun an_alias_wins_over_the_nearby_name() {
        assertEquals("Мама", NodeStateReducer.peerName(PEER, alias = "Мама", heard = "Olga", cached = "Olga", shown = "Olga"))
        assertEquals("Olga", NodeStateReducer.peerName(PEER, alias = null, heard = "Olga", cached = "Оля", shown = null))
        assertEquals(PEER.take(8), NodeStateReducer.peerName(PEER, alias = null, heard = null, cached = null, shown = null))
    }

    private fun received(receivedAtMs: Long) = NodeEvent.LxmfReceived(
        sourceHashHex = PEER,
        timestampUnix = 1.0,
        title = "",
        content = "hi",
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
        receivedAtMs = receivedAtMs,
        attachmentsDropped = 0u,
    )

    @Test
    fun group_member_blocked_then_unblocked_removes_empty_key() {
        val blocked = NodeStateReducer.reduce(
            NodeUiState(),
            NodeEvent.GroupMemberBlocked(GID, MEMBER, true),
            NOW,
        )
        assertEquals(setOf(MEMBER), blocked.groupBlocked[GID])
        val unblocked = NodeStateReducer.reduce(
            blocked,
            NodeEvent.GroupMemberUnblocked(GID, MEMBER, true),
            NOW,
        )
        assertNull(unblocked.groupBlocked[GID])
    }

    /**
     * `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: after a restart the map is empty and
     * `loadGroupBlocklist` answers with `inserted = false` events. The reducer
     * must add them: the old FFI doc said "UI ignores" `inserted = false`, and a
     * reducer following it would leave the "Unblock" item hidden for good.
     */
    @Test
    fun blocklist_hydration_fills_the_empty_map_after_a_restart() {
        val hydrated = NodeStateReducer.reduce(
            NodeUiState(),
            NodeEvent.GroupMemberBlocked(GID, MEMBER, false),
            NOW,
        )
        assertEquals(setOf(MEMBER), hydrated.groupBlocked[GID])
    }

    /**
     * The node emits the snapshot in command order, so a later unblock arrives
     * after it. Replayed in that order the unblock wins, and a hydration of a
     * member already blocked in this session does not duplicate or drop it.
     */
    @Test
    fun a_later_unblock_wins_over_the_blocklist_hydration() {
        val other = "0badf00d"
        val events = listOf(
            NodeEvent.GroupMemberBlocked(GID, other, true),
            NodeEvent.GroupMemberBlocked(GID, MEMBER, false),
            NodeEvent.GroupMemberBlocked(GID, other, false),
            NodeEvent.GroupMemberUnblocked(GID, MEMBER, true),
        )
        val end = events.fold(NodeUiState()) { st, ev -> NodeStateReducer.reduce(st, ev, NOW) }
        assertEquals(setOf(other), end.groupBlocked[GID])
    }

    @Test
    fun unhandled_event_returns_state_unchanged() {
        val start = NodeUiState(peers = setOf(PEER))
        val next = NodeStateReducer.reduce(start, NodeEvent.TypingReceived(PEER), NOW)
        assertSame(start, next)
    }

    // --- SendReceipt progress slice ---------------------------------------

    @Test
    fun send_receipt_clears_progress_on_delivered() {
        val start = NodeUiState(sendProgress = mapOf("s1" to 0.5f, "s2" to 0.9f))
        val ev = NodeEvent.SendReceipt("s1", SendStatus.Delivered(uniffi.min_ffi.FfiProofKind.LXMF))
        val next = NodeStateReducer.applySendReceiptProgress(start, ev)
        assertNull(next.sendProgress["s1"])
        assertEquals(0.9f, next.sendProgress["s2"])
    }

    @Test
    fun send_receipt_keeps_progress_while_sending() {
        val start = NodeUiState(sendProgress = mapOf("s1" to 0.5f))
        val ev = NodeEvent.SendReceipt("s1", SendStatus.Sending)
        val next = NodeStateReducer.applySendReceiptProgress(start, ev)
        assertSame(start, next)
    }

    // --- pure list transforms ---------------------------------------------

    @Test
    fun read_receipt_marks_first_n_unread_mine() {
        val list = listOf(mine(1.0), theirs(2.0), mine(3.0), mine(4.0))
        val out = NodeStateReducer.applyReadReceipt(list, count = 2, readTo = 3.0, nowMs = NOW)
        assertEquals(NOW, out[0].readAtMs)
        assertNull(out[1].readAtMs) // theirs untouched
        assertEquals(NOW, out[2].readAtMs)
        assertNull(out[3].readAtMs) // beyond count
    }

    /**
     * TASK-513: the receipt marks by the cursor, as the store does
     * (`lxmf_timestamp_f64 <= read_to`): a bubble with no wire stamp yet
     * ("preparing") stays unread though it stands before a read one.
     */
    @Test
    fun read_receipt_marks_by_cursor_not_by_count() {
        val preparing = mine(0.0).copy(id = "p", lxmfTimestampF64 = null)
        val list = listOf(mine(1.0), preparing, mine(3.0))
        val out = NodeStateReducer.applyReadReceipt(list, count = 2, readTo = 3.0, nowMs = NOW)
        assertEquals(listOf(NOW, null, NOW), out.map { it.readAtMs })
    }

    /**
     * TASK-426: a "heard" receipt names voices by stamp: only our voice notes
     * it names get the mark, an earlier one it does not name stays unheard.
     */
    @Test
    fun heard_receipt_marks_the_named_voices_of_ours_only() {
        val list = listOf(
            mine(1.0).copy(voice = true),
            mine(2.0).copy(voice = true),
            mine(3.0),
            theirs(4.0).copy(voice = true),
            mine(5.0).copy(voice = true, heardAtMs = 7L),
        )
        val out = NodeStateReducer.applyHeardReceipt(list, heard = listOf(2.0, 3.0, 4.0, 5.0), nowMs = NOW)
        assertNull("an unnamed voice stays unheard", out[0].heardAtMs)
        assertEquals(NOW, out[1].heardAtMs)
        assertNull("not a voice", out[2].heardAtMs)
        assertNull("not ours", out[3].heardAtMs)
        assertEquals("the first mark stays", 7L, out[4].heardAtMs)
        assertSame(list, NodeStateReducer.applyHeardReceipt(list, heard = listOf(9.0), nowMs = NOW))
    }

    /**
     * TASK-446: starting the peer's voice note marks it heard here at once —
     * its "not heard" dot goes on the start, not on the next history load.
     * Only that voice of theirs; ours and a heard one keep what they had.
     */
    @Test
    fun starting_their_voice_marks_only_that_voice_heard_here() {
        val list = listOf(
            theirs(1.0).copy(voice = true),
            theirs(2.0).copy(voice = true),
            mine(2.0).copy(voice = true),
            theirs(3.0).copy(voice = true, heardAtMs = 7L),
        )
        val out = NodeStateReducer.markVoiceHeardHere(list, voiceTsF64 = 2.0, nowMs = NOW)
        assertNull("another voice stays unheard", out[0].heardAtMs)
        assertEquals(NOW, out[1].heardAtMs)
        assertNull("ours waits for the peer's receipt", out[2].heardAtMs)
        assertSame(list, NodeStateReducer.markVoiceHeardHere(list, voiceTsF64 = 3.0, nowMs = NOW))
    }

    @Test
    fun read_receipt_zero_count_is_noop_same_instance() {
        val list = listOf(mine(1.0))
        assertSame(list, NodeStateReducer.applyReadReceipt(list, count = 0, readTo = 1.0, nowMs = NOW))
    }

    @Test
    fun edit_applied_patches_matching_timestamp() {
        val list = listOf(theirs(10.0), theirs(20.0))
        val out = NodeStateReducer.applyEdit(list, targetTsF64 = 20.0, newContent = "edited", editAtMs = NOW)
        assertNull(out[0].editContent)
        assertEquals("edited", out[1].editContent)
        assertEquals(NOW, out[1].editAtMs)
    }

    @Test
    fun edit_applied_missing_target_returns_same_instance() {
        val list = listOf(theirs(10.0))
        assertSame(list, NodeStateReducer.applyEdit(list, 999.0, "x", NOW))
    }

    /** TASK-417: the bubble goes, and only the side the peer named. */
    @Test
    fun delete_applied_drops_the_row_of_the_named_side() {
        val list = listOf(theirs(10.0), mine(10.0), theirs(20.0))
        val out = NodeStateReducer.applyDelete(list, targetTsF64 = 10.0, mine = true)
        assertEquals(listOf("i-10.0", "i-20.0"), out.map { it.id })
        assertSame(list, NodeStateReducer.applyDelete(list, targetTsF64 = 99.0, mine = false))
    }

    @Test
    fun reaction_mine_sets_then_clears_slot() {
        val list = listOf(theirs(10.0))
        val set = NodeStateReducer.applyReaction(list, 10.0, ReactionSide.MINE, "👍")
        assertEquals("👍", set[0].reactionMineEmoji)
        val cleared = NodeStateReducer.applyReaction(set, 10.0, ReactionSide.MINE, "")
        assertNull(cleared[0].reactionMineEmoji)
    }

    // --- ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH ---------------------------------

    private val rosterId = "0123456789abcdef0123456789abcdef"

    @Test
    fun roster_invite_failed_receipt_raises_notice_with_reason() {
        val start = NodeUiState(rosterInviteSends = mapOf("inv-1" to rosterId))
        val ev = NodeEvent.SendReceipt("inv-1", SendStatus.Failed(SendFailReason.NO_SECURE_SESSION))
        val next = NodeStateReducer.applyRosterInviteReceipt(start, ev)
        assertEquals(RosterInviteNotice(rosterId, "NO_SECURE_SESSION"), next.rosterInviteNotice)
        assertTrue("a settled invite send is forgotten", next.rosterInviteSends.isEmpty())
    }

    @Test
    fun roster_invite_sending_receipt_raises_sent_notice() {
        val start = NodeUiState(rosterInviteSends = mapOf("inv-1" to rosterId))
        val ev = NodeEvent.SendReceipt("inv-1", SendStatus.Sending)
        val next = NodeStateReducer.applyRosterInviteReceipt(start, ev)
        assertEquals(RosterInviteNotice(rosterId, null), next.rosterInviteNotice)
        assertTrue(next.rosterInviteSends.isEmpty())
    }

    @Test
    fun receipt_of_an_unrelated_send_leaves_invite_state_untouched() {
        val start = NodeUiState(rosterInviteSends = mapOf("inv-1" to rosterId))
        val ev = NodeEvent.SendReceipt("snd-9", SendStatus.Failed(SendFailReason.NO_PATH))
        assertSame(start, NodeStateReducer.applyRosterInviteReceipt(start, ev))
    }

    @Test
    fun repeated_invite_for_the_same_roster_prompts_once() {
        val ev = NodeEvent.RosterInviteReceived(rosterId, "ch", uniffi.min_ffi.FfiRosterPolicy.GROUP, byteArrayOf(1))
        val once = NodeStateReducer.applyRosterInviteReceived(NodeUiState(), ev)
        val twice = NodeStateReducer.applyRosterInviteReceived(once, ev)
        assertEquals(1, twice.pendingRosterInvites.size)
    }

    // --- TASK-190: the core's reason stays out of the screen text ------------

    @Test
    fun failed_secure_session_shows_plain_words_not_the_core_reason() {
        val start = NodeUiState(securePending = setOf(PEER))
        val ev = NodeEvent.SecureSessionFailed(PEER, "prekey bundle: epoch 0")
        val next = NodeStateReducer.reduce(start, ev, NOW)
        assertEquals(R.string.err_secure_session, next.error)
        assertFalse(PEER in next.securePending)
    }

    /**
     * Field 2026-11-01 (Redmi): the node retries a session on its own for a
     * queued message, and every retry against an offline contact put the
     * error at the bottom of the screen, every 10–20 s. Only a session the
     * person asked for (pending from the shield) is reported; the control
     * is the test above — the same event with the session pending.
     */
    @Test
    fun a_background_session_retry_that_fails_shows_no_error() {
        val ev = NodeEvent.SecureSessionFailed(PEER, "ratchet Link handshake timeout (no LinkProof)")
        val next = NodeStateReducer.reduce(NodeUiState(), ev, NOW)
        assertEquals(null, next.error)
    }

    // --- TASK-190: a failed group send stays visible ------------------------

    private fun groupMsg(id: String) = GroupMsg(id = id, mine = true, senderHex = "me", text = id, timeMs = 1L)

    @Test
    fun failed_group_send_marks_only_that_message() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(groupMsg("a"), groupMsg("b"))))
        val next = NodeStateReducer.applyGroupSendFailed(start, GID, "b", failed = true)
        val msgs = next.groupMessages.getValue(GID)
        assertFalse(msgs[0].failed)
        assertTrue(msgs[1].failed)
    }

    @Test
    fun retrying_a_group_send_clears_the_mark() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(groupMsg("a").copy(failed = true))))
        val next = NodeStateReducer.applyGroupSendFailed(start, GID, "a", failed = false)
        assertFalse(next.groupMessages.getValue(GID)[0].failed)
    }

    /** TASK-286: the core's asynchronous Failed for a group send marks its bubble. */
    @Test
    fun a_failed_receipt_for_a_group_send_marks_its_bubble() {
        val sent = groupMsg("b").copy(sendId = "gsnd-1")
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(groupMsg("a"), sent)))
        val next = NodeStateReducer.applyGroupSendReceipt(
            start,
            NodeEvent.SendReceipt("gsnd-1", SendStatus.Failed(SendFailReason.NO_PATH)),
        )
        val msgs = next.groupMessages.getValue(GID)
        assertFalse(msgs[0].failed)
        assertTrue(msgs[1].failed)
    }

    /** TASK-286: a receipt that is not Failed, or names no group send, changes nothing. */
    @Test
    fun other_receipts_leave_group_bubbles_alone() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(groupMsg("a").copy(sendId = "gsnd-1"))))
        assertSame(start, NodeStateReducer.applyGroupSendReceipt(start, NodeEvent.SendReceipt("gsnd-1", SendStatus.Sending)))
        assertSame(start, NodeStateReducer.applyGroupSendReceipt(start, NodeEvent.SendReceipt("snd-9", SendStatus.Failed(SendFailReason.NO_PATH))))
    }

    /** TASK-286: each attempt carries its own send id, recorded on the bubble. */
    @Test
    fun a_group_send_attempt_records_its_send_id() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(groupMsg("a"))))
        val next = NodeStateReducer.applyGroupSendId(start, GID, "a", "gsnd-2")
        assertEquals("gsnd-2", next.groupMessages.getValue(GID)[0].sendId)
    }

    @Test
    fun failure_of_an_unknown_group_message_leaves_state_untouched() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(groupMsg("a"))))
        assertSame(start, NodeStateReducer.applyGroupSendFailed(start, GID, "zz", failed = true))
        assertSame(start, NodeStateReducer.applyGroupSendFailed(start, "other", "a", failed = true))
    }

    // TASK-291: a message that came while the Activity was closed is in the
    // history the new view model loads, and again in the event the service
    // parked for it.

    private fun received(id: String, text: String = "hi") =
        GroupMsg(id = id, mine = false, senderHex = MEMBER, text = text, timeMs = NOW)

    @Test
    fun a_parked_group_event_after_its_history_row_is_one_bubble() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(received("grx-hist-0"))))
        val next = NodeStateReducer.appendGroupMessage(start, GID, received("grx-live"))
        assertEquals(1, next.groupMessages.getValue(GID).size)
    }

    @Test
    fun history_loaded_after_the_event_is_one_bubble() {
        val merged = NodeStateReducer.mergeGroupHistory(
            hist = listOf(received("grx-hist-0")),
            live = listOf(received("grx-live")),
        )
        assertEquals(listOf("grx-hist-0"), merged.map { it.id })
    }

    @Test
    fun another_message_of_the_same_sender_is_kept() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(received("grx-hist-0"))))
        val next = NodeStateReducer.appendGroupMessage(start, GID, received("grx-live", text = "bye"))
        assertEquals(2, next.groupMessages.getValue(GID).size)
        val merged = NodeStateReducer.mergeGroupHistory(
            listOf(received("grx-hist-0")),
            listOf(received("grx-live", text = "bye")),
        )
        assertEquals(2, merged.size)
    }

    // TASK-509: a message carries its sender's time. A late one stands where
    // the history will show it, and the group keeps its place in the list.

    @Test
    fun a_late_group_message_does_not_drop_the_group() {
        val newest = received("grx-new", text = "new")
        val late = received("grx-late", text = "late").copy(timeMs = NOW - 60_000)
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(newest)))
        val next = NodeStateReducer.appendGroupMessage(start, GID, late).groupMessages.getValue(GID)
        assertEquals(listOf("grx-late", "grx-new"), next.map { it.id })
        assertEquals(NOW, next.last().timeMs)
    }

    @Test
    fun messages_of_one_time_keep_their_order_of_arrival() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(received("a", text = "a"))))
        val next = NodeStateReducer.appendGroupMessage(start, GID, received("b", text = "b"))
        assertEquals(listOf("a", "b"), next.groupMessages.getValue(GID).map { it.id })
    }

    @Test
    fun a_live_message_older_than_the_history_is_merged_by_time() {
        val merged = NodeStateReducer.mergeGroupHistory(
            hist = listOf(received("grx-hist-0")),
            live = listOf(received("grx-late", text = "late").copy(timeMs = NOW - 60_000)),
        )
        assertEquals(listOf("grx-late", "grx-hist-0"), merged.map { it.id })
    }

    // TASK-317: a message whose author the core cannot name yet carries no
    // sender, only the sender's key; a later message of that key that names
    // its author names the earlier ones too.

    private fun unnamed(id: String, key: String, text: String = id) =
        GroupMsg(id = id, mine = false, senderHex = null, senderKeyHex = key, text = text, timeMs = NOW)

    @Test
    fun a_named_message_names_the_earlier_ones_of_its_key() {
        val start = NodeUiState(
            groupMessages = mapOf(GID to listOf(unnamed("a", key = "k1"), unnamed("b", key = "k2"))),
        )
        val named = unnamed("c", key = "k1").copy(senderHex = MEMBER)
        val next = NodeStateReducer.appendGroupMessage(start, GID, named)
        assertEquals(
            listOf(MEMBER, null, MEMBER),
            next.groupMessages.getValue(GID).map { it.senderHex },
        )
    }

    @Test
    fun an_unnamed_message_names_nothing() {
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(unnamed("a", key = "k1"))))
        val next = NodeStateReducer.appendGroupMessage(start, GID, unnamed("b", key = "k1"))
        assertEquals(listOf(null, null), next.groupMessages.getValue(GID).map { it.senderHex })
    }

    /** The core named the history row after the event was parked unnamed. */
    @Test
    fun a_parked_unnamed_event_after_its_named_history_row_is_one_bubble() {
        val row = unnamed("grx-hist-0", key = "k1", text = "hi").copy(senderHex = MEMBER)
        val start = NodeUiState(groupMessages = mapOf(GID to listOf(row)))
        val next = NodeStateReducer.appendGroupMessage(start, GID, unnamed("grx-live", key = "k1", text = "hi"))
        assertEquals(listOf("grx-hist-0"), next.groupMessages.getValue(GID).map { it.id })
    }

    @Test
    fun a_1_1_chat_holds_a_received_message_by_its_wire_timestamp() {
        val list = listOf(theirs(5.0))
        assertTrue(NodeStateReducer.holdsReceived(list, 5.0))
        assertFalse(NodeStateReducer.holdsReceived(list, 6.0))
        assertFalse(NodeStateReducer.holdsReceived(list, null))
        assertFalse(NodeStateReducer.holdsReceived(listOf(mine(5.0)), 5.0))
    }
}
