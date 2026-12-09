// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.NodeEvent

/**
 * MSGR-NOTIFY N3: per-sender counting logic "N missed from whom".
 * Honest boundary — the Android notification posting cannot be reproduced on the emulator
 * without a mesh peer; the deterministic counter is verifiable
 * here.
 */
class MissedTrackerTest {

    @Test
    fun starts_at_zero() {
        val t = MissedTracker()
        assertEquals(0, t.total())
        assertTrue(t.bySender().isEmpty())
    }

    @Test
    fun record_accumulates_per_sender_and_sums_total() {
        val t = MissedTracker()
        t.record("alice")
        t.record("alice")
        t.record("bob")
        assertEquals(3, t.total())
        assertEquals(mapOf("alice" to 2, "bob" to 1), t.bySender())
    }

    @Test
    fun bysender_preserves_first_seen_order() {
        val t = MissedTracker()
        t.record("bob")
        t.record("alice")
        t.record("bob")
        // The order of InboxStyle rows is stable = the order of first appearance.
        assertEquals(listOf("bob", "alice"), t.bySender().keys.toList())
    }

    @Test
    fun reset_clears_then_counts_fresh() {
        val t = MissedTracker()
        t.record("alice")
        t.record("bob")
        t.reset()
        assertEquals(0, t.total())
        assertTrue(t.bySender().isEmpty())
        t.record("carol") // after returning to the background, we count again
        assertEquals(1, t.total())
        assertEquals(mapOf("carol" to 1), t.bySender())
    }

    @Test
    fun reset_is_idempotent() {
        val t = MissedTracker()
        t.reset()
        t.reset()
        assertEquals(0, t.total())
    }

    @Test
    fun bysender_returns_snapshot_unaffected_by_later_record() {
        val t = MissedTracker()
        t.record("alice")
        val snap = t.bySender()
        t.record("alice")
        t.record("bob")
        // A snapshot must not "live" (a concurrent write from the event loop
        // during the building of the notification must not corrupt the rendering).
        assertEquals(mapOf("alice" to 1), snap)
    }

    /** TASK-428/674: a snapshot is the chats and their counts, in order of the first message; no text. */
    @Test
    fun snapshot_keeps_the_chats_and_their_counts() {
        val t = MissedTracker()
        t.record("alice")
        t.record("alice")
        t.record("bob")
        assertEquals(listOf(MissedChat("alice", 2), MissedChat("bob", 1)), t.snapshot())
        t.record("bob", messageTs = 4.0)
        assertEquals("a message with a timestamp counts the same", MissedChat("bob", 2), t.snapshot()[1])
        t.reset()
        assertTrue(t.snapshot().isEmpty())
    }

    /**
     * TASK-505: the peer erased a message "for everyone" while Min was in the
     * background; the notification no longer holds its text or counts it.
     */
    @Test
    fun a_deleted_message_leaves_the_notification() {
        val t = MissedTracker()
        t.record("alice", messageTs = 1.0)
        t.record("alice", messageTs = 2.0)
        val deleted = NodeEvent.DeleteApplied(
            peerHashHex = "alice",
            targetTsF64 = 2.0,
            deletedAtMs = 0L,
            count = 1uL,
            mine = false,
        )
        val target = MissedSource.deletedOf(deleted)
        assertEquals("execution proof: the delete names the message", "alice" to 2.0, target)
        assertTrue(t.forget(target!!.first, target.second))
        val chat = t.snapshot().single()
        assertEquals("one message left", 1, chat.count)
        assertEquals("the erased one is not counted again", false, t.forget("alice", 2.0))
        assertEquals(1, t.total())
        assertFalse("control: a message never counted changes nothing", t.forget("alice", 9.0))
        assertTrue("the last one goes too", t.forget("alice", 1.0))
        assertTrue("nothing left to notify", t.snapshot().isEmpty())
    }

    /**
     * TASK-520: a disappearing message ran out its timer while Min was in the
     * background; the core erased it and said so, and the notification lets
     * go of its text and its count, as for a delete.
     */
    @Test
    fun an_expired_message_leaves_the_notification() {
        val t = MissedTracker()
        t.record("alice", messageTs = 1.0)
        t.record("alice", messageTs = 2.0)
        val expired = NodeEvent.MessageExpired(peerHashHex = "alice", targetTsF64 = 2.0)
        val target = MissedSource.deletedOf(expired)
        assertEquals("execution proof: the expiry names the message", "alice" to 2.0, target)
        assertTrue(t.forget(target!!.first, target.second))
        val chat = t.snapshot().single()
        assertEquals("one message left", 1, chat.count)
        assertEquals("the expired one is not counted again", false, t.forget("alice", 2.0))
        assertNull(
            "control: an event that erases nothing names nothing",
            MissedSource.deletedOf(NodeEvent.TypingReceived("alice")),
        )
    }

    /** TASK-505: our own message erased by the peer was never a missed one. */
    @Test
    fun a_delete_of_our_own_message_names_nothing() {
        val mine = NodeEvent.DeleteApplied(
            peerHashHex = "alice",
            targetTsF64 = 2.0,
            deletedAtMs = 0L,
            count = 1uL,
            mine = true,
        )
        assertNull(MissedSource.deletedOf(mine))
    }

    /**
     * TASK-576 (decided 2026-11-26, "as in Telegram"): coming back to the app
     * leaves a direct chat's lines in the notification; opening that chat
     * takes its lines, and only its. A group's lines still go on the return.
     */
    @Test
    fun opening_a_chat_takes_its_lines_and_coming_back_takes_none() {
        val t = MissedTracker()
        t.record("aa01")
        t.record("bb02")
        t.record("bb02")
        t.record("g:77")
        assertTrue("the return", t.forgetChats { MissedSource.clearsOnForeground(it) })
        assertEquals(mapOf("aa01" to 1, "bb02" to 2), t.bySender())
        assertTrue("chat bb02 opened", t.forgetChats { MissedSource.isChat(it, "BB02") })
        assertEquals(mapOf("aa01" to 1), t.bySender())
        assertFalse("nothing left of bb02", t.forgetChats { MissedSource.isChat(it, "bb02") })
    }
}
