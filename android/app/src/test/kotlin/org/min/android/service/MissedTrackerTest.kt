// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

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

    /** TASK-428: the chat's LAST message is the preview; one without content clears it. */
    @Test
    fun snapshot_keeps_the_last_preview_per_chat() {
        val t = MissedTracker()
        t.record("alice", MissedPreview.Text("one"))
        t.record("alice", MissedPreview.Text("two"))
        t.record("bob", MissedPreview.Voice)
        assertEquals(
            listOf(MissedChat("alice", 2, MissedPreview.Text("two")), MissedChat("bob", 1, MissedPreview.Voice)),
            t.snapshot(),
        )
        t.record("bob")
        assertEquals("a later message without content leaves no stale text", null, t.snapshot()[1].preview)
        t.reset()
        assertTrue(t.snapshot().isEmpty())
    }
}
