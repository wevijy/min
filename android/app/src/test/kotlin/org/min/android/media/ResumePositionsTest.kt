// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-662: where a video opens again. The thresholds are a proposal, not a
 * measurement (epic TASK-661); each test sits on one side of one of them.
 */
class ResumePositionsTest {

    private val long = ResumePositions.MIN_LENGTH_MS + 60_000

    @Test
    fun a_position_inside_a_long_item_is_kept() {
        val p = ResumePositions()
        p.record("a", positionMs = 40_000, durationMs = long)
        assertEquals(40_000L, p.startOf("a"))
        assertEquals("another item starts from zero", 0L, p.startOf("b"))
    }

    @Test
    fun each_threshold_sends_the_item_back_to_the_start() {
        val p = ResumePositions()
        p.record("short", positionMs = 30_000, durationMs = ResumePositions.MIN_LENGTH_MS)
        p.record("early", positionMs = ResumePositions.MIN_POSITION_MS, durationMs = long)
        p.record("near-end", positionMs = long - ResumePositions.MIN_LEFT_MS, durationMs = long)
        p.record("unknown", positionMs = 40_000, durationMs = 0)
        p.record("control", positionMs = 40_000, durationMs = long)
        assertEquals(0L, p.startOf("short"))
        assertEquals(0L, p.startOf("early"))
        assertEquals(0L, p.startOf("near-end"))
        assertEquals(0L, p.startOf("unknown"))
        assertEquals("control: a position past every threshold is kept", 40_000L, p.startOf("control"))
    }

    @Test
    fun a_record_past_a_threshold_drops_the_older_position() {
        val p = ResumePositions()
        p.record("a", positionMs = 40_000, durationMs = long)
        p.record("a", positionMs = long, durationMs = long)
        assertEquals(0L, p.startOf("a"))
    }

    @Test
    fun the_least_recently_used_position_goes_past_the_capacity() {
        val p = ResumePositions(capacity = 2)
        p.record("a", 40_000, long)
        p.record("b", 40_000, long)
        p.startOf("a")
        p.record("c", 40_000, long)
        assertEquals("the least recently used one stayed", 0L, p.startOf("b"))
        assertEquals(40_000L, p.startOf("a"))
        assertEquals(40_000L, p.startOf("c"))
    }

    @Test
    fun clear_forgets_everything() {
        val p = ResumePositions()
        p.record("a", 40_000, long)
        p.clear()
        assertEquals(0L, p.startOf("a"))
    }
}
