// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-663: which frame the seek bar shows for where the thumb is. The frame
 * follows the thumb within one slot, never runs ahead of it, and a whole
 * drag asks for a bounded number of frames.
 */
class SeekFramesTest {

    @Test
    fun seek_preview_frame_time_follows_the_thumb() {
        for (durationMs in listOf(5_000L, 59_999L, 135_000L, 2 * 3_600_000L)) {
            val slot = seekFrameSlotMs(durationMs)
            val seen = HashSet<Long>()
            var previous = -1L
            for (step in 0..STEPS) {
                val fraction = step.toFloat() / STEPS
                val thumbMs = (fraction * durationMs).toLong().coerceAtMost(durationMs - 1)
                val atMs = seekFrameTimeMs(fraction, durationMs)!!
                assertTrue("$durationMs: frame $atMs inside the video", atMs in 0 until durationMs)
                assertTrue("$durationMs: frame $atMs not after the thumb $thumbMs", atMs <= thumbMs)
                assertTrue("$durationMs: frame $atMs within a slot of the thumb $thumbMs", thumbMs - atMs < slot)
                assertTrue("$durationMs: the frame moves with the thumb", atMs >= previous)
                previous = atMs
                seen += atMs
            }
            assertTrue("$durationMs: ${seen.size} frames for a whole drag", seen.size <= SeekFrames.MAX_FRAMES)
            assertTrue("$durationMs: a drag shows more than one frame", seen.size > 1)
        }
    }

    @Test
    fun the_ends_of_the_bar_and_an_unknown_length() {
        assertEquals(0L, seekFrameTimeMs(0f, 135_000))
        assertEquals("a thumb before the start is the start", 0L, seekFrameTimeMs(-0.2f, 135_000))
        val last = seekFrameTimeMs(1f, 135_000)!!
        assertTrue("the end shows the last slot, not past the end", last < 135_000)
        assertEquals("past the end is the end", last, seekFrameTimeMs(1.3f, 135_000))
        assertNull("no length, no frame", seekFrameTimeMs(0.5f, 0))
    }

    @Test
    fun a_short_clip_gets_a_frame_a_second_at_most() {
        assertEquals(SeekFrames.MIN_SLOT_MS, seekFrameSlotMs(5_000))
        val seen = (0..STEPS).map { seekFrameTimeMs(it.toFloat() / STEPS, 5_000)!! }.toSet()
        assertEquals(setOf(0L, 1_000L, 2_000L, 3_000L, 4_000L), seen)
    }

    private companion object {
        const val STEPS = 2_000
    }
}
