// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-414: the frames of a card go round evenly. The loop rasterizes
 * frames one by one, so for a while only the first few are ready; the
 * schedule must not replay those while the rest load — the reader already
 * has them — and once all are ready each frame takes one tick per round.
 */
class AnimatedQrScheduleTest {

    /** The frames shown over [ticks] ticks, with [readyAt] frames ready at each tick. */
    private fun run(total: Int, ticks: Int, readyAt: (Int) -> Int): List<Int> {
        var shown = 0
        val seen = mutableListOf(shown)
        repeat(ticks) { tick ->
            shown = nextQrFrame(shown, readyAt(tick), total)
            seen += shown
        }
        return seen
    }

    @Test
    fun with_every_frame_ready_each_frame_takes_one_tick_per_round() {
        val total = 17
        val seen = run(total, ticks = total * 3 - 1) { total }
        assertEquals("ticks counted", total * 3, seen.size)
        assertEquals(List(3) { (0 until total).toList() }.flatten(), seen)
    }

    @Test
    fun while_frames_load_the_loop_goes_forward_and_never_replays_the_start() {
        val total = 17
        // One more frame ready every second tick, as rasterizing lags the ticker.
        val seen = run(total, ticks = 40) { tick -> minOf(total, 1 + tick / 2) }
        println("SCHEDULE_WHILE_LOADING $seen")
        val firstRound = seen.takeWhile { it != total - 1 }
        assertEquals("the first round goes forward only: $firstRound", firstRound.sorted(), firstRound)
        assertTrue("a frame not yet ready was shown: $seen", seen.withIndex().all { (tick, f) -> tick == 0 || f < minOf(total, 1 + (tick - 1) / 2) })
        assertTrue("the loop never reached the last frame: $seen", total - 1 in seen)
    }

    @Test
    fun a_single_frame_stays() {
        assertEquals(List(5) { 0 }, run(1, ticks = 4) { 1 })
    }
}
