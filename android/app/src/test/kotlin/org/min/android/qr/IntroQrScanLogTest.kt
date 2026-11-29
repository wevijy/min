// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * TASK-637 AC#1: a scan journals what the camera saw — frames of ours,
 * distinct, duplicates, decodes, time, and per-frame catches whose zeros
 * name the frames missed.
 */
class IntroQrScanLogTest {

    @Test
    fun card_scan_journals_frame_counts() {
        val frames = IntroQr.frames(Random(637).nextBytes(17 * IntroQr.CHUNK_BYTES))
        assertEquals("scene: a 17-frame card", 17, frames.size)
        var clock = 1_000L
        val log = IntroQrScanLog(frameIntervalMs = 200) { clock }
        log.decoded("https://not-a-card.example")
        assertFalse("a foreign QR alone starts nothing", log.started)

        // Two loops, the camera missing frames 3 and 9 both times and
        // catching frame 0 twice in the first loop.
        repeat(2) { loop ->
            frames.forEachIndexed { i, frame ->
                if (i != 3 && i != 9) {
                    log.decoded(frame)
                    if (loop == 0 && i == 0) log.decoded(frame)
                }
                clock += 200
            }
        }
        assertTrue(log.started)
        val line = log.line("gave up")
        println(line)
        val seen = List(17) { i -> if (i == 3 || i == 9) 0 else if (i == 0) 3 else 2 }
        for (part in listOf(
            "gave up after ",
            "card of 17 frames",
            "distinct 15",
            "frames of ours 31",
            "duplicates 16",
            "decodes 32",
            "seen per frame ${seen.joinToString(",", "[", "]")}",
        )) {
            assertTrue("`$part` missing from: $line", line.contains(part))
        }
        val elapsed = Regex("""after (\d+) ms""").find(line)!!.groupValues[1].toLong()
        assertEquals("time runs from the first frame of ours", 2 * 17 * 200L, elapsed)
    }
}
