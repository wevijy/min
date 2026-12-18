// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-830: the large photo (opened full screen) and the crop source it is
 * cut from. The source keeps a short side of [LARGE_PHOTO_SIDE] when the
 * picture has one, so the large photo is never blown up from a smaller
 * square; the ladder never goes over the square's own side.
 */
class LargePhotoLadderTest {

    /** The crop source's size for a picture of [w]×[h]: the sample, then the exact fit. */
    private fun source(w: Int, h: Int): Pair<Int, Int> {
        val sample = cropSampleSize(w, h)
        return cropFitSize(w / sample, h / sample)
    }

    @Test
    fun a_camera_shot_keeps_a_1024_square() {
        // The three TASK-402 shots: 4640×3472 (two) and 3300×4598. A power of
        // two under 2048 gave 1160×868 and 825×1150: squares under 1024.
        for ((w, h) in listOf(4640 to 3472, 3472 to 4640, 3300 to 4598)) {
            val (sw, sh) = source(w, h)
            assertTrue("$w×$h -> $sw×$sh: the long side within the ceiling", maxOf(sw, sh) <= CROP_SOURCE_MAX_EDGE)
            assertTrue("$w×$h -> $sw×$sh: the square keeps 1024", minOf(sw, sh) >= LARGE_PHOTO_SIDE)
        }
    }

    @Test
    fun the_decoder_never_allocates_past_twice_the_ceiling() {
        for ((w, h) in listOf(12_000 to 9_000, 12_000 to 2_000, 20_000 to 500, 8_000 to 8_000, 4097 to 4097)) {
            val sample = cropSampleSize(w, h)
            assertTrue("$w×$h sampled by $sample", maxOf(w, h) / sample <= 2 * CROP_SOURCE_MAX_EDGE)
        }
        assertEquals("a small picture is decoded whole", 1, cropSampleSize(800, 600))
        assertEquals("and kept as it is", 800 to 600, cropFitSize(800, 600))
    }

    @Test
    fun the_large_ladder_starts_at_1024_and_never_blows_up() {
        val big = largePhotoLadder(1532)
        assertEquals(PhotoRung(LARGE_PHOTO_SIDE, ImageAttachment.QUALITY), big.first())
        val small = largePhotoLadder(868)
        assertEquals("a smaller square keeps its own side", 868, small.first().side)
        assertTrue("never over the square", small.all { it.side <= 868 })
        for (ladder in listOf(big, small)) {
            for ((a, b) in ladder.zipWithNext()) {
                assertTrue("$a then $b: the side never grows", b.side <= a.side)
                if (a.side == b.side) assertTrue("$a then $b: quality goes down at one side", b.quality < a.quality)
            }
        }
    }
}
