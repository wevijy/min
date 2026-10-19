// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import javax.imageio.ImageIO
import kotlin.random.Random

/**
 * TASK-400: the palette rung's size bound and its validity, on the plain JVM (the encoder
 * uses only `java.util.zip`). The decoder here is `javax.imageio`, an independent PNG
 * reader; the device-side decode (`BitmapFactory`) is checked in [AvatarCodecTest] and on
 * the emulator.
 */
class IndexedPngTest {

    private val cap = 208 // `min_lxmf::MAX_AVATAR_BYTES` at the time of writing

    @Test
    fun worst_case_arithmetic_matches_the_kdoc() {
        assertEquals(205, IndexedPng.worstCaseSize(11))
        assertEquals(212, IndexedPng.worstCaseSize(12))
        assertEquals(11, IndexedPng.largestGuaranteedSide(cap, 24))
        assertEquals(0, IndexedPng.largestGuaranteedSide(IndexedPng.worstCaseSize(1) - 1, 24))
    }

    @Test
    fun noise_never_exceeds_the_worst_case_and_decodes() {
        var considered = 0
        for (side in 1..24) {
            for (seed in 1..20) {
                considered++
                val random = Random(side * 1000 + seed)
                val pixels = IntArray(side * side) { 0xFF000000.toInt() or random.nextInt(0x1000000) }
                val png = IndexedPng.encode(pixels, side)
                assertTrue(
                    "side $side seed $seed: ${png.size} B > bound ${IndexedPng.worstCaseSize(side)}",
                    png.size <= IndexedPng.worstCaseSize(side),
                )
                val image = ImageIO.read(ByteArrayInputStream(png))
                assertEquals(side, image.width)
                assertEquals(side, image.height)
            }
        }
        assertEquals(24 * 20, considered)
    }

    @Test
    fun few_colours_round_trip_exactly() {
        val colours = intArrayOf(0xFF102030.toInt(), 0xFFFF8800.toInt(), 0xFF00FF00.toInt())
        val side = 9
        val pixels = IntArray(side * side) { colours[it % colours.size] }
        val image = ImageIO.read(ByteArrayInputStream(IndexedPng.encode(pixels, side)))
        var compared = 0
        for (y in 0 until side) {
            for (x in 0 until side) {
                assertEquals(pixels[y * side + x], image.getRGB(x, y))
                compared++
            }
        }
        assertEquals(side * side, compared)
    }
}
