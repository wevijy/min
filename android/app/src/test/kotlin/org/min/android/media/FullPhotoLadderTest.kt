// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-402 AC #2, the ceiling rule (decision 2026-12-17): 256 px q75 in the
 * smaller of WebP and JPEG; over the ceiling, quality goes down first, then
 * the side, to 192; nothing under the ceiling even there is no photo. The
 * codec is a stand-in here; the device's sizes are in the task file.
 */
class FullPhotoLadderTest {

    private val cap = FULL_PHOTO_MAX_BYTES

    /** A stand-in codec: [size] of a rung for WebP, [jpeg] for JPEG. */
    private fun codec(size: (PhotoRung) -> Int, jpeg: (PhotoRung) -> Int = { size(it) + 1 }) = { rung: PhotoRung ->
        listOf(PhotoBytes("webp", ByteArray(size(rung))), PhotoBytes("jpg", ByteArray(jpeg(rung))))
    }

    @Test
    fun the_ladder_lowers_quality_before_side_and_ends_at_192() {
        val ladder = fullPhotoLadder()
        assertEquals(PhotoRung(FULL_PHOTO_SIDE, ImageAttachment.QUALITY), ladder.first())
        assertEquals(FULL_PHOTO_MIN_SIDE, ladder.last().side)
        for ((a, b) in ladder.zipWithNext()) {
            assertTrue("$a then $b: the side never grows", b.side <= a.side)
            if (a.side == b.side) assertTrue("$a then $b: quality goes down at one side", b.quality < a.quality)
        }
    }

    @Test
    fun a_photo_under_the_ceiling_keeps_256_q75_and_the_smaller_format() {
        val photo = firstFit(fullPhotoLadder(), cap, codec(size = { 9_000 }, jpeg = { 8_000 }))!!
        assertEquals(PhotoRung(256, 75), photo.rung)
        assertEquals("jpg", photo.type)
        assertEquals(8_000, photo.bytes.size)
    }

    @Test
    fun over_the_ceiling_quality_goes_down_before_the_side() {
        // Fits at 256 only from q55, and at 224 already at q75.
        val photo = firstFit(fullPhotoLadder(), cap, codec(size = { r -> if (r.side == 256 && r.quality > 55) cap + 1 else cap }))!!
        assertEquals(PhotoRung(256, 55), photo.rung)
    }

    @Test
    fun the_side_goes_down_once_every_quality_is_over() {
        val photo = firstFit(fullPhotoLadder(), cap, codec(size = { r -> if (r.side > 192) cap + 1 else cap }))!!
        assertEquals(PhotoRung(192, 75), photo.rung)
    }

    @Test
    fun nothing_under_the_ceiling_is_no_photo() {
        var tried = 0
        val photo = firstFit(fullPhotoLadder(), cap) { tried++; listOf(PhotoBytes("webp", ByteArray(cap + 1))) }
        assertNull(photo)
        assertEquals("every rung was tried", fullPhotoLadder().size, tried)
    }

    @Test
    fun the_hash_is_16_bytes_of_sha256_and_follows_the_bytes() {
        val a = fullPhotoHash(byteArrayOf(1, 2, 3))
        assertEquals(FULL_PHOTO_HASH_BYTES, a.size)
        assertTrue(a.contentEquals(fullPhotoHash(byteArrayOf(1, 2, 3))))
        assertTrue(!a.contentEquals(fullPhotoHash(byteArrayOf(1, 2, 4))))
    }
}
