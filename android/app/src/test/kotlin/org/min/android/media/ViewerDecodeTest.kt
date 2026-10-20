// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/**
 * TASK-415: the full-screen viewer decodes a received picture at its own
 * size, not at the bubble's 1024 px — but the header of an untrusted image
 * names any size it likes (decompression bomb), so the allocation is capped
 * in pixels and in the long edge. Robolectric NATIVE runs Skia's real
 * decoder, so the sampling below is the one the device does.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ViewerDecodeTest {

    private fun png(width: Int, height: Int): ByteArray {
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(0xFF336699.toInt())
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    @Test
    fun the_sample_size_bounds_pixels_and_edge_for_every_header() {
        // Ordinary photos, a 48 MP sensor, a crafted square and two crafted
        // slivers (pixel-cheap, edge-expensive); the count examined is 7.
        val headers = listOf(
            1 to 1,
            4032 to 3024,
            8000 to 6000,
            65_535 to 65_535,
            100_000 to 10,
            10 to Int.MAX_VALUE,
            Int.MAX_VALUE to Int.MAX_VALUE,
        )
        var considered = 0
        for ((w, h) in headers) {
            considered++
            val s = ImageAttachment.viewerSampleSize(w, h)
            assertTrue("not a power of two: $s", s > 0 && s and (s - 1) == 0)
            // The decoder rounds a sampled side up, so the bound is taken rounded up too.
            val sw = (w.toLong() + s - 1) / s
            val sh = (h.toLong() + s - 1) / s
            assertTrue("${w}x$h at $s is ${sw * sh} px", sw * sh <= ImageAttachment.MAX_VIEWER_PIXELS)
            assertTrue("${w}x$h at $s has edge ${maxOf(sw, sh)}", maxOf(sw, sh) <= ImageAttachment.MAX_VIEWER_EDGE)
        }
        assertEquals(7, considered)
    }

    @Test
    fun an_ordinary_photo_is_not_shrunk() {
        assertEquals(1, ImageAttachment.viewerSampleSize(4032, 3024))
        assertEquals(2, ImageAttachment.viewerSampleSize(8000, 6000))
    }

    @Test
    fun a_picture_under_the_cap_decodes_at_full_size() {
        val picture = ImageAttachment.decodeForViewer(png(1600, 1200))
        assertNotNull(picture)
        assertEquals(1600, picture!!.bitmap.width)
        assertEquals(1600, picture.sourceWidth)
        assertEquals(1200, picture.sourceHeight)
    }

    @Test
    fun a_picture_over_the_cap_is_sampled_down_and_keeps_its_source_size() {
        val picture = ImageAttachment.decodeForViewer(png(800, 600), maxPixels = 100_000)
        assertNotNull(picture)
        assertTrue(picture!!.bitmap.width.toLong() * picture.bitmap.height <= 100_000)
        assertEquals(200, picture.bitmap.width)
        assertEquals(800, picture.sourceWidth)
        assertEquals(600, picture.sourceHeight)
    }

    @Test
    fun bytes_that_are_not_a_picture_decode_to_nothing() {
        assertNull(ImageAttachment.decodeForViewer(ByteArray(0)))
        assertNull(ImageAttachment.decodeForViewer(ByteArray(64) { 7 }))
    }

    @Test
    fun erase_zeroes_the_pixels_in_place() {
        val picture = ImageAttachment.decodeForViewer(png(32, 32))!!
        assertNotEquals("control: the decoded pixel is the picture's", 0, picture.bitmap.getPixel(5, 5))
        picture.erase()
        assertEquals(0, picture.bitmap.getPixel(5, 5))
    }
}
