// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import kotlin.random.Random

/**
 * TASK-830: the ceiling of the large photo (decision 2026-12-20: 1 MB).
 * Uniform noise is the hardest square for both codecs; under the
 * provisional 128 KiB it fitted no rung of the ladder and the contact saw
 * only the 256 px photo. Robolectric NATIVE runs Skia's real encoders, so
 * the codec is the device's, its byte counts not exactly (the device
 * measurement is in the task file: 1024 q75 noise, WebP 647 150 B).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class LargePhotoCeilingTest {

    /** `min_lxmf::MAX_LARGE_PHOTO_BYTES` at the time of writing; FFI is not loaded on the JVM. */
    private val coreCeiling = 1_000_000

    private fun noise(side: Int, seed: Int): Bitmap {
        val random = Random(seed)
        val pixels = IntArray(side * side) { 0xFF000000.toInt() or random.nextInt(0x1000000) }
        return Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
    }

    @Test
    fun a_noisy_1024_square_keeps_its_large_photo_at_1024() {
        val large = encodeLargePhoto(noise(LARGE_PHOTO_SIDE, seed = 830))
        assertNotNull("noise fits a rung", large)
        assertEquals("the first rung", PhotoRung(LARGE_PHOTO_SIDE, ImageAttachment.QUALITY), large!!.rung)
        assertTrue("${large.bytes.size} B under the ceiling", large.bytes.size <= LARGE_PHOTO_MAX_BYTES)
    }

    @Test
    fun the_app_and_the_core_share_the_ceiling() {
        assertEquals(coreCeiling, LARGE_PHOTO_MAX_BYTES)
    }
}
