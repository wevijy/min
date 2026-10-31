// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream
import kotlin.random.Random

/**
 * TASK-400: any decodable picture becomes an avatar under the one-packet cap.
 *
 * Robolectric NATIVE graphics runs Skia's real PNG encoder, so the full-colour rungs
 * here are the same code as on the device, but their sizes are not the device's
 * numbers (those come from the emulator, see the task file). The point of the test is
 * the frame that defeats every full-colour rung: uniform noise.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AvatarCodecTest {

    /** `min_lxmf::MAX_AVATAR_BYTES` at the time of writing; FFI is not loaded on the JVM. */
    private val cap = 208

    private fun noisePng(side: Int, seed: Int): ByteArray {
        val random = Random(seed)
        val pixels = IntArray(side * side) { 0xFF000000.toInt() or random.nextInt(0x1000000) }
        val bitmap = Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    /** A stream of [size] zero bytes that counts what was read from it. */
    private class CountingStream(private val size: Long) : java.io.InputStream() {
        var served = 0L
        override fun read(): Int = if (served < size) 0.also { served++ } else -1
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (served >= size) return -1
            val n = minOf(len.toLong(), size - served).toInt()
            served += n
            return n
        }
    }

    /**
     * TASK-492 (4): the avatar picker read the whole source into the heap
     * (`readBytes`) before anything looked at it; attachments stop at their
     * ceiling (TASK-275). A source past it is too big, read one buffer past.
     */
    @Test
    fun an_oversized_avatar_source_is_too_big_without_a_full_read() {
        val ceiling = 1024 * 1024
        val big = CountingStream(64L * ceiling)
        assertTrue(encodeAvatar(big, cap, maxSourceBytes = ceiling) === AvatarEncoding.TooBig)
        assertTrue(
            "read ${big.served} B of a ${64L * ceiling} B source",
            big.served <= ceiling + DEFAULT_BUFFER_SIZE,
        )
    }

    @Test
    fun noise_still_becomes_an_avatar_under_the_cap() {
        var considered = 0
        for (seed in 1..5) {
            considered++
            val result = encodeAvatar(noisePng(256, seed), cap)
            assertTrue("seed $seed: expected Fits, got $result", result is AvatarEncoding.Fits)
            val bytes = (result as AvatarEncoding.Fits).bytes
            assertTrue("seed $seed: ${bytes.size} B > cap $cap", bytes.size <= cap)
            // The receiver path: `ImageAttachment.decodeInbound` is BitmapFactory.
            val decoded = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            assertNotNull("seed $seed: avatar bytes do not decode", decoded)
            assertTrue(decoded.width == decoded.height && decoded.width > 0)
        }
        assertTrue(considered == 5)
    }

    @Test
    fun unreadable_bytes_are_not_reported_as_too_big() {
        val result = encodeAvatar(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8), cap)
        assertTrue("got $result", result is AvatarEncoding.Unreadable)
    }
}
