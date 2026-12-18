// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.random.Random
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * TASK-830, the device's numbers for the large photo (opened full screen):
 * on the pictures pushed to [DIR] (the TASK-402 shots), plus a noise frame
 * as the worst case.
 *
 * Per picture, logged under [TAG]:
 * - the crop source, old decode (power of two under 2048) against the new
 *   one ([decodeForCrop]): size, bytes held, time;
 * - the centre square of the new source, encoded at every side of [SIDES]
 *   (never over the square) × quality, WebP and JPEG;
 * - what the app would keep from that square: the micro-avatar under
 *   [MICRO_CAP], the full photo ([encodeFullPhoto]) and the large one
 *   ([encodeLargePhoto]).
 *
 * Without pictures only the noise frame is measured. An instrument, run by
 * hand on the emulator, not a gate.
 */
@RunWith(AndroidJUnit4::class)
class LargePhotoDeviceMeasureTest {

    private fun bytes(frame: Bitmap, format: Bitmap.CompressFormat, quality: Int): Int {
        val out = ByteArrayOutputStream()
        frame.compress(format, quality, out)
        return out.size()
    }

    private fun measure(label: String, square: Bitmap) {
        for (side in SIDES.filter { it <= square.width }) {
            val frame = smoothScale(square, side)
            for (q in QUALITIES) {
                val webp = bytes(frame, ImageAttachment.webpFormat(), q)
                val jpeg = bytes(frame, Bitmap.CompressFormat.JPEG, q)
                Log.i(TAG, "MEASURE $label side=$side q=$q webp=$webp jpg=$jpeg")
            }
        }
        val micro = encodeAvatarSquare(square, MICRO_CAP)
        val microBytes = (micro as? AvatarEncoding.Fits)?.bytes?.size
        val full = encodeFullPhoto(square)
        val large = encodeLargePhoto(square)
        Log.i(
            TAG,
            "CHOSEN $label square=${square.width} micro=${microBytes ?: micro} " +
                "full=${full?.let { "${it.type} ${it.rung.side} q${it.rung.quality} ${it.bytes.size}" }} " +
                "large=${large?.let { "${it.type} ${it.rung.side} q${it.rung.quality} ${it.bytes.size}" }}",
        )
    }

    @Test
    fun large_photo_sizes_on_the_device() {
        // Without pictures the noise frame alone still gives the worst-case bound.
        val pictures = File(DIR).listFiles { f -> f.isFile }?.sortedBy { it.name }.orEmpty()
        Log.i(TAG, "PICTURES ${pictures.size} in $DIR")
        var measured = 0
        pictures.forEachIndexed { i, file ->
            val raw = file.readBytes()
            val t0 = SystemClock.elapsedRealtimeNanos()
            val old = ImageAttachment.decodeInbound(raw, CROP_SOURCE_MAX_EDGE) ?: return@forEachIndexed
            val t1 = SystemClock.elapsedRealtimeNanos()
            val picture = raw.inputStream().use { decodeForCrop(it) } ?: return@forEachIndexed
            val t2 = SystemClock.elapsedRealtimeNanos()
            Log.i(
                TAG,
                "SOURCE p${i + 1} file=${file.length()} B " +
                    "old=${old.width}x${old.height} ${old.allocationByteCount} B ${(t1 - t0) / 1_000_000} ms " +
                    "new=${picture.width}x${picture.height} ${picture.allocationByteCount} B ${(t2 - t1) / 1_000_000} ms",
            )
            val side = minOf(picture.width, picture.height).toFloat()
            val t3 = SystemClock.elapsedRealtimeNanos()
            val square = cutSquare(picture, 0, (picture.width - side) / 2f, (picture.height - side) / 2f, side)
            Log.i(TAG, "CUT p${i + 1} square=${square.width} ${square.allocationByteCount} B ${(SystemClock.elapsedRealtimeNanos() - t3) / 1_000_000} ms")
            measure("p${i + 1}", square)
            measured++
        }
        val random = Random(830)
        val noise = IntArray(NOISE_SIDE * NOISE_SIDE) { 0xFF000000.toInt() or random.nextInt(0x1000000) }
        measure("noise", Bitmap.createBitmap(noise, NOISE_SIDE, NOISE_SIDE, Bitmap.Config.ARGB_8888))
        Log.i(TAG, "MEASURED pictures=$measured of ${pictures.size}")
        assertTrue(measured == pictures.size)
    }

    private companion object {
        const val TAG = "LargePhotoMeasure"
        const val DIR = "/data/local/tmp/402"
        const val NOISE_SIDE = 1024

        /** `min_lxmf::MAX_AVATAR_BYTES` (`crates/min-lxmf/src/consts.rs`), what the FFI hands the crop screen. */
        const val MICRO_CAP = 208
        val SIDES = intArrayOf(1024, 896, 768, 640, 512)
        val QUALITIES = intArrayOf(75, 65, 55, 45)
    }
}
