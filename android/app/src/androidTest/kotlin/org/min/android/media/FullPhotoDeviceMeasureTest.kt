// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.random.Random
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * TASK-402 AC #2, the device's numbers: the full photo's size by the
 * Android encoder, on the pictures pushed to [DIR] (`adb push`), plus a
 * noise frame as the worst case. Each picture is decoded as the crop screen
 * decodes it ([decodeForCrop]), its centre square cut ([cutSquare]), then
 * every rung of [fullPhotoLadder] is encoded both ways and logged under
 * [TAG]; last, the rung [encodeFullPhoto] takes. Skipped without pictures:
 * an instrument, run by hand on the emulator, not a gate.
 */
@RunWith(AndroidJUnit4::class)
class FullPhotoDeviceMeasureTest {

    private fun bytes(frame: Bitmap, format: Bitmap.CompressFormat, quality: Int): Int {
        val out = ByteArrayOutputStream()
        frame.compress(format, quality, out)
        return out.size()
    }

    private fun measure(label: String, square: Bitmap) {
        for (rung in fullPhotoLadder()) {
            val frame = smoothScale(square, rung.side)
            val webp = bytes(frame, ImageAttachment.webpFormat(), rung.quality)
            val jpeg = bytes(frame, Bitmap.CompressFormat.JPEG, rung.quality)
            Log.i(TAG, "MEASURE $label side=${rung.side} q=${rung.quality} webp=$webp jpg=$jpeg")
        }
        val photo = encodeFullPhoto(square)
        Log.i(
            TAG,
            "CHOSEN $label " + (photo?.let { "${it.type} side=${it.rung.side} q=${it.rung.quality} bytes=${it.bytes.size}" } ?: "none"),
        )
    }

    @Test
    fun full_photo_sizes_on_the_device() {
        val pictures = File(DIR).listFiles { f -> f.isFile }?.sortedBy { it.name }.orEmpty()
        assumeTrue("no pictures in $DIR", pictures.isNotEmpty())
        var measured = 0
        pictures.forEachIndexed { i, file ->
            val picture = file.inputStream().use { decodeForCrop(it) } ?: return@forEachIndexed
            val side = minOf(picture.width, picture.height).toFloat()
            val square = cutSquare(picture, 0, (picture.width - side) / 2f, (picture.height - side) / 2f, side)
            Log.i(TAG, "PICTURE p${i + 1} source=${file.length()} B decoded=${picture.width}x${picture.height}")
            measure("p${i + 1}", square)
            measured++
        }
        val random = Random(402)
        val noise = IntArray(NOISE_SIDE * NOISE_SIDE) { 0xFF000000.toInt() or random.nextInt(0x1000000) }
        measure("noise", Bitmap.createBitmap(noise, NOISE_SIDE, NOISE_SIDE, Bitmap.Config.ARGB_8888))
        Log.i(TAG, "MEASURED pictures=$measured of ${pictures.size}")
        assertTrue(measured == pictures.size)
    }

    private companion object {
        const val TAG = "FullPhotoMeasure"
        const val DIR = "/data/local/tmp/402"
        const val NOISE_SIDE = 512
    }
}
