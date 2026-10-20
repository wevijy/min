// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.graphics.toArgb
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.Encoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.qr.IntroQr
import org.min.android.ui.theme.QrFinder
import org.min.android.ui.theme.QrLogoGround
import org.min.android.ui.theme.QrPaper
import kotlin.random.Random

/**
 * TASK-397: the contact card QR in Min colours with the logo in the middle.
 * The logo covers modules, so the code is encoded at level H; the
 * instrument is zxing reading the branded raster back, the way the camera
 * reads it off the other phone's screen.
 *
 * Pre-registered: every frame of the largest card (7058 B fixed + 64 B
 * name) reads back to itself at H within version 23 (TASK-414: 17 frames
 * of 420 B, was 15 of 500 B within 25); the same raster at
 * level L does not read — the logo really erases data, so H is what
 * carries it.
 */
class BrandedQrTest {

    private val size = 640

    private fun largestCardFrames(): List<String> = IntroQr.frames(Random(8).nextBytes(7058 + 64))

    /** The raster on the paper margin the card box adds (18 dp of 264 dp). */
    private fun withPaperMargin(pixels: IntArray): Triple<IntArray, Int, Int> {
        val margin = size * 18 / 264
        val side = size + 2 * margin
        val out = IntArray(side * side) { QrPaper.toArgb() }
        for (y in 0 until size) pixels.copyInto(out, (y + margin) * side + margin, y * size, (y + 1) * size)
        return Triple(out, side, side)
    }

    private fun read(pixels: IntArray): String {
        val (padded, w, h) = withPaperMargin(pixels)
        val bitmap = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(w, h, padded)))
        return QRCodeReader().decode(bitmap, mapOf(DecodeHintType.TRY_HARDER to true)).text
    }

    @Test
    fun every_frame_of_the_largest_card_reads_back_from_the_branded_raster() {
        val frames = largestCardFrames()
        for ((i, f) in frames.withIndex()) {
            assertEquals("frame $i", f, read(brandedQrPixels(f, size)))
        }
    }

    @Test
    fun a_frame_fits_version_23_at_level_h() {
        val frames = largestCardFrames()
        assertEquals("frames of the largest card", 17, frames.size)
        for (f in frames) {
            val v = Encoder.encode(f, ErrorCorrectionLevel.H).version.versionNumber
            assertTrue("version $v of ${f.length} characters", v <= 23)
        }
    }

    @Test
    fun the_raster_carries_the_logo_and_the_finder_colour() {
        val pixels = brandedQrPixels(largestCardFrames().first(), size)
        assertEquals("centre is the logo ground", QrLogoGround.toArgb(), pixels[size / 2 * size + size / 2])
        assertTrue("finder colour present", pixels.any { it == QrFinder.toArgb() })
    }

    /**
     * The control: without level H the logo is fatal, so the test above
     * measures H. Its own control: the same level-L raster without the logo
     * reads, so what breaks it is the logo and not the renderer.
     */
    @Test
    fun the_same_logo_at_level_l_does_not_read() {
        // TASK-414: at 420 B frames a frame at L may land where the logo
        // happens to spare it (the first one does), so the control asks
        // whether the logo breaks any frame of the card, not one chosen
        // in advance.
        val frames = largestCardFrames()
        for (f in frames) {
            assertEquals("level L without the logo", f, read(brandedQrPixels(f, size, ErrorCorrectionLevel.L, logo = false)))
        }
        val broken = frames.count { f ->
            try {
                read(brandedQrPixels(f, size, ErrorCorrectionLevel.L))
                false
            } catch (_: ReaderException) {
                true
            }
        }
        println("LEVEL_L_BROKEN_BY_LOGO $broken of ${frames.size}")
        assertTrue("level L read through the logo on every frame — the logo erases nothing", broken > 0)
    }
}
