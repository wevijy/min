// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.graphics.toArgb
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.detector.Detector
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
 *
 * TASK-414: every frame of one card is drawn at one QR version and one
 * width, a whole number of pixels per module, so the code on screen does
 * not jump between frames. Read off the raster: zxing's detector gives the
 * module count, the dark-pixel box gives the drawn width.
 */
class BrandedQrTest {

    private val size = 640

    private fun largestCardFrames(): List<String> = IntroQr.frames(Random(8).nextBytes(7058 + 64))

    /** A card whose last frame holds a 30 B tail: the frame most likely to want a smaller version. */
    private fun shortTailFrames(): List<String> = IntroQr.frames(Random(9).nextBytes(16 * IntroQr.CHUNK_BYTES + 30))

    /** The raster on the paper margin the card box adds (board `Show2`: 14 dp around 322 dp). */
    private fun paperBitmap(pixels: IntArray, rasterSide: Int): BinaryBitmap {
        val margin = rasterSide * 14 / 322
        val side = rasterSide + 2 * margin
        val out = IntArray(side * side) { QrPaper.toArgb() }
        for (y in 0 until rasterSide) {
            pixels.copyInto(out, (y + margin) * side + margin, y * rasterSide, (y + 1) * rasterSide)
        }
        return BinaryBitmap(HybridBinarizer(RGBLuminanceSource(side, side, out)))
    }

    private fun read(pixels: IntArray, rasterSide: Int = size): String =
        QRCodeReader().decode(paperBitmap(pixels, rasterSide), mapOf(DecodeHintType.TRY_HARDER to true)).text

    /** Modules across the code, as zxing's detector finds them on the raster. */
    private fun modulesOnRaster(pixels: IntArray, rasterSide: Int): Int =
        Detector(paperBitmap(pixels, rasterSide).blackMatrix).detect(mapOf(DecodeHintType.TRY_HARDER to true)).bits.width

    /** Width of the drawn code: the span of columns holding any non-paper pixel. */
    private fun drawnWidth(pixels: IntArray, rasterSide: Int): Int {
        val paper = QrPaper.toArgb()
        val columns = (0 until rasterSide).filter { x -> (0 until rasterSide).any { y -> pixels[y * rasterSide + x] != paper } }
        return columns.last() - columns.first() + 1
    }

    private fun assertOneShape(card: String, frames: List<String>) {
        val shape = qrLoopShape(frames, size)
        val modules = frames.map { modulesOnRaster(brandedQrPixels(it, shape.sidePx, version = shape.version), shape.sidePx) }
        val widths = frames.map { drawnWidth(brandedQrPixels(it, shape.sidePx, version = shape.version), shape.sidePx) }
        println("QR_LOOP_SHAPE $card frames=${frames.size} version=${shape.version} side=${shape.sidePx} modules=$modules widths=$widths")
        assertEquals("$card: frames measured", frames.size, modules.size)
        assertEquals("$card: modules per frame $modules", 1, modules.toSet().size)
        assertEquals("$card: drawn width per frame $widths", 1, widths.toSet().size)
        assertEquals("$card: ${shape.sidePx} px is not a whole number of pixels per module", 0, shape.sidePx % modules.first())
        assertEquals("$card: the code does not fill the raster", shape.sidePx, widths.first())
        assertTrue("$card: raster ${shape.sidePx} px over the asked $size", shape.sidePx <= size)
    }

    @Test
    fun every_frame_of_a_card_draws_at_one_version_and_one_width() {
        assertOneShape("largest card", largestCardFrames())
        assertOneShape("short tail", shortTailFrames())
    }

    @Test
    fun every_frame_reads_back_at_the_shared_version() {
        for (frames in listOf(largestCardFrames(), shortTailFrames())) {
            val shape = qrLoopShape(frames, size)
            for ((i, f) in frames.withIndex()) {
                assertEquals("frame $i of ${frames.size}", f, read(brandedQrPixels(f, shape.sidePx, version = shape.version), shape.sidePx))
            }
        }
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
