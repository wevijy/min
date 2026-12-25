// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.graphics.toArgb
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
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
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.floor
import kotlin.math.sin
import kotlin.random.Random

/**
 * TASK-397: the contact card QR in Min colours with the logo in the middle.
 * The logo covers modules, so the code is encoded at level M; the
 * instrument is zxing reading the branded raster back, the way the camera
 * reads it off the other phone's screen.
 *
 * Pre-registered: every frame of the largest card (7090 B fixed + 64 B
 * name) reads back to itself at M within version 16 (TASK-414: frames
 * of 420 B, 18 of them since TASK-595; TASK-883: level M, was H within
 * version 23); the same raster at level L does not read — the logo really
 * erases data, so M is what carries it.
 *
 * TASK-414: every frame of one card is drawn at one QR version and one
 * width, a whole number of pixels per module, so the code on screen does
 * not jump between frames. Read off the raster: zxing's detector gives the
 * module count, the dark-pixel box gives the drawn width.
 */
class BrandedQrTest {

    private val size = 640

    private fun largestCardFrames(): List<String> = IntroQr.frames(Random(8).nextBytes(7090 + 64))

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

    /**
     * TASK-524: what the card scanner reads — `CardScanner`'s
     * `DefaultDecoderFactory(listOf(QR_CODE))` builds a `MultiFormatReader`
     * limited to QR over a `HybridBinarizer`, without `TRY_HARDER` (seen in
     * the 4.3.0 bytecode); `null` when it reads nothing. Kept apart from the
     * app's own read-back, with this test's paper margin, so the two do not
     * share a mistake.
     */
    private fun scannerRead(pixels: IntArray, rasterSide: Int): String? = scannerDecode(paperBitmap(pixels, rasterSide))

    private fun scannerDecode(picture: BinaryBitmap): String? = try {
        val reader = MultiFormatReader().apply { setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE))) }
        reader.decodeWithState(picture).text
    } catch (_: ReaderException) {
        null
    }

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

    /**
     * TASK-524: a card assembles only from all of its frames, so one frame
     * the scanner cannot read off a clean raster is a card that never
     * assembles. Seed 180 of 7090 + 64 random bytes (`Random(seed)`) has
     * one, frame 1, at the encoder's own mask: the only such card of seeds
     * 0..199 at level M (TASK-883; at level H there were 18). The loop draws each frame read back and, failing that,
     * with another mask; every frame then reads, at the loop's one version
     * and one width.
     */
    @Test
    fun every_card_frame_decodes_from_its_own_raster() {
        for (seed in listOf(180)) {
            val frames = IntroQr.frames(Random(seed).nextBytes(7090 + 64))
            val shape = qrLoopShape(frames, size)
            val atEncodersMask = frames.indices.filter { i ->
                scannerRead(brandedQrPixels(frames[i], shape.sidePx, version = shape.version), shape.sidePx) != frames[i]
            }
            assertTrue("control: card $seed has a frame the encoder's mask leaves unreadable", atEncodersMask.isNotEmpty())

            val drawn = frames.map { readableFramePixels(it, shape) }
            val unread = frames.indices.filter { scannerRead(drawn[it], shape.sidePx) != frames[it] }
            println("QR_SELF_READ card=$seed unread_at_encoders_mask=$atEncodersMask unread_drawn=$unread")
            assertEquals("card $seed: frames the scanner cannot read", emptyList<Int>(), unread)

            val modules = drawn.map { modulesOnRaster(it, shape.sidePx) }.toSet()
            val widths = drawn.map { drawnWidth(it, shape.sidePx) }.toSet()
            assertEquals("card $seed: modules per frame", setOf(VERSION_16_MODULES), modules)
            assertEquals("card $seed: drawn width per frame", setOf(shape.sidePx), widths)
        }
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
        // The loop's one version: a short last frame on its own would be so
        // small a code that the logo covers what M cannot repair.
        val version = qrLoopShape(frames, size).version
        for ((i, f) in frames.withIndex()) {
            assertEquals("frame $i", f, read(brandedQrPixels(f, size, version = version)))
        }
    }

    @Test
    fun a_frame_fits_version_16_at_level_m() {
        val frames = largestCardFrames()
        assertEquals("frames of the largest card", 18, frames.size)
        for (f in frames) {
            val v = Encoder.encode(f, ErrorCorrectionLevel.M).version.versionNumber
            assertTrue("version $v of ${f.length} characters", v <= 16)
        }
    }

    @Test
    fun the_raster_carries_the_logo_and_the_finder_colour() {
        val pixels = brandedQrPixels(largestCardFrames().first(), size)
        assertEquals("centre is the logo ground", QrLogoGround.toArgb(), pixels[size / 2 * size + size / 2])
        assertTrue("finder colour present", pixels.any { it == QrFinder.toArgb() })
    }

    /**
     * The control: without level M the logo is fatal, so the test above
     * measures M. Its own control: the same level-L raster without the logo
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

    /**
     * TASK-883: a camera a little out of focus still reads the frames. The
     * Redmi Note 8 Pro caught 26 of ~140 frames off a Pixel 6a at level H.
     * The look: the code 600 px wide in the picture, turned by 4 degrees,
     * blurred by 1 px, with sensor noise. Control: at level H most of the
     * frames are lost in the same look. Calibrated on the PC; how a real
     * camera gains is measured on the phones (TASK-883).
     */
    @Test
    fun a_slightly_blurred_frame_still_reads() {
        val frames = largestCardFrames()
        fun readAt(level: ErrorCorrectionLevel, seed: Int): Int {
            val shape = qrLoopShape(frames, size, level)
            val noise = Random(seed)
            return frames.count { f ->
                val raster = brandedQrPixels(f, shape.sidePx, level, version = shape.version)
                val (picture, side) = blurredLook(raster, shape.sidePx, noise)
                scannerDecode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(side, side, picture)))) == f
            }
        }
        val seeds = 1..4
        val shown = frames.size * seeds.count()
        val now = seeds.sumOf { readAt(CARD_QR_LEVEL, it) }
        val before = seeds.sumOf { readAt(ErrorCorrectionLevel.H, it) }
        println("QR_BLURRED now=$now level_h=$before of $shown")
        assertTrue("read $now of $shown blurred frames", now >= shown * 9 / 10)
        assertTrue("control: level H read $before of $shown", before < shown / 2)
    }

    /** [raster] as a camera slightly out of focus sees it, and the picture's side. */
    private fun blurredLook(raster: IntArray, rasterSide: Int, noise: Random): Pair<IntArray, Int> {
        val side = 1_000
        val scale = rasterSide / 600.0
        val (cos, sin) = Math.toRadians(4.0).let { cos(it) to sin(it) }
        fun luminance(c: Int) = 0.299 * (c shr 16 and 255) + 0.587 * (c shr 8 and 255) + 0.114 * (c and 255)
        val sharp = DoubleArray(side * side) { i ->
            val u = i % side + 0.5 - side / 2
            val v = i / side + 0.5 - side / 2
            val x = floor((u * cos - v * sin) * scale + rasterSide / 2.0).toInt()
            val y = floor((u * sin + v * cos) * scale + rasterSide / 2.0).toInt()
            if (x in 0 until rasterSide && y in 0 until rasterSide) luminance(raster[y * rasterSide + x]) else 245.0
        }
        val kernel = DoubleArray(11) { exp(-(it - 5.0) * (it - 5.0) / (2 * 1.0 * 1.0)) }.let { k -> k.map { it / k.sum() } }
        fun blur(src: DoubleArray, dx: Int, dy: Int) = DoubleArray(side * side) { i ->
            kernel.indices.sumOf { k ->
                val x = (i % side + (k - 5) * dx).coerceIn(0, side - 1)
                val y = (i / side + (k - 5) * dy).coerceIn(0, side - 1)
                kernel[k] * src[y * side + x]
            }
        }
        val soft = blur(blur(sharp, 1, 0), 0, 1)
        val grain = java.util.Random(noise.nextLong())
        val picture = IntArray(side * side) { i ->
            val grey = (40 + soft[i] * 0.7 + grain.nextGaussian() * 7).toInt().coerceIn(0, 255)
            (255 shl 24) or grey * 0x010101
        }
        return picture to side
    }

    private companion object {
        /** Modules across a version 16 code, the version the largest card's loop shares. */
        const val VERSION_16_MODULES = 81
    }
}
