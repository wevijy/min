// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.graphics.toArgb
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.decoder.Version
import com.google.zxing.qrcode.encoder.ByteMatrix
import com.google.zxing.qrcode.encoder.Encoder
import org.min.android.ui.theme.QrFinder
import org.min.android.ui.theme.QrInk
import org.min.android.ui.theme.QrLogoAccent
import org.min.android.ui.theme.QrLogoGround
import org.min.android.ui.theme.QrLogoMark
import org.min.android.ui.theme.QrPaper
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * TASK-397 (artboard `Card`): the contact-card QR in Min colours — paper
 * ground, rounded ink modules, finder squares in the finder tone and the
 * Min logo on a dark plate in the middle. The plate covers modules, so the
 * code is encoded at level H by default; `BrandedQrTest` reads every frame
 * back through zxing.
 *
 * Plain Kotlin over an ARGB array (one bulk `setPixels` on Android), so the
 * same raster is what the JVM test decodes. No quiet zone: the card box
 * around the image is paper and adds it. [level] and [logo] exist for the
 * test's control arms. [version] forces the QR version (zxing's
 * `QR_VERSION` hint); `null` lets the encoder pick the smallest that fits.
 */
internal fun brandedQrPixels(
    content: String,
    sizePx: Int,
    level: ErrorCorrectionLevel = ErrorCorrectionLevel.H,
    logo: Boolean = true,
    version: Int? = null,
): IntArray {
    val hints = version?.let { mapOf(EncodeHintType.QR_VERSION to it) }.orEmpty()
    return BrandedRaster(Encoder.encode(content, level, hints).matrix, sizePx, logo).pixels()
}

/**
 * TASK-414: the shape every frame of one animated QR shares. Each frame on
 * its own takes the smallest version it fits, so a short last frame came
 * out with fewer, larger modules and the code jumped in size on screen.
 * One loop, one [version] — the largest any frame needs; the encoder fills
 * the rest of a smaller frame with the standard pad codewords — and one
 * raster side [sidePx], a whole number of pixels per module.
 */
internal data class QrLoopShape(val version: Int, val sidePx: Int)

/** The [QrLoopShape] of [frames] in a raster of at most [maxPx] pixels. */
internal fun qrLoopShape(
    frames: List<String>,
    maxPx: Int,
    level: ErrorCorrectionLevel = ErrorCorrectionLevel.H,
): QrLoopShape {
    val version = frames.maxOf { Encoder.encode(it, level).version.versionNumber }
    val modules = Version.getVersionForNumber(version).dimensionForVersion
    return QrLoopShape(version, modules * max(1, maxPx / modules))
}

private class BrandedRaster(private val matrix: ByteMatrix, private val sizePx: Int, private val logo: Boolean) {
    private val n = matrix.width
    private val module = (sizePx / n).toFloat()
    private val origin = (sizePx - n * module) / 2f
    private val centre = sizePx / 2f
    private val plateHalf = n * module * LOGO_PLATE / 2f
    private val borderHalf = plateHalf + n * module * LOGO_BORDER

    private val paper = QrPaper.toArgb()
    private val ink = QrInk.toArgb()
    private val finder = QrFinder.toArgb()
    private val ground = QrLogoGround.toArgb()
    private val mark = QrLogoMark.toArgb()
    private val accent = QrLogoAccent.toArgb()

    fun pixels(): IntArray {
        val out = IntArray(sizePx * sizePx)
        for (y in 0 until sizePx) {
            for (x in 0 until sizePx) out[y * sizePx + x] = colourAt(x + 0.5f, y + 0.5f)
        }
        return out
    }

    private fun colourAt(x: Float, y: Float): Int {
        if (logo) logoColour(x, y)?.let { return it }
        val mx = ((x - origin) / module).toInt()
        val my = ((y - origin) / module).toInt()
        if (x < origin || y < origin || mx >= n || my >= n) return paper
        finderCorner(mx, my)?.let { (cx, cy) -> return finderColour(x - cx, y - cy) }
        if (matrix[mx, my].toInt() != 1) return paper
        val half = module * MODULE_FILL / 2f
        val inside = inRoundRect(
            x - (origin + (mx + 0.5f) * module),
            y - (origin + (my + 0.5f) * module),
            half,
            half * MODULE_ROUND,
        )
        return if (inside) ink else paper
    }

    /** The top-left pixel of the finder square that holds module ([mx], [my]), if any. */
    private fun finderCorner(mx: Int, my: Int): Pair<Float, Float>? {
        val left = mx < FINDER
        val top = my < FINDER
        val right = mx >= n - FINDER
        val bottom = my >= n - FINDER
        val col = when {
            left -> 0
            right -> n - FINDER
            else -> return null
        }
        val row = when {
            top -> 0
            bottom && left -> n - FINDER
            else -> return null
        }
        return (origin + col * module) to (origin + row * module)
    }

    /** A 7-module finder: a rounded ring and a rounded centre, in the finder tone. */
    private fun finderColour(dx: Float, dy: Float): Int {
        val c = FINDER * module / 2f
        val px = dx - c
        val py = dy - c
        val ring = inRoundRect(px, py, c, 2f * module) && !inRoundRect(px, py, c - module, 1.3f * module)
        val dot = inRoundRect(px, py, 1.5f * module, 0.9f * module)
        return if (ring || dot) finder else paper
    }

    /** The logo plate with its paper border; `null` outside it. */
    private fun logoColour(x: Float, y: Float): Int? {
        val px = x - centre
        val py = y - centre
        if (!inRoundRect(px, py, borderHalf, borderHalf * PLATE_ROUND)) return null
        if (!inRoundRect(px, py, plateHalf, plateHalf * PLATE_ROUND)) return paper
        // MinLogo in its viewBox 32, drawn over the inner LOGO_MARK of the plate.
        val scale = plateHalf * 2f * LOGO_MARK / VIEWBOX
        val vx = px / scale + VIEWBOX / 2f
        val vy = py / scale + VIEWBOX / 2f
        val r = STROKE / 2f
        return when {
            onPolyline(vx, vy, LEFT_STROKE, r) -> mark
            onPolyline(vx, vy, RIGHT_STROKE, r) -> accent
            else -> ground
        }
    }

    private companion object {
        const val FINDER = 7

        /** Share of a module an ink dot fills, and the share of its half that is rounded. */
        const val MODULE_FILL = 0.92f
        const val MODULE_ROUND = 0.55f

        /** Logo plate side and its paper border, as shares of the code width (artboard: 76 of 264). */
        const val LOGO_PLATE = 0.25f
        const val LOGO_BORDER = 0.02f
        const val PLATE_ROUND = 0.52f

        /** Share of the plate the mark spans. */
        const val LOGO_MARK = 0.78f

        /** MinLogo geometry (viewBox 32, stroke 2.4, round caps). */
        const val VIEWBOX = 32f
        const val STROKE = 2.4f
        val LEFT_STROKE = floatArrayOf(5f, 23f, 13f, 9f, 16f, 14f)
        val RIGHT_STROKE = floatArrayOf(16f, 14f, 19f, 9f, 27f, 23f)
    }
}

/** A point ([px], [py]) relative to the centre of a square of half side [half] and corner radius [r]. */
private fun inRoundRect(px: Float, py: Float, half: Float, r: Float): Boolean {
    val dx = max(abs(px) - (half - r), 0f)
    val dy = max(abs(py) - (half - r), 0f)
    if (abs(px) > half || abs(py) > half) return false
    return dx * dx + dy * dy <= r * r
}

/** Within [r] of the polyline [pts] (x0, y0, x1, y1, …): a stroke with round caps and joins. */
private fun onPolyline(x: Float, y: Float, pts: FloatArray, r: Float): Boolean {
    var i = 0
    while (i + 3 < pts.size) {
        if (segmentDistance(x, y, pts[i], pts[i + 1], pts[i + 2], pts[i + 3]) <= r) return true
        i += 2
    }
    return false
}

private fun segmentDistance(x: Float, y: Float, ax: Float, ay: Float, bx: Float, by: Float): Float {
    val vx = bx - ax
    val vy = by - ay
    val t = min(max(((x - ax) * vx + (y - ay) * vy) / (vx * vx + vy * vy), 0f), 1f)
    val dx = x - (ax + t * vx)
    val dy = y - (ay + t * vy)
    return sqrt(dx * dx + dy * dy)
}
