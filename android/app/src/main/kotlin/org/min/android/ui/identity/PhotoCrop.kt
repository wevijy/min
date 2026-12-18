// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import kotlin.math.max
import kotlin.math.min

/** The deepest zoom of the crop, as a multiple of the picture just covering the circle. */
const val CROP_ZOOM_MAX = 5f

/** The square the crop takes, in the turned picture's pixels. */
data class CropSquare(val left: Float, val top: Float, val side: Float)

/**
 * TASK-402: the framing of the profile photo on the crop screen.
 *
 * The picture (its pixel size, turned by [quarterTurns] × 90°) is drawn
 * with its centre at the circle's centre plus [offset], scaled by [scale]
 * (viewport px per picture px). The circle of diameter `circle` always lies
 * inside the picture: the scale never goes below the one where the
 * picture's short side covers the circle, and the pan stops where an edge
 * of the picture meets the circle. So [square] is inside the picture at any
 * zoom and drag. Not `ZoomState` of the viewer: there the picture is fitted
 * and may leave the screen bare, here it must cover the circle.
 */
@Stable
class CropState(private val source: Size) {
    var scale by mutableFloatStateOf(0f)
        private set
    var offset by mutableStateOf(Offset.Zero)
        private set

    /** Quarter turns, negative = counter-clockwise; the picture's size swaps on an odd one. */
    var quarterTurns by mutableIntStateOf(0)
        private set

    private var circle = 0f

    /** The picture's size as it stands after the turns. */
    val turned: Size get() = if (quarterTurns % 2 == 0) source else Size(source.height, source.width)

    private val minScale: Float
        get() = if (circle <= 0f || turned.minDimension <= 0f) 0f else circle / turned.minDimension

    /** The circle's diameter in viewport px; a new layout keeps the framing inside. */
    fun layout(circle: Float) {
        this.circle = circle
        scale = if (scale <= 0f) minScale else scale.coerceIn(minScale, minScale * CROP_ZOOM_MAX)
        offset = clamp(offset, scale)
    }

    /** One step of a pinch or a drag; [centroid] is relative to the circle's centre and stays on its point. */
    fun transform(centroid: Offset, pan: Offset, zoom: Float) {
        if (scale <= 0f || !zoom.isFinite() || zoom <= 0f) return
        val next = (scale * zoom).coerceIn(minScale, minScale * CROP_ZOOM_MAX)
        // The picture point under c is (c - offset) / scale from its centre.
        val moved = centroid - (centroid - offset) * (next / scale) + pan
        scale = next
        offset = clamp(moved, next)
    }

    /** Turn the picture a quarter counter-clockwise and frame it afresh. */
    fun turnLeft() {
        quarterTurns -= 1
        scale = minScale
        offset = Offset.Zero
    }

    /** The square inside the circle, in the turned picture's pixels. */
    fun square(): CropSquare {
        val size = turned
        if (scale <= 0f) {
            val side = size.minDimension
            return CropSquare((size.width - side) / 2f, (size.height - side) / 2f, side)
        }
        val side = min(circle / scale, size.minDimension)
        val cx = size.width / 2f - offset.x / scale
        val cy = size.height / 2f - offset.y / scale
        // The clamp keeps the square inside; this only absorbs float drift.
        val left = (cx - side / 2f).coerceIn(0f, size.width - side)
        val top = (cy - side / 2f).coerceIn(0f, size.height - side)
        return CropSquare(left, top, side)
    }

    private fun clamp(o: Offset, s: Float): Offset {
        if (!o.x.isFinite() || !o.y.isFinite()) return Offset.Zero
        val size = turned
        val maxX = max(0f, (size.width * s - circle) / 2f)
        val maxY = max(0f, (size.height * s - circle) / 2f)
        return Offset(o.x.coerceIn(-maxX, maxX) + 0f, o.y.coerceIn(-maxY, maxY) + 0f)
    }
}
