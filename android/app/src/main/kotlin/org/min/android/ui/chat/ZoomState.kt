// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.geometry.center
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/** The deepest zoom of the image viewer, as a multiple of the fitted picture. */
const val ZOOM_MAX = 5f

/** Where a double tap zooms to (the board shows about 2.6×). */
const val ZOOM_DOUBLE_TAP = 2.5f

/** Below this the picture counts as fitted: float drift of a pinch back to 1×. */
private const val ZOOM_EPSILON = 0.01f

/** A scale and a pan the viewer can snap or animate to. */
data class ZoomTarget(val scale: Float, val offset: Offset) {
    fun lerp(to: ZoomTarget, fraction: Float): ZoomTarget = ZoomTarget(
        scale = scale + (to.scale - scale) * fraction,
        offset = offset + (to.offset - offset) * fraction,
    )
}

/**
 * TASK-415: the zoom and pan of the full-screen image viewer, and the
 * vertical swipe that closes it.
 *
 * The picture is drawn fitted to the viewport (`ContentScale.Fit`) and then
 * scaled by [scale] about the viewport centre and moved by [offset]. Scale
 * stays in `1..ZOOM_MAX`; the pan stops where an edge of the picture meets
 * the edge of the screen, and a side that fits the screen does not pan at
 * all. Gestures pass pointer positions in viewport coordinates.
 */
@Stable
class ZoomState {
    var scale by mutableFloatStateOf(1f)
        private set
    var offset by mutableStateOf(Offset.Zero)
        private set

    /** How far a swipe at fit has moved the picture up (negative) or down. */
    var dismissDrag by mutableFloatStateOf(0f)
        private set

    private var viewport = Size.Zero
    private var fitted = Size.Zero

    val zoomed: Boolean get() = scale > 1f + ZOOM_EPSILON

    /** The viewport and the picture's own size; a new layout (rotation) re-clamps the pan. */
    fun layout(viewport: Size, content: Size) {
        this.viewport = viewport
        fitted = if (content.width <= 0f || content.height <= 0f) {
            Size.Zero
        } else {
            val k = min(viewport.width / content.width, viewport.height / content.height)
            Size(content.width * k, content.height * k)
        }
        offset = clamp(offset, scale)
    }

    /** One step of a pinch or a pan: the point under [centroid] stays under it. */
    fun transform(centroid: Offset, pan: Offset, zoom: Float) {
        val next = (scale * zoom).coerceIn(1f, ZOOM_MAX)
        val c = centroid - viewport.center
        // A viewport point c shows the fitted picture point (c - offset) / scale.
        val moved = c - (c - offset) * (next / scale) + pan
        scale = next
        offset = clamp(moved, next)
    }

    /** A double tap zooms in at the tap, or back out to fit when zoomed. */
    fun doubleTapTarget(at: Offset): ZoomTarget {
        if (zoomed) return ZoomTarget(1f, Offset.Zero)
        val c = at - viewport.center
        return ZoomTarget(ZOOM_DOUBLE_TAP, clamp(c - (c - offset) * (ZOOM_DOUBLE_TAP / scale), ZOOM_DOUBLE_TAP))
    }

    fun snapTo(target: ZoomTarget) {
        scale = target.scale.coerceIn(1f, ZOOM_MAX)
        offset = clamp(target.offset, scale)
    }

    /** A vertical swipe at fit; a zoomed picture pans instead. */
    fun drag(dy: Float) {
        if (zoomed) return
        dismissDrag += dy
    }

    /** The swipe's settle animation. */
    fun dragTo(value: Float) {
        dismissDrag = value
    }

    fun shouldDismiss(thresholdPx: Float): Boolean = abs(dismissDrag) > thresholdPx

    private fun clamp(o: Offset, s: Float): Offset {
        // A NaN passes `coerceIn` and draws nothing, for good: every later
        // target is interpolated from it. The gesture loop no longer sends
        // one (`follow`); this is the second line.
        if (!o.x.isFinite() || !o.y.isFinite()) return Offset.Zero
        val maxX = max(0f, (fitted.width * s - viewport.width) / 2f)
        val maxY = max(0f, (fitted.height * s - viewport.height) / 2f)
        // `+ 0f` turns -0.0 into 0.0: Offset compares its packed bits, and a
        // side that cannot pan must read as exactly zero.
        return Offset(o.x.coerceIn(-maxX, maxX) + 0f, o.y.coerceIn(-maxY, maxY) + 0f)
    }
}
