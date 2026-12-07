// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.animation.core.Animatable
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.ClipOp
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.addOutline
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.min.android.ui.theme.MinMotion

/**
 * TASK-658: a long press lifts the message out of the chat. While its
 * action sheet is open the bubble grows a little and casts a shadow, and the
 * rest of the chat dims around it — the dim has a hole the bubble's shape,
 * so the message the actions are about stays bright.
 *
 * The dim is drawn by the chat screen ([spotlightHost]), not by the sheet:
 * the sheet is its own window, and its scrim would cover the bubble too. The
 * message sheet therefore draws no scrim of its own.
 */
@Stable
class MessageSpotlight internal constructor(private val scope: CoroutineScope, private val dim: Color) {
    /** The message lifted now, or null. */
    var liftedId by mutableStateOf<String?>(null)
        private set

    /** Where each composed bubble sits; a lift needs it before any new layout pass. */
    private val bubbles = HashMap<String, Pair<LayoutCoordinates, Shape>>()
    private var host: LayoutCoordinates? = null
    private val progress = Animatable(0f)

    /** Lifts the message [id]: it arrives on the enter spec. */
    fun lift(id: String) {
        liftedId = id
        scope.launch { progress.animateTo(1f, MinMotion.enterSpec()) }
    }

    /** Lowers the lifted message; it lets go of it once settled. */
    fun drop() {
        scope.launch {
            progress.animateTo(0f, MinMotion.exitSpec())
            liftedId = null
        }
    }

    internal fun scaleOf(id: String): Float = if (id == liftedId) 1f + LIFT_SCALE * progress.value else 1f

    internal fun elevationOf(id: String): Float = if (id == liftedId) LIFT_ELEVATION_DP * progress.value else 0f

    internal fun place(id: String, coordinates: LayoutCoordinates, shape: Shape) {
        bubbles.values.removeAll { !it.first.isAttached }
        bubbles[id] = coordinates to shape
    }

    internal fun placeHost(coordinates: LayoutCoordinates) {
        host = coordinates
    }

    internal fun drawDim(scope: ContentDrawScope) = with(scope) {
        val p = progress.value
        if (p <= 0f || liftedId == null) return@with
        val color = dim.copy(alpha = dim.alpha * p)
        val hostCoords = host
        val placed = liftedId?.let { bubbles[it] }
        val bubbleCoords = placed?.first?.takeIf { it.isAttached }
        val bubbleShape = placed?.second
        if (hostCoords == null || bubbleCoords == null || bubbleShape == null || !hostCoords.isAttached) {
            drawRect(color)
            return@with
        }
        val box = hostCoords.localBoundingBoxOf(bubbleCoords, clipBounds = false)
        // The hole grows with the bubble, about its centre.
        val grown = box.size * (1f + LIFT_SCALE * p)
        val hole = Path().apply {
            addOutline(bubbleShape.createOutline(grown, layoutDirection, this@with))
            translate(box.center - Offset(grown.width / 2, grown.height / 2))
        }
        clipPath(hole, ClipOp.Difference) { drawRect(color) }
    }
}

/** How much a lifted bubble grows: noticeable, not a jump. */
private const val LIFT_SCALE = 0.04f

/** The shadow under a lifted bubble, in dp. */
private const val LIFT_ELEVATION_DP = 8f

/** A [MessageSpotlight] for one chat screen; its dim is the sheets' scrim. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun rememberMessageSpotlight(): MessageSpotlight {
    val scope = rememberCoroutineScope()
    val dim = BottomSheetDefaults.ScrimColor
    return remember(scope, dim) { MessageSpotlight(scope, dim) }
}

/** The screen that dims around a lifted message: draws [spotlight]'s dim over its content. */
fun Modifier.spotlightHost(spotlight: MessageSpotlight): Modifier = this
    .onGloballyPositioned { spotlight.placeHost(it) }
    .drawWithContent {
        drawContent()
        spotlight.drawDim(this)
    }

/**
 * The bubble [id] of [shape] that [spotlight] can lift: it reports where it
 * sits, then grows and casts its shadow while lifted.
 */
internal fun Modifier.liftable(spotlight: MessageSpotlight?, id: String, shape: Shape): Modifier {
    if (spotlight == null) return this
    return this
        .onGloballyPositioned { spotlight.place(id, it, shape) }
        .graphicsLayer {
            val s = spotlight.scaleOf(id)
            scaleX = s
            scaleY = s
            transformOrigin = TransformOrigin.Center
            shadowElevation = spotlight.elevationOf(id).dp.toPx()
            this.shape = shape
            clip = false
        }
}
