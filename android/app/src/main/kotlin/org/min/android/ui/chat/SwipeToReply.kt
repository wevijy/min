// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.offset
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import org.min.android.ui.components.OneWaySwipe
import org.min.android.ui.components.oneWaySwipe
import org.min.android.ui.theme.MinSpacing
import kotlin.math.roundToInt

/**
 * TASK-656: whether a bubble dragged [towardStartPx] toward the start edge
 * (left in LTR) answers with a reply when the finger lifts.
 */
internal fun swipeReplies(towardStartPx: Float, thresholdPx: Float): Boolean = towardStartPx >= thresholdPx

/** The bubble's offset after a drag: toward the start only, no further than [maxPx]. */
internal fun replyDrag(currentPx: Float, deltaPx: Float, maxPx: Float): Float =
    (currentPx + deltaPx).coerceIn(-maxPx, 0f)

/** Past this the release replies; the haptic tick marks the crossing. */
private val REPLY_THRESHOLD = 64.dp

/** The bubble goes no further than this; the reply icon shows in the gap. */
private val REPLY_MAX = 96.dp
private val REPLY_ICON = 24.dp

/**
 * TASK-656: drag a bubble toward the start edge and let go past
 * [REPLY_THRESHOLD] — the same reply the bubble's menu sets ([onReply]).
 * Telegram's direction: toward the start, so the system back gesture (from
 * the start edge, toward the end) and this never pull the same way.
 */
internal class ReplySwipe(
    scope: CoroutineScope,
    val thresholdPx: Float,
    private val maxPx: Float,
) : OneWaySwipe(scope) {
    var onReply: () -> Unit = {}
    var onArmed: () -> Unit = {}

    override fun takes(overSlop: Float): Boolean = overSlop < 0f || offset < 0f

    override fun next(current: Float, delta: Float): Float {
        val moved = replyDrag(current, delta, maxPx)
        if (!swipeReplies(-current, thresholdPx) && swipeReplies(-moved, thresholdPx)) onArmed()
        return moved
    }

    override fun restAt(offset: Float): Float {
        if (swipeReplies(-offset, thresholdPx)) onReply()
        return 0f
    }
}

/** A [ReplySwipe] for a bubble, or null when the bubble offers no reply. */
@Composable
internal fun rememberReplySwipe(onReply: (() -> Unit)?): ReplySwipe? {
    if (onReply == null) return null
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current
    val haptic = LocalHapticFeedback.current
    val reply by rememberUpdatedState(onReply)
    return remember(scope, density) {
        with(density) { ReplySwipe(scope, REPLY_THRESHOLD.toPx(), REPLY_MAX.toPx()) }
    }.apply {
        this.onReply = { reply() }
        onArmed = { haptic.performHapticFeedback(HapticFeedbackType.GestureThresholdActivate) }
    }
}

/**
 * The bubble row follows [swipe]; the reply [icon] fades in at the end edge
 * as the drag nears the threshold. No-op without a swipe.
 */
internal fun Modifier.replySwipe(swipe: ReplySwipe?, icon: Painter, tint: Color, rtl: Boolean): Modifier {
    if (swipe == null) return this
    return drawBehind {
        val progress = (-swipe.offset / swipe.thresholdPx).coerceIn(0f, 1f)
        if (progress > 0f) {
            val side = REPLY_ICON.toPx()
            val inset = MinSpacing.s16.toPx()
            val x = if (rtl) inset else size.width - side - inset
            translate(left = x, top = (size.height - side) / 2) {
                with(icon) { draw(Size(side, side), alpha = progress, colorFilter = ColorFilter.tint(tint)) }
            }
        }
    }
        .offset { IntOffset(swipe.offset.roundToInt(), 0) }
        .oneWaySwipe(swipe, rtl)
}
