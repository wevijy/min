// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.core.animate
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.awaitHorizontalTouchSlopOrCancellation
import androidx.compose.foundation.gestures.horizontalDrag
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChange
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.min.android.ui.theme.MinMotion

/**
 * TASK-656: a surface that follows a horizontal drag in the direction it owns
 * and gives every other drag away.
 *
 * [offset] is in the layout's direction: positive is toward the end edge
 * (right in LTR, left in RTL), so a surface states its rule once for both.
 */
@Stable
abstract class OneWaySwipe(private val scope: CoroutineScope) {
    /** How far the surface has moved, in px toward the end edge. */
    var offset by mutableFloatStateOf(0f)
        private set

    /** Whether this surface takes a drag that passed touch slop by [overSlop] px. */
    abstract fun takes(overSlop: Float): Boolean

    /** The offset after a drag of [delta] px from [current]; clamp here. */
    abstract fun next(current: Float, delta: Float): Float

    /** Where the surface comes to rest when the finger lifts at [offset]. */
    abstract fun restAt(offset: Float): Float

    internal fun dragBy(delta: Float) {
        offset = next(offset, delta)
    }

    internal fun release() {
        settle(restAt(offset))
    }

    /** Animates the surface to [target] on the state spec (no bounce). */
    fun settle(target: Float) {
        scope.launch {
            animate(offset, target, animationSpec = MinMotion.state()) { value, _ -> offset = value }
        }
    }
}

/**
 * Feeds [swipe] the horizontal drags it [OneWaySwipe.takes]. A declined drag
 * is not consumed, so the parent's detector (the tab pager) gets it; vertical
 * motion never reaches here, the slop awaited is horizontal only.
 *
 * Nothing here calls `systemGestureExclusion`: a swipe that starts in the
 * edge zone of the screen is the system's back gesture, before this sees it.
 */
fun Modifier.oneWaySwipe(swipe: OneWaySwipe, rtl: Boolean): Modifier = pointerInput(swipe, rtl) {
    val sign = if (rtl) -1f else 1f
    awaitEachGesture {
        val down = awaitFirstDown(requireUnconsumed = false)
        val start = awaitHorizontalTouchSlopOrCancellation(down.id) { change, over ->
            if (swipe.takes(over * sign)) {
                change.consume()
                swipe.dragBy(over * sign)
            }
        }
        if (start != null) {
            horizontalDrag(start.id) { change ->
                swipe.dragBy(change.positionChange().x * sign)
                change.consume()
            }
            swipe.release()
        }
    }
}
