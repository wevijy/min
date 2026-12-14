// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.lazy.LazyItemScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.zIndex
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.abs

/**
 * TASK-186: durations of Min's motion. Call sites take a token from here,
 * never a `tween(<ms>)` of their own. Values come from `site/prototype/app.css`.
 *
 * Direction (`min-ui`): fast but not abrupt, no bounce. Looping motion
 * ([PULSE_MS], [RADAR_MS]) runs only where it carries state and stops when
 * the system removes animations (`ui/components/ReduceMotion.kt`).
 *
 * TASK-605 — which token for which case (rules: `mobile-ui`
 * `compose-correctness.md` §Motion checks):
 * - a control changes state, a value moves, a block resizes → [state];
 * - something appears → [enter]; it leaves → [exit] (shorter, accelerating);
 * - one state's content replaces another (loading → content) → [contentSwap];
 * - screen to screen → [screenEnter] / [screenExit] on the nav host, which
 *   otherwise falls back to the library's 700 ms fade; going back →
 *   [screenPopEnter] / [screenPopExit].
 */
object MinMotion {
    /** A control changing state: switch knob, segment (`.toggle` transitions, .18s). */
    const val STATE_MS = 180

    /** Breathing dot of the status chip in the local, mesh-only state. */
    const val PULSE_MS = 900

    /** One expansion of the Nearby radar ring (`.radar::before`, 1400 ms). */
    const val RADAR_MS = 1400

    /** One half of a tap acknowledgement pulse (TASK-416): rise, then fall. */
    const val TAP_MS = 120

    /** Something leaving: hover/press fades in the prototype (`.15s ease`). */
    const val EXIT_MS = 150

    /** Something arriving: the prototype's `sheet-in` (220 ms). */
    const val ENTER_MS = 220

    /**
     * TASK-658: how far an incoming message rises into its place as it fades
     * in. A sent one rises from the input bar instead, by the bar's height.
     */
    val ArrivalRise: Dp = 16.dp

    /** The `sheet-in` curve, `cubic-bezier(.2,.8,.2,1)`: arrives fast, settles soft. */
    val EnterEasing = CubicBezierEasing(0.2f, 0.8f, 0.2f, 1f)

    /**
     * TASK-668: how long a message reached from search stays lit before its
     * light fades — with the rise and the fade, about 1.4 s, as in Telegram.
     */
    const val HIGHLIGHT_HOLD_MS = 700

    /** TASK-668: the fade of that light. */
    const val HIGHLIGHT_FADE_MS = 500

    /** Easing-standard tween of [STATE_MS]; no overshoot. */
    fun <T> state(): FiniteAnimationSpec<T> = tween(STATE_MS)

    /** Easing-standard tween of [TAP_MS]; no overshoot. */
    fun <T> tap(): FiniteAnimationSpec<T> = tween(TAP_MS)

    /** [ENTER_MS] on [EnterEasing]: the spec of anything arriving. */
    fun <T> enterSpec(): FiniteAnimationSpec<T> = tween(ENTER_MS, easing = EnterEasing)

    /** [EXIT_MS], accelerating: the spec of anything leaving. */
    fun <T> exitSpec(): FiniteAnimationSpec<T> = tween(EXIT_MS, easing = FastOutLinearInEasing)

    /**
     * TASK-668: a lit message going dark: [HIGHLIGHT_HOLD_MS] held, then
     * [HIGHLIGHT_FADE_MS]. Both scale with the system's animation speed, so
     * with animations off it ends at once.
     */
    fun <T> highlightFade(): FiniteAnimationSpec<T> = tween(HIGHLIGHT_FADE_MS, delayMillis = HIGHLIGHT_HOLD_MS)

    /** Fade in on [enterSpec]. */
    fun enter(): EnterTransition = fadeIn(enterSpec())

    /** Fade out on [exitSpec]. */
    fun exit(): ExitTransition = fadeOut(exitSpec())

    /** The `transitionSpec` of an `AnimatedContent`: old fades out, new fades in. */
    fun contentSwap(): ContentTransform = enter() togetherWith exit()

    /** A screen arriving on the nav host (push and pop alike: no web-like slides). */
    fun screenEnter(): EnterTransition = enter()

    /** A screen leaving the nav host. */
    fun screenExit(): ExitTransition = exit()

    /**
     * TASK-656: the screen under the one going back. It stays put: the
     * predictive back gesture shows it under the leaving screen.
     */
    fun screenPopEnter(): EnterTransition = EnterTransition.None

    /**
     * TASK-656: a screen going back slides off sideways, the one exception to
     * "no slides": the predictive back gesture drives this transition by the
     * finger, and the user asked that the chat move away with it. It leaves
     * the way the finger pulls: to the right, or to the left for a swipe from
     * the right edge ([towardLeft]).
     */
    fun screenPopExit(towardLeft: Boolean = false): ExitTransition =
        slideOutHorizontally(enterSpec()) { width -> if (towardLeft) -width else width }
}

/**
 * A lazy-list row arriving, leaving or moving (a chat lifted to the top by a
 * new message): fade on [MinMotion.enterSpec] / [MinMotion.exitSpec], slide
 * on [MinMotion.state]. Needs a stable `key` on the item; [moved] is how
 * many places the row moved in the list's last change ([rememberRowMoves]).
 *
 * TASK-735: a lazy list draws its rows in their new order, so a row lifted
 * to the top was drawn first and slid under every row it passed. The row
 * that moved the farthest is drawn over the rest: the one lifted (or
 * dropped) across its neighbours, not the neighbours shifted by one place to
 * make room for it.
 */
fun LazyItemScope.minItemMotion(moved: Int): Modifier = Modifier
    .zIndex(moved.toFloat())
    .animateItem(
        fadeInSpec = MinMotion.enterSpec(),
        placementSpec = MinMotion.state(),
        fadeOutSpec = MinMotion.exitSpec(),
    )

/**
 * TASK-735: for each key of a lazy list, how many places it moved in the
 * last change of [keys] — 0 for a new key and while the order holds. Kept by
 * the list, not by its rows: a row lifted from below the screen is composed
 * anew as it moves in and could not remember where it was.
 */
@Composable
fun <K> rememberRowMoves(keys: List<K>): Map<K, Int> {
    val last = remember { arrayOf<List<K>>(keys) }
    val moves = remember(keys) {
        val before = last[0].withIndex().associate { (i, k) -> k to i }
        keys.withIndex().associate { (i, k) -> k to abs(i - (before[k] ?: i)) }
    }
    SideEffect { last[0] = keys }
    return moves
}
