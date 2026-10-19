// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.tween

/**
 * TASK-186: durations of Min's motion. Call sites take a token from here,
 * never a `tween(<ms>)` of their own. Values come from `site/prototype/app.css`.
 *
 * Direction (`min-ui`): fast but not abrupt, no bounce. Looping motion
 * ([PULSE_MS], [RADAR_MS]) runs only where it carries state and stops when
 * the system removes animations (`ui/components/ReduceMotion.kt`).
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

    /** Easing-standard tween of [STATE_MS]; no overshoot. */
    fun <T> state(): FiniteAnimationSpec<T> = tween(STATE_MS)

    /** Easing-standard tween of [TAP_MS]; no overshoot. */
    fun <T> tap(): FiniteAnimationSpec<T> = tween(TAP_MS)
}
