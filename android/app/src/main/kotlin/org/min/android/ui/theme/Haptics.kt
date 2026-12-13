// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import android.os.Build
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.platform.LocalView

/**
 * TASK-658: the events of Min that answer with a touch, one entry each.
 * What each one feels like is [MinHaptics.constantFor]'s business, never the
 * call site's: the way [MinMotion] owns durations, this file owns feedback.
 */
enum class MinHaptic {
    /** The send button took a message. */
    Send,

    /** A long press opened a message's actions. */
    MessageMenu,

    /** A long press opened a chat row's actions. */
    RowMenu,

    /** A long press on Send opened its options: the photo's original (TASK-691). */
    SendOptions,

    /** A swipe crossed the point where letting go acts: reply, row actions. */
    SwipeThreshold,

    /** A chat was pinned to the top. */
    Pin,

    /** A chat was unpinned. */
    Unpin,

    /** A confirmed delete: a message or a chat. */
    Delete,

    /** A copy button put its text on the clipboard. */
    Copy,

    /** The microphone started recording a voice note. */
    RecordStart,

    /** TASK-670: a held voice recording was slid up and goes on without the finger. */
    RecordLock,

    /** The voice recording stopped to be sent. */
    RecordStop,

    /** A live voice recording was thrown away. */
    RecordCancel,

    /** Something failed or was refused: a message not sent, an action's error. */
    Failure,
}

/**
 * TASK-658: event → system feedback. Everything goes through
 * [View.performHapticFeedback] with a [HapticFeedbackConstants] value and
 * without `FLAG_IGNORE_GLOBAL_SETTING`, so the system's "touch feedback"
 * switch turns all of it off; nothing here holds a `Vibrator`.
 *
 * Constants newer than `minSdk` (29) fall back to the closest older one.
 */
object MinHaptics {
    /** The [HapticFeedbackConstants] value [event] plays on Android [sdk]. */
    fun constantFor(event: MinHaptic, sdk: Int = Build.VERSION.SDK_INT): Int = when (event) {
        MinHaptic.Send -> HapticFeedbackConstants.KEYBOARD_TAP
        MinHaptic.MessageMenu, MinHaptic.RowMenu, MinHaptic.SendOptions -> HapticFeedbackConstants.LONG_PRESS
        MinHaptic.SwipeThreshold, MinHaptic.RecordLock ->
            if (sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                HapticFeedbackConstants.GESTURE_THRESHOLD_ACTIVATE
            } else {
                HapticFeedbackConstants.CONTEXT_CLICK
            }
        MinHaptic.Pin ->
            if (sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) HapticFeedbackConstants.TOGGLE_ON else confirm(sdk)
        MinHaptic.Unpin ->
            if (sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) HapticFeedbackConstants.TOGGLE_OFF else confirm(sdk)
        MinHaptic.Delete, MinHaptic.Copy -> confirm(sdk)
        MinHaptic.RecordStart ->
            if (sdk >= Build.VERSION_CODES.R) HapticFeedbackConstants.GESTURE_START else HapticFeedbackConstants.VIRTUAL_KEY
        MinHaptic.RecordStop ->
            if (sdk >= Build.VERSION_CODES.R) HapticFeedbackConstants.GESTURE_END else HapticFeedbackConstants.VIRTUAL_KEY
        MinHaptic.RecordCancel, MinHaptic.Failure -> reject(sdk)
    }

    private fun confirm(sdk: Int): Int =
        if (sdk >= Build.VERSION_CODES.R) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.VIRTUAL_KEY

    private fun reject(sdk: Int): Int =
        if (sdk >= Build.VERSION_CODES.R) HapticFeedbackConstants.REJECT else HapticFeedbackConstants.LONG_PRESS
}

/** Plays a [MinHaptic]; [rememberMinHaptics] hands one out. */
fun interface MinHapticPlayer {
    fun play(event: MinHaptic)
}

/** A player that stands in for the view's (tests count what was played). */
val LocalMinHaptics = staticCompositionLocalOf<MinHapticPlayer?> { null }

/** The player of this composition: [LocalMinHaptics] if set, else the view's. */
@Composable
fun rememberMinHaptics(): MinHapticPlayer {
    val override = LocalMinHaptics.current
    val view = LocalView.current
    return override ?: remember(view) {
        MinHapticPlayer { event -> view.performHapticFeedback(MinHaptics.constantFor(event)) }
    }
}

/**
 * Plays [event] when [active] turns true while composed — not when it is
 * true from the start, so a row scrolled back into view stays quiet.
 */
@Composable
fun HapticOnTurn(active: Boolean, event: MinHaptic) {
    val haptics = rememberMinHaptics()
    val wasActive = remember { booleanArrayOf(active) }
    LaunchedEffect(active) {
        if (active && !wasActive[0]) haptics.play(event)
        wasActive[0] = active
    }
}
