// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.core.animate
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.rememberMinHaptics

/**
 * TASK-391: the confirmation of a copy.
 *
 * TASK-719 (design audit #7, decision 2026-12-13): "Copied" is said
 * by the Min snackbar — not on the button, not by a toast. The button keeps
 * its label. TASK-724: only before Android 13; from 13 the system's
 * clipboard preview confirms the copy ([MinNotices.copied]).
 *
 * TASK-416: a repeated tap is felt and seen too: every tap gives a
 * confirming haptic and a short pulse of the button ([pulse], none when the
 * system removes animations).
 */
@Stable
class CopyFeedback internal constructor() {
    internal var taps by mutableIntStateOf(0)
        private set

    /** Scale of the button: 1 at rest, briefly above it after each tap. */
    var pulse by mutableFloatStateOf(1f)
        internal set

    /** Call after the clip is set. */
    fun copied() {
        taps++
    }
}

/** Peak scale of the tap pulse: visible on a label, not a jump. */
private const val PULSE_PEAK = 1.08f

/**
 * A [CopyFeedback] that confirms each tap: a haptic, a pulse and, before
 * Android 13, the snackbar [notice] ("Copied" unless given) — see
 * [MinNotices.copied].
 */
@Composable
fun rememberCopyFeedback(notice: String = stringResource(R.string.copied)): CopyFeedback {
    val feedback = remember { CopyFeedback() }
    val haptics = rememberMinHaptics()
    val still = rememberReduceMotion()
    val said by rememberUpdatedState(notice)
    LaunchedEffect(feedback.taps) {
        if (feedback.taps == 0) return@LaunchedEffect
        haptics.play(MinHaptic.Copy)
        MinNotices.copied(said)
        if (!still) {
            animate(feedback.pulse, PULSE_PEAK, animationSpec = MinMotion.tap()) { v, _ -> feedback.pulse = v }
            animate(feedback.pulse, 1f, animationSpec = MinMotion.tap()) { v, _ -> feedback.pulse = v }
        }
    }
    return feedback
}

/** Scales the content by [feedback]'s pulse; layout does not move. */
fun Modifier.copyPulse(feedback: CopyFeedback): Modifier = graphicsLayer {
    scaleX = feedback.pulse
    scaleY = feedback.pulse
}

/** The label of a copy button, pulsing with [feedback]'s taps. */
@Composable
fun CopyLabel(feedback: CopyFeedback, label: String, modifier: Modifier = Modifier) {
    Text(
        text = label,
        modifier = modifier.copyPulse(feedback),
        color = MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.bodyMedium,
    )
}

/**
 * Copies the recovery phrase through [SensitiveClipboard] (marked sensitive,
 * cleared after a minute) and confirms it with the snackbar.
 */
@Composable
fun SecretCopyButton(secret: String, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val ctx = LocalContext.current
    val feedback = rememberCopyFeedback()
    TextButton(
        onClick = {
            SensitiveClipboard.copy(ctx, secret)
            feedback.copied()
        },
        enabled = enabled,
        modifier = modifier,
    ) {
        CopyLabel(feedback, stringResource(R.string.id_copy))
    }
}
