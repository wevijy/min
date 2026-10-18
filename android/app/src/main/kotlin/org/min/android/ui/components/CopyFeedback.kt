// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import kotlinx.coroutines.delay
import org.min.android.R
import org.min.android.security.SensitiveClipboard
import kotlin.time.Duration.Companion.seconds

/** How long a copy button reads "Copied" after a tap (TASK-391). */
internal val COPIED_SHOWN_FOR = 2.seconds

/**
 * TASK-391: the confirmation of a copy, shown on the button that copied.
 *
 * Not a toast or a snackbar: from Android 13 the system shows its own
 * clipboard overlay, and a second popup next to it is the duplicate the
 * platform guidance warns against. A label on the tapped control is the
 * only confirmation below Android 13 and a quiet echo of the overlay above.
 */
@Stable
class CopyFeedback internal constructor() {
    internal var taps by mutableIntStateOf(0)
        private set

    /** True while the button should read "copied". */
    var shown by mutableStateOf(false)
        internal set

    /** Call after the clip is set; a repeated tap restarts the countdown. */
    fun copied() {
        shown = true
        taps++
    }
}

/** A [CopyFeedback] that returns to the idle label [COPIED_SHOWN_FOR] after the last tap. */
@Composable
fun rememberCopyFeedback(): CopyFeedback {
    val feedback = remember { CopyFeedback() }
    LaunchedEffect(feedback.taps) {
        if (feedback.taps == 0) return@LaunchedEffect
        delay(COPIED_SHOWN_FOR)
        feedback.shown = false
    }
    return feedback
}

/** The label of a copy button: [idle], or [done] while [feedback] is shown, announced politely. */
@Composable
fun CopyLabel(feedback: CopyFeedback, idle: String, done: String, modifier: Modifier = Modifier) {
    Text(
        text = if (feedback.shown) done else idle,
        modifier = modifier.semantics { liveRegion = LiveRegionMode.Polite },
        color = MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.bodyMedium,
    )
}

/**
 * Copies the recovery phrase through [SensitiveClipboard] (marked sensitive,
 * cleared after a minute) and confirms it on the button.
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
        CopyLabel(feedback, stringResource(R.string.id_copy), stringResource(R.string.copied))
    }
}
