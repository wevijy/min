// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import org.min.android.MainActivity

/**
 * Keeps the activity window under FLAG_SECURE while this composable is on
 * screen (TASK-194): place it in a full-screen route that shows the recovery
 * phrase or a backup secret. A dialog or sheet is a window of its own — use
 * `MinDialog(secure = true)` there instead.
 */
@Composable
fun SecretOnScreen() {
    val activity = LocalActivity.current as? MainActivity
    DisposableEffect(activity) {
        activity?.holdSecretOnScreen(true)
        onDispose { activity?.holdSecretOnScreen(false) }
    }
}
