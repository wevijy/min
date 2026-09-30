// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.content.Context
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext

/**
 * True when the system asks for no animations: "Remove animations" in the
 * accessibility settings sets the animator duration scale to 0. Endless
 * pulses stop then (TASK-190).
 */
internal fun reduceMotion(context: Context): Boolean =
    Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f

/** [reduceMotion] read once per composition site. */
@Composable
fun rememberReduceMotion(): Boolean {
    val context = LocalContext.current
    return remember(context) { reduceMotion(context) }
}
