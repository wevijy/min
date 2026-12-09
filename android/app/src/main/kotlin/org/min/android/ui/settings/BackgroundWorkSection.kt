// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.lifecycle.compose.LifecycleResumeEffect

/**
 * A value of the system's that a system window can change, re-read on every
 * resume and every time the window gets its focus back. TASK-578: after
 * "Allow" in the exemption question a Redmi (Android 11) kept the old row
 * until the next tap; the question is a dialog over Min, and a dialog can
 * close without pausing Min at all (which one MIUI did is UNCONFIRMED), while
 * the focus comes back to Min's window either way. TASK-451's "Background
 * work" rows moved to "Notifications" with TASK-674
 * ([NotificationsSettingsScreen]).
 */
@Composable
internal fun rememberReread(read: () -> Boolean): Boolean {
    var value by remember { mutableStateOf(read()) }
    LifecycleResumeEffect(Unit) {
        value = read()
        onPauseOrDispose {}
    }
    val focused = LocalWindowInfo.current.isWindowFocused
    LaunchedEffect(focused) {
        if (focused) value = read()
    }
    return value
}
