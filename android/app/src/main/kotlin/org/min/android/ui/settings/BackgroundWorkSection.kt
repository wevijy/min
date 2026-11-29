// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.annotation.StringRes
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import org.min.android.R
import org.min.android.service.autostartIntent
import org.min.android.service.isBatteryExempt
import org.min.android.service.openAutostart
import org.min.android.service.openBatteryExemptionRequest
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors

/**
 * TASK-451: "Background work" in the network settings — whether the system
 * leaves Min out of battery optimization, re-read when the system question
 * closes ([rememberReread]), and on Xiaomi-family phones the way to MIUI's
 * autostart switch.
 */
@Composable
internal fun BackgroundWorkSection() {
    val context = LocalContext.current
    val exempt = rememberReread { isBatteryExempt(context) }
    val autostart = remember { autostartIntent(context) != null }
    SectionLabel(stringResource(R.string.net_background_label))
    Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
        BackgroundWorkRows(
            exempt = exempt,
            autostart = autostart,
            onAskExemption = { openBatteryExemptionRequest(context) },
            onOpenAutostart = { openAutostart(context) },
        )
    }
}

/**
 * A value of the system's that a system window can change, re-read on every
 * resume and every time the window gets its focus back. TASK-578: after
 * "Allow" in the exemption question a Redmi (Android 11) kept the old row
 * until the next tap; the question is a dialog over Min, and a dialog can
 * close without pausing Min at all (which one MIUI did is UNCONFIRMED), while
 * the focus comes back to Min's window either way.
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

@Composable
private fun BackgroundWorkRows(
    exempt: Boolean,
    autostart: Boolean,
    onAskExemption: () -> Unit,
    onOpenAutostart: () -> Unit,
) {
    LinkRow(
        title = R.string.net_battery_title,
        sub = if (exempt) R.string.net_battery_exempt else R.string.net_battery_restricted,
        warn = !exempt,
        onClick = if (exempt) null else onAskExemption,
    )
    if (autostart) {
        LinkRow(title = R.string.net_autostart_title, sub = R.string.net_autostart_sub, onClick = onOpenAutostart)
    }
}

/** A title, a state line under it and, when [onClick] is set, a chevron. */
@Composable
private fun LinkRow(@StringRes title: Int, @StringRes sub: Int, onClick: (() -> Unit)?, warn: Boolean = false) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                stringResource(title),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
            Text(
                stringResource(sub),
                color = if (warn) MaterialTheme.minColors.warn else MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
        }
        if (onClick != null) {
            Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3)
        }
    }
}

@MinPreviews
@Composable
private fun BackgroundWorkRowsPreview() {
    MinPreviewSurface {
        Column {
            BackgroundWorkRows(exempt = false, autostart = true, onAskExemption = {}, onOpenAutostart = {})
            BackgroundWorkRows(exempt = true, autostart = false, onAskExemption = {}, onOpenAutostart = {})
        }
    }
}
