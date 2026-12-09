// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.net.ConnectivityManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import org.min.android.R
import org.min.android.service.VpnCoverage
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.InfoCardDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsTextInset
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * TASK-474: whether a VPN covers Min now, followed while the screen is
 * started ([VpnCoverage]); `false` until the first answer.
 */
@Composable
fun rememberVpnCoversApp(): Boolean {
    val context = LocalContext.current
    var covers by remember { mutableStateOf(false) }
    LifecycleStartEffect(Unit) {
        val handle = context.getSystemService(ConnectivityManager::class.java)?.let { cm ->
            runCatching { VpnCoverage(cm).observe { covers = it } }
                .onFailure { Timber.w(it, "VPN coverage callback not registered") }
                .getOrNull()
        }
        onStopOrDispose { handle?.close() }
    }
    return covers
}

/**
 * TASK-474, TASK-674 (2.1): one line under the Wi-Fi toggle — a VPN keeps
 * the neighbours out — and "How to fix", which opens the full explanation.
 */
@Composable
fun WifiVpnHintRow(modifier: Modifier = Modifier) {
    var open by rememberSaveable { mutableStateOf(false) }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clickable(role = Role.Button) { open = true }
            .padding(start = SettingsTextInset, end = MinSpacing.s16, bottom = MinSpacing.s12),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Icon(MinIcons.Warning, null, tint = MaterialTheme.minColors.warn, modifier = Modifier.size(16.dp))
        Column {
            Text(
                stringResource(R.string.net_wifi_vpn_short),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
            Text(
                stringResource(R.string.net_wifi_vpn_fix),
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.labelMedium,
            )
        }
    }
    if (open) {
        InfoCardDialog(InfoCard(MinIcons.Wifi, R.string.net_wifi_vpn_title, listOf(R.string.net_wifi_vpn_hint))) { open = false }
    }
}
