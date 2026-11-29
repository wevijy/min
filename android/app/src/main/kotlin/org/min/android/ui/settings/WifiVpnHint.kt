// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.net.ConnectivityManager
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import org.min.android.R
import org.min.android.service.VpnCoverage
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

/** TASK-474: one line under the Wi-Fi toggle: a VPN keeps the neighbours out, and how to fix it. */
@Composable
fun WifiVpnHintRow(modifier: Modifier = Modifier) {
    Text(
        stringResource(R.string.net_wifi_vpn_hint),
        color = MaterialTheme.minColors.warn,
        style = MaterialTheme.typography.bodySmall,
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    )
}
