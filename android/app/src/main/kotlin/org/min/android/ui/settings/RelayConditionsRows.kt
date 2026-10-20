// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.node.RelayConditions
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-435: the conditions under the relay toggle — "only while charging",
 * the battery threshold, TCP over mobile data. Each caption says the rule
 * as it stands now, so the user reads what the phone will do rather than
 * deducing it from three switches. Its own composable: the network screen is
 * already near the register ceiling (`scripts/check-compose-registers.py`).
 */
@Composable
internal fun RelayConditionsRows(conditions: RelayConditions, onChange: (RelayConditions) -> Unit) {
    val threshold = conditions.minBatteryPercent
    ToggleRow(
        title = stringResource(R.string.net_relay_charging_title),
        on = conditions.onlyWhenCharging,
        onChange = { onChange(conditions.copy(onlyWhenCharging = it)) },
        subtitle = if (conditions.onlyWhenCharging) {
            stringResource(R.string.net_relay_charging_sub_on)
        } else {
            stringResource(R.string.net_relay_charging_sub_off, threshold)
        },
    )
    ChoiceRow(
        title = stringResource(R.string.net_relay_threshold_title),
        labels = RelayConditions.THRESHOLDS.map { stringResource(R.string.net_relay_threshold_option, it) },
        selected = RelayConditions.THRESHOLDS.indexOf(threshold),
        onSelect = { onChange(conditions.copy(minBatteryPercent = RelayConditions.THRESHOLDS[it])) },
        subtitle = if (conditions.onlyWhenCharging) {
            stringResource(R.string.net_relay_threshold_sub_unused)
        } else {
            stringResource(R.string.net_relay_threshold_sub, threshold)
        },
        enabled = !conditions.onlyWhenCharging,
    )
    ToggleRow(
        title = stringResource(R.string.net_relay_tcp_metered_title),
        on = conditions.tcpOverMetered,
        onChange = { onChange(conditions.copy(tcpOverMetered = it)) },
        subtitle = if (conditions.tcpOverMetered) {
            stringResource(R.string.net_relay_tcp_metered_sub_on)
        } else {
            stringResource(R.string.net_relay_tcp_metered_sub_off)
        },
    )
}

@MinPreviews
@Composable
private fun RelayConditionsRowsPreview() {
    MinPreviewSurface {
        var conditions by remember { mutableStateOf(RelayConditions()) }
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            RelayConditionsRows(conditions) { conditions = it }
        }
    }
}

@MinPreviews
@Composable
private fun RelayConditionsRowsChargingOnlyPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            RelayConditionsRows(RelayConditions(onlyWhenCharging = true, tcpOverMetered = true)) {}
        }
    }
}
