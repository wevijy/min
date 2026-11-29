// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.node.RelayConditions
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors
import kotlin.math.roundToInt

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
    ThresholdSliderRow(
        threshold = threshold,
        enabled = !conditions.onlyWhenCharging,
        onCommit = { onChange(conditions.copy(minBatteryPercent = it)) },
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

/**
 * The battery threshold as a slider over [RelayConditions.THRESHOLDS]. The
 * caption follows the thumb while dragging; the value is committed (and
 * pushed into the node) once, when the drag ends.
 */
@Composable
private fun ThresholdSliderRow(threshold: Int, enabled: Boolean, onCommit: (Int) -> Unit) {
    var dragged by remember { mutableStateOf<Int?>(null) }
    val shown = dragged ?: threshold
    val range = RelayConditions.THRESHOLD_RANGE
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .alpha(if (enabled) 1f else 0.4f)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.net_relay_threshold_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
        )
        Text(
            if (enabled) {
                stringResource(R.string.net_relay_threshold_sub, shown)
            } else {
                stringResource(R.string.net_relay_threshold_sub_unused)
            },
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(top = MinSpacing.s2),
        )
        Slider(
            value = shown.toFloat(),
            onValueChange = { dragged = RelayConditions.threshold(it.roundToInt()) },
            onValueChangeFinished = {
                dragged?.let(onCommit)
                dragged = null
            },
            valueRange = range.first.toFloat()..range.last.toFloat(),
            steps = RelayConditions.THRESHOLDS.size - 2,
            enabled = enabled,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
    }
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
