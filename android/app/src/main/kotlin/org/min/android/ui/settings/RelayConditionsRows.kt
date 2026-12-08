// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.node.RelayConditions
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors
import kotlin.math.roundToInt

/**
 * TASK-435: the conditions under the relay toggle — "only while charging",
 * the battery threshold, TASK-666 the daily budget over mobile data with
 * what was used of it today ([meteredToday], bytes). Each caption says the
 * rule as it stands now, so the user reads what the phone will do rather
 * than deducing it from the controls. Its own composable: the network screen
 * is already near the register ceiling (`scripts/check-compose-registers.py`).
 */
@Composable
internal fun RelayConditionsRows(
    conditions: RelayConditions,
    meteredToday: Long,
    onChange: (RelayConditions) -> Unit,
) {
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
    MeteredBudgetRow(
        budgetMb = conditions.meteredBudgetMb,
        meteredToday = meteredToday,
        onCommit = { onChange(conditions.copy(meteredBudgetMb = it)) },
    )
}

/**
 * TASK-666: the daily budget of other people's traffic over mobile data, as
 * a number the user types (user's choice of form), and what was used today.
 * The number is committed, and pushed into the node, once: on "Done" or when
 * the field loses focus. An empty field keeps the budget it had.
 */
@Composable
private fun MeteredBudgetRow(budgetMb: Int, meteredToday: Long, onCommit: (Int) -> Unit) {
    var text by remember(budgetMb) { mutableStateOf(budgetMb.toString()) }
    val focus = LocalFocusManager.current
    val commit = {
        val typed = text.toIntOrNull()?.let(RelayConditions::budget) ?: budgetMb
        text = typed.toString()
        if (typed != budgetMb) onCommit(typed)
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.net_relay_metered_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
        )
        Text(
            stringResource(
                if (budgetMb == 0) R.string.net_relay_metered_sub_zero else R.string.net_relay_metered_sub,
            ),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(top = MinSpacing.s2),
        )
        OutlinedTextField(
            value = text,
            onValueChange = { typed ->
                text = typed.filter { it.isDigit() }.take(RelayConditions.MAX_BUDGET_MB.toString().length)
            },
            label = { Text(stringResource(R.string.net_relay_metered_field)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { focus.clearFocus() }),
            modifier = Modifier
                .padding(top = MinSpacing.s8)
                .fillMaxWidth()
                .onFocusChanged { if (!it.isFocused) commit() },
        )
        Text(
            stringResource(R.string.net_relay_metered_spent, megabytes(meteredToday)),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
    }
}

/** Bytes as megabytes with one decimal, in the user's locale. */
private fun megabytes(bytes: Long): String =
    String.format(java.util.Locale.getDefault(), "%.1f", bytes.toDouble() / RelayConditions.BYTES_PER_MB)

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
            RelayConditionsRows(conditions, meteredToday = 12_400_000L) { conditions = it }
        }
    }
}

@MinPreviews
@Composable
private fun RelayConditionsRowsChargingOnlyPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            RelayConditionsRows(RelayConditions(onlyWhenCharging = true, meteredBudgetMb = 0), meteredToday = 0L) {}
        }
    }
}
