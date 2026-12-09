// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import org.min.android.R
import org.min.android.node.RelayConditions
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.SettingsStackRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import kotlin.math.roundToInt

/**
 * TASK-435: the conditions under the relay row — "only while charging",
 * the battery threshold, TASK-666 the daily budget over mobile data with
 * what was used of it today ([meteredToday], bytes). The relay row above
 * says the rule as it stands. Its own composable: the network screen is
 * near the register ceiling (`scripts/check-compose-registers.py`).
 */
@Composable
internal fun RelayConditionsRows(
    conditions: RelayConditions,
    meteredToday: Long,
    onChange: (RelayConditions) -> Unit,
) {
    SettingsRow(
        title = stringResource(R.string.net_relay_charging_title),
        modifier = Modifier.settingTag(Setting.RELAY_ONLY_CHARGING),
        icon = MinIcons.Bolt,
        trailing = Trailing.Switch(conditions.onlyWhenCharging),
        onToggle = { onChange(conditions.copy(onlyWhenCharging = it)) },
    )
    ThresholdSliderRow(
        threshold = conditions.minBatteryPercent,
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
 * TASK-666, TASK-674 (2.1): the daily budget of other people's traffic over
 * mobile data — a row with the budget at its end and today's use under it;
 * the number is typed in a dialog with "Save", so it is clear when it
 * applies. An empty or unchanged field keeps the budget it had.
 */
@Composable
private fun MeteredBudgetRow(budgetMb: Int, meteredToday: Long, onCommit: (Int) -> Unit) {
    var editing by rememberSaveable { mutableStateOf(false) }
    SettingsRow(
        title = stringResource(R.string.net_relay_metered_title),
        modifier = Modifier.settingTag(Setting.RELAY_METERED),
        subtitle = stringResource(R.string.net_relay_metered_row_sub, megabytes(meteredToday)),
        icon = MinIcons.Cell,
        trailing = Trailing.Value(
            if (budgetMb == 0) {
                stringResource(R.string.net_relay_metered_wifi_only)
            } else {
                stringResource(R.string.data_size_mb, budgetMb)
            },
        ),
        onClick = { editing = true },
    )
    if (editing) {
        MeteredBudgetDialog(budgetMb, onDismiss = { editing = false }) {
            editing = false
            if (it != budgetMb) onCommit(it)
        }
    }
}

@Composable
private fun MeteredBudgetDialog(budgetMb: Int, onDismiss: () -> Unit, onSave: (Int) -> Unit) {
    var text by remember { mutableStateOf(budgetMb.toString()) }
    val typed = text.toIntOrNull()?.let(RelayConditions::budget) ?: budgetMb
    MinDialog(
        onDismissRequest = onDismiss,
        discardGuard = typed != budgetMb,
        title = { Text(stringResource(R.string.net_relay_metered_title)) },
        text = {
            Column {
                Text(
                    stringResource(if (typed == 0) R.string.net_relay_metered_sub_zero else R.string.net_relay_metered_sub),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = text,
                    onValueChange = { v -> text = v.filter { it.isDigit() }.take(RelayConditions.MAX_BUDGET_MB.toString().length) },
                    label = { Text(stringResource(R.string.net_relay_metered_field)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
                    modifier = Modifier.padding(top = MinSpacing.s12).fillMaxWidth(),
                )
            }
        },
        confirmButton = { DialogPrimaryButton(onClick = { onSave(typed) }) { Text(stringResource(R.string.id_save)) } },
        dismissButton = { DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

/** Bytes as megabytes with one decimal, in the user's locale. */
private fun megabytes(bytes: Long): String =
    String.format(java.util.Locale.getDefault(), "%.1f", bytes.toDouble() / RelayConditions.BYTES_PER_MB)

/**
 * The battery threshold as a slider over [RelayConditions.THRESHOLDS], its
 * value beside the title. The value follows the thumb while dragging and is
 * committed (and pushed into the node) once, when the drag ends. Unused —
 * and said so — while the phone relays only on the charger.
 */
@Composable
private fun ThresholdSliderRow(threshold: Int, enabled: Boolean, onCommit: (Int) -> Unit) {
    var dragged by remember { mutableStateOf<Int?>(null) }
    val shown = dragged ?: threshold
    val range = RelayConditions.THRESHOLD_RANGE
    SettingsStackRow(
        title = stringResource(R.string.net_relay_threshold_title),
        modifier = Modifier.settingTag(Setting.RELAY_THRESHOLD).alpha(if (enabled) 1f else DISABLED_ALPHA),
        icon = MinIcons.Battery,
        subtitle = if (enabled) null else stringResource(R.string.net_relay_threshold_sub_unused),
        titleEnd = {
            Text(
                stringResource(R.string.net_relay_threshold_value, shown),
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.labelLarge,
                modifier = Modifier.padding(start = MinSpacing.s8),
            )
        },
    ) {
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
        )
        Row(modifier = Modifier.fillMaxWidth()) {
            Text(
                stringResource(R.string.net_relay_threshold_value, range.first),
                color = MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f),
            )
            Text(
                stringResource(R.string.net_relay_threshold_value, range.last),
                color = MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.labelMedium,
            )
        }
    }
}

/** How faded the threshold row is while it is not used. */
private const val DISABLED_ALPHA = 0.4f

@MinPreviews
@Composable
private fun RelayConditionsRowsPreview() {
    MinPreviewSurface {
        var conditions by remember { mutableStateOf(RelayConditions()) }
        SettingsGroup {
            RelayConditionsRows(conditions, meteredToday = 12_400_000L) { conditions = it }
        }
    }
}

@MinPreviews
@Composable
private fun RelayConditionsRowsChargingOnlyPreview() {
    MinPreviewSurface {
        SettingsGroup {
            RelayConditionsRows(RelayConditions(onlyWhenCharging = true, meteredBudgetMb = 0), meteredToday = 0L) {}
        }
    }
}
