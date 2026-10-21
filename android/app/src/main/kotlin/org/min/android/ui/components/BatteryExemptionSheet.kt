// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-451: the start's one-time explanation before the system
 * battery-optimization question — why Min asks (no servers, so delivery in
 * the background rests on Min running). [onAllow] goes on to the system
 * question; [onLater] and a dismiss leave it to the settings row.
 */
@Composable
fun BatteryExemptionSheet(onAllow: () -> Unit, onLater: () -> Unit) {
    MinDialog(
        onDismissRequest = onLater,
        title = { Text(stringResource(R.string.battery_sheet_title)) },
        text = { Text(stringResource(R.string.battery_sheet_body)) },
        confirmButton = {
            DialogPrimaryButton(onClick = onAllow) { Text(stringResource(R.string.battery_sheet_allow)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onLater) { Text(stringResource(R.string.battery_sheet_later)) }
        },
    )
}

@MinPreviews
@Composable
private fun BatteryExemptionSheetPreview() {
    MinPreviewSurface {
        BatteryExemptionSheet(onAllow = {}, onLater = {})
    }
}
