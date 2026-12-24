// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import org.min.android.R
import org.min.android.recovery.clearDownloadsFolder
import org.min.android.service.MinDownloads
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-563: the confirmation of "Delete all data" (Settings, and "Forgot
 * password → Erase and start over"): it repeats what goes, and the
 * stop-coloured button erases. TASK-443 (decided 2026-11-03): it also offers to
 * erase `Download/Min`, where "Share" leaves plain copies. Ticked by
 * default (maintainer 2026-12-14, privacy first; the decision names the box,
 * not its default) — a deliberate "Save to Downloads" lives there too and
 * goes with it unless the box is cleared. [onConfirm] is told the tick.
 *
 * TASK-879: with the tick the folder goes first ([clearDownloads]). When files
 * stay in it that Min may not erase, [WipeLeftDialog] says so before the wipe,
 * because the wipe closes Min and nothing can be said after it.
 */
@Composable
internal fun WipeAllDialog(
    onConfirm: (eraseDownloads: Boolean) -> Unit,
    onDismiss: () -> Unit,
    clearDownloads: (Context) -> Boolean = ::clearDownloadsFolder,
) {
    val ctx = LocalContext.current
    var eraseDownloads by remember { mutableStateOf(true) }
    var left by remember { mutableStateOf(false) }
    if (left) {
        WipeLeftDialog(onConfirm = { onConfirm(true) }, onOpen = { MinDownloads.open(ctx) }, onDismiss = onDismiss)
        return
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.wipe_all_title)) },
        text = {
            Column {
                Text(stringResource(R.string.wipe_all_body))
                Spacer(Modifier.height(MinSpacing.s12))
                WipeDownloadsRow(eraseDownloads) { eraseDownloads = it }
            }
        },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = { if (eraseDownloads && !clearDownloads(ctx)) left = true else onConfirm(eraseDownloads) }) {
                Text(stringResource(R.string.wipe_all_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

/** TASK-879: files stay in `Download/Min`; open the folder, or erase the rest anyway. */
@Composable
private fun WipeLeftDialog(onConfirm: () -> Unit, onOpen: () -> Unit, onDismiss: () -> Unit) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.wipe_left_title)) },
        text = { Text(stringResource(R.string.wipe_left_body)) },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = onConfirm) { Text(stringResource(R.string.wipe_all_confirm)) }
        },
        dismissButton = {
            Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
                DialogGhostButton(onClick = onOpen) { Text(stringResource(R.string.wipe_left_open)) }
                DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
            }
        },
    )
}

/** The `Download/Min` choice: the whole row is one checkbox, one focus stop. */
@Composable
private fun WipeDownloadsRow(checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .toggleable(value = checked, role = Role.Checkbox, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Checkbox(checked = checked, onCheckedChange = null)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                stringResource(R.string.wipe_all_downloads),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
            Spacer(Modifier.height(MinSpacing.s2))
            Text(
                stringResource(R.string.wipe_all_downloads_sub),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@MinPreviews
@Composable
private fun WipeDownloadsRowPreview() {
    MinPreviewSurface {
        Column {
            WipeDownloadsRow(checked = false) {}
            WipeDownloadsRow(checked = true) {}
        }
    }
}
