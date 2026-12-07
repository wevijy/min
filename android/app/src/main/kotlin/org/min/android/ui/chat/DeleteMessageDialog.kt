// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.rememberMinHaptics
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * TASK-417: the confirmation before a 1:1 message is deleted. "For me"
 * erases it from this device; "for everyone" also asks the peer's app to,
 * and the body says plainly, in body size, that this is not guaranteed: a
 * copy in the peer's backup comes back with a restore (decided 2026-10-20).
 */
@Composable
internal fun DeleteMessageDialog(
    onDelete: (forEveryone: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    // TASK-658: a confirmed delete answers with a touch.
    val haptics = rememberMinHaptics()
    val delete = { forEveryone: Boolean ->
        haptics.play(MinHaptic.Delete)
        onDelete(forEveryone)
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.chat_msg_delete_title)) },
        text = {
            Text(
                stringResource(R.string.chat_msg_delete_warning),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
        },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = { delete(false) }) {
                Text(stringResource(R.string.chat_msg_delete_for_me))
            }
            DialogGhostButton(stop = true, onClick = { delete(true) }) {
                Text(stringResource(R.string.chat_msg_delete_for_everyone))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}
