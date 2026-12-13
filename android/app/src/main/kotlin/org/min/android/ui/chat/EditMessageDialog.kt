// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.takeWithoutSplitting

/**
 * MSGR-EDITDEL B5: the "Edit" dialog of a message, opened from its sheet.
 * [original] is the text the bubble shows now; [text] is what is typed,
 * kept by the caller across a rotation (TASK-633). Save sends the trimmed
 * text and is off while it is empty or unchanged.
 *
 * TASK-719 (design audit №4): a changed text is not thrown away by a swipe,
 * a tap outside or Back — the dialog asks first ([MinDialog.discardGuard]).
 */
@Composable
internal fun EditMessageDialog(
    original: String,
    text: String,
    onText: (String) -> Unit,
    onSave: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val changed = text.trim() != original
    MinDialog(
        onDismissRequest = onDismiss,
        discardGuard = changed,
        title = { Text(stringResource(R.string.chat_edit_title)) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { v: String -> onText(v.takeWithoutSplitting(EDIT_MAX_CHARS)) },
                maxLines = 8,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = { onSave(text.trim()) },
                enabled = text.trim().isNotEmpty() && changed,
            ) { Text(stringResource(R.string.chat_edit_save)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.rosters_cancel))
            }
        },
    )
}

/** The longest edit the dialog takes (MSGR-EDITDEL B5). */
private const val EDIT_MAX_CHARS = 8192
