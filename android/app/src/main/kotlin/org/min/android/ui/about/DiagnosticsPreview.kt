// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.theme.minColors

/**
 * What "Share diagnostics" sends (TASK-361): the [header] — build, OS,
 * device model, node counters — and the bug-report [journal].
 */
internal data class Diagnostics(val header: String, val journal: String) {
    /** Nothing worth sending: the journal holds no line. */
    val isEmpty: Boolean get() = journal.isBlank()

    /** The report exactly as it leaves. */
    val text: String get() = header + "\n" + journal
}

/**
 * TASK-213: the report is shown exactly as it will leave, and leaves only on
 * [onShare]. An empty report says so instead of doing nothing. A [paired]
 * report (TASK-361) says how its names match the other side's.
 */
@Composable
internal fun DiagnosticsPreviewDialog(
    report: Diagnostics,
    onShare: () -> Unit,
    onDismiss: () -> Unit,
    paired: Boolean = false,
) {
    if (report.isEmpty) {
        MinDialog(
            onDismissRequest = onDismiss,
            title = { Text(stringResource(R.string.about_share_log)) },
            text = { Text(stringResource(R.string.about_diag_empty)) },
            confirmButton = {
                DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
            },
        )
        return
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.about_diag_title)) },
        text = {
            Column {
                Text(
                    stringResource(R.string.about_diag_body),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
                if (paired) {
                    Spacer(Modifier.height(MinSpacing.s8))
                    Text(
                        stringResource(R.string.about_diag_pair_note),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                Spacer(Modifier.height(MinSpacing.s12))
                // A week of journal runs to megabytes: one Text per line,
                // composed only while on screen.
                val lines = remember(report) { report.text.lines() }
                SelectionContainer {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 320.dp)
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .padding(MinSpacing.s8),
                    ) {
                        items(lines) { line ->
                            Text(
                                line,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(onClick = onShare) { Text(stringResource(R.string.about_diag_share)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        },
    )
}
