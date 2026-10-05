// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.io.File
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.theme.minColors

/**
 * What "Share diagnostics" would send: the node counters as one line and
 * the crash log as text. `null` fields are absent, not empty.
 */
internal data class Diagnostics(val summary: String?, val logText: String?) {
    val isEmpty: Boolean get() = summary == null && logText == null
}

/** Read [log] for the preview (blocking I/O — call off the main thread). */
internal fun readDiagnostics(log: File, summary: String?): Diagnostics {
    val text = log.takeIf { it.exists() && it.length() > 0L }?.readText()
    return Diagnostics(summary = summary, logText = text?.takeIf { it.isNotEmpty() })
}

/**
 * TASK-213: the report is shown exactly as it will leave, and leaves only on
 * [onShare]. An empty report says so instead of doing nothing.
 */
@Composable
internal fun DiagnosticsPreviewDialog(
    report: Diagnostics,
    onShare: () -> Unit,
    onDismiss: () -> Unit,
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
                Spacer(Modifier.height(12.dp))
                SelectionContainer {
                    Text(
                        listOfNotNull(report.summary, report.logText).joinToString("\n\n"),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 320.dp)
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .verticalScroll(rememberScrollState())
                            .padding(8.dp),
                    )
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
