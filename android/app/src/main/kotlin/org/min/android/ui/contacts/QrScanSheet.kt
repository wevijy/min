// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import org.min.android.R
import org.min.android.ui.components.MinSheet
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-874: a sheet that reads one QR code in the viewfinder of the card
 * sheet, in place of the full-screen capture activity. [onCode] gets every
 * decoded text and answers why it is not the code wanted, or `null` when it
 * is taken: the caller then closes the sheet, and no later frame reaches it.
 *
 * The window is secure whatever the user's toggles (TASK-213): the codes
 * read here carry invites and node links.
 */
@Composable
internal fun QrScanSheet(title: String, hint: String, onCode: (String) -> Int?, onDismiss: () -> Unit) {
    val gate = remember { ScanGate() }
    var refused by remember { mutableStateOf<Int?>(null) }
    MinSheet(onDismiss = onDismiss, secure = true) {
        QrScanContent(title, hint, refused, onFrame = { text -> gate.offer(text, onCode) { refused = it } })
    }
}

@Composable
private fun QrScanContent(title: String, hint: String, @StringRes refused: Int?, onFrame: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = MinSpacing.s8),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        Text(
            title,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
        )
        Viewfinder(running = true, done = false, linked = false, onFrame = onFrame)
        Text(
            refused?.let { stringResource(it) } ?: hint,
            color = if (refused != null) MaterialTheme.colorScheme.error else MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .widthIn(max = CARD_TEXT)
                .padding(bottom = MinSpacing.s16)
                .semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
}

/**
 * The camera decodes several frames a second, so the code just taken comes
 * again before the sheet is gone: once one is taken, the rest are dropped.
 */
internal class ScanGate {
    private var taken = false

    fun offer(text: String, onCode: (String) -> Int?, onRefused: (Int) -> Unit) {
        if (taken) return
        val why = onCode(text)
        if (why == null) taken = true else onRefused(why)
    }
}

@MinPreviews
@Composable
private fun QrScanSheetPreview() {
    MinPreviewSurface {
        QrScanContent(stringResource(R.string.net_node_scan), stringResource(R.string.net_node_scan_prompt), null) {}
    }
}

@MinPreviews
@Composable
private fun QrScanSheetRefusedPreview() {
    MinPreviewSurface {
        QrScanContent(
            stringResource(R.string.net_node_scan),
            stringResource(R.string.net_node_scan_prompt),
            R.string.net_node_scan_invalid,
        ) {}
    }
}
