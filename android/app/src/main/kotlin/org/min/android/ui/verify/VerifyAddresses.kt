// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import androidx.compose.foundation.clickable
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.CopyLabel
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/** Hex digits in one group of a shown address. */
private const val GROUP = 4

/** Groups on one line: 48 hex digits read as three lines of four, unwrapped at font 1.3. */
private const val GROUPS_PER_LINE = 4

/**
 * TASK-470: [hex] for reading — groups of four, four to a line, the grouping
 * the identity screen uses. Only spaces and line breaks are added, so the
 * digits are the CLI's `lxmf_destination=` as they are.
 */
internal fun addressLines(hex: String): String =
    hex.chunked(GROUP).chunked(GROUPS_PER_LINE).joinToString("\n") { it.joinToString(" ") }

/**
 * TASK-470: the contact's address and our own — the LXMF destination the
 * CLI prints as `lxmf_destination=` and takes in `/to` — so a contact can be
 * matched to a node by eye. A tap copies the bare value.
 */
@Composable
internal fun VerifyAddresses(peerHashHex: String, ownHashHex: String) {
    Surface(
        shape = MinShapes.card,
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column {
            AddressRow(stringResource(R.string.verify_peer_address), peerHashHex)
            HorizontalDivider(color = MaterialTheme.minColors.border)
            AddressRow(stringResource(R.string.verify_own_address), ownHashHex)
        }
    }
}

/** One address: its [label], the grouped value and "Copy", one focus stop. */
@Composable
private fun AddressRow(label: String, hex: String) {
    val clipboard = LocalClipboardManager.current
    val feedback = rememberCopyFeedback()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clickable(role = Role.Button) {
                // Public material, like the card link: it stays on the clipboard.
                clipboard.setText(AnnotatedString(hex))
                feedback.copied()
            }
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                label,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f),
            )
            CopyLabel(
                feedback = feedback,
                idle = stringResource(R.string.id_copy),
                done = stringResource(R.string.copied),
            )
        }
        Text(
            addressLines(hex),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
    }
}

@MinPreviews
@Composable
private fun VerifyAddressesPreview() {
    MinPreviewSurface {
        VerifyAddresses(
            peerHashHex = "c99781df2ad95eedab7f60a32fabce57e29f8d41707a895d",
            ownHashHex = "5e0d9b21c4a8f3760e1d2b9a4c7f8e3d6a5b0c1f2e9d8a74",
        )
    }
}
