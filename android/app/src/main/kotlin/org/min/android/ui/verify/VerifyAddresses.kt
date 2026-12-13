// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import org.min.android.ui.theme.TabularFigures
import androidx.compose.foundation.clickable
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import org.min.android.R
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.copyPulse
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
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
 * matched to a node by eye. A tap copies the bare value. TASK-676: the last
 * group of the contact card, with the copy glyph at the row's end.
 */
@Composable
internal fun VerifyAddresses(peerHashHex: String, ownHashHex: String) {
    SettingsGroup(
        label = stringResource(R.string.peer_addresses_label),
        footer = stringResource(R.string.peer_addresses_footer),
        modifier = Modifier.placeTag(ChatsPlace.PEER_ADDRESSES),
    ) {
        AddressRow(stringResource(R.string.verify_peer_address), peerHashHex)
        AddressRow(stringResource(R.string.verify_own_address), ownHashHex)
    }
}

/** One address: its [label], the grouped value and the copy glyph, one focus stop. */
@Composable
private fun AddressRow(label: String, hex: String) {
    val clipboard = LocalClipboardManager.current
    val feedback = rememberCopyFeedback()
    val action = stringResource(if (feedback.shown) R.string.copied else R.string.id_copy)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clickable(role = Role.Button, onClickLabel = action) {
                // Public material, like the card link: it stays on the clipboard.
                clipboard.setText(AnnotatedString(hex))
                feedback.copied()
            }
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                label,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
            )
            Text(
                addressLines(hex),
                color = MaterialTheme.colorScheme.onSurface,
                // TASK-719 (design audit №50): tabular figures, not monospace.
                style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = TabularFigures),
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
        }
        Icon(
            if (feedback.shown) MinIcons.Check1 else MinIcons.Copy,
            contentDescription = null,
            tint = if (feedback.shown) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
            modifier = Modifier.size(20.dp).copyPulse(feedback).semantics { liveRegion = LiveRegionMode.Polite },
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
