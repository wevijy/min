// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.RequestRow
import org.min.android.ui.components.Avatar
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-581: "Want to add you · N" above the Nearby and All panes — who took
 * one of this phone's cards without being its contact, with the first thing
 * each wrote. Accept makes it a contact and its chat joins Chats; Decline
 * erases it silently; Block blocks it. Nothing when there are no requests.
 */
@Composable
internal fun RequestsSection(
    rows: List<RequestRow>,
    onAccept: (String) -> Unit,
    onDecline: (String) -> Unit,
    onBlock: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (rows.isEmpty()) return
    Column(
        modifier = modifier
            .padding(horizontal = MinSpacing.s16)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .heightIn(max = REQUESTS_MAX_HEIGHT)
            .verticalScroll(rememberScrollState()),
    ) {
        Text(
            stringResource(R.string.requests_title, rows.size),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleSmall,
            modifier = Modifier
                .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s12)
                .semantics { heading() },
        )
        Text(
            stringResource(R.string.requests_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s4),
        )
        rows.forEach { row ->
            key(row.hash) {
                RequestItem(
                    row = row,
                    onAccept = { onAccept(row.hash) },
                    onDecline = { onDecline(row.hash) },
                    onBlock = { onBlock(row.hash) },
                )
            }
        }
    }
}

@Composable
private fun RequestItem(
    row: RequestRow,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
    onBlock: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Avatar(name = row.name, size = REQUEST_AVATAR)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                row.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                stringResource(R.string.request_subtitle),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                row.firstText.ifBlank { stringResource(R.string.request_no_text) },
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
                PillAction(stringResource(R.string.request_accept), outlined = false, onClick = onAccept)
                PillAction(stringResource(R.string.request_decline), outlined = true, onClick = onDecline)
                PillAction(stringResource(R.string.request_block), outlined = true, onClick = onBlock)
            }
        }
    }
}

/** Past it the section scrolls, so the panes below keep their room. */
private val REQUESTS_MAX_HEIGHT = 320.dp

private val REQUEST_AVATAR = 40.dp

@MinPreviews
@Composable
private fun RequestsSectionPreview() {
    MinPreviewSurface {
        RequestsSection(
            rows = listOf(
                RequestRow("b0b0".repeat(12), "b0b0b0b0", "Здравствуйте! Мне дали вашу ссылку на встрече во вторник."),
                RequestRow("c0c0".repeat(12), "c0c0c0c0", ""),
            ),
            onAccept = {},
            onDecline = {},
            onBlock = {},
        )
    }
}
