// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.RequestRow
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.InfoButton
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.InfoCardDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.rememberUndoableDelete
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-581: "Want to add you · N" at the top of Contacts — who took one of
 * this phone's cards without being its contact, with the first thing each
 * wrote. Accept makes it a contact and its chat joins Chats; Decline erases
 * it silently; Block blocks it. Nothing when there are no requests.
 *
 * TASK-676 (design page `chats-v1` §2.1, П11): one card; one line of
 * explanation with the full text behind (i); "Accept" is the main button,
 * "Decline" a text button and "Block" a quiet one at the end.
 *
 * TASK-719 (design audit №1): neither erases at one touch. "Decline" hides
 * the request at once and offers Undo in [undoHost]; [onDecline] runs only
 * when the offer goes unused. "Block" asks first, as the chat list does.
 */
@Composable
internal fun RequestsSection(
    rows: List<RequestRow>,
    onAccept: (String) -> Unit,
    onDecline: (String) -> Unit,
    onBlock: (String) -> Unit,
    undoHost: SnackbarHostState,
    modifier: Modifier = Modifier,
) {
    val declined = rememberUndoableDelete(
        undoHost,
        stringResource(R.string.request_declined),
        stringResource(R.string.undo),
        onDecline,
    )
    var blocking by remember { mutableStateOf<RequestRow?>(null) }
    blocking?.let { row ->
        ConfirmStopDialog(
            title = stringResource(R.string.chat_block_dialog_title, row.name),
            body = stringResource(R.string.chat_block_dialog_body),
            confirmLabel = stringResource(R.string.chat_block_contact),
            onConfirm = {
                blocking = null
                onBlock(row.hash)
            },
            onDismiss = { blocking = null },
        )
    }
    val shown = rows.filterNot { it.hash in declined.hidden }
    if (shown.isEmpty()) return
    var info by remember { mutableStateOf(false) }
    val title = stringResource(R.string.requests_title, shown.size)
    Column(
        modifier = modifier
            .padding(horizontal = MinSpacing.s12)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.card)
            .padding(top = MinSpacing.s12, bottom = MinSpacing.s4)
            .placeTag(ChatsPlace.REQUESTS),
    ) {
        Row(modifier = Modifier.padding(horizontal = MinSpacing.s16), verticalAlignment = Alignment.CenterVertically) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleSmall,
                modifier = Modifier.weight(1f, fill = false).semantics { heading() },
            )
            InfoButton(title) { info = true }
        }
        Text(
            stringResource(R.string.requests_hint_short),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier
                .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s2)
                .placeTag(ChatsPlace.REQUESTS_HINT),
        )
        shown.forEach { row ->
            key(row.hash) {
                RequestItem(
                    row = row,
                    onAccept = { onAccept(row.hash) },
                    onDecline = { declined.delete(row.hash) },
                    onBlock = { blocking = row },
                )
            }
        }
    }
    if (info) {
        InfoCardDialog(
            InfoCard(MinIcons.PersonAdd, R.string.requests_info_title, listOf(R.string.requests_hint)),
        ) { info = false }
    }
}

@Composable
private fun RequestItem(
    row: RequestRow,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
    onBlock: () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s16, end = MinSpacing.s8, top = MinSpacing.s12)) {
        Row(
            modifier = Modifier.padding(end = MinSpacing.s8).placeTag(ChatsPlace.REQUEST_ITEM),
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            Avatar(name = row.name, size = REQUEST_AVATAR)
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    row.name,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.labelLarge,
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
                Quote(row.firstText.ifBlank { stringResource(R.string.request_no_text) })
            }
        }
        // A row that wraps: with large text the three do not fit one line, and
        // the last was squeezed into a column of letters.
        FlowRow(
            modifier = Modifier.padding(start = REQUEST_AVATAR + MinSpacing.s4),
            itemVerticalAlignment = Alignment.CenterVertically,
        ) {
            TonalButton(
                stringResource(R.string.request_accept),
                onAccept,
                modifier = Modifier.placeTag(ChatsPlace.REQUEST_ACCEPT),
            )
            TextButton(onClick = onDecline, modifier = Modifier.placeTag(ChatsPlace.REQUEST_DECLINE)) {
                Text(stringResource(R.string.request_decline))
            }
            TextButton(onClick = onBlock, modifier = Modifier.placeTag(ChatsPlace.REQUEST_BLOCK)) {
                Text(stringResource(R.string.request_block), color = MaterialTheme.minColors.text2)
            }
        }
    }
}

/** The first message, as a quote with a rule at its start. */
@Composable
private fun Quote(text: String) {
    val rule = MaterialTheme.minColors.text3
    Text(
        text,
        color = MaterialTheme.colorScheme.onSurface,
        style = MaterialTheme.typography.bodyMedium,
        maxLines = 3,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier
            .padding(top = MinSpacing.s8)
            .drawBehind {
                val x = QUOTE_RULE.toPx() / 2
                drawLine(rule, Offset(x, 0f), Offset(x, size.height), QUOTE_RULE.toPx())
            }
            .padding(start = MinSpacing.s12)
            .placeTag(ChatsPlace.REQUEST_QUOTE),
    )
}

/** Width of the rule before a quote. */
private val QUOTE_RULE = 2.dp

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
            undoHost = remember { SnackbarHostState() },
        )
    }
}
