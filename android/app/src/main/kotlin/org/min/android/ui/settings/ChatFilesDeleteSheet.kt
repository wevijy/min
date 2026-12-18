// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import org.min.android.R
import org.min.android.service.chatFilesScope
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinSheet
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesTally

/**
 * TASK-813: a delete of the files of chats waiting for its sheet: one chat
 * ([peerHashHex], called [chatName]) or every chat (both `null`, [lines]
 * naming each chat with its size), and the received and sent files it
 * would take.
 */
@Immutable
internal data class DeleteAsk(
    val peerHashHex: String?,
    val chatName: String?,
    val received: FilesTally,
    val sent: FilesTally,
    val lines: List<Pair<String, ULong>>,
)

/**
 * TASK-813 (design round 3, sheet «Удалить файлы всех чатов?»): what the
 * delete takes, per chat, and the two kinds apart with what deleting each
 * means: a received file can be downloaded again while its sender keeps
 * it, a sent one is gone for good. Both are ticked; untick one to keep it.
 * The stop colour is on this sheet's button alone.
 */
@Composable
internal fun ChatFilesDeleteSheet(ask: DeleteAsk, onDelete: (FilesClearScope) -> Unit, onDismiss: () -> Unit) {
    MinSheet(onDismiss = onDismiss) {
        ChatFilesDeleteBody(ask, onDelete, onDismiss)
    }
}

/** The sheet's content, apart from the sheet so a preview draws it. */
@Composable
private fun ChatFilesDeleteBody(ask: DeleteAsk, onDelete: (FilesClearScope) -> Unit, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    // Plain `remember`, as the sheet's own state in its caller.
    var received by remember(ask) { mutableStateOf(ask.received.files > 0uL) }
    var sent by remember(ask) { mutableStateOf(ask.sent.files > 0uL) }
    val clear = chatFilesScope(received, sent)
    val total = (if (received) ask.received.bytes else 0uL) + (if (sent) ask.sent.bytes else 0uL)
    val size = { bytes: ULong -> humanSize(ctx, bytes.toLong()) }
    Column(
        modifier = Modifier.padding(horizontal = MinSpacing.s8),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Text(
            if (ask.chatName != null) {
                stringResource(R.string.data_delete_chat_title, ask.chatName)
            } else {
                stringResource(R.string.data_delete_all_title)
            },
            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
            color = MaterialTheme.colorScheme.onSurface,
        )
        ask.lines.take(SHEET_CHAT_LINES).forEach { (name, bytes) -> SizeLine(name, size(bytes)) }
        if (ask.lines.size > SHEET_CHAT_LINES) {
            val rest = ask.lines.drop(SHEET_CHAT_LINES)
            SizeLine(stringResource(R.string.data_delete_more_chats, rest.size), size(rest.sumOf { it.second }))
        }
        SizeLine(stringResource(R.string.data_delete_total), size(total), strong = true)
        if (ask.received.files > 0uL) {
            KindCard(
                checked = received,
                onChange = { received = it },
                title = stringResource(R.string.data_received_part, size(ask.received.bytes)),
                body = stringResource(R.string.data_received_warn),
            )
        }
        if (ask.sent.files > 0uL) {
            KindCard(
                checked = sent,
                onChange = { sent = it },
                title = stringResource(R.string.data_sent_part, size(ask.sent.bytes)),
                body = stringResource(R.string.data_sent_warn, stringResource(R.string.file_gone)),
            )
        }
        Text(
            stringResource(R.string.data_delete_spared),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
        DialogPrimaryButton(stop = true, enabled = clear != null, onClick = { clear?.let(onDelete) }) {
            Text(stringResource(R.string.data_delete_confirm, size(total)))
        }
        DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
    }
}

/** Chats the sheet names one by one; the rest go on one line. */
private const val SHEET_CHAT_LINES = 4

/** A line of the sheet: what, and its size at the end; [strong] for the total. */
@Composable
private fun SizeLine(label: String, size: String, strong: Boolean = false) {
    val tone = if (strong) MaterialTheme.colorScheme.onSurface else MaterialTheme.minColors.text2
    val style = if (strong) MaterialTheme.typography.labelLarge else MaterialTheme.typography.bodyMedium
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
        Text(label, color = tone, style = style, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        Text(size, color = tone, style = style)
    }
}

/** One kind of file the delete takes, ticked to take it: its size, and what deleting it means. */
@Composable
private fun KindCard(checked: Boolean, onChange: (Boolean) -> Unit, title: String, body: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.minColors.surface2)
            .toggleable(value = checked, role = Role.Checkbox, onValueChange = onChange)
            .padding(MinSpacing.s12),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Checkbox(checked = checked, onCheckedChange = null)
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.labelLarge)
            Text(
                body,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s2),
            )
        }
    }
}

private val PreviewAll = DeleteAsk(
    peerHashHex = null,
    chatName = null,
    received = FilesTally(1_150_000_000uL, 412uL),
    sent = FilesTally(382_000_000uL, 86uL),
    lines = listOf("Аня" to 820_000_000uL, "Семья" to 430_000_000uL, "Миша" to 282_000_000uL),
)

/** The sheet for every chat, as the design's round 3 draws it. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-light-font1.3", widthDp = 360, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun ChatFilesDeleteSheetPreview() {
    MinPreviewSurface {
        Column(Modifier.background(MaterialTheme.colorScheme.surface).padding(MinSpacing.s12)) {
            ChatFilesDeleteBody(PreviewAll, onDelete = {}, onDismiss = {})
        }
    }
}
