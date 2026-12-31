// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import org.min.android.R
import org.min.android.service.ClearRequest
import org.min.android.service.both
import org.min.android.service.chatFilesRequest
import org.min.android.service.kindsTotal
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinSheet
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.FileKind
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.KindFilesUsage

/**
 * TASK-813: a delete of the files of chats waiting for its sheet: one chat
 * ([peerHashHex], called [chatName]) or every chat (both `null`). Step 2:
 * [kinds] are the kinds of file there with files to delete, each with its
 * received and sent part, and [ticked] the ones ticked when it opens.
 */
@Immutable
internal data class DeleteAsk(
    val peerHashHex: String?,
    val chatName: String?,
    val kinds: List<KindFilesUsage>,
    val ticked: Set<FileKind>,
)

/**
 * TASK-813 (design round 3, sheet "Delete files from the phone?"): what the
 * delete takes, by kind of file, and received and sent apart with what
 * deleting each means: a received file can be downloaded again while its
 * sender keeps it, a sent one is gone for good. Untick a kind or a side to
 * keep it. The stop colour is on this sheet's button alone.
 */
@Composable
internal fun ChatFilesDeleteSheet(ask: DeleteAsk, onDelete: (ClearRequest) -> Unit, onDismiss: () -> Unit) {
    MinSheet(onDismiss = onDismiss) {
        ChatFilesDeleteBody(ask, onDelete, onDismiss)
    }
}

/** The sheet's content, apart from the sheet so a preview and a test draw it. */
@Composable
internal fun ChatFilesDeleteBody(ask: DeleteAsk, onDelete: (ClearRequest) -> Unit, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    // Plain `remember`, as the sheet's own state in its caller.
    // Only the kinds listed: a kind with no files here is not taken.
    var ticked by remember(ask) { mutableStateOf(ask.ticked.intersect(ask.kinds.map { it.kind }.toSet())) }
    var received by remember(ask) { mutableStateOf(ask.kinds.any { it.received.files > 0uL }) }
    var sent by remember(ask) { mutableStateOf(ask.kinds.any { it.sent.files > 0uL }) }
    val request = chatFilesRequest(ticked, received, sent, ask.peerHashHex)
    val total = kindsTotal(ask.kinds, ticked, received = received, sent = sent)
    val size = { bytes: ULong -> humanSize(ctx, bytes.toLong()) }
    Column(
        modifier = Modifier.padding(horizontal = MinSpacing.s8),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Text(
            if (ask.chatName != null) {
                stringResource(R.string.data_delete_chat_title, ask.chatName)
            } else {
                stringResource(R.string.data_delete_files_title)
            },
            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
            color = MaterialTheme.colorScheme.onSurface,
        )
        Column {
            for (k in ask.kinds) {
                KindLine(
                    kind = k.kind,
                    checked = k.kind in ticked,
                    size = size(k.both.bytes),
                    onChange = { ticked = if (it) ticked + k.kind else ticked - k.kind },
                )
            }
        }
        SizeLine(stringResource(R.string.data_delete_total), size(total.bytes), strong = true)
        if (ask.kinds.any { it.received.files > 0uL }) {
            SideCard(
                tag = DELETE_SHEET_RECEIVED_TAG,
                checked = received,
                onChange = { received = it },
                title = stringResource(R.string.data_received_part, size(kindsTotal(ask.kinds, ticked, received = true, sent = false).bytes)),
                body = stringResource(R.string.data_received_warn),
            )
        }
        if (ask.kinds.any { it.sent.files > 0uL }) {
            SideCard(
                tag = DELETE_SHEET_SENT_TAG,
                checked = sent,
                onChange = { sent = it },
                title = stringResource(R.string.data_sent_part, size(kindsTotal(ask.kinds, ticked, received = false, sent = true).bytes)),
                body = stringResource(R.string.data_sent_warn, stringResource(R.string.file_gone)),
            )
        }
        Text(
            stringResource(R.string.data_delete_spared),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
        DialogPrimaryButton(
            stop = true,
            enabled = request != null && total.files > 0uL,
            onClick = { request?.let(onDelete) },
            modifier = Modifier.testTag(DELETE_SHEET_CONFIRM_TAG),
        ) {
            Text(stringResource(R.string.data_delete_confirm, size(total.bytes)))
        }
        DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
    }
}

/** Test tag of the sheet's delete button. */
internal const val DELETE_SHEET_CONFIRM_TAG = "data_delete_confirm"

/** Test tags of the sheet's received and sent cards. */
internal const val DELETE_SHEET_RECEIVED_TAG = "data_delete_received"
internal const val DELETE_SHEET_SENT_TAG = "data_delete_sent"

/** The name of a kind of file on the storage screen. */
@StringRes
internal fun FileKind.label(): Int = when (this) {
    FileKind.PHOTO -> R.string.data_kind_photo
    FileKind.VIDEO -> R.string.data_kind_video
    FileKind.VOICE -> R.string.data_kind_voice
    FileKind.DOCUMENT -> R.string.data_kind_document
    FileKind.OTHER -> R.string.data_kind_other
}

/** A check box in the tone of [kind], as on the bar above. */
@Composable
internal fun KindCheck(kind: FileKind, checked: Boolean) {
    val tone = MaterialTheme.minColors.fileKinds[kind.ordinal]
    Checkbox(
        checked = checked,
        onCheckedChange = null,
        colors = CheckboxDefaults.colors(
            checkedColor = tone,
            uncheckedColor = tone,
            checkmarkColor = MaterialTheme.minColors.fileKindInk,
        ),
    )
}

/** Test tag of the line of [kind], on the screen and in the sheet. */
internal fun kindTag(kind: FileKind): String = "data_kind_${kind.name.lowercase()}"

/** A kind of file the delete may take, ticked to take it, with its size. */
@Composable
private fun KindLine(kind: FileKind, checked: Boolean, size: String, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .testTag(kindTag(kind))
            .toggleable(value = checked, role = Role.Checkbox, onValueChange = onChange)
            .padding(vertical = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        KindCheck(kind, checked)
        Text(
            stringResource(kind.label()),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
        Text(size, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyMedium)
    }
}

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

/** One side of the delete, received or sent, ticked to take it: its size, and what deleting it means. */
@Composable
private fun SideCard(tag: String, checked: Boolean, onChange: (Boolean) -> Unit, title: String, body: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .testTag(tag)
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

/** [mib] MiB in [files] files, for the preview. */
private fun mib(mib: Long, files: Int) = FilesTally((mib shl 20).toULong(), files.toULong())

private val PreviewAll = DeleteAsk(
    peerHashHex = null,
    chatName = null,
    kinds = listOf(
        KindFilesUsage(FileKind.PHOTO, received = mib(420, 160), sent = mib(220, 78)),
        KindFilesUsage(FileKind.VIDEO, received = mib(600, 11), sent = mib(120, 3)),
        KindFilesUsage(FileKind.VOICE, received = mib(30, 60), sent = mib(18, 36)),
        KindFilesUsage(FileKind.DOCUMENT, received = mib(70, 30), sent = mib(22, 11)),
        KindFilesUsage(FileKind.OTHER, received = mib(10, 7), sent = mib(2, 2)),
    ),
    ticked = setOf(FileKind.PHOTO, FileKind.VIDEO, FileKind.DOCUMENT, FileKind.OTHER),
)

/** The sheet for the kinds ticked, as the design's round 3 draws it. */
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
