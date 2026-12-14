// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.service.DownloadCopies
import org.min.android.service.MinDownloads
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinNotices
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinTheme
import timber.log.Timber

/**
 * TASK-748 AC#1: "Data and storage" says what lies in Download/Min: how
 * many copies Min left there and how much space they take, and that they
 * stay on the phone after Min is removed. A tap offers to delete them,
 * behind a confirmation that names what goes.
 */
@Composable
internal fun DownloadCopiesGroup() {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    var found by remember { mutableStateOf<DownloadCopies.Found?>(null) }
    var epoch by remember { mutableIntStateOf(0) }
    var confirm by remember { mutableStateOf(false) }
    LaunchedEffect(epoch) {
        found = withContext(Dispatchers.IO) {
            runCatching { DownloadCopies.all(MinDownloads.own(ctx.contentResolver, ctx.packageName)) }
                .onFailure { Timber.w(it, "copies in Downloads not read") }
                .getOrNull()
        }
    }
    val shown = found
    DownloadCopiesRows(shown) { confirm = true }
    if (confirm && shown != null) {
        ConfirmStopDialog(
            title = pluralStringResource(R.plurals.download_copies_delete_all_title, shown.count, shown.count),
            body = stringResource(R.string.download_copies_delete_all_body, humanSize(ctx, shown.bytes)),
            confirmLabel = stringResource(R.string.download_copies_delete),
            cancelLabel = stringResource(R.string.download_copies_keep),
            onConfirm = {
                confirm = false
                scope.launch {
                    val gone = withContext(Dispatchers.IO) {
                        runCatching { MinDownloads.eraseCopies(ctx.contentResolver, shown.ids) }
                            .onFailure { Timber.w(it, "copies in Downloads not erased") }
                            .getOrDefault(0)
                    }
                    MinNotices.say(resources.getQuantityString(R.plurals.download_copies_deleted, gone, gone))
                    epoch++
                }
            },
            onDismiss = { confirm = false },
        )
    }
}

/** The group of [DownloadCopiesGroup] for [found] (`null` while unread); [onDelete] when there are copies. */
@Composable
private fun DownloadCopiesRows(found: DownloadCopies.Found?, onDelete: () -> Unit) {
    val ctx = LocalContext.current
    val any = found != null && found.count > 0
    SettingsGroup(label = stringResource(R.string.download_copies_title)) {
        SettingsRow(
            title = if (found == null || found.count == 0) {
                stringResource(R.string.download_copies_none)
            } else {
                pluralStringResource(R.plurals.download_copies_count, found.count, found.count, humanSize(ctx, found.bytes))
            },
            subtitle = stringResource(R.string.download_copies_stay),
            icon = MinIcons.Download,
            trailing = if (any) Trailing.Chevron else Trailing.None,
            onClick = if (any) onDelete else null,
        )
    }
}

/**
 * TASK-748 AC#2: the offer of a period ([DownloadCopies.PERIOD_MS]): how
 * many old copies lie in Download/Min and how much they take, that they
 * stay after Min is removed; "Delete" is the confirmation, it names what
 * goes. "Keep" leaves them until the next period.
 */
@Composable
internal fun OldCopiesDialog(found: DownloadCopies.Found, onDelete: () -> Unit, onKeep: () -> Unit) {
    val ctx = LocalContext.current
    ConfirmStopDialog(
        title = pluralStringResource(R.plurals.download_copies_old_title, found.count, found.count),
        body = stringResource(R.string.download_copies_old_body, humanSize(ctx, found.bytes)),
        confirmLabel = stringResource(R.string.download_copies_delete),
        cancelLabel = stringResource(R.string.download_copies_keep),
        onConfirm = onDelete,
        onDismiss = onKeep,
    )
}

@MinPreviews
@Composable
private fun DownloadCopiesRowsPreview() {
    MinTheme {
        androidx.compose.foundation.layout.Column {
            DownloadCopiesRows(DownloadCopies.Found(listOf(1L, 2L, 3L), 12_400_000L)) {}
            DownloadCopiesRows(DownloadCopies.Found(emptyList(), 0L)) {}
        }
    }
}

@MinPreviews
@Composable
private fun OldCopiesDialogPreview() {
    MinTheme {
        OldCopiesDialog(DownloadCopies.Found(listOf(1L, 2L, 3L), 12_400_000L), onDelete = {}, onKeep = {})
    }
}
