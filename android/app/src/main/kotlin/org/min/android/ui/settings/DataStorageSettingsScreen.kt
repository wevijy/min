// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import org.min.android.ui.components.MinNotices
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.service.StorageRead
import org.min.android.service.storageNotice
import org.min.android.store.FileLimitsStore
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceValueRow
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.FOREIGN_NAME_MAX_LINES
import org.min.android.ui.components.InfoButton
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.InfoCardDialog
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesUsage

/**
 * TASK-334/338, TASK-674 (5.1, decision 5): "Data and storage", lightened —
 * what files take (a summary with a bar and "Clear cache"), auto-download,
 * how long files are kept, the way to the rarely changed limits ("More",
 * [DataMoreSettingsScreen]) and the space per chat. A choice opens a sheet
 * with a line under each option instead of a strip of segments. Each change
 * is stored and pushed to the running node at once.
 */
@Composable
fun DataStorageSettingsScreen(nodeVm: NodeViewModel, onBack: () -> Unit, onOpenMore: () -> Unit = {}) {
    val ctx = LocalContext.current
    val app = remember(ctx) { MinApp.from(ctx) }
    val store = app.fileLimitsStore
    val changed: () -> Unit = { app.pushFileLimitsAsync() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.data_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            StorageSection(nodeVm) {
                SettingsGroup(label = stringResource(R.string.data_auto_download)) {
                    SettingsRow(
                        title = stringResource(R.string.data_auto_download_on),
                        modifier = Modifier.settingTag(Setting.AUTO_DOWNLOAD),
                        subtitle = stringResource(R.string.data_auto_download_on_sub),
                        icon = MinIcons.Download,
                        trailing = Trailing.Switch(store.autoDownload),
                        onToggle = { store.setAutoDownload(it); changed() },
                    )
                    ChoiceValueRow(
                        title = stringResource(R.string.data_auto_download_up_to),
                        modifier = Modifier.settingTag(Setting.AUTO_DOWNLOAD_UP_TO),
                        choices = FileLimitsStore.AUTO_DOWNLOAD_CHOICES.map { Choice(sizeLabel(it)) },
                        selected = FileLimitsStore.AUTO_DOWNLOAD_CHOICES.indexOf(store.autoDownloadBytes),
                        dependent = true,
                        enabled = store.autoDownload,
                        onSelect = { store.setAutoDownloadBytes(FileLimitsStore.AUTO_DOWNLOAD_CHOICES[it]); changed() },
                    )
                }
                SettingsGroup(label = stringResource(R.string.data_keep)) {
                    ChoiceValueRow(
                        title = stringResource(R.string.data_keep_files),
                        modifier = Modifier.settingTag(Setting.KEEP_FILES),
                        icon = MinIcons.Clock,
                        sheetSubtitle = stringResource(R.string.data_keep_files_sub),
                        choices = FileLimitsStore.KEEP_FILES_CHOICES.map { Choice(keepLabel(it)) },
                        selected = FileLimitsStore.KEEP_FILES_CHOICES.indexOf(store.limits.keepFilesSecs),
                        onSelect = { store.setKeepFilesSecs(FileLimitsStore.KEEP_FILES_CHOICES[it]); changed() },
                    )
                    ChoiceValueRow(
                        title = stringResource(R.string.data_hold),
                        modifier = Modifier.settingTag(Setting.SENDER_HOLD),
                        icon = MinIcons.Hourglass,
                        subtitle = stringResource(R.string.data_hold_row_sub),
                        sheetSubtitle = stringResource(R.string.data_hold_sub),
                        choices = FileLimitsStore.SENDER_HOLD_CHOICES.map { Choice(daysLabel(it)) },
                        selected = FileLimitsStore.SENDER_HOLD_CHOICES.indexOf(store.limits.senderHoldSecs),
                        onSelect = { store.setSenderHoldSecs(FileLimitsStore.SENDER_HOLD_CHOICES[it]); changed() },
                    )
                }
                SettingsGroup {
                    SettingsRow(
                        title = stringResource(R.string.data_more),
                        modifier = Modifier.settingTag(Setting.DATA_MORE_ENTRY),
                        subtitle = stringResource(R.string.data_more_sub),
                        icon = MinIcons.Sliders,
                        trailing = Trailing.Chevron,
                        onClick = onOpenMore,
                    )
                }
                // TASK-748: what Min left in Download/Min, and that it stays.
                DownloadCopiesGroup()
            }
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

/**
 * TASK-338: what files take here, in total and per chat. "Clear cache"
 * spares files waiting for a recipient; when there are such files, its
 * dialog offers "Free anyway" too, behind its own warning. A chat row clears
 * that chat's cache. [middle] stands between the summary and the chats.
 */
@Composable
private fun StorageSection(nodeVm: NodeViewModel, middle: @Composable () -> Unit) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val ui by nodeVm.state.collectAsState()
    val scope = rememberCoroutineScope()
    var read by remember { mutableStateOf<StorageRead?>(null) }
    var busy by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf<StorageClear?>(null) }
    LaunchedEffect(ui.filesEpoch) { read = nodeVm.files.usage() }
    val usage = (read as? StorageRead.Read)?.usage
    val names = remember(ui.chats) { ui.chats.associate { it.peerHashHex to it.name } }

    fun run(clear: StorageClear) {
        busy = true
        scope.launch {
            val freed = nodeVm.files.clear(clear.scope, clear.peerHashHex)
            busy = false
            // TASK-518 (6): a clear that failed says so instead of nothing.
            val said = if (freed != null) {
                resources.getString(R.string.data_freed, humanSize(ctx, freed.bytes.toLong()))
            } else {
                resources.getString(R.string.data_clear_failed)
            }
            // TASK-719 (design audit №7): a Min snackbar, not a system toast.
            MinNotices.say(said)
        }
    }

    SettingsGroup {
        StorageSummary(
            usage = usage,
            notice = storageNotice(read),
            busy = busy,
            modifier = Modifier.settingTag(Setting.STORAGE_SUMMARY),
            onClear = { confirm = StorageClear(FilesClearScope.CACHE, null, null) },
        )
    }
    middle()
    val chats = usage?.chats.orEmpty()
    if (chats.isNotEmpty()) {
        SettingsGroup(
            modifier = Modifier.settingTag(Setting.CHATS_USAGE),
            label = stringResource(R.string.data_chats),
            dividerInset = MinSpacing.s16,
        ) {
            for (chat in chats) {
                val name = names[chat.peerHashHex] ?: chat.peerHashHex.take(8)
                MinRow(
                    title = name,
                    titleMaxLines = FOREIGN_NAME_MAX_LINES,
                    subtitle = chatUsageLine(chat),
                    onClick = if (busy) null else {
                        { confirm = StorageClear(FilesClearScope.CACHE, chat.peerHashHex, name) }
                    },
                    left = { Avatar(name = name, size = ChatAvatar) },
                    // TASK-719 (design audit №26): what the tap does, said on the row.
                    right = {
                        Text(
                            stringResource(R.string.data_clear_chat),
                            color = if (busy) MaterialTheme.minColors.text3 else MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.labelLarge,
                        )
                    },
                )
            }
        }
    }
    confirm?.let { clear ->
        StorageClearDialog(
            clear = clear,
            waiting = usage?.pinned?.takeIf { it.files > 0uL }?.let { humanSize(ctx, it.bytes.toLong()) },
            onConfirm = { confirm = null; run(it) },
            onEverything = { confirm = StorageClear(FilesClearScope.EVERYTHING, null, null) },
            onDismiss = { confirm = null },
        )
    }
}

/**
 * Size of a chat's avatar in the per-chat list: 40, so its text starts at
 * 68 dp with the setting rows around it (TASK-719, design audit №26).
 */
private val ChatAvatar = 40.dp

/**
 * The summary on top of 5.1: what files take on this phone, a bar of the
 * cache and of the files waiting for recipients ((i) says what those are),
 * and "Clear cache".
 */
@Composable
private fun StorageSummary(usage: FilesUsage?, notice: Int?, busy: Boolean, modifier: Modifier, onClear: () -> Unit) {
    val ctx = LocalContext.current
    val held = usage?.held
    val pinned = usage?.pinned
    Column(modifier = modifier.fillMaxWidth().padding(MinSpacing.s16)) {
        when {
            notice != null -> Text(stringResource(notice), color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyMedium)
            held == null || held.files == 0uL ->
                Text(stringResource(R.string.data_nothing), color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyMedium)
            else -> {
                Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
                    Text(
                        humanSize(ctx, held.bytes.toLong()),
                        color = MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.displaySmall,
                    )
                    Text(
                        stringResource(R.string.data_summary_files, held.files.toInt()),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(bottom = MinSpacing.s4),
                    )
                }
                val waiting = pinned?.bytes ?: 0uL
                val cache = held.bytes - minOf(waiting, held.bytes)
                StorageBar(cache = cache.toFloat(), waiting = waiting.toFloat())
                Legend(MaterialTheme.minColors.text3, stringResource(R.string.data_cache_part, humanSize(ctx, cache.toLong())))
                if (pinned != null && pinned.files > 0uL) {
                    Legend(
                        MaterialTheme.colorScheme.primary,
                        stringResource(R.string.data_waiting_part, humanSize(ctx, waiting.toLong())),
                        info = InfoCard(MinIcons.Hourglass, R.string.data_waiting_title, listOf(R.string.data_pinned_sub)),
                    )
                }
            }
        }
        TonalButton(
            stringResource(R.string.data_clear_cache),
            onClear,
            wide = true,
            enabled = !busy && held != null && held.files != (pinned?.files ?: 0uL),
            modifier = Modifier.settingTag(Setting.CLEAR_CACHE).padding(top = MinSpacing.s12),
        )
    }
}

/** The share of the space: cache, then the files waiting for recipients; the rest is the track. */
@Composable
private fun StorageBar(cache: Float, waiting: Float) {
    Row(
        modifier = Modifier
            .padding(vertical = MinSpacing.s12)
            .fillMaxWidth()
            .height(BarHeight)
            .clip(MinShapes.storageBar)
            .background(MaterialTheme.minColors.surface2),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s2),
    ) {
        if (cache > 0f) Box(Modifier.weight(cache).fillMaxSize().background(MaterialTheme.minColors.text3))
        if (waiting > 0f) Box(Modifier.weight(waiting).fillMaxSize().background(MaterialTheme.colorScheme.primary))
    }
}

private val BarHeight = 8.dp
private val LegendDot = 8.dp

@Composable
private fun Legend(dot: Color, text: String, info: InfoCard? = null) {
    var open by remember { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
        Box(Modifier.size(LegendDot).clip(CircleShape).background(dot))
        Text(text, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodySmall)
        if (info != null) InfoButton(text) { open = true }
    }
    if (open && info != null) InfoCardDialog(info) { open = false }
}

/**
 * "Clear the cache?" — and, while files wait for recipients ([waiting]),
 * the way to free them too, which asks again with its own warning. A chat's
 * clear and "Free anyway" ask with one button, as before.
 */
@Composable
private fun StorageClearDialog(
    clear: StorageClear,
    waiting: String?,
    onConfirm: (StorageClear) -> Unit,
    onEverything: () -> Unit,
    onDismiss: () -> Unit,
) {
    val everything = clear.scope == FilesClearScope.EVERYTHING
    if (everything || clear.chatName != null || waiting == null) {
        ConfirmStopDialog(
            title = when {
                everything -> stringResource(R.string.data_free_anyway_title)
                clear.chatName != null -> stringResource(R.string.data_clear_chat_title, clear.chatName)
                else -> stringResource(R.string.data_clear_cache_title)
            },
            body = stringResource(if (everything) R.string.data_free_anyway_warn else R.string.data_clear_cache_sub),
            confirmLabel = stringResource(if (everything) R.string.data_free_anyway else R.string.data_clear_cache),
            onConfirm = { onConfirm(clear) },
            onDismiss = onDismiss,
        )
        return
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.data_clear_cache_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
                Text(stringResource(R.string.data_clear_cache_sub))
                Text(
                    stringResource(R.string.data_free_anyway_sub) + " · " + waiting,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                )
                DialogGhostButton(stop = true, onClick = onEverything) { Text(stringResource(R.string.data_free_anyway)) }
            }
        },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = { onConfirm(clear) }) { Text(stringResource(R.string.data_clear_cache)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

/** A clear the user asked for, waiting for the confirmation. */
private data class StorageClear(val scope: FilesClearScope, val peerHashHex: String?, val chatName: String?)

@Composable
private fun chatUsageLine(chat: ChatFilesUsage): String {
    val ctx = LocalContext.current
    val held = stringResource(R.string.data_used, humanSize(ctx, chat.held.bytes.toLong()), chat.held.files.toInt())
    return if (chat.pinned.files == 0uL) {
        held
    } else {
        stringResource(R.string.data_chat_pinned, held, humanSize(ctx, chat.pinned.bytes.toLong()))
    }
}

@Composable
private fun keepLabel(secs: ULong): String = if (secs == 0uL) {
    stringResource(R.string.data_keep_forever)
} else {
    daysLabel(secs)
}

@Composable
private fun daysLabel(secs: ULong): String = stringResource(R.string.data_days, (secs / 86_400uL).toInt())

@Composable
internal fun sizeLabel(bytes: ULong): String {
    val mib = bytes shr 20
    return if (mib >= 1024uL && mib % 1024uL == 0uL) {
        stringResource(R.string.data_size_gb, (mib / 1024uL).toInt())
    } else {
        stringResource(R.string.data_size_mb, mib.toInt())
    }
}

@Composable
internal fun durationLabel(secs: ULong): String {
    val min = (secs / 60uL).toInt()
    return if (min >= 60 && min % 60 == 0) {
        stringResource(R.string.data_hours, min / 60)
    } else {
        stringResource(R.string.data_minutes, min)
    }
}
