// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import android.widget.Toast
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.launch
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.service.StorageRead
import org.min.android.service.storageNotice
import org.min.android.store.FileLimitsStore
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.FOREIGN_NAME_MAX_LINES
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FileUploadMode
import uniffi.min_ffi.FilesClearScope

/**
 * TASK-334: "Data and storage" — the file limits. Auto-download is a switch
 * over a size, as in Telegram; the caps on sending and downloading and the
 * "ask when slower than" bound follow. Each change is stored and pushed to
 * the running node at once. TASK-338 adds the storage half on top: the
 * space files take, per chat, clearing, the keep-files period and the hold
 * of a sent file.
 */
@Composable
fun DataStorageSettingsScreen(nodeVm: NodeViewModel, onBack: () -> Unit) {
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
            StorageSection(nodeVm)
            SectionLabel(stringResource(R.string.data_keep))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ChoiceRow(
                    title = stringResource(R.string.data_keep_files),
                    subtitle = stringResource(R.string.data_keep_files_sub),
                    labels = FileLimitsStore.KEEP_FILES_CHOICES.map { keepLabel(it) },
                    selected = FileLimitsStore.KEEP_FILES_CHOICES.indexOf(store.limits.keepFilesSecs),
                    onSelect = { store.setKeepFilesSecs(FileLimitsStore.KEEP_FILES_CHOICES[it]); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_hold),
                    subtitle = stringResource(R.string.data_hold_sub),
                    labels = FileLimitsStore.SENDER_HOLD_CHOICES.map { daysLabel(it) },
                    selected = FileLimitsStore.SENDER_HOLD_CHOICES.indexOf(store.limits.senderHoldSecs),
                    onSelect = { store.setSenderHoldSecs(FileLimitsStore.SENDER_HOLD_CHOICES[it]); changed() },
                )
            }
            SectionLabel(stringResource(R.string.data_upload))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ChoiceRow(
                    title = stringResource(R.string.data_upload_mode),
                    subtitle = stringResource(R.string.data_upload_mode_sub),
                    labels = FileLimitsStore.UPLOAD_CHOICES.map { uploadLabel(it) },
                    selected = FileLimitsStore.UPLOAD_CHOICES.indexOf(store.limits.upload),
                    onSelect = { store.setUpload(FileLimitsStore.UPLOAD_CHOICES[it]); changed() },
                )
            }
            SectionLabel(stringResource(R.string.data_auto_download))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ToggleRow(
                    title = stringResource(R.string.data_auto_download_on),
                    subtitle = stringResource(R.string.data_auto_download_on_sub),
                    on = store.autoDownload,
                    onChange = { store.setAutoDownload(it); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_auto_download_up_to),
                    labels = FileLimitsStore.AUTO_DOWNLOAD_CHOICES.map { sizeLabel(it) },
                    selected = FileLimitsStore.AUTO_DOWNLOAD_CHOICES.indexOf(store.autoDownloadBytes),
                    enabled = store.autoDownload,
                    onSelect = { store.setAutoDownloadBytes(FileLimitsStore.AUTO_DOWNLOAD_CHOICES[it]); changed() },
                )
            }
            SectionLabel(stringResource(R.string.data_limits))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                val sizes = FileLimitsStore.MAX_FILE_CHOICES.map { sizeLabel(it) }
                ChoiceRow(
                    title = stringResource(R.string.data_max_send),
                    labels = sizes,
                    selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxSendBytes),
                    onSelect = { store.setMaxSendBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_max_download),
                    labels = sizes,
                    selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxDownloadBytes),
                    onSelect = { store.setMaxDownloadBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_slow_eta),
                    subtitle = stringResource(R.string.data_slow_eta_sub),
                    labels = FileLimitsStore.SLOW_ETA_CHOICES.map { durationLabel(it) },
                    selected = FileLimitsStore.SLOW_ETA_CHOICES.indexOf(store.limits.slowEtaSecs),
                    onSelect = { store.setSlowEtaSecs(FileLimitsStore.SLOW_ETA_CHOICES[it]); changed() },
                )
            }
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

/**
 * TASK-338: what files take here, in total and per chat, with "clear
 * cache" (spares files waiting for a recipient) and "free anyway" (takes
 * them too, behind a warning). A chat row clears that chat's cache.
 */
@Composable
private fun StorageSection(nodeVm: NodeViewModel) {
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
            Toast.makeText(ctx, said, Toast.LENGTH_SHORT).show()
        }
    }

    SectionLabel(stringResource(R.string.data_storage))
    Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
        val held = usage?.held
        val notice = storageNotice(read)
        MinRow(
            title = when {
                notice != null -> stringResource(notice)
                held == null -> stringResource(R.string.data_nothing)
                else -> stringResource(R.string.data_used, humanSize(ctx, held.bytes.toLong()), held.files.toInt())
            },
        )
        val pinned = usage?.pinned
        if (pinned != null && pinned.files > 0uL) {
            MinRow(
                title = stringResource(R.string.data_pinned, humanSize(ctx, pinned.bytes.toLong())),
                subtitle = stringResource(R.string.data_pinned_sub),
            )
        }
        MinRow(
            title = stringResource(R.string.data_clear_cache),
            subtitle = stringResource(R.string.data_clear_cache_sub),
            onClick = if (busy || held == null || held.files == pinned?.files) null else {
                { confirm = StorageClear(FilesClearScope.CACHE, null, null) }
            },
        )
        if (pinned != null && pinned.files > 0uL) {
            MinRow(
                title = stringResource(R.string.data_free_anyway),
                subtitle = stringResource(R.string.data_free_anyway_sub),
                onClick = if (busy) null else {
                    { confirm = StorageClear(FilesClearScope.EVERYTHING, null, null) }
                },
            )
        }
    }
    val chats = usage?.chats.orEmpty()
    if (chats.isNotEmpty()) {
        SectionLabel(stringResource(R.string.data_chats))
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            for (chat in chats) {
                val name = names[chat.peerHashHex] ?: chat.peerHashHex.take(8)
                MinRow(
                    title = name,
                    titleMaxLines = FOREIGN_NAME_MAX_LINES,
                    subtitle = chatUsageLine(chat),
                    onClick = if (busy) null else {
                        { confirm = StorageClear(FilesClearScope.CACHE, chat.peerHashHex, name) }
                    },
                )
            }
        }
    }
    confirm?.let { clear ->
        val everything = clear.scope == FilesClearScope.EVERYTHING
        ConfirmStopDialog(
            title = when {
                everything -> stringResource(R.string.data_free_anyway_title)
                clear.chatName != null -> stringResource(R.string.data_clear_chat_title, clear.chatName)
                else -> stringResource(R.string.data_clear_cache_title)
            },
            body = stringResource(
                if (everything) R.string.data_free_anyway_warn else R.string.data_clear_cache_sub,
            ),
            confirmLabel = stringResource(if (everything) R.string.data_free_anyway else R.string.data_clear_cache),
            onConfirm = { confirm = null; run(clear) },
            onDismiss = { confirm = null },
        )
    }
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
private fun uploadLabel(mode: FileUploadMode): String = stringResource(
    when (mode) {
        FileUploadMode.AUTO -> R.string.data_upload_auto
        FileUploadMode.NOT_OVER_BLE -> R.string.data_upload_not_ble
        FileUploadMode.BUTTON_ONLY -> R.string.data_upload_button
        FileUploadMode.NEVER -> R.string.data_upload_never
    },
)

@Composable
private fun daysLabel(secs: ULong): String = stringResource(R.string.data_days, (secs / 86_400uL).toInt())

@Composable
private fun sizeLabel(bytes: ULong): String {
    val mib = bytes shr 20
    return if (mib >= 1024uL && mib % 1024uL == 0uL) {
        stringResource(R.string.data_size_gb, (mib / 1024uL).toInt())
    } else {
        stringResource(R.string.data_size_mb, mib.toInt())
    }
}

@Composable
private fun durationLabel(secs: ULong): String {
    val min = (secs / 60uL).toInt()
    return if (min >= 60 && min % 60 == 0) {
        stringResource(R.string.data_hours, min / 60)
    } else {
        stringResource(R.string.data_minutes, min)
    }
}

/**
 * A title over a strip of choices: [SegmentRow]'s strip, but under its title
 * so five sizes fit a phone's width. `selected = -1` marks none.
 */
@Composable
internal fun ChoiceRow(
    title: String,
    labels: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
    subtitle: String? = null,
    enabled: Boolean = true,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .alpha(if (enabled) 1f else 0.4f)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    ) {
        Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
        if (subtitle != null) {
            Text(
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s2),
            )
        }
        ChoiceStrip(
            modifier = Modifier
                .padding(top = MinSpacing.s8)
                .fillMaxWidth()
                .clip(MinShapes.segment)
                .background(MaterialTheme.minColors.surface2)
                .selectableGroup(),
        ) {
            labels.forEachIndexed { i, label ->
                val active = i == selected
                Box(
                    modifier = Modifier
                        .heightIn(min = MinDimens.touchTarget)
                        .selectable(
                            selected = active,
                            enabled = enabled,
                            role = Role.RadioButton,
                            onClick = { onSelect(i) },
                        )
                        .padding(MinSpacing.s4)
                        .clip(MinShapes.segmentButton)
                        .background(if (active) MaterialTheme.colorScheme.surface else Color.Transparent),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        label,
                        color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                    )
                }
            }
        }
    }
}

/**
 * TASK-453: the segments of [ChoiceRow] in one row. Each gets the width of its
 * longest word and the rest is shared equally, so a strip whose labels fit
 * looks as with equal weights, while a long label («Кроме BLE», «Никогда» in
 * Russian at font 1.3) takes a second line between words instead of being
 * clipped or split. All segments take the height of the tallest, so every
 * selection paints the same height.
 */
@Composable
private fun ChoiceStrip(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Layout(content = content, modifier = modifier) { segments, constraints ->
        val width = constraints.maxWidth
        val words = segments.map { it.minIntrinsicWidth(Constraints.Infinity) }
        val spare = width - words.sum()
        val widths = if (spare >= 0) {
            words.map { it + spare / segments.size }
        } else {
            // Not even the longest words fit: equal shares, as before.
            List(segments.size) { width / segments.size }
        }
        val height = segments.indices.maxOf { segments[it].minIntrinsicHeight(widths[it]) }
        val placed = segments.mapIndexed { i, segment ->
            segment.measure(Constraints.fixed(widths[i], height))
        }
        layout(width, height) {
            var x = 0
            placed.forEach { it.place(x, 0); x += it.width }
        }
    }
}
