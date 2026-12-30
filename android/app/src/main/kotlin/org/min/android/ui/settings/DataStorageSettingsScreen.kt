// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import org.min.android.ui.components.MinNotices
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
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
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.CacheClear
import org.min.android.service.ClearRequest
import org.min.android.service.NodeViewModel
import org.min.android.service.StorageParts
import org.min.android.service.StorageRead
import org.min.android.service.both
import org.min.android.service.chatsWithFiles
import org.min.android.service.deletable
import org.min.android.service.kindsTotal
import org.min.android.service.kindsWithFiles
import org.min.android.service.plus
import org.min.android.service.storageNotice
import org.min.android.service.storageParts
import org.min.android.store.FileLimitsStore
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceValueRow
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FOREIGN_NAME_MAX_LINES
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FileKind
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage
import uniffi.min_ffi.KindFilesUsage

/**
 * TASK-334/338, TASK-674 (5.1); TASK-813 (round 3 of the design, decided
 * 2026-12-17): "Data and storage". On top, what files take in three parts:
 * the files of chats, what is kept here (waiting for recipients, notes in
 * Saved) and the cache. The cache is only what is not data, temporary
 * files and downloads stopped half-way, and "Clear cache" frees exactly
 * what it shows. The files of chats go by an explicit delete, per chat or
 * of all chats, through a sheet that tells received from sent
 * ([ChatFilesDeleteSheet]). Below: downloading, the size limits and
 * keeping, which "More" held before, and the copies in Downloads. A choice
 * opens a sheet with a line under each option; each change is stored and
 * pushed to the running node at once.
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
            StorageSection(nodeVm, holdSecs = store.limits.senderHoldSecs)
            DownloadGroup(store, changed)
            LimitsGroup(store, changed)
            KeepGroup(store, changed)
            // TASK-748: what Min left in Download/Min, and that it stays.
            DownloadCopiesGroup()
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

/**
 * TASK-338, TASK-813: what files take here and the ways to free it: the
 * cache by its button, the files of chats through the delete sheet. Reads
 * the store again after every clear ([NodeViewModel]'s files epoch).
 */
@Composable
private fun StorageSection(nodeVm: NodeViewModel, holdSecs: ULong) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val ui by nodeVm.state.collectAsState()
    val scope = rememberCoroutineScope()
    var read by remember { mutableStateOf<StorageRead?>(null) }
    var busy by remember { mutableStateOf(false) }
    var asking by remember { mutableStateOf<DeleteAsk?>(null) }
    LaunchedEffect(ui.filesEpoch) { read = nodeVm.files.usage() }
    val names = remember(ui.chats) { ui.chats.associate { it.peerHashHex to it.name } }

    fun run(clear: ClearRequest) {
        busy = true
        scope.launch {
            val freed = nodeVm.files.clear(clear.scope, clear.peerHashHex, clear.kinds)
            busy = false
            // TASK-518 (6): a clear that failed says so instead of nothing.
            val said = if (freed != null) {
                resources.getString(R.string.data_freed, humanSize(ctx, freed.bytes.toLong()))
            } else {
                resources.getString(R.string.data_clear_failed)
            }
            // TASK-719 (design audit #7): a Min snackbar, not a system toast.
            MinNotices.say(said)
        }
    }

    StorageContent(
        read = read,
        names = names,
        busy = busy,
        holdSecs = holdSecs,
        onClear = ::run,
        onAsk = { asking = it },
    )
    asking?.let { ask ->
        ChatFilesDeleteSheet(
            ask = ask,
            onDelete = { clear ->
                asking = null
                run(clear)
            },
            onDismiss = { asking = null },
        )
    }
}

/**
 * The storage part of the screen for [read]: the summary always; once
 * read, the cache, the files of chats and what is not deleted here.
 * [names] names the chats by peer; [onClear] runs a clear the screen asks
 * for at once (the cache's); [onAsk] opens the delete sheet.
 */
@Composable
internal fun StorageContent(
    read: StorageRead?,
    names: Map<String, String>,
    busy: Boolean,
    holdSecs: ULong,
    onClear: (ClearRequest) -> Unit,
    onAsk: (DeleteAsk) -> Unit,
) {
    val loaded = read as? StorageRead.Read
    val parts = loaded?.let { storageParts(it.usage, it.temp) }
    SettingsGroup {
        StorageSummary(
            parts = parts,
            kinds = loaded?.usage?.kinds.orEmpty(),
            notice = storageNotice(read),
            modifier = Modifier.settingTag(Setting.STORAGE_SUMMARY),
        )
    }
    if (loaded == null || parts == null) return
    CacheGroup(partial = loaded.usage.partial, temp = loaded.temp, busy = busy, onClear = { onClear(CacheClear) })
    val chats = chatsWithFiles(loaded.usage)
    if (chats.isNotEmpty()) {
        val nameOf = { chat: ChatFilesUsage -> names[chat.peerHashHex] ?: chat.peerHashHex.take(PEER_SHORT) }
        val kinds = kindsWithFiles(loaded.usage.kinds)
        // TASK-813 step 2: the kinds ticked on the screen; every kind at first.
        var ticked by remember { mutableStateOf(FileKind.entries.toSet()) }
        ChatFilesGroup(
            kinds = kinds,
            ticked = ticked,
            onTick = { ticked = it },
            chats = chats,
            nameOf = nameOf,
            busy = busy,
            onChat = { chat ->
                val here = kindsWithFiles(chat.kinds)
                onAsk(DeleteAsk(chat.peerHashHex, nameOf(chat), here, here.map { it.kind }.toSet()))
            },
            onDeleteTicked = { onAsk(DeleteAsk(null, null, kinds, ticked.intersect(kinds.map { it.kind }.toSet()))) },
        )
    }
    KeptGroup(pinned = loaded.usage.pinned, noted = loaded.usage.noted, holdSecs = holdSecs)
}

/** A chat without a name in the list is shown by this many hex digits of its address. */
private const val PEER_SHORT = 8

/**
 * Size of a chat's avatar in the per-chat list: 40, so its text starts at
 * 68 dp with the setting rows around it (TASK-719, design audit #26).
 */
private val ChatAvatar = 40.dp

/**
 * The summary on top of 5.1: what files take on this phone, a bar of the
 * files of chats, of what is kept here and of the cache, and a line for
 * each. Before the first read, after a failed one or with nothing on the
 * phone, a line that says which ([notice]).
 */
@Composable
private fun StorageSummary(parts: StorageParts?, kinds: List<KindFilesUsage>, notice: Int?, modifier: Modifier) {
    val ctx = LocalContext.current
    Column(modifier = modifier.fillMaxWidth().padding(MinSpacing.s16)) {
        if (notice != null || parts == null) {
            Text(
                stringResource(notice ?: R.string.data_counting),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )
            return@Column
        }
        Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
            Text(
                humanSize(ctx, parts.total.bytes.toLong()),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.displaySmall,
            )
            Text(
                stringResource(R.string.data_summary_files, parts.files.toInt()),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(bottom = MinSpacing.s4),
            )
        }
        val tones = MaterialTheme.minColors.fileKinds
        val kept = MaterialTheme.minColors.text3
        val cache = MaterialTheme.minColors.text3.copy(alpha = CACHE_ALPHA)
        StorageBar(parts, kinds, tones, kept, cache)
        Legend(stringResource(R.string.data_chat_files_part, humanSize(ctx, parts.chats.bytes.toLong()))) { background(tones[0]) }
        Legend(stringResource(R.string.data_kept_part, humanSize(ctx, parts.kept.bytes.toLong()))) { hatched(kept) }
        Legend(stringResource(R.string.data_cache_part, humanSize(ctx, parts.cache.bytes.toLong()))) { background(cache) }
    }
}

/** The cache's tone on the bar: the muted text tone, lighter still. */
private const val CACHE_ALPHA = 0.5f

/**
 * The share of the space: files of chats by kind (TASK-813 step 2, a
 * [tones] each), kept here (hatched), the cache; the rest is the track.
 */
@Composable
private fun StorageBar(parts: StorageParts, kinds: List<KindFilesUsage>, tones: List<Color>, kept: Color, cache: Color) {
    Row(
        modifier = Modifier
            .padding(vertical = MinSpacing.s12)
            .fillMaxWidth()
            .height(BarHeight)
            .clip(MinShapes.storageBar)
            .background(MaterialTheme.minColors.surface2),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s2),
    ) {
        val share = { t: FilesTally -> t.bytes.toFloat() }
        for (k in kinds) {
            if (k.both.bytes > 0uL) Box(Modifier.weight(share(k.both)).fillMaxSize().background(tones[k.kind.ordinal]))
        }
        if (parts.kept.bytes > 0uL) Box(Modifier.weight(share(parts.kept)).fillMaxSize().hatched(kept))
        if (parts.cache.bytes > 0uL) Box(Modifier.weight(share(parts.cache)).fillMaxSize().background(cache))
    }
}

private val BarHeight = 8.dp
private val LegendDot = 8.dp
private val HatchStep = 5.dp
private val HatchStroke = 2.dp

/** Diagonal hatching in [ink]: what is kept here, on the bar and in its legend. */
private fun Modifier.hatched(ink: Color): Modifier = clipToBounds().drawBehind {
    val step = HatchStep.toPx()
    var x = -size.height
    while (x < size.width) {
        drawLine(ink, Offset(x, size.height), Offset(x + size.height, 0f), HatchStroke.toPx())
        x += step
    }
}

/** One line of the summary's legend: a dot painted by [paint], then [text]. */
@Composable
private fun Legend(text: String, paint: Modifier.() -> Modifier) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
        Box(Modifier.size(LegendDot).clip(CircleShape).paint())
        Text(text, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodySmall)
    }
}

/**
 * TASK-813: the cache, which is not data: temporary files and downloads
 * stopped half-way, each with its size, and "Clear cache" with their sum.
 */
@Composable
private fun CacheGroup(partial: FilesTally, temp: FilesTally, busy: Boolean, onClear: () -> Unit) {
    val ctx = LocalContext.current
    val cache = partial + temp
    SettingsGroup(
        label = stringResource(R.string.data_cache),
        footer = stringResource(R.string.data_cache_footer),
        dividerInset = MinSpacing.s16,
    ) {
        SettingsRow(
            title = stringResource(R.string.data_temp),
            subtitle = stringResource(R.string.data_temp_sub),
            trailing = Trailing.Value(humanSize(ctx, temp.bytes.toLong()), opens = false),
        )
        Column {
            SettingsRow(
                title = stringResource(R.string.data_partial),
                subtitle = stringResource(R.string.data_partial_sub),
                trailing = Trailing.Value(humanSize(ctx, partial.bytes.toLong()), opens = false),
            )
            TonalButton(
                if (cache.bytes > 0uL) {
                    stringResource(R.string.data_clear_cache_size, humanSize(ctx, cache.bytes.toLong()))
                } else {
                    stringResource(R.string.data_cache_empty)
                },
                onClear,
                wide = true,
                enabled = !busy && cache.bytes > 0uL,
                modifier = Modifier
                    .settingTag(Setting.CLEAR_CACHE)
                    .padding(start = MinSpacing.s16, end = MinSpacing.s16, bottom = MinSpacing.s16),
            )
        }
    }
}

/**
 * TASK-813: the files of chats, the person's data. Step 2: by kind, each
 * with its size and a box to tick, and the ticked ones go through the
 * delete sheet; then per chat, a tap asks to delete that chat's files. The
 * stop colour stays on the sheet's button.
 */
@Composable
private fun ChatFilesGroup(
    kinds: List<KindFilesUsage>,
    ticked: Set<FileKind>,
    onTick: (Set<FileKind>) -> Unit,
    chats: List<ChatFilesUsage>,
    nameOf: (ChatFilesUsage) -> String,
    busy: Boolean,
    onChat: (ChatFilesUsage) -> Unit,
    onDeleteTicked: () -> Unit,
) {
    val ctx = LocalContext.current
    val shown = kinds.map { it.kind }.toSet()
    val allOn = ticked.containsAll(shown)
    val chosen = kindsTotal(kinds, ticked, received = true, sent = true)
    SettingsGroup(
        modifier = Modifier.settingTag(Setting.CHATS_USAGE),
        label = stringResource(R.string.data_chat_files),
        footer = stringResource(R.string.data_chat_files_footer),
        dividerInset = MinSpacing.s16,
    ) {
        Subhead(
            stringResource(R.string.data_by_kind),
            action = stringResource(if (allOn) R.string.data_select_none else R.string.data_select_all),
            onAction = { onTick(if (allOn) ticked - shown else ticked + shown) },
        )
        for (k in kinds) {
            val on = k.kind in ticked
            MinRow(
                title = stringResource(k.kind.label()),
                subtitle = stringResource(R.string.data_files_count, k.both.files.toInt()),
                modifier = Modifier
                    .testTag(kindTag(k.kind))
                    .toggleable(value = on, enabled = !busy, role = Role.Checkbox) {
                        onTick(if (it) ticked + k.kind else ticked - k.kind)
                    },
                left = { KindCheck(k.kind, on) },
                right = {
                    Text(
                        humanSize(ctx, k.both.bytes.toLong()),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                },
            )
        }
        Box(Modifier.padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s8, bottom = MinSpacing.s12)) {
            DialogGhostButton(
                onClick = onDeleteTicked,
                enabled = !busy && chosen.files > 0uL,
                modifier = Modifier.fillMaxWidth().settingTag(Setting.DELETE_CHAT_FILES),
            ) {
                Text(
                    if (chosen.files > 0uL) {
                        stringResource(R.string.data_delete_selected, humanSize(ctx, chosen.bytes.toLong()))
                    } else {
                        stringResource(R.string.data_choose_to_delete)
                    },
                )
            }
        }
        Subhead(stringResource(R.string.data_by_chat))
        for (chat in chats) {
            val name = nameOf(chat)
            MinRow(
                title = name,
                titleMaxLines = FOREIGN_NAME_MAX_LINES,
                subtitle = chatFilesLine(chat),
                onClick = if (busy) null else {
                    { onChat(chat) }
                },
                left = { Avatar(name = name, size = ChatAvatar) },
                right = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            humanSize(ctx, chat.deletable.bytes.toLong()),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(ChevronSize))
                    }
                },
            )
        }
    }
}

/** A heading inside a group ("BY TYPE"), with a link at its end when [action] is given. */
@Composable
private fun Subhead(text: String, action: String? = null, onAction: () -> Unit = {}) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s12, bottom = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text.uppercase(),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.weight(1f).semantics { heading() },
        )
        if (action != null) {
            Text(
                action,
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.labelLarge,
                modifier = Modifier
                    .clip(MinShapes.menuItem)
                    .clickable(role = Role.Button, onClick = onAction)
                    .padding(horizontal = MinSpacing.s8, vertical = MinSpacing.s8),
            )
        }
    }
}

private val ChevronSize = 18.dp

/** A chat's line: how many of its files a delete takes, and what waits for the peer. */
@Composable
private fun chatFilesLine(chat: ChatFilesUsage): String {
    val ctx = LocalContext.current
    val files = stringResource(R.string.data_files_count, chat.deletable.files.toInt())
    return if (chat.pinned.files == 0uL) {
        files
    } else {
        stringResource(R.string.data_chat_pinned, files, humanSize(ctx, chat.pinned.bytes.toLong()))
    }
}

/**
 * TASK-813: what this screen does not delete, each on its own line: files
 * waiting for recipients (until they download them or the wait ends) and
 * files of notes in Saved (they go with their note). Nothing when neither.
 */
@Composable
private fun KeptGroup(pinned: FilesTally, noted: FilesTally, holdSecs: ULong) {
    if (pinned.files == 0uL && noted.files == 0uL) return
    val ctx = LocalContext.current
    SettingsGroup(modifier = Modifier.settingTag(Setting.KEPT_FILES), label = stringResource(R.string.data_kept)) {
        if (pinned.files > 0uL) {
            SettingsRow(
                title = stringResource(R.string.data_waiting_title),
                subtitle = stringResource(R.string.data_waiting_sub, pinned.files.toInt(), daysLabel(holdSecs)),
                icon = MinIcons.Hourglass,
                info = InfoCard(MinIcons.Hourglass, R.string.data_waiting_title, listOf(R.string.data_pinned_sub)),
                trailing = Trailing.Value(humanSize(ctx, pinned.bytes.toLong()), opens = false),
            )
        }
        if (noted.files > 0uL) {
            SettingsRow(
                title = stringResource(R.string.data_notes_title),
                subtitle = stringResource(R.string.data_notes_sub, noted.files.toInt()),
                icon = MinIcons.Bookmark,
                trailing = Trailing.Value(humanSize(ctx, noted.bytes.toLong()), opens = false),
            )
        }
    }
}

/** Downloading: automatic up to a size, and when a slow download asks (was in "More"). */
@Composable
private fun DownloadGroup(store: FileLimitsStore, changed: () -> Unit) {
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
        ChoiceValueRow(
            title = stringResource(R.string.data_slow_eta),
            modifier = Modifier.settingTag(Setting.SLOW_ETA),
            icon = MinIcons.Clock,
            subtitle = stringResource(R.string.data_slow_eta_sub),
            sheetSubtitle = stringResource(R.string.data_slow_eta_sheet),
            choices = FileLimitsStore.SLOW_ETA_CHOICES.map { Choice(durationLabel(it)) },
            selected = FileLimitsStore.SLOW_ETA_CHOICES.indexOf(store.limits.slowEtaSecs),
            onSelect = { store.setSlowEtaSecs(FileLimitsStore.SLOW_ETA_CHOICES[it]); changed() },
        )
    }
}

/** The largest file to send and to download (was in "More"). */
@Composable
private fun LimitsGroup(store: FileLimitsStore, changed: () -> Unit) {
    SettingsGroup(label = stringResource(R.string.data_limits), dividerInset = MinSpacing.s16) {
        val sizes = FileLimitsStore.MAX_FILE_CHOICES.map { Choice(sizeLabel(it)) }
        ChoiceValueRow(
            title = stringResource(R.string.data_max_send),
            modifier = Modifier.settingTag(Setting.MAX_SEND),
            choices = sizes,
            selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxSendBytes),
            onSelect = { store.setMaxSendBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
        )
        ChoiceValueRow(
            title = stringResource(R.string.data_max_download),
            modifier = Modifier.settingTag(Setting.MAX_DOWNLOAD),
            choices = sizes,
            selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxDownloadBytes),
            onSelect = { store.setMaxDownloadBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
        )
    }
}

/**
 * Keeping: how long received files stay (TASK-813: received only, and
 * what goes is gone, which the row says) and how long a sent file waits
 * for its recipient.
 */
@Composable
private fun KeepGroup(store: FileLimitsStore, changed: () -> Unit) {
    SettingsGroup(label = stringResource(R.string.data_keep)) {
        ChoiceValueRow(
            title = stringResource(R.string.data_keep_files),
            modifier = Modifier.settingTag(Setting.KEEP_FILES),
            icon = MinIcons.Clock,
            subtitle = stringResource(R.string.data_keep_files_row_sub),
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

/** [mib] MiB in [files] files, for the preview. */
private fun mib(mib: Long, files: Int) = FilesTally((mib shl 20).toULong(), files.toULong())

/** TASK-813: the storage part of 5.1 on the numbers of the design's round 3. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 1500, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1900, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun StorageContentPreview() {
    val none = mib(0, 0)
    val kinds = listOf(
        KindFilesUsage(FileKind.PHOTO, received = mib(420, 160), sent = mib(220, 78)),
        KindFilesUsage(FileKind.VIDEO, received = mib(600, 11), sent = mib(120, 3)),
        KindFilesUsage(FileKind.VOICE, received = mib(30, 60), sent = mib(18, 36)),
        KindFilesUsage(FileKind.DOCUMENT, received = mib(70, 30), sent = mib(22, 11)),
        KindFilesUsage(FileKind.OTHER, received = mib(10, 7), sent = mib(2, 2)),
    )
    val chats = listOf(
        ChatFilesUsage("aa", held = mib(820, 160), pinned = none, received = mib(600, 120), sent = mib(220, 40), kinds = kinds),
        ChatFilesUsage("bb", held = mib(590, 128), pinned = mib(180, 7), received = mib(330, 100), sent = mib(80, 21), kinds = kinds),
        ChatFilesUsage("cc", held = mib(412, 123), pinned = mib(130, 6), received = mib(200, 90), sent = mib(82, 27), kinds = kinds),
    )
    val usage = FilesUsage(
        held = mib(1_846, 423),
        pinned = mib(310, 13),
        noted = mib(24, 6),
        received = mib(1_130, 310),
        sent = mib(382, 88),
        partial = mib(120, 2),
        chats = chats,
        kinds = kinds,
    )
    MinPreviewSurface {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            StorageContent(
                read = StorageRead.Read(usage, mib(46, 12)),
                names = mapOf("aa" to "Аня", "bb" to "Семья", "cc" to "Миша"),
                busy = false,
                holdSecs = 30uL * 86_400uL,
                onClear = {},
                onAsk = {},
            )
        }
    }
}
