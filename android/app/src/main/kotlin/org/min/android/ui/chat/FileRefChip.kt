// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.FileLive
import org.min.android.service.FilePhase
import org.min.android.service.FileTransferReducer
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FileRefusal

/** TASK-334: what a file bubble can ask for; ChatScreen binds them to `FileActions`. */
@Stable
class FileRefActions(
    val info: suspend (fileIdHex: String) -> FileMeta?,
    val download: (fileIdHex: String, acceptSlow: Boolean) -> Unit,
    val pause: (fileIdHex: String) -> Unit,
    val open: (fileIdHex: String) -> Unit,
    val share: (fileIdHex: String) -> Unit,
    val save: (fileIdHex: String) -> Unit,
)

/**
 * TASK-334: a file sent by reference, inside its bubble. The name, size and
 * the stored state of the download come from `fileInfo`; [live] (the node's
 * events) overrides the stored state once it arrives. Downloading,
 * pausing, continuing, opening, sharing and saving are each a tap.
 *
 * Its own composable rather than a branch in [Bubble]: `Bubble` is near
 * ART's 256-register limit for one method.
 */
@Composable
fun FileRefChip(
    fileIdHex: String,
    fallbackName: String?,
    mine: Boolean,
    live: FileLive?,
    peerReceived: Long?,
    peerHasIt: Boolean,
    epoch: Int,
    actions: FileRefActions,
    modifier: Modifier = Modifier,
) {
    val meta by produceState<FileMeta?>(initialValue = null, key1 = fileIdHex, key2 = epoch) {
        value = actions.info(fileIdHex)
    }
    val shown = live ?: meta?.let { FileTransferReducer.fromStored(it.pull, it.dropped) }
    val peerHas = peerHasIt || meta?.peerHasIt == true
    val size = meta?.size?.toLong()
    val ctx = LocalContext.current
    val sizeText = size?.let { humanSize(ctx, it) }
    val whole = shown?.phase == FilePhase.WHOLE || shown?.phase == FilePhase.DONE
    var menuOpen by remember { mutableStateOf(false) }
    Column(
        modifier = modifier
            .clip(MinShapes.inBubbleChip)
            .background(MaterialTheme.minColors.surface2)
            .padding(horizontal = 10.dp, vertical = 8.dp),
    ) {
        Box {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.clickable(enabled = whole) { menuOpen = true },
            ) {
                Icon(MinIcons.File, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
                Text(
                    text = listOfNotNull(meta?.name ?: fallbackName, sizeText).joinToString("  ·  "),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(start = 8.dp),
                )
            }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.file_open)) },
                    onClick = { menuOpen = false; actions.open(fileIdHex) },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.file_share)) },
                    onClick = { menuOpen = false; actions.share(fileIdHex) },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.file_save)) },
                    onClick = { menuOpen = false; actions.save(fileIdHex) },
                )
            }
        }
        if (shown != null) {
            FileRefState(fileIdHex, shown, size, sizeText, mine, peerReceived, peerHas, actions)
        }
    }
}

/** The line under the name: a button, the progress, or why not. */
@Composable
private fun FileRefState(
    fileIdHex: String,
    shown: FileLive,
    size: Long?,
    sizeText: String?,
    mine: Boolean,
    peerReceived: Long?,
    peerHas: Boolean,
    actions: FileRefActions,
) {
    val percent = size?.takeIf { it > 0 }?.let { (shown.received * 100 / it).toInt().coerceIn(0, 100) } ?: 0
    val secondary = MaterialTheme.minColors.text2
    when (shown.phase) {
        FilePhase.ASK -> Column {
            TextButton(onClick = { actions.download(fileIdHex, false) }) {
                Text(
                    when {
                        shown.received > 0 -> stringResource(R.string.file_continue, percent)
                        shown.dropped -> stringResource(R.string.file_download_again, sizeText.orEmpty())
                        else -> stringResource(R.string.file_download, sizeText.orEmpty())
                    },
                )
            }
            if (shown.dropped) {
                Text(
                    text = stringResource(R.string.file_dropped_needs_sender),
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
        }
        FilePhase.DOWNLOADING -> Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                LinearProgressIndicator(
                    progress = { percent / 100f },
                    color = MaterialTheme.minColors.ok,
                    trackColor = MaterialTheme.minColors.border,
                    modifier = Modifier
                        .padding(top = 6.dp)
                        .fillMaxWidth()
                        .height(3.dp),
                )
                Text(
                    text = when {
                        shown.received == 0L && shown.etaSecs == null -> stringResource(R.string.file_starting)
                        shown.etaSecs != null -> stringResource(R.string.file_progress, percent, etaText(shown.etaSecs))
                        else -> stringResource(R.string.file_progress_no_eta, percent)
                    },
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            IconButton(onClick = { actions.pause(fileIdHex) }) {
                Icon(MinIcons.X, stringResource(R.string.file_pause), tint = secondary)
            }
        }
        FilePhase.ASK_SLOW -> Column {
            Text(
                text = shown.etaSecs?.let { stringResource(R.string.file_ask_slow, etaText(it)) }
                    ?: stringResource(R.string.file_ask_slow_no_eta),
                color = secondary,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.padding(top = 4.dp),
            )
            TextButton(onClick = { actions.download(fileIdHex, true) }) {
                Text(stringResource(R.string.file_continue_anyway))
            }
        }
        FilePhase.REFUSED -> Text(
            text = stringResource(
                when (shown.refusal) {
                    FileRefusal.NOT_SERVED -> R.string.file_refused_not_served
                    FileRefusal.OVER_LIMIT -> R.string.file_refused_over_limit
                    FileRefusal.CORRUPT -> R.string.file_refused_corrupt
                    null -> R.string.file_refused
                },
            ),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(top = 4.dp),
        )
        FilePhase.WHOLE -> {
            val line = when {
                !mine -> null
                peerHas -> stringResource(R.string.file_peer_has_it)
                peerReceived != null && size != null && size > 0 ->
                    stringResource(R.string.file_peer_progress, (peerReceived * 100 / size).toInt())
                else -> null
            }
            if (line != null) {
                Text(
                    text = line,
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
        }
        FilePhase.GONE -> Text(
            text = stringResource(R.string.file_gone),
            color = secondary,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(top = 4.dp),
        )
        FilePhase.DONE -> Unit
    }
}

/** "≈ 3 h 10 min", "12 min", "under a minute". */
@Composable
private fun etaText(secs: Long): String = when {
    secs < 60 -> stringResource(R.string.file_eta_under_min)
    secs < 3600 -> stringResource(R.string.file_eta_min, (secs / 60).toInt())
    else -> stringResource(R.string.file_eta_hours, (secs / 3600).toInt(), ((secs % 3600) / 60).toInt())
}
