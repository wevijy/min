// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.service.isPhotoFile
import org.min.android.ui.components.MinSheet
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-810 (decided 2026-12-16): a photo picked as the paperclip's "File",
 * before it leaves. The Privacy setting "Remove metadata from photos" is
 * gone; the choice is made on each send, as for the original of a photo
 * (`PhotoSendPreview`), and is off by default: the file goes byte for byte.
 *
 * A view model of the chat screen, as [PendingPhoto]: the choice outlives a
 * recreated activity. It holds only the picked file's `Uri`, its name and
 * the flag — the file is read when it is sent, as before.
 */
internal class PendingFile : ViewModel() {
    /** The picked photo: where it is, and the name it is shown by. */
    class Picked(val uri: Uri, val name: String)

    /** The photo waiting for the choice; `null` — no choice is open. */
    var picked by mutableStateOf<Picked?>(null)
        private set

    /** Remove the photo's metadata before it leaves; off unless asked. */
    var strip by mutableStateOf(false)

    /** Open the choice for a new pick, the flag off. */
    fun show(picked: Picked) {
        this.picked = picked
        strip = false
    }

    /** The choice is closed: sent or dismissed. */
    fun clear() {
        picked = null
        strip = false
    }
}

/** The [PendingFile] of the chat [key] (one per chat screen). */
@Composable
internal fun rememberPendingFile(key: String): PendingFile = viewModel(key = "pending-file:$key")

/**
 * The pick behind [uri] as a [PendingFile.Picked] when it is a photo the
 * clean handles ([isPhotoFile]); `null` for anything else, which goes at
 * once as it did. Off the main thread.
 */
internal suspend fun photoPicked(cr: ContentResolver, uri: Uri): PendingFile.Picked? = withContext(Dispatchers.IO) {
    if (!isPhotoFile { cr.openInputStream(uri) }) return@withContext null
    val name = runCatching {
        cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
    }.getOrNull()
    PendingFile.Picked(uri, name ?: uri.lastPathSegment.orEmpty())
}

/** The choice as a sheet over the chat, while [state] holds a pick. */
@Composable
internal fun FileSendHost(state: PendingFile, onSend: (uri: Uri, strip: Boolean) -> Unit) {
    if (state.picked == null) return
    MinSheet(onDismiss = { state.clear() }) { FileSendChoice(state, onSend) }
}

/**
 * The choice bound to [state]: "Send" hands the picked file and the flag
 * to [onSend] and closes; "Cancel" closes and sends nothing.
 */
@Composable
internal fun FileSendChoice(state: PendingFile, onSend: (uri: Uri, strip: Boolean) -> Unit) {
    val picked = state.picked ?: return
    FileSendContent(
        name = picked.name,
        strip = state.strip,
        onStrip = { state.strip = it },
        onSend = {
            val strip = state.strip
            state.clear()
            onSend(picked.uri, strip)
        },
        onCancel = { state.clear() },
    )
}

/**
 * The file's name, the "Remove metadata" switch (the whole row is the
 * switch, as in the original's banner) and what the choice does, said
 * before the send: as is, the place, camera and time stay; removed, a photo
 * that does not clean is not sent.
 */
@Composable
private fun FileSendContent(
    name: String,
    strip: Boolean,
    onStrip: (Boolean) -> Unit,
    onSend: () -> Unit,
    onCancel: () -> Unit,
) {
    Column(modifier = Modifier.verticalScroll(rememberScrollState()).padding(horizontal = MinSpacing.s8)) {
        Text(
            stringResource(R.string.file_send_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleLarge,
        )
        Text(
            name,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
        Spacer(Modifier.height(MinSpacing.s12))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = MinDimens.touchTarget)
                .switchRow(on = strip, onChange = onStrip),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            Text(
                stringResource(R.string.photo_original_clean_location),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            Switch(checked = strip, onCheckedChange = null)
        }
        Text(
            stringResource(if (strip) R.string.file_send_stripped else R.string.file_send_as_is),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(MinSpacing.s20))
        PillButton(
            text = stringResource(R.string.chat_send_cd),
            onClick = onSend,
            modifier = Modifier.fillMaxWidth(),
            primary = true,
        )
        Spacer(Modifier.height(MinSpacing.s4))
        TextButton(onClick = onCancel, modifier = Modifier.align(Alignment.CenterHorizontally)) {
            Text(stringResource(R.string.cancel), color = MaterialTheme.minColors.text2)
        }
    }
}

@MinPreviews
@Composable
private fun FileSendContentPreview() {
    MinPreviewSurface {
        Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s24)) {
            FileSendContent("IMG_20261216_101500.jpg", strip = false, onStrip = {}, onSend = {}, onCancel = {})
            FileSendContent("PXL_20261216_101500123.MP.jpg", strip = true, onStrip = {}, onSend = {}, onCancel = {})
        }
    }
}
