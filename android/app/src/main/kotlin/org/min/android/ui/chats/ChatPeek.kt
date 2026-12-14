// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.min.android.MainActivity
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.chat.Bubble
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.FileRefActions
import org.min.android.ui.chat.FileRefChip
import org.min.android.ui.chat.attachmentLoader
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSheet
import org.min.android.ui.components.PillButton
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.AttachmentBlob

/** Size of the avatar at the top of the peek. */
private val PEEK_AVATAR = 40.dp

/** TASK-673: how many of the newest messages the peek shows. */
internal const val PEEK_MESSAGES = 20

/**
 * TASK-673: what a chat row's peek draws. [messages] are the chat's loaded
 * ones; [attachment] and [fileRef] draw pictures and files read-only, as the
 * chat does; [unreadHint] is off for a chat with no read state (Saved);
 * [secure] is on for a peer who asked not to be screenshotted (SCRSEC-2);
 * [onScreenshot] tells the peer of a screenshot, as the open chat does.
 */
class ChatPeekSource(
    val messages: () -> List<ChatMsg>,
    val attachment: (ChatMsg) -> (suspend () -> AttachmentBlob?)? = { null },
    val fileRef: (ChatMsg) -> (@Composable (Modifier) -> Unit)? = { null },
    val unreadHint: Boolean = true,
    val secure: Boolean = false,
    val onScreenshot: (() -> Unit)? = null,
)

/**
 * TASK-673 (decided 2026-12-09): the long press on a chat peeks at it, as in
 * Telegram: the newest messages, read-only, without opening the chat. Only
 * opening the chat marks it read and sends the receipt (ChatScreen's resume
 * effect), so nothing here reaches the read state. The chat's actions sit
 * under the peek, where the long-press menu used to be.
 */
@Composable
internal fun ChatPeekSheet(
    title: String,
    photo: ByteArray?,
    source: ChatPeekSource,
    onOpen: () -> Unit,
    onDismiss: () -> Unit,
    saved: Boolean = false,
    actions: @Composable () -> Unit,
) {
    // SCRSEC-2: the chat screen goes FLAG_SECURE for a peer who asked; the
    // peek shows the same messages in a window of its own, so it asks too.
    // The user's own "hide my screen" reaches the sheet through Inherit.
    // SCRSEC-2 M3, as in the open chat: a screenshot of the peek tells the peer.
    val activity = LocalActivity.current as? MainActivity
    DisposableEffect(activity, source.onScreenshot) {
        val tell = source.onScreenshot
        if (tell != null) activity?.startScreenshotDetection(tell)
        onDispose { if (tell != null) activity?.stopScreenshotDetection() }
    }
    MinSheet(onDismiss = onDismiss, secure = source.secure) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(bottom = MinSpacing.s12).placeTag(ChatsPlace.PEEK_HEAD),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            if (saved) SavedAvatar(PEEK_AVATAR) else Avatar(name = title, size = PEEK_AVATAR, photo = photo)
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    title,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (source.unreadHint) {
                    // TASK-676 (decision 5): the promise in words about the peer.
                    Row(
                        modifier = Modifier.placeTag(ChatsPlace.PEEK_HINT),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
                    ) {
                        Icon(MinIcons.EyeOff, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(14.dp))
                        Text(
                            stringResource(R.string.chat_peek_hint_peer, title),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
        val shown = source.messages().takeLast(PEEK_MESSAGES)
        if (shown.isNotEmpty()) {
            // Newest at the bottom, as in the chat; the list starts there.
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 360.dp)
                    .clip(MinShapes.card)
                    .background(MaterialTheme.colorScheme.background)
                    .placeTag(ChatsPlace.PEEK_MESSAGES),
                reverseLayout = true,
                verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
            ) {
                items(shown.asReversed(), key = { it.id }) { msg ->
                    Bubble(msg, loadAttachment = source.attachment(msg), fileRef = source.fileRef(msg))
                }
            }
        }
        PillButton(
            text = stringResource(R.string.chat_peek_open),
            onClick = onOpen,
            primary = true,
            modifier = Modifier.fillMaxWidth().padding(vertical = MinSpacing.s12).placeTag(ChatsPlace.PEEK_OPEN),
        )
        actions()
    }
}

/**
 * TASK-673: the peek of a chat row in the real list: the chat's loaded
 * messages, its pictures and files read-only (a file's taps do nothing in a
 * peek). Saved has no read state, so it gets no unread hint.
 */
@Composable
internal fun rememberChatPeek(nodeVm: NodeViewModel): (String) -> ChatPeekSource {
    val readOnlyFiles = remember(nodeVm) {
        FileRefActions(
            info = nodeVm.files::info,
            // TASK-634 security review: the peek is read-only and parses nothing a peer sent.
            localPreview = { null },
            localFrame = { _, _ -> null },
            download = { _, _ -> },
            pause = {},
            open = {},
            play = {},
            share = {},
            save = {},
            upload = {},
            cancelUpload = {},
            uploadByHand = { true },
        )
    }
    return remember(nodeVm, readOnlyFiles) {
        { peer ->
            val saved = peer.equals(nodeVm.state.value.savedChatHash, ignoreCase = true)
            ChatPeekSource(
                messages = { nodeVm.state.value.messages[peer].orEmpty() },
                attachment = { m -> nodeVm.messaging.attachmentLoader(peer, saved, m) },
                fileRef = { m ->
                    m.fileIdHex?.let { id -> { mod -> PeekFile(nodeVm, id, m, saved, readOnlyFiles, mod) } }
                },
                unreadHint = !saved,
                secure = peer in nodeVm.state.value.noScreenshotPeers,
                onScreenshot = if (saved) null else ({ nodeVm.signals.sendScreenshotTaken(peer) }),
            )
        }
    }
}

@Composable
private fun PeekFile(
    nodeVm: NodeViewModel,
    id: String,
    msg: ChatMsg,
    saved: Boolean,
    actions: FileRefActions,
    modifier: Modifier,
) {
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    FileRefChip(
        fileIdHex = id,
        fallbackName = msg.fileName,
        mine = msg.mine && !saved,
        live = ui.fileTransfers[id],
        peerReceived = ui.filePeerProgress[id],
        peerHasIt = id in ui.filesPeerHas,
        liveUpload = ui.fileUploads[id],
        epoch = ui.filesEpoch,
        actions = actions,
        modifier = modifier,
    )
}
