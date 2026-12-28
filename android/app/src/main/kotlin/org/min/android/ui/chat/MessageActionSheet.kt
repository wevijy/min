// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.MinNotices
import android.content.Context
import org.min.android.ui.theme.MinSpacing
import org.min.android.security.SensitiveClipboard
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.layout.LocalPinnableContainer
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSheet
import org.min.android.ui.components.SheetAction
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-182 item 7: message actions as a bottom sheet (prototype `msg:` sheet)
 * instead of a dropdown by the bubble. Header — the message text; then the
 * reactions row and the actions with icons. Its own composable, out of
 * [Bubble], which sits near the register ceiling (`check-compose-registers`).
 * A `null` callback hides its row, as the dropdown did.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MessageActionSheet(
    msg: ChatMsg,
    canRetry: Boolean,
    onDismiss: () -> Unit,
    onRetry: (() -> Unit)?,
    onReply: (() -> Unit)?,
    onReact: ((String) -> Unit)?,
    onEdit: (() -> Unit)?,
    onDelete: (() -> Unit)?,
    onForward: (() -> Unit)?,
    onCopy: (() -> Unit)? = null,
    /** TASK-691: «Подробнее о сообщении»; `null` hides the item. */
    onDetails: (() -> Unit)? = null,
    // TASK-658: the chat dims around the lifted bubble itself; the sheet adds no scrim.
    chatDims: Boolean = false,
) {
    // Every action closes the sheet first, then acts.
    fun act(action: () -> Unit): () -> Unit = {
        onDismiss()
        action()
    }
    MinSheet(onDismiss = onDismiss, scrimColor = if (chatDims) Color.Transparent else BottomSheetDefaults.ScrimColor) {
        if (msg.shownText().isNotBlank()) {
            Text(
                msg.shownText(),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = MinSpacing.s8, end = MinSpacing.s8, bottom = MinSpacing.s12),
            )
        }
        // MSGR-REACT (v9): Telegram-default emoji row. msg.lxmfTimestampF64 ==
        // null (legacy/pre-v8) ⇒ nothing to target on the wire ⇒ hidden.
        if (onReact != null && msg.lxmfTimestampF64 != null) {
            Row(
                modifier = Modifier
                    .chatTag(ChatElement.REACTIONS)
                    .fillMaxWidth()
                    .padding(horizontal = MinSpacing.s4, vertical = MinSpacing.s4),
            ) {
                for (e in REACT_EMOJI_SET) {
                    // TASK-719 (design audit №32): a 48 dp tall target with the
                    // role of a toggle, and the reaction already mine is lit.
                    // Eight share the row's width, so on a narrow phone each is under 48 dp wide.
                    val mineNow = msg.reactionMineEmoji == e
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = MinDimens.touchTarget)
                            .clip(MinShapes.inBubbleChip)
                            .background(if (mineNow) MaterialTheme.minColors.surface2 else Color.Transparent)
                            // Toggle: the same emoji as my current reaction ⇒ unreact.
                            .toggleable(
                                value = mineNow,
                                role = Role.Switch,
                                onValueChange = { act { onReact(if (mineNow) "" else e) }() },
                            ),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(e, style = MaterialTheme.typography.titleLarge)
                    }
                }
            }
        }
        if (canRetry && onRetry != null) {
            SheetAction(MinIcons.Retry, stringResource(R.string.chat_retry), modifier = Modifier.chatTag(ChatElement.RETRY), onClick = act(onRetry))
        }
        if (onReply != null) {
            SheetAction(MinIcons.Reply, stringResource(R.string.chat_reply), modifier = Modifier.chatTag(ChatElement.REPLY), onClick = act(onReply))
        }
        // TASK-564 (brief §3): the text of a message can be copied.
        if (onCopy != null && msg.shownText().isNotBlank()) {
            SheetAction(MinIcons.Copy, stringResource(R.string.chat_copy), modifier = Modifier.chatTag(ChatElement.COPY), onClick = act(onCopy))
        }
        if (onForward != null) {
            SheetAction(MinIcons.Forward, stringResource(R.string.chat_forward), modifier = Modifier.chatTag(ChatElement.FORWARD), onClick = act(onForward))
        }
        // TASK-691 §5: "Edit" after "Forward", as in Telegram.
        if (onEdit != null) {
            SheetAction(MinIcons.Edit, stringResource(R.string.chat_edit), modifier = Modifier.chatTag(ChatElement.EDIT), onClick = act(onEdit))
        }
        // TASK-691: the states the bubble folds into one mark, in words.
        if (onDetails != null) {
            SheetAction(MinIcons.Info, stringResource(R.string.chat_msg_details), modifier = Modifier.chatTag(ChatElement.DETAILS), onClick = act(onDetails))
        }
        if (onDelete != null) {
            SheetAction(
                MinIcons.Trash,
                stringResource(R.string.chat_delete),
                stop = true,
                modifier = Modifier.chatTag(ChatElement.DELETE),
                onClick = act(onDelete),
            )
        }
    }
}

/**
 * The sheets a bubble opens: its action sheet while [menuOpen], and from its
 * "Message details" item the details sheet (TASK-691). Their state lives
 * here, out of [Bubble], which sits near the register ceiling.
 * [detailsTo] names the peer the details speak of; `null` offers no details
 * (an incoming message, a note in Saved).
 */
@Composable
internal fun BubbleSheets(
    msg: ChatMsg,
    menuOpen: Boolean,
    onMenuClosed: () -> Unit,
    canRetry: Boolean,
    showRead: Boolean,
    detailsTo: String?,
    onRetry: (() -> Unit)?,
    onReply: (() -> Unit)?,
    onReact: ((String) -> Unit)?,
    onEdit: (() -> Unit)?,
    onDelete: (() -> Unit)?,
    onForward: (() -> Unit)?,
    onCopy: (() -> Unit)?,
    chatDims: Boolean,
) {
    var detailsOpen by remember(msg.id) { mutableStateOf(false) }
    if (menuOpen || detailsOpen) KeepRow()
    if (menuOpen) {
        // The message may go for good under its menu (its sender took it
        // back): the chat must not stay dimmed around nothing.
        val closed by rememberUpdatedState(onMenuClosed)
        DisposableEffect(Unit) { onDispose { closed() } }
        MessageActionSheet(
            msg = msg,
            canRetry = canRetry,
            onDismiss = onMenuClosed,
            onRetry = onRetry,
            onReply = onReply,
            onReact = onReact,
            onEdit = onEdit,
            onDelete = onDelete,
            onForward = onForward,
            onCopy = onCopy,
            onDetails = detailsTo?.let { { detailsOpen = true } },
            chatDims = chatDims,
        )
    }
    if (detailsOpen && detailsTo != null) {
        MessageDetailsSheet(msg, detailsTo, showRead, onDismiss = { detailsOpen = false })
    }
}

/**
 * TASK-910: keeps this row of a lazy list alive while it is off the screen.
 * The sheets live in the row; a photo above that decodes, a new message or
 * the keyboard moves the row out, and without this the list drops it
 * together with the sheet the person is reading.
 */
@Composable
private fun KeepRow() {
    val row = LocalPinnableContainer.current
    DisposableEffect(row) {
        val pin = row?.pin()
        onDispose { pin?.release() }
    }
}

/**
 * TASK-564: puts a message's text on the clipboard, marked sensitive so the
 * system preview and clipboard sync keep it to themselves, and cleared after
 * the delay chosen in Privacy like a secret (decision 2026-11-15).
 * TASK-719 (design audit №7, decision 2026-12-13): "Copied" is said
 * by the Min snackbar, not by a toast; TASK-724: only before Android 13,
 * where the system has no clipboard preview ([MinNotices.copied]).
 */
internal fun copyMessageText(context: Context, text: String) {
    SensitiveClipboard.copy(context, text)
    MinNotices.copied(context.getString(R.string.chat_copied))
}

internal val REACT_EMOJI_SET =
    listOf("👍", "❤️", "😂", "😮",
           "😢", "👏", "🔥", "💯")
