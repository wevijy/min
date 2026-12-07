// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import org.min.android.ui.theme.MinSpacing
import android.os.Build
import android.widget.Toast
import org.min.android.security.SensitiveClipboard
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSheet
import org.min.android.ui.components.SheetAction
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
    // TASK-658: the chat dims around the lifted bubble itself; the sheet adds no scrim.
    chatDims: Boolean = false,
) {
    // Every action closes the sheet first, then acts.
    fun act(action: () -> Unit): () -> Unit = {
        onDismiss()
        action()
    }
    MinSheet(onDismiss = onDismiss, scrimColor = if (chatDims) Color.Transparent else BottomSheetDefaults.ScrimColor) {
        if (msg.text.isNotBlank()) {
            Text(
                msg.text,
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
                    .fillMaxWidth()
                    .padding(horizontal = MinSpacing.s4, vertical = MinSpacing.s4),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                for (e in REACT_EMOJI_SET) {
                    Text(
                        e,
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier
                            // Toggle: the same emoji as my current reaction ⇒ unreact.
                            .clickable(
                                onClick = act { onReact(if (msg.reactionMineEmoji == e) "" else e) },
                            )
                            .padding(MinSpacing.s8),
                    )
                }
            }
        }
        if (canRetry && onRetry != null) {
            SheetAction(MinIcons.Retry, stringResource(R.string.chat_retry), onClick = act(onRetry))
        }
        if (onReply != null) {
            SheetAction(MinIcons.Reply, stringResource(R.string.chat_reply), onClick = act(onReply))
        }
        if (onEdit != null) {
            SheetAction(MinIcons.Edit, stringResource(R.string.chat_edit), onClick = act(onEdit))
        }
        // TASK-564 (brief §3): the text of a message can be copied.
        if (onCopy != null && msg.text.isNotBlank()) {
            SheetAction(MinIcons.Copy, stringResource(R.string.chat_copy), onClick = act(onCopy))
        }
        if (onForward != null) {
            SheetAction(MinIcons.Forward, stringResource(R.string.chat_forward), onClick = act(onForward))
        }
        if (onDelete != null) {
            SheetAction(
                MinIcons.Trash,
                stringResource(R.string.chat_delete),
                stop = true,
                onClick = act(onDelete),
            )
        }
    }
}

/**
 * TASK-564: puts a message's text on the clipboard, marked sensitive so the
 * system preview and clipboard sync keep it to themselves, and cleared after
 * the delay chosen in Privacy like a secret (decision 2026-11-15).
 * Android 13+ confirms the copy itself; older releases get a toast.
 */
internal fun copyMessageText(context: Context, text: String) {
    SensitiveClipboard.copy(context, text)
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
        Toast.makeText(context, R.string.chat_copied, Toast.LENGTH_SHORT).show()
    }
}

internal val REACT_EMOJI_SET =
    listOf("👍", "❤️", "😂", "😮",
           "😢", "👏", "🔥", "💯")
