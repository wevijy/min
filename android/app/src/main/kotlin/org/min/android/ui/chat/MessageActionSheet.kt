// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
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
    onSave: (() -> Unit)?,
) {
    // Every action closes the sheet first, then acts.
    fun act(action: () -> Unit): () -> Unit = {
        onDismiss()
        action()
    }
    MinSheet(onDismiss = onDismiss) {
        if (msg.text.isNotBlank()) {
            Text(
                msg.text,
                color = MaterialTheme.minColors.text2,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 8.dp, end = 8.dp, bottom = 10.dp),
            )
        }
        // MSGR-REACT (v9): Telegram-default emoji row. msg.lxmfTimestampF64 ==
        // null (legacy/pre-v8) ⇒ nothing to target on the wire ⇒ hidden.
        if (onReact != null && msg.lxmfTimestampF64 != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 4.dp),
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
                            .padding(6.dp),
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
        // MSGR-EDITDEL B5: Edit/Delete only for a row still in the DB.
        if (onEdit != null && msg.deletedAtMs == null) {
            SheetAction(MinIcons.Edit, stringResource(R.string.chat_edit), onClick = act(onEdit))
        }
        if (onSave != null) {
            SheetAction(
                MinIcons.Bookmark,
                stringResource(R.string.saved_save_message),
                onClick = act(onSave),
            )
        }
        if (onDelete != null && msg.deletedAtMs == null) {
            SheetAction(
                MinIcons.Trash,
                stringResource(R.string.chat_delete),
                stop = true,
                onClick = act(onDelete),
            )
        }
    }
}

internal val REACT_EMOJI_SET =
    listOf("👍", "❤️", "😂", "😮",
           "😢", "👏", "🔥", "💯")
