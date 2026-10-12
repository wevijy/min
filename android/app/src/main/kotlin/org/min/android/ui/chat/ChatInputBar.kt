// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * FT-QR-STARTCHAT-CRASH: the bottom input panel of the chat, extracted from [ChatScreen]
 * (glass-pill, UI-REDESIGN M2). State hoisted into [ChatScreen]. Extraction is
 * part of reducing ChatScreen register pressure below the ART limit of 256.
 */
@Composable
internal fun ChatInputBar(
    draft: String,
    onDraftChange: (String) -> Unit,
    attachMenu: Boolean,
    onAttachMenu: (Boolean) -> Unit,
    onPickImage: () -> Unit,
    onPickFile: () -> Unit,
    onVoice: () -> Unit,
    onSend: () -> Unit,
    // Unit 12: attachments in the Saved chat are not supported — the image and
    // file path goes through `send`, i.e. over the wire and through the node, but a note has
    // neither an addressee nor a node. We hide the clip rather than leave a button
    // that silently does nothing; attachment support is an honest remainder.
    attachAllowed: Boolean,
    // Unit 12: input field label. In the Saved chat it is "Note to self…" —
    // the only visible sign that the text will go nowhere.
    hint: String,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 10.dp, vertical = 8.dp)
            .clip(MinShapes.inputBar)
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.92f))
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.inputBar)
            .padding(start = 6.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (attachAllowed) Box {
            IconButton(onClick = { onAttachMenu(true) }) {
                Icon(
                    MinIcons.Paperclip,
                    stringResource(R.string.chat_attach_cd),
                    tint = MaterialTheme.minColors.text2,
                )
            }
            DropdownMenu(
                expanded = attachMenu,
                onDismissRequest = { onAttachMenu(false) },
            ) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_image)) },
                    leadingIcon = { MenuIcon(MinIcons.Image) },
                    onClick = {
                        onAttachMenu(false)
                        onPickImage()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_file)) },
                    leadingIcon = { MenuIcon(MinIcons.File) },
                    onClick = {
                        onAttachMenu(false)
                        onPickFile()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_voice)) },
                    leadingIcon = { MenuIcon(MinIcons.Mic) },
                    onClick = {
                        onAttachMenu(false)
                        onVoice()
                    },
                )
            }
        }
        TextField(
            value = draft,
            onValueChange = onDraftChange,
            modifier = Modifier.weight(1f),
            placeholder = { Text(hint) },
            maxLines = 4,
            shape = MinShapes.inputField,
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        )
        val canSend = draft.isNotBlank()
        // TASK-182 item 9: an empty field turns send into mic (prototype
        // `.input-bar` without `has-text`), which opens the same voice
        // recorder as the attach menu. The Saved chat has no voice path, so there
        // the button stays a disabled send.
        val voice = !canSend && attachAllowed
        val active = canSend || voice
        IconButton(
            onClick = if (voice) onVoice else onSend,
            enabled = active,
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(
                        if (active) MaterialTheme.colorScheme.primary
                        else MaterialTheme.minColors.surface2,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    if (voice) MinIcons.Mic else MinIcons.Send,
                    stringResource(if (voice) R.string.chat_voice_cd else R.string.chat_send_cd),
                    tint = if (active) MaterialTheme.colorScheme.onPrimary
                    else MaterialTheme.minColors.text3,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}
