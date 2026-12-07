// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.rememberMinHaptics
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import com.kyant.backdrop.Backdrop
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.UnderGlassBar
import org.min.android.ui.components.currentGlass
import org.min.android.ui.components.glassInk
import org.min.android.ui.components.glassPanel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * FT-QR-STARTCHAT-CRASH: the bottom input panel of the chat, extracted from [ChatScreen]
 * (glass-pill, UI-REDESIGN M2). State hoisted into [ChatScreen]. Extraction is
 * part of reducing ChatScreen register pressure below the ART limit of 256.
 *
 * TASK-644: the pill is [glassPanel] over [backdrop] (from [UnderGlassBar] in
 * [ChatScreen]); typed text, the hint and the attach icon take the glass inks
 * and carry the [glassInk] halo.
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
    // Unit 12: input field label. In the Saved chat it is "Note to self…" —
    // the only visible sign that the text will go nowhere.
    hint: String,
    backdrop: Backdrop? = null,
) {
    val glass = currentGlass()
    val haptics = rememberMinHaptics()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8)
            .glassPanel(glass, backdrop, MinShapes.inputBar)
            .glassInk(glass, backdrop)
            .padding(start = MinSpacing.s8, end = MinSpacing.s8, top = MinSpacing.s4, bottom = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box {
            IconButton(onClick = { onAttachMenu(true) }) {
                Icon(
                    MinIcons.Paperclip,
                    stringResource(R.string.chat_attach_cd),
                    tint = glass.ink2,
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
                focusedTextColor = glass.ink,
                unfocusedTextColor = glass.ink,
                focusedPlaceholderColor = glass.ink2,
                unfocusedPlaceholderColor = glass.ink2,
            ),
        )
        val canSend = draft.isNotBlank()
        // TASK-182 item 9: an empty field turns send into mic (prototype
        // `.input-bar` without `has-text`), which opens the voice recorder
        // (TASK-457: in the Saved chat too). Decided 2026-10-31: this is its only
        // entry, the attach menu does not repeat it.
        val voice = !canSend
        val active = canSend || voice
        IconButton(
            onClick = if (voice) {
                onVoice
            } else {
                {
                    // TASK-658: the send is felt as well as seen.
                    haptics.play(MinHaptic.Send)
                    onSend()
                }
            },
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

/** TASK-644: a line of text and a white block (a photo at its worst) under the input pill. */
@MinPreviews
@Composable
private fun ChatInputBarGlassPreview() {
    MinPreviewSurface {
        UnderGlassBar(
            ground = MaterialTheme.colorScheme.background,
            modifier = Modifier.height(PREVIEW_HEIGHT),
            content = {
                Column(
                    modifier = Modifier.fillMaxSize().padding(MinSpacing.s16),
                    verticalArrangement = Arrangement.Bottom,
                ) {
                    Text("Anna: see you at the station at six", color = MaterialTheme.colorScheme.onBackground)
                    Box(Modifier.fillMaxWidth().height(PREVIEW_BLOCK).background(Color.White))
                }
            },
        ) { backdrop ->
            ChatInputBar(
                draft = "",
                onDraftChange = {},
                attachMenu = false,
                onAttachMenu = {},
                onPickImage = {},
                onPickFile = {},
                onVoice = {},
                onSend = {},
                hint = stringResource(R.string.chat_input),
                backdrop = backdrop,
            )
        }
    }
}

private val PREVIEW_HEIGHT = 200.dp
private val PREVIEW_BLOCK = 72.dp
