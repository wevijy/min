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
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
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
import androidx.compose.foundation.clickable
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import org.min.android.ui.components.MinSheet
import org.min.android.ui.theme.minColors
import com.kyant.backdrop.Backdrop
import org.min.android.ui.components.UnderGlassBar
import org.min.android.ui.components.currentGlass
import org.min.android.ui.components.glassInk
import org.min.android.ui.components.glassPanel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinGlass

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
    voice: VoiceHold,
    onSend: () -> Unit,
    // Unit 12: input field label. In the Saved chat it is "Note to self…" —
    // the only visible sign that the text will go nowhere.
    hint: String,
    backdrop: Backdrop? = null,
) {
    val glass = currentGlass()
    val haptics = rememberMinHaptics()
    val recording = voice.phase != VoiceHoldPhase.Idle
    VoiceHoldEffects(voice)
    Box(Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8)) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .glassPanel(glass, backdrop, MinShapes.inputBar)
            .glassInk(glass, backdrop)
            .padding(start = MinSpacing.s8, end = MinSpacing.s8, top = MinSpacing.s4, bottom = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // TASK-670: while a voice note records, the glass shows its time and
        // wave instead of the field; the field comes back as it was.
        if (recording) {
            VoiceRecordingPanel(voice, glass, Modifier.weight(1f).heightIn(min = TextFieldDefaults.MinHeight))
        } else {
            InputField(draft, onDraftChange, attachMenu, onAttachMenu, onPickImage, onPickFile, hint, glass)
        }
        // The send or mic button lies over this slot, beside the glass rather
        // than in it: the glass clips, and the held mic grows past the bar.
        Spacer(Modifier.size(MinDimens.touchTarget))
    }
    val end = Modifier.align(Alignment.CenterEnd).padding(end = MinSpacing.s8)
    if (draft.isNotBlank()) {
        IconButton(
            onClick = {
                // TASK-658: the send is felt as well as seen.
                haptics.play(MinHaptic.Send)
                onSend()
            },
            modifier = end.chatTag(ChatElement.SEND),
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    MinIcons.Send,
                    stringResource(R.string.chat_send_cd),
                    tint = MaterialTheme.colorScheme.onPrimary,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    } else {
        // TASK-182 item 9: an empty field turns send into mic (prototype
        // `.input-bar` without `has-text`), the voice recorder (TASK-457: in
        // the Saved chat too). Decided 2026-10-31: this is its only entry, the
        // attach menu does not repeat it. TASK-670: held, it records.
        // The mic comes last: drawn over the lock it is slid up to.
        VoiceAboveMic(
            voice,
            glass,
            backdrop,
            Modifier.align(Alignment.TopEnd).padding(end = MinSpacing.s8 + MinDimens.touchTarget / 2),
        )
        VoiceTipBubble(voice, glass, backdrop, Modifier.align(Alignment.TopEnd))
        VoiceMicButton(voice, end.chatTag(ChatElement.MIC))
    }
    }
}

/** The paperclip with its menu and the text field: the bar when no voice note records. */
@Composable
private fun RowScope.InputField(
    draft: String,
    onDraftChange: (String) -> Unit,
    attachMenu: Boolean,
    onAttachMenu: (Boolean) -> Unit,
    onPickImage: () -> Unit,
    onPickFile: () -> Unit,
    hint: String,
    glass: MinGlass,
) {
        IconButton(onClick = { onAttachMenu(true) }, modifier = Modifier.chatTag(ChatElement.ATTACH)) {
            Icon(
                MinIcons.Paperclip,
                stringResource(R.string.chat_attach_cd),
                tint = glass.ink2,
            )
        }
        if (attachMenu) AttachSheet(onAttachMenu, onPickImage, onPickFile)
        TextField(
            value = draft,
            onValueChange = onDraftChange,
            modifier = Modifier.weight(1f).chatTag(ChatElement.FIELD),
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
}

/**
 * TASK-691 §3 (3.1): the paperclip opens a sheet of large tiles, as in
 * Telegram, instead of a small dropdown: easier for a finger, with room for
 * what comes later (GIF, TASK-671). The mic stays the one way to a voice
 * note (decision 2026-10-31), so it is not repeated here. "Photo"
 * opens the system picker, which needs no access to the whole gallery.
 */
@Composable
private fun AttachSheet(onAttachMenu: (Boolean) -> Unit, onPickImage: () -> Unit, onPickFile: () -> Unit) {
    MinSheet(onDismiss = { onAttachMenu(false) }) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = MinSpacing.s8),
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            AttachTile(MinIcons.Image, stringResource(R.string.attach_image), Modifier.weight(1f).chatTag(ChatElement.ATTACH_PHOTO)) {
                onAttachMenu(false)
                onPickImage()
            }
            AttachTile(MinIcons.File, stringResource(R.string.attach_file), Modifier.weight(1f).chatTag(ChatElement.ATTACH_FILE)) {
                onAttachMenu(false)
                onPickFile()
            }
        }
    }
}

/** One tile of [AttachSheet]: a large icon over its name, one target for touch and TalkBack. */
@Composable
private fun AttachTile(icon: ImageVector, label: String, modifier: Modifier, onClick: () -> Unit) {
    Column(
        modifier = modifier
            .clip(MinShapes.card)
            .background(MaterialTheme.minColors.surface2)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(vertical = MinSpacing.s16),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(28.dp))
        Text(label, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyMedium)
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
                voice = rememberVoiceHold { _, _ -> },
                onSend = {},
                hint = stringResource(R.string.chat_input),
                backdrop = backdrop,
            )
        }
    }
}

private val PREVIEW_HEIGHT = 200.dp
private val PREVIEW_BLOCK = 72.dp
