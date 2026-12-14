// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.BitmapFactory
import androidx.annotation.StringRes
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.media.ImageAttachment
import org.min.android.media.PhotoLocation
import org.min.android.media.PhotoMetadata
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.rememberMinHaptics
import org.min.android.ui.theme.softFill
import org.min.android.ui.takeWithoutSplitting

/**
 * TASK-691: how many times more packets the original costs than the shrunk
 * picture, rounded up — the number the banner names once the original is
 * chosen. Packets, not megabytes: the air time grows with them.
 */
internal fun originalCostRatio(originalBytes: Int, shrunkBytes: Int): Int {
    val shrunk = packetsFor(shrunkBytes).coerceAtLeast(1)
    return (packetsFor(originalBytes) + shrunk - 1) / shrunk
}

/**
 * TASK-691 §4 (decisions 2026-12-12 and 2026-12-13): the picked photo
 * before it leaves, in place of the old dialog that named packets and showed
 * no picture.
 *
 * - The shrunk picture and its cost are on screen; it is what goes by
 *   default (MEDIA-IMAGE-RECOMPRESS: no silent loss of quality, so the
 *   shrinking is named).
 * - The original hides behind a long press on Send; once chosen, a banner
 *   says how many times more packets it takes, and the person can go back.
 *   An original over this device's file limit is not offered: the item says
 *   why, here, before anything leaves.
 * - The caption is the draft of the chat, shown and editable: before, the
 *   draft left as the caption unseen ([caption] is the same text).
 *
 * A picture that was not shrunk ([ImageAttachment.Encoded.recompressed]
 * false — already smaller, or an animation kept as is) has one version and
 * no choice; it still shows, so the caption is still seen.
 *
 * [onSend] keeps the TASK-708 contract: [PhotoChoice.isOriginal] is true
 * only for the picked file's own bytes, the only ones that may take the file
 * route. TASK-716: the original chosen here goes byte for byte, and the
 * banner says what it carries; TASK-715: a switch in the banner removes its
 * metadata, keeping the video and the HDR layer, and what the clean makes of
 * it is said there, before the send ([originalNote]).
 *
 * TASK-727: the picture and the choices live in [state], a view model of the
 * chat screen, so a recreated activity shows the same preview.
 */
@Composable
internal fun PhotoSendPreview(
    state: PendingPhoto,
    caption: String,
    onCaption: (String) -> Unit,
    originalRefused: Boolean,
    limitText: String,
    onSend: (type: String, bytes: ByteArray, choice: PhotoChoice) -> Unit,
    onDismiss: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        // Its own window, edge to edge: it owns its insets, the keyboard's too
        // (`ImeInsetOwnerTest`, the own-window exception).
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        SystemBarIconsForTheme()
        PhotoSendContent(state, caption, onCaption, originalRefused, limitText, onSend, onDismiss)
    }
}

/**
 * The dialog's own window does not inherit the activity's bar icons: on the
 * light theme the clock and battery were drawn white on white (seen on the
 * emulator). Dark icons over a light background, light ones over dark.
 */
@Composable
private fun SystemBarIconsForTheme() {
    val view = LocalView.current
    val lightBackground = MaterialTheme.colorScheme.background.luminance() > HALF_LUMINANCE
    DisposableEffect(view, lightBackground) {
        val window = (view.parent as? DialogWindowProvider)?.window
        window?.let { WindowCompat.getInsetsController(it, view) }?.run {
            isAppearanceLightStatusBars = lightBackground
            isAppearanceLightNavigationBars = lightBackground
        }
        onDispose {}
    }
}

private const val HALF_LUMINANCE = 0.5f

@Composable
private fun PhotoSendContent(
    state: PendingPhoto,
    caption: String,
    onCaption: (String) -> Unit,
    originalRefused: Boolean,
    limitText: String,
    onSend: (type: String, bytes: ByteArray, choice: PhotoChoice) -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    val picked = state.picked ?: return
    val original = picked.original
    val encoded = picked.encoded
    val choice = encoded.recompressed
    val originalChosen = state.originalChosen
    val cleanOriginal = state.cleanOriginal
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .windowInsetsPadding(WindowInsets.safeDrawing),
    ) {
        IconButton(onClick = onDismiss, modifier = Modifier.padding(MinSpacing.s4)) {
            Icon(MinIcons.X, stringResource(R.string.photo_preview_close), tint = MaterialTheme.colorScheme.onSurface)
        }
        PhotoPicture(encoded.bytes, Modifier.weight(1f))
        PhotoCost(original.size, encoded.bytes.size, choice, originalChosen, onBack = { state.originalChosen = false }) {
            OriginalMetadata(original, cleanOriginal, onClean = { state.cleanOriginal = it })
        }
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            PhotoCaptionField(caption, onCaption, Modifier.weight(1f))
            PhotoSendButton(
                originalLabel = stringResource(R.string.photo_send_original, humanSize(ctx, original.size.toLong())),
                choice = choice,
                originalRefused = originalRefused,
                limitText = limitText,
                onChooseOriginal = { state.originalChosen = true },
                onSend = {
                    when {
                        !choice -> onSend(encoded.type, encoded.bytes, PhotoChoice.ONLY)
                        originalChosen -> onSend(
                            ImageAttachment.typeOf(original),
                            original,
                            if (cleanOriginal) PhotoChoice.ORIGINAL_CLEANED else PhotoChoice.ORIGINAL,
                        )
                        else -> onSend(encoded.type, encoded.bytes, PhotoChoice.SHRUNK)
                    }
                },
            )
        }
    }
}

/**
 * The cost under the picture; once the original is chosen, the banner of
 * how many times more packets it takes, what it carries ([original]), and
 * the way back.
 */
@Composable
private fun PhotoCost(
    originalBytes: Int,
    shrunkBytes: Int,
    choice: Boolean,
    originalChosen: Boolean,
    onBack: () -> Unit,
    original: @Composable () -> Unit,
) {
    val ctx = LocalContext.current
    val cost = when {
        !choice -> stringResource(R.string.photo_cost_single, humanSize(ctx, shrunkBytes.toLong()))
        originalChosen -> pluralStringResource(
            R.plurals.photo_original_banner,
            originalCostRatio(originalBytes, shrunkBytes),
            humanSize(ctx, originalBytes.toLong()),
            originalCostRatio(originalBytes, shrunkBytes),
        )
        else -> stringResource(R.string.photo_cost_shrunk, humanSize(ctx, shrunkBytes.toLong()))
    }
    Column(
        modifier = Modifier
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
            .fillMaxWidth()
            .then(
                if (originalChosen) {
                    Modifier.clip(MinShapes.card).background(softFill(MaterialTheme.minColors.accent))
                        .padding(MinSpacing.s12)
                } else {
                    Modifier
                },
            )
            .chatTag(ChatElement.PHOTO_COST),
    ) {
        Text(
            cost,
            color = if (originalChosen) MaterialTheme.minColors.accentInk else MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
        )
        if (originalChosen) {
            original()
            TextButton(onClick = onBack) {
                Text(stringResource(R.string.photo_original_close), color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

/**
 * Send, and behind its long press the original ([choice] only). Its own
 * composable: the preview grew toward the register ceiling
 * (`check-compose-registers`).
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun PhotoSendButton(
    originalLabel: String,
    choice: Boolean,
    originalRefused: Boolean,
    limitText: String,
    onChooseOriginal: () -> Unit,
    onSend: () -> Unit,
) {
    var sendMenu by rememberSaveable { mutableStateOf(false) }
    val sendLabel = stringResource(R.string.chat_send_cd)
    val haptics = rememberMinHaptics()
    Box {
        Box(
            modifier = Modifier
                .size(PHOTO_SEND_SIZE)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary)
                .combinedClickable(
                    onClickLabel = sendLabel,
                    onLongClickLabel = if (choice) originalLabel else null,
                    // The feel comes from the theme's vocabulary (`HapticsPolicyTest`).
                    hapticFeedbackEnabled = false,
                    onLongClick = if (choice) {
                        {
                            haptics.play(MinHaptic.SendOptions)
                            sendMenu = true
                        }
                    } else {
                        null
                    },
                    onClick = {
                        haptics.play(MinHaptic.Send)
                        onSend()
                    },
                )
                .chatTag(ChatElement.PHOTO_SEND),
            contentAlignment = Alignment.Center,
        ) {
            Icon(MinIcons.Send, sendLabel, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(20.dp))
        }
        DropdownMenu(expanded = sendMenu, onDismissRequest = { sendMenu = false }) {
            DropdownMenuItem(
                text = {
                    Text(
                        if (originalRefused) {
                            stringResource(R.string.photo_original_over_limit, limitText)
                        } else {
                            originalLabel
                        },
                    )
                },
                leadingIcon = { MenuIcon(MinIcons.Image) },
                enabled = !originalRefused,
                onClick = {
                    sendMenu = false
                    onChooseOriginal()
                },
                modifier = Modifier.chatTag(ChatElement.PHOTO_ORIGINAL),
            )
        }
    }
}

/** TASK-715: what [PhotoMetadata.cleanOrCut] makes of the original, while it is worked out: `null`. */
internal typealias OriginalClean = PhotoLocation.Scrubbed?

/**
 * The line under the original in its banner, said before anything leaves
 * (TASK-715, decision 2026-12-14: "say it before, or not at all").
 *
 * - Not cleaned (TASK-716, decision 2026-12-14): a photo from the
 *   picker already lost its place to Android (an app without
 *   `ACCESS_MEDIA_LOCATION` gets it blanked), and the camera's data goes;
 *   one that still reads a place ([located], measured on the bytes) says
 *   so. `null` while it is measured: no line rather than a wrong one.
 * - Cleaned: what the clean made of it — whole, a part cut off (the video
 *   or the HDR layer), or not at all (it is not sent).
 */
@StringRes
internal fun originalNote(clean: Boolean, located: Boolean?, cleaned: OriginalClean): Int? = when {
    !clean -> when (located) {
        null -> null
        true -> R.string.photo_original_as_is
        false -> R.string.photo_original_camera_data
    }
    cleaned == null -> R.string.photo_original_cleaning
    cleaned is PhotoLocation.Scrubbed.Whole -> R.string.photo_original_cleaned
    cleaned is PhotoLocation.Scrubbed.Cut -> R.string.photo_original_cut
    else -> R.string.photo_original_unclean
}

/**
 * TASK-716: what the original carries, one line ([originalNote]); TASK-715:
 * the switch that removes its metadata, the video and the HDR layer kept.
 * The whole row is the switch. Both measures run off the main thread.
 */
@Composable
private fun OriginalMetadata(original: ByteArray, clean: Boolean, onClean: (Boolean) -> Unit) {
    val located by produceState<Boolean?>(initialValue = null, key1 = original) {
        value = withContext(Dispatchers.Default) { PhotoLocation.located(original) }
    }
    val cleaned by produceState<OriginalClean>(initialValue = null, key1 = original, key2 = clean) {
        value = if (clean) PhotoMetadata.cleanOrCut(original) else null
    }
    originalNote(clean, located, cleaned)?.let { note ->
        Text(
            stringResource(note),
            color = MaterialTheme.minColors.accentInk,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(top = MinSpacing.s4).chatTag(ChatElement.PHOTO_ORIGINAL_NOTE),
        )
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .switchRow(on = clean, onChange = onClean)
            .chatTag(ChatElement.PHOTO_CLEAN_LOCATION),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.photo_original_clean_location),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
        Switch(checked = clean, onCheckedChange = null)
    }
}

/** The caption: the chat's draft, in view and editable before it leaves with the photo. */
@Composable
private fun PhotoCaptionField(caption: String, onCaption: (String) -> Unit, modifier: Modifier) {
    TextField(
        value = caption,
        onValueChange = { onCaption(it.takeWithoutSplitting(CAPTION_MAX_CHARS)) },
        placeholder = { Text(stringResource(R.string.photo_caption_hint)) },
        maxLines = 4,
        shape = MinShapes.inputField,
        colors = TextFieldDefaults.colors(
            focusedIndicatorColor = Color.Transparent,
            unfocusedIndicatorColor = Color.Transparent,
        ),
        modifier = modifier.chatTag(ChatElement.PHOTO_CAPTION),
    )
}

/** The picture that leaves by default, fitted into the space above the cost. */
@Composable
private fun PhotoPicture(bytes: ByteArray, modifier: Modifier) {
    Box(
        modifier = modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16),
        contentAlignment = Alignment.Center,
    ) {
        previewBitmap(bytes)?.let { bitmap ->
            Image(
                bitmap = bitmap,
                contentDescription = stringResource(R.string.chat_image_attachment),
                contentScale = ContentScale.Fit,
                modifier = Modifier.clip(MinShapes.media).chatTag(ChatElement.PHOTO),
            )
        }
    }
}

/** The shrunk picture decoded off the main thread; `null` until it is, or if it never is. */
@Composable
private fun previewBitmap(bytes: ByteArray): ImageBitmap? {
    @Suppress("ProduceStateDoesNotAssignValue")
    val bitmap by produceState<ImageBitmap?>(initialValue = null, key1 = bytes) {
        value = withContext(Dispatchers.Default) {
            runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }.getOrNull()
        }
    }
    return bitmap
}

/** The send button: the field's height, a full touch target. */
private val PHOTO_SEND_SIZE = 48.dp

/** A caption is a message text; the same ceiling as an edit (`ChatScreen`). */
private const val CAPTION_MAX_CHARS = 8192
