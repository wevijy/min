// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.annotation.StringRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.qr.IntroQr
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.AnimatedQr
import org.min.android.ui.components.CopyFeedback
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.copyPulse
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.identity.IdentityUi
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.nfc.exportFailureText
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.QrPaper
import org.min.android.ui.theme.minColors
import org.min.android.uri.CardFile
import timber.log.Timber

/**
 * TASK-396 (artboard `Card`): my card as a loop of QR frames, my name, and
 * the two other carriers. TASK-809: no piece of the permanent address under
 * the name — the card is what is handed out. "Link" copies the card link and
 * confirms it on the button itself (TASK-391: Android 13+ shows its own
 * clipboard overlay, a toast on top would be a second one).
 */
@Composable
internal fun CardShowPane(
    frames: List<String>?,
    me: IdentityUi.Ready?,
    notice: NfcNotice?,
    onTap: () -> Unit,
    onLink: () -> Unit,
    publicLink: Boolean = false,
    onPublicLink: () -> Unit = {},
    onRevokePublic: () -> Unit = {},
    onSend: () -> Unit = {},
    onSendPublic: () -> Unit = {},
    onSendOpened: () -> Unit = {},
) {
    var shown by remember(frames) { mutableIntStateOf(0) }
    Box(
        modifier = Modifier
            .widthIn(max = CARD_BOX)
            .fillMaxWidth()
            .aspectRatio(1f)
            .clip(MinShapes.qrCard)
            .background(QrPaper)
            .padding(MinSpacing.s16)
            .placeTag(ChatsPlace.CARD_QR),
    ) {
        if (frames != null) {
            AnimatedQr(frames = frames, modifier = Modifier.fillMaxSize(), onShown = { shown = it })
        }
    }
    if (frames != null && frames.size > 1) {
        FrameDots(
            total = frames.size,
            filled = shown,
            current = shown,
            description = stringResource(R.string.card_frames_cd, shown + 1, frames.size),
            modifier = Modifier.placeTag(ChatsPlace.CARD_FRAMES),
        )
    }
    if (me != null) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.placeTag(ChatsPlace.CARD_ME)) {
            Text(
                me.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.headlineSmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Center,
            )
        }
    }
    CardHint(R.string.card_show_hint, Modifier.placeTag(ChatsPlace.CARD_SHOW_HINT))
    (notice as? NfcNotice.ExportFailed)?.let {
        Text(
            stringResource(exportFailureText(it)),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.placeTag(ChatsPlace.CARD_EXPORT_FAILED),
        )
    }
    val context = LocalContext.current
    val feedback = rememberCopyFeedback(stringResource(R.string.card_link_copied))
    val publicFeedback = rememberCopyFeedback(stringResource(R.string.card_public_copied))
    // Keyed by the notice, not the text: a second tap builds an equal link
    // and must be confirmed again.
    val ready = notice as? NfcNotice.LinkReady
    LaunchedEffect(ready) {
        if (ready != null) {
            // TASK-595: the link carries the secret of the first contact, so
            // the clip is marked sensitive (no preview, no keyboard history)
            // and leaves the clipboard after `SensitiveClipboard.CLEAR_AFTER`,
            // like the recovery phrase.
            SensitiveClipboard.copy(context, ready.link)
            if (ready.public) publicFeedback.copied() else feedback.copied()
        }
    }
    // TASK-928: the file is handed over once; the notice goes, or coming back
    // to this tab would open the list of apps again.
    val file = (notice as? NfcNotice.FileReady)?.file
    LaunchedEffect(file) {
        if (file != null) {
            onSendOpened()
            runCatching { CardFile.share(context, file) }.onFailure { Timber.w(it, "card file not shared") }
        }
    }
    // TASK-928: near — the code above; far — a file, which no messenger cuts.
    CardHint(R.string.card_send_hint, Modifier.padding(top = MinSpacing.s8))
    CardPrimaryButton(
        MinIcons.Share,
        stringResource(R.string.card_send),
        onSend,
        Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_SEND),
    )
    Row(
        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        CardButton(
            MinIcons.Tap,
            stringResource(R.string.card_tap),
            onTap,
            Modifier.weight(1f).fillMaxHeight().placeTag(ChatsPlace.CARD_TAP),
            iconAbove = true,
        )
        CardButton(
            MinIcons.Link,
            // TASK-719 (design audit №7): "Link copied" is the snackbar's; the label stays.
            stringResource(R.string.card_link),
            onLink,
            Modifier.weight(1f).fillMaxHeight().copyPulse(feedback).placeTag(ChatsPlace.CARD_LINK),
            iconAbove = true,
        )
    }
    // TASK-806, TASK-807: whom the one-time card is for and how long it lives.
    CardHint(R.string.card_once_note)
    PublicLinkBlock(
        active = publicLink,
        copied = publicFeedback,
        revokeFailed = notice is NfcNotice.PublicRevokeFailed,
        onLink = onPublicLink,
        onRevoke = onRevokePublic,
        onSend = onSendPublic,
    )
}

/** A quiet line of the card sheet: what the control next to it is for. */
@Composable
private fun CardHint(@StringRes text: Int, modifier: Modifier = Modifier) {
    Text(
        stringResource(text),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodyMedium,
        textAlign = TextAlign.Center,
        modifier = modifier.widthIn(max = CARD_TEXT),
    )
}

/** What [PublicLinkBlock] is asking the person to confirm. */
private enum class PublicAsk { CREATE, REVOKE }

/**
 * TASK-595: the public link — one that works for everyone who has it until
 * it is revoked. Creating it is confirmed under a plain warning of what its
 * holders can do (AC#3); once it is out the button copies it and a second
 * action revokes it. The questions are asked in place: the sheet is already
 * a window over the screen.
 */
@Composable
internal fun PublicLinkBlock(
    active: Boolean,
    copied: CopyFeedback,
    revokeFailed: Boolean,
    onLink: () -> Unit,
    onRevoke: () -> Unit,
    onSend: () -> Unit = {},
) {
    var ask by remember { mutableStateOf<PublicAsk?>(null) }
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        when (ask) {
            null -> {
                CardButton(
                    icon = null,
                    label = stringResource(
                        when {
                            active -> R.string.card_public_copy
                            else -> R.string.card_public
                        },
                    ),
                    onClick = { if (active) onLink() else ask = PublicAsk.CREATE },
                    modifier = Modifier
                        .fillMaxWidth()
                        .copyPulse(copied)
                        .placeTag(ChatsPlace.CARD_PUBLIC_LINK),
                    detail = stringResource(R.string.card_public_detail),
                )
                if (revokeFailed) {
                    Text(
                        stringResource(R.string.card_public_revoke_failed),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.placeTag(ChatsPlace.CARD_PUBLIC_REVOKE_FAILED),
                    )
                }
                if (active) {
                    CardButton(
                        MinIcons.Share,
                        stringResource(R.string.card_public_send),
                        onSend,
                        Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_PUBLIC_SEND),
                    )
                    Text(
                        stringResource(R.string.card_public_revoke),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelLarge,
                        textAlign = TextAlign.Center,
                        modifier = Modifier
                            .clip(MinShapes.button)
                            .clickable(role = Role.Button) { ask = PublicAsk.REVOKE }
                            .heightIn(min = 48.dp)
                            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s16)
                            .placeTag(ChatsPlace.CARD_PUBLIC_REVOKE),
                    )
                }
            }
            PublicAsk.CREATE -> PublicQuestion(
                text = stringResource(R.string.card_public_warn),
                confirm = stringResource(R.string.card_public_create),
                onConfirm = {
                    ask = null
                    onLink()
                },
                onCancel = { ask = null },
            )
            PublicAsk.REVOKE -> PublicQuestion(
                text = stringResource(R.string.card_public_revoke_warn),
                confirm = stringResource(R.string.card_public_revoke_confirm),
                onConfirm = {
                    ask = null
                    onRevoke()
                },
                onCancel = { ask = null },
            )
        }
    }
}

/** The warning and its two answers. */
@Composable
private fun PublicQuestion(text: String, confirm: String, onConfirm: () -> Unit, onCancel: () -> Unit) {
    Text(
        text,
        color = MaterialTheme.colorScheme.onSurface,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier
            .widthIn(max = CARD_TEXT)
            .semantics { liveRegion = LiveRegionMode.Polite }
            .placeTag(ChatsPlace.CARD_PUBLIC_ASK),
    )
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
        CardButton(null, stringResource(R.string.cancel), onCancel, Modifier.weight(1f))
        CardButton(null, confirm, onConfirm, Modifier.weight(1f))
    }
}

/**
 * A 48 dp secondary button of the card sheet (artboard `Card`); [detail], if
 * given, is a muted line under the label (TASK-806: whom a link is for).
 * [iconAbove] leaves the whole width to the label: beside the icon a long word
 * of a half-width button broke in the middle at large text.
 */
@Composable
internal fun CardButton(
    icon: ImageVector?,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    detail: String? = null,
    iconAbove: Boolean = false,
) {
    val box = modifier
        .heightIn(min = 48.dp)
        .clip(MinShapes.button)
        .background(MaterialTheme.minColors.surface2)
        .border(BorderStroke(1.dp, MaterialTheme.minColors.border), MinShapes.button)
        .clickable(role = Role.Button, onClick = onClick)
        .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8)
    val content = @Composable {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.minColors.accent, modifier = Modifier.size(20.dp))
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                label,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.labelLarge,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Center,
            )
            if (detail != null) {
                Text(
                    detail,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
    if (iconAbove) {
        Column(
            modifier = box,
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s4, Alignment.CenterVertically),
        ) { content() }
    } else {
        Row(
            modifier = box,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8, Alignment.CenterHorizontally),
            verticalAlignment = Alignment.CenterVertically,
        ) { content() }
    }
}

@MinPreviews
@Composable
private fun CardShowPanePreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
            CardShowPane(
                frames = IntroQr.frames(ByteArray(7154) { (it * 31).toByte() }),
                me = IdentityUi.Ready("Саша", "a3f9 1c27 8e40 5b6c 7d8e 9f00 1122 3344"),
                notice = null,
                onTap = {},
                onLink = {},
                publicLink = true,
            )
        }
    }
}

@MinPreviews
@Composable
private fun PublicLinkBlockPreview() {
    MinPreviewSurface {
        Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s24)) {
            PublicLinkBlock(false, rememberCopyFeedback(), revokeFailed = false, onLink = {}, onRevoke = {})
            PublicLinkBlock(true, rememberCopyFeedback(), revokeFailed = true, onLink = {}, onRevoke = {})
            Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
                PublicQuestion(
                    stringResource(R.string.card_public_warn),
                    stringResource(R.string.card_public_create),
                    onConfirm = {},
                    onCancel = {},
                )
            }
        }
    }
}
