// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.foundation.BorderStroke
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.ui.nfc.CardSource
import org.min.android.R
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.MinIcons
import org.min.android.ui.nearby.shortId
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-414 (artboards `Scan2`, `Scan2Error`): the field for a friend's card
 * link. It is filled only by "Paste" (decision 2026-10-20: no
 * clipboard hint), and cleared by its cross; a link that is not a card, or a
 * card the import refused, is told under it.
 */
@Composable
internal fun LinkField(link: CardLink, onPaste: (String) -> Unit, onClear: () -> Unit) {
    val clipboard = LocalClipboardManager.current
    val bad = link is CardLink.Bad || link is CardLink.Refused
    Column(
        modifier = Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_LINK_FIELD),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Text(
            stringResource(R.string.card_link_label),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
        // TASK-806: rounded like the other text fields, and tall enough for the
        // 48 dp "Paste" with 4 dp around it — it used to touch the field's edges.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = MinDimens.touchTarget + MinSpacing.s8)
                .clip(MinShapes.inputField)
                .background(MaterialTheme.colorScheme.background)
                .border(
                    BorderStroke(1.dp, if (bad) MaterialTheme.colorScheme.error else MaterialTheme.minColors.border),
                    MinShapes.inputField,
                )
                .padding(start = MinSpacing.s16, end = MinSpacing.s4),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            val empty = link.text.isEmpty()
            Text(
                if (empty) stringResource(R.string.card_link_placeholder) else link.text,
                color = if (empty) MaterialTheme.minColors.text2 else MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (empty) {
                PasteButton { onPaste(clipboard.getText()?.text.orEmpty()) }
            } else {
                IconButton(onClick = onClear) {
                    Icon(
                        MinIcons.X,
                        contentDescription = stringResource(R.string.card_link_clear_cd),
                        tint = MaterialTheme.minColors.text2,
                    )
                }
            }
        }
        LinkError(link)
    }
}

@Composable
private fun PasteButton(onClick: () -> Unit) {
    Box(
        modifier = Modifier
            // TASK-719 (design audit #32): the 48 dp minimum, not 40.
            .heightIn(min = MinDimens.touchTarget)
            .clip(MinShapes.inputFieldButton)
            .background(MaterialTheme.minColors.accent.copy(alpha = PASTE_TINT))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = MinSpacing.s16),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            stringResource(R.string.card_link_paste),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
private fun LinkError(link: CardLink) {
    when (link) {
        is CardLink.Bad -> Text(
            stringResource(R.string.card_link_bad),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.placeTag(ChatsPlace.CARD_LINK_BAD),
        )
        is CardLink.Refused -> ScanFailure(link.reason, CardSource.LINK)
        else -> Unit
    }
}

/**
 * TASK-414 (artboard `Scan2Link`): the card a pasted link carried. "Add …?"
 * with the ID until the user answers; the contact list hears of it only
 * through [onConfirm] or [onConfirmAndWrite].
 */
@Composable
internal fun LinkedCard(
    link: CardLink,
    onConfirm: () -> Unit,
    onConfirmAndWrite: () -> Unit,
    onWrite: (hash: String, name: String) -> Unit,
) {
    when (link) {
        is CardLink.Confirm -> {
            ContactRow(
                stringResource(R.string.intro_link_confirm, link.name),
                stringResource(R.string.intro_link_confirm_id, shortId(link.hash)),
                subtitleMono = true,
            )
            Row(
                modifier = Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_LINKED),
                horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
            ) {
                CardPrimaryButton(MinIcons.PersonAdd, stringResource(R.string.intro_link_confirm_add), onConfirm, Modifier.weight(1f))
                CardButton(MinIcons.Chat, stringResource(R.string.btn_write), onConfirmAndWrite, Modifier.weight(1f))
            }
        }
        is CardLink.Added -> {
            ContactRow(
                stringResource(R.string.intro_link_confirmed, link.name),
                stringResource(R.string.intro_link_confirm_id, shortId(link.hash)),
                subtitleMono = true,
            )
            CardPrimaryButton(MinIcons.Chat, stringResource(R.string.btn_write), { onWrite(link.hash, link.name) }, Modifier.fillMaxWidth())
        }
        else -> Text(
            stringResource(R.string.card_scan_checking),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.widthIn(max = CARD_TEXT).semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
}

/** The viewfinder while a pasted card is shown: the link mark, the camera paused. */
@Composable
internal fun LinkMark() {
    Column(
        modifier = Modifier.placeTag(ChatsPlace.CARD_LINK_MARK),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        Box(
            modifier = Modifier.size(96.dp).clip(CircleShape).background(MaterialTheme.minColors.accent),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                MinIcons.Link,
                contentDescription = stringResource(R.string.card_link_read_cd),
                tint = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.size(44.dp),
            )
        }
        Text(
            stringResource(R.string.card_link_paused),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

/** The paste button's accent wash (artboard `Scan2`: `.14`). */
private const val PASTE_TINT = 0.14f
