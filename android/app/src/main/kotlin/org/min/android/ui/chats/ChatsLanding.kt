// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.NodeUiState
import org.min.android.ui.components.EmptyState
import org.min.android.ui.components.MinIcons
import org.min.android.ui.nearby.splitNearby
import org.min.android.ui.onboarding.OnboardingElement
import org.min.android.ui.onboarding.onboardingTag
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-690/570 (decided 2026-12-12/13): the line the empty Chats carry — only
 * "someone with Min nearby" or "nobody yet". No Bluetooth line: Min asks
 * for Bluetooth always, and the Bluetooth gate stands while it is missing.
 */
internal sealed interface LandingLine {
    /** [count] Min devices next to the phone, by Wi-Fi or Bluetooth; who they are is theirs to tell (TASK-593). */
    data class Near(val count: Int) : LandingLine

    /** Nobody nearby: the norm of a mesh messenger, said quietly. */
    data object Nobody : LandingLine
}

internal fun landingLine(nearbyDevices: Int): LandingLine =
    if (nearbyDevices > 0) LandingLine.Near(nearbyDevices) else LandingLine.Nobody

/**
 * The Min devices next to the phone now: the contacts heard nearby plus the
 * strangers among the Wi-Fi and Bluetooth links, as the Contacts tab counts
 * them ([splitNearby]); a TCP link is a server, not a device in the room.
 */
internal fun nearbyDevices(ui: NodeUiState): Int =
    splitNearby(ui.nearby, ui.contacts, ui.blocked, ui.peers).let { it.contacts.size + it.strangers }

/**
 * The empty Chats a new account lands on (TASK-676's empty state): the
 * title, the line, [line] under it, and "Add contact", which opens the
 * card sheet. With someone nearby an arrow points down to that button —
 * no second add button (decided 2026-12-13).
 */
@Composable
internal fun ChatsEmptyLanding(
    line: LandingLine,
    onAddContact: () -> Unit,
    modifier: Modifier = Modifier,
) {
    // The caller tags [modifier] with its own place; this box carries the onboarding's.
    Box(Modifier.onboardingTag(OnboardingElement.CHATS_EMPTY_STATE)) {
        EmptyState(
            icon = MinIcons.Chat,
            title = stringResource(chatsEmptyText()),
            body = stringResource(R.string.chats_empty_body),
            action = stringResource(R.string.nearby_add_contact),
            onAction = onAddContact,
            modifier = modifier,
            extra = { LandingLineView(line) },
        )
    }
}

@Composable
private fun LandingLineView(line: LandingLine) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .padding(top = MinSpacing.s16)
            // A neighbour who turns up is said, not only drawn.
            .semantics { liveRegion = LiveRegionMode.Polite }
            .onboardingTag(OnboardingElement.CHATS_NEAR_LINE),
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                MinIcons.Nearby,
                contentDescription = null,
                tint = if (line is LandingLine.Near) MaterialTheme.minColors.accent else MaterialTheme.minColors.text3,
                modifier = Modifier.size(LineGlyph),
            )
            Text(
                text = when (line) {
                    is LandingLine.Near -> pluralStringResource(R.plurals.chats_empty_near, line.count, line.count)
                    LandingLine.Nobody -> stringResource(R.string.chats_empty_nobody)
                },
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
            )
        }
        if (line is LandingLine.Near) {
            // The arrow to the existing button below (decided 2026-12-13: "at most an arrow").
            Icon(
                MinIcons.Chevron,
                contentDescription = null,
                tint = MaterialTheme.minColors.accent,
                modifier = Modifier.padding(top = MinSpacing.s4).size(LineGlyph).rotate(QUARTER_TURN),
            )
        }
    }
}

private val LineGlyph = 18.dp
private const val QUARTER_TURN = 90f

@MinPreviews
@Composable
private fun ChatsEmptyLandingPreview() {
    MinPreviewSurface {
        Column {
            ChatsEmptyLanding(line = LandingLine.Near(1), onAddContact = {})
            ChatsEmptyLanding(line = LandingLine.Nobody, onAddContact = {})
        }
    }
}
