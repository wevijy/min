// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.ContactCardSheet
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-909: whether the chat says that cards are needed. A peer that is heard
 * without a pair ([presence]) answers on its permanent address — the command
 * line does — and needs none; `null` ([hasPair] not read) says nothing.
 */
internal fun needsExchange(hasPair: Boolean?, presence: Presence): Boolean =
    hasPair == false && presence is Presence.Away

/** TASK-909: [NoPairNote] while there is no pair with [peerHashHex]; a tap opens the exchange. */
@Composable
internal fun NoPairNote(peerHashHex: String, peerName: String, presence: Presence, nodeVm: NodeViewModel) {
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    var hasPair by remember(peerHashHex) { mutableStateOf<Boolean?>(null) }
    var exchanging by rememberSaveable(peerHashHex) { mutableStateOf(false) }
    // Read again when the sheet closes, and when the peer shows up or its key
    // arrives: the other side may be the one that scanned.
    LaunchedEffect(peerHashHex, exchanging, ui.nearby, ui.farContacts, ui.pqBoundPeers) {
        hasPair = nodeVm.contacts.hasPair(peerHashHex)
    }
    if (needsExchange(hasPair, presence)) NoPairNote(peerName) { exchanging = true }
    if (exchanging) {
        ContactCardSheet(
            initial = CardSheetState.ADD_CONTACT,
            onDismiss = { exchanging = false },
            onOpenChat = { _, _ -> exchanging = false },
            onCardImported = nodeVm.contacts::addIntroducedChat,
            onAddContact = nodeVm.contacts::addContact,
            knownAs = nodeVm.contacts::knownAs,
        )
    }
}

/**
 * TASK-909: blocking a contact erases the pair's secret, so after "Unblock"
 * nothing sent here arrives until the two exchange cards again. The chat used
 * to take the text and say only "waiting". Quiet colour: nothing is broken.
 */
@Composable
internal fun NoPairNote(peerName: String, onExchange: () -> Unit) {
    Column(
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        modifier = Modifier
            .chatTag(ChatElement.NO_PAIR)
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(role = Role.Button, onClick = onExchange)
            .heightIn(min = MinDimens.touchTarget)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
            .semantics { liveRegion = LiveRegionMode.Polite },
    ) {
        Text(
            stringResource(R.string.chat_no_pair_note, peerName),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            stringResource(R.string.chat_no_pair_action),
            color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@MinPreviews
@Composable
private fun NoPairNotePreview() {
    MinPreviewSurface { NoPairNote("Екатерина Константинопольская") {} }
}
