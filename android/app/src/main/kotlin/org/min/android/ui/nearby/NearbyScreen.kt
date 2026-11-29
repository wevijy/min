// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.NodeUiState
import org.min.android.service.NodeViewModel
import org.min.android.service.SET_TRANSPORT_ERRORS
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinSegmented
import org.min.android.ui.components.ShowsErrorsInline
import org.min.android.ui.components.rememberBleBlocker
import org.min.android.ui.components.rememberBleFix
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.ContactCardSheet

/**
 * TASK-396 (artboard `Segmented`, variant B): the Nearby tab with a switch
 * between the peers heard right now and the durable contact list. The FAB
 * adds a contact: TASK-414, the card sheet opens on "Show". [introLink] — a
 * `min://intro` deep link: the sheet opens on "Scan" with it pasted, and
 * [onIntroLinkTaken] tells the host it is in.
 *
 * `safeDrawingPadding` / `imePadding` are NOT applied here — the root of
 * `MainActivity` owns the insets.
 */
@Composable
fun NearbyScreen(
    nodeVm: NodeViewModel,
    current: String,
    onTab: (String) -> Unit,
    onOpenChat: (String, String) -> Unit,
    onOpenNet: () -> Unit,
    introLink: String? = null,
    onIntroLinkTaken: () -> Unit = {},
) {
    val ui by nodeVm.state.collectAsState()
    var pane by rememberSaveable { mutableIntStateOf(PANE_NEARBY) }
    var sheet by remember { mutableStateOf<CardSheetState?>(null) }
    var sheetLink by remember { mutableStateOf<String?>(null) }
    var tabBarPx by remember { mutableIntStateOf(0) }
    LaunchedEffect(introLink) {
        if (introLink != null) {
            sheetLink = introLink
            sheet = CardSheetState(CardSheetMode.SCAN)
            onIntroLinkTaken()
        }
    }

    // TASK-462: an error left from before is not this visit's; the network screen does the same.
    LaunchedEffect(Unit) { nodeVm.clearError() }
    ShowsErrorsInline(SET_TRANSPORT_ERRORS)
    val bleBlocker = rememberBleBlocker(ui.bleOn)
    val bleFix = rememberBleFix()
    val split = splitNearby(ui.nearby, ui.contacts, ui.blocked, ui.peers)
    val contactCount = (ui.contacts - ui.blocked).size
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            Text(
                stringResource(R.string.nearby_title),
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.displaySmall,
                modifier = Modifier.padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s8, bottom = MinSpacing.s12),
            )
            RequestsSection(
                rows = ui.requests,
                onAccept = nodeVm.contacts::acceptRequest,
                onDecline = nodeVm.contacts::declineRequest,
                onBlock = nodeVm.contacts::blockRequest,
                modifier = Modifier.padding(bottom = MinSpacing.s12),
            )
            MinSegmented(
                options = listOf(
                    stringResource(R.string.nearby_pane_nearby, split.contacts.size),
                    stringResource(R.string.nearby_pane_contacts, contactCount),
                ),
                selected = pane,
                onSelect = { pane = it },
                modifier = Modifier.padding(horizontal = MinSpacing.s16),
            )
            Box(modifier = Modifier.weight(1f).padding(top = MinSpacing.s8)) {
                if (pane == PANE_NEARBY) {
                    NearbyTransportPane(
                        ui = ui,
                        split = split,
                        bleBlocker = bleBlocker,
                        setTransport = nodeVm.transport::setTransport,
                        onOpenChat = onOpenChat,
                        onOpenNet = onOpenNet,
                        // TASK-450: the system question, the permission dialog or the
                        // location settings — what the network screen's blocker row does.
                        onFixBle = { bleBlocker?.let(bleFix) },
                    )
                } else {
                    ContactsPane(
                        contacts = ui.contacts,
                        blocked = ui.blocked,
                        nearby = ui.nearby,
                        far = ui.farContacts,
                        chats = ui.chats,
                        onOpenChat = onOpenChat,
                    )
                }
            }
            BottomTabBar(
                current = current,
                onTab = onTab,
                modifier = Modifier.onSizeChanged { tabBarPx = it.height },
            )
        }
        AddContactFab(
            onClick = {
                sheetLink = null
                sheet = CardSheetState.ADD_CONTACT
            },
            bottomInset = with(LocalDensity.current) { tabBarPx.toDp() },
        )
    }
    sheet?.let { opened ->
        // A second deep link while the sheet is open starts it over.
        key(sheetLink) {
            ContactCardSheet(
                initial = opened,
                link = sheetLink,
                onDismiss = { sheet = null },
                onOpenChat = { hash, name ->
                    sheet = null
                    onOpenChat(hash, name)
                },
                onCardImported = nodeVm.contacts::addIntroducedChat,
                onAddContact = nodeVm.contacts::addContact,
                knownAs = nodeVm.contacts::knownAs,
            )
        }
    }
}

/**
 * The Nearby pane wired to the node state: the pills call [setTransport]
 * (TASK-454: the same call as the toggles of the network screen), and the
 * error it leaves shows under the card.
 */
@Composable
internal fun NearbyTransportPane(
    ui: NodeUiState,
    split: NearbySplit,
    bleBlocker: BleBlocker?,
    setTransport: (wifi: Boolean, ble: Boolean) -> Unit,
    onOpenChat: (String, String) -> Unit,
    onOpenNet: () -> Unit,
    onFixBle: () -> Unit,
) {
    NearbyPane(
        split = split,
        hero = searchHero(ui.wifiOn, ui.bleOn, bleBlocker),
        onOpenChat = onOpenChat,
        onOpenNet = onOpenNet,
        onToggleWifi = { setTransport(!ui.wifiOn, ui.bleOn) },
        onToggleBle = { setTransport(ui.wifiOn, !ui.bleOn) },
        onFixBle = onFixBle,
        // TASK-462: a failed pill tap says why, as the network screen does.
        error = ui.error?.takeIf { it in SET_TRANSPORT_ERRORS },
    )
}

private const val PANE_NEARBY = 0
