// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import org.min.android.ui.components.MinSnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.service.SET_TRANSPORT_ERRORS
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.ShowsErrorsInline
import org.min.android.ui.components.rememberBleBlocker
import org.min.android.ui.components.rememberBleFix
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.ContactCardSheet

/**
 * TASK-396, TASK-676 (design page `chats-v1` §2): the Contacts tab — one
 * list of the contacts next to the phone and everyone else ([ContactsList]).
 * The FAB adds a contact: TASK-414, the card sheet opens on "Show".
 * [introLink] — a `min://intro` deep link: the sheet opens on "Scan" with it
 * pasted, and [onIntroLinkTaken] tells the host it is in.
 *
 * `safeDrawingPadding` / `imePadding` are NOT applied here — the root of
 * `MainActivity` owns the insets.
 */
@Composable
fun NearbyScreen(
    nodeVm: NodeViewModel,
    onOpenChat: (String, String) -> Unit,
    onOpenNet: () -> Unit,
    introLink: String? = null,
    onIntroLinkTaken: () -> Unit = {},
    // TASK-656: the height of the tab bar the pager floats over this screen.
    barHeight: Dp = 0.dp,
) {
    val ui by nodeVm.state.collectAsState()
    var sheet by remember { mutableStateOf<CardSheetState?>(null) }
    var sheetLink by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(introLink) {
        if (introLink != null) {
            sheetLink = introLink
            sheet = CardSheetState(CardSheetMode.SCAN)
            onIntroLinkTaken()
        }
    }
    val addContact = {
        sheetLink = null
        sheet = CardSheetState.ADD_CONTACT
    }

    // TASK-462: an error left from before is not this visit's; the network screen does the same.
    LaunchedEffect(Unit) { nodeVm.clearError() }
    ShowsErrorsInline(SET_TRANSPORT_ERRORS)
    val bleBlocker = rememberBleBlocker(ui.bleOn)
    val wifiCarrier = rememberWifiCarrier(ui.wifiOn, nodeVm::wifiCarrier)
    val bleFix = rememberBleFix()
    val split = splitNearby(ui.nearby, ui.contacts, ui.blocked, ui.peers)
    // TASK-719 (audit №1): a declined request offers Undo here.
    val requestsUndo = remember { SnackbarHostState() }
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
                modifier = Modifier
                    .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s8, bottom = MinSpacing.s8)
                    .placeTag(ChatsPlace.CONTACTS_TITLE),
            )
            Box(modifier = Modifier.weight(1f)) {
                ContactsListPane(
                    ui = ui,
                    split = split,
                    bleBlocker = bleBlocker,
                    wifiCarrier = wifiCarrier,
                    onOpenChat = onOpenChat,
                    onOpenNet = onOpenNet,
                    // TASK-450: the system question, the permission dialog or the
                    // location settings — what the network screen's blocker row does.
                    onFixBle = { bleBlocker?.let(bleFix) },
                    onAddContact = addContact,
                    requests = {
                        NearbyTopSections(
                            // TASK-657: «Быть видимым» above the requests a window may bring.
                            visible = {
                                VisibleSection(
                                    own = ui.visible,
                                    neighbours = ui.visibleNearby,
                                    onStart = { nodeVm.beVisible() },
                                    onStop = nodeVm::stopVisible,
                                    modifier = Modifier.padding(top = MinSpacing.s8),
                                )
                            },
                            requests = {
                                RequestsSection(
                                    rows = ui.requests,
                                    onAccept = nodeVm.contacts::acceptRequest,
                                    onDecline = nodeVm.contacts::declineRequest,
                                    onBlock = nodeVm.contacts::blockRequest,
                                    undoHost = requestsUndo,
                                    modifier = Modifier.padding(top = MinSpacing.s8),
                                )
                            },
                        )
                    },
                )
            }
            Spacer(Modifier.height(barHeight))
        }
        AddContactFab(onClick = addContact, bottomInset = barHeight)
        MinSnackbarHost(requestsUndo, modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = barHeight))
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
 * TASK-657, decision 2026-12-18: «Быть видимым» is frozen until after
 * the release and hidden from Nearby; its code and tests stay. Flip to bring
 * the card back.
 */
internal const val VISIBLE_ON_NEARBY = false

/** The sections above the contact list on Nearby: «Быть видимым» (while [showVisible]), then the requests. */
@Composable
internal fun NearbyTopSections(
    visible: @Composable () -> Unit,
    requests: @Composable () -> Unit,
    showVisible: Boolean = VISIBLE_ON_NEARBY,
) {
    Column {
        if (showVisible) visible()
        requests()
    }
}

/** TASK-857: how often the line asks the core whether Wi-Fi hears; the core's own tick is 4 s. */
private const val WIFI_CARRIER_POLL_MS = 2_000L

/**
 * TASK-857: whether the core listens over Wi-Fi ([read], the AutoInterface
 * carrier), asked again every [WIFI_CARRIER_POLL_MS] while the screen is
 * started and the Wi-Fi switch is on. The phone's Wi-Fi switched off in the
 * shade does not pause the activity, so a resume alone would miss it.
 * `true` until the first answer: Wi-Fi is not called deaf before the core
 * says so.
 */
@Composable
private fun rememberWifiCarrier(wifiOn: Boolean, read: suspend () -> Boolean): Boolean {
    var carrier by remember { mutableStateOf(true) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(wifiOn, lifecycle) {
        if (!wifiOn) {
            carrier = true
            return@LaunchedEffect
        }
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                carrier = read()
                delay(WIFI_CARRIER_POLL_MS)
            }
        }
    }
    return carrier
}
