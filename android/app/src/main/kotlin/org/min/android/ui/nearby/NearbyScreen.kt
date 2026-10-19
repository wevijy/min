// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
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
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinSegmented
import org.min.android.ui.components.rememberBleBlocker
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.contacts.ContactCardSheet

/**
 * TASK-396 (artboard `Segmented`, variant B): the Nearby tab with a switch
 * between the peers heard right now and the durable contact list. The FAB
 * adds a contact: my QR card, scanning one, or the tap exchange.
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
    onOpenNfc: () -> Unit,
    onOpenNet: () -> Unit,
) {
    val ui by nodeVm.state.collectAsState()
    var pane by rememberSaveable { mutableIntStateOf(PANE_NEARBY) }
    var menuOpen by remember { mutableStateOf(false) }
    var sheet by remember { mutableStateOf<CardSheetMode?>(null) }
    var tabBarPx by remember { mutableIntStateOf(0) }
    BackHandler(enabled = menuOpen) { menuOpen = false }

    val bleBlocker = rememberBleBlocker(ui.bleOn)
    val split = splitNearby(ui.nearby, ui.contacts)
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
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 12.dp),
            )
            MinSegmented(
                options = listOf(
                    stringResource(R.string.nearby_pane_nearby, ui.nearby.size),
                    stringResource(R.string.nearby_pane_contacts, contactCount),
                ),
                selected = pane,
                onSelect = { pane = it },
                modifier = Modifier.padding(horizontal = 16.dp),
            )
            Box(modifier = Modifier.weight(1f).padding(top = 8.dp)) {
                if (pane == PANE_NEARBY) {
                    NearbyPane(
                        split = split,
                        wifiOn = ui.wifiOn,
                        bleOn = ui.bleOn,
                        onOpenChat = onOpenChat,
                        onAdd = nodeVm.contacts::addContact,
                        onOpenNet = onOpenNet,
                        bleDown = bleBlocker != null,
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
        AddContactMenu(
            open = menuOpen,
            onToggle = { menuOpen = !menuOpen },
            onDismiss = { menuOpen = false },
            onMyQr = {
                menuOpen = false
                sheet = CardSheetMode.SHOW
            },
            onScan = {
                menuOpen = false
                sheet = CardSheetMode.SCAN
            },
            onTap = {
                menuOpen = false
                onOpenNfc()
            },
            bottomInset = with(LocalDensity.current) { tabBarPx.toDp() },
        )
    }
    sheet?.let { mode ->
        ContactCardSheet(
            initialMode = mode,
            onDismiss = { sheet = null },
            onOpenChat = { hash, name ->
                sheet = null
                onOpenChat(hash, name)
            },
            onOpenNfc = {
                sheet = null
                onOpenNfc()
            },
            onCardImported = nodeVm.contacts::addIntroducedChat,
        )
    }
}

private const val PANE_NEARBY = 0
