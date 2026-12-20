// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.annotation.StringRes
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.NearbyPeer
import org.min.android.service.NodeUiState
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.EmptyState
import org.min.android.ui.components.ListSectionLabel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSearchField
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.rowStamp
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.minItemMotion
import org.min.android.ui.theme.rememberRowMoves
import uniffi.min_ffi.PeerLink

/** Room at the end of a list so the last row clears the FAB. */
private val FAB_CLEARANCE = 88.dp

/**
 * TASK-676 (design page `chats-v1` §2, decisions 2 and 4): the Contacts tab
 * as one list instead of the "Nearby / All" switch — the search over both
 * sections, the requests, the contacts next to the phone with "Message"
 * (TASK-593: every other Min device only as a count), one quiet line of
 * what searches for them, and everyone else. Who is nearby is not repeated
 * under "Others". With no contact at all the list is the empty state with
 * its "Add contact" and the line.
 */
@Composable
internal fun ContactsList(
    contacts: List<ContactRow>,
    split: NearbySplit,
    hero: SearchHeroModel,
    onOpenChat: (String, String) -> Unit,
    onOpenNet: () -> Unit,
    onFixBle: () -> Unit = {},
    onAddContact: () -> Unit = {},
    @StringRes error: Int? = null,
    requests: @Composable () -> Unit = {},
) {
    // Not saveable: a query is content (PlaintextUiStatePolicyTest).
    var query by remember { mutableStateOf("") }
    val needle = query.trim()
    val searching = needle.isNotEmpty()
    val near = split.contacts.filter { !searching || it.name.contains(needle, ignoreCase = true) }
    val others = contacts.filter { it.presence !is Presence.Near && (!searching || it.name.contains(needle, ignoreCase = true)) }
    val none = contacts.isEmpty() && split.contacts.isEmpty()
    val nearMoves = rememberRowMoves(near.map { it.hashHex })
    val otherMoves = rememberRowMoves(others.map { it.hash })
    LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = FAB_CLEARANCE)) {
        if (!none) {
            item(key = "search") {
                MinSearchField(
                    query = query,
                    onQuery = { query = it },
                    placeholder = stringResource(R.string.nearby_contacts_search),
                    modifier = Modifier
                        .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s4)
                        .placeTag(ChatsPlace.CONTACTS_SEARCH),
                )
            }
        }
        item(key = "requests") { requests() }
        if (none) {
            item(key = "empty") {
                EmptyState(
                    icon = MinIcons.PersonAdd,
                    title = stringResource(R.string.contacts_empty_title),
                    body = stringResource(R.string.contacts_empty_body),
                    action = stringResource(R.string.nearby_add_contact),
                    onAction = onAddContact,
                    modifier = Modifier.padding(top = MinSpacing.s32).placeTag(ChatsPlace.CONTACTS_EMPTY),
                )
            }
            radioItems(hero, error, onOpenNet, onFixBle)
            return@LazyColumn
        }
        if (searching && near.isEmpty() && others.isEmpty()) {
            item(key = "none-found") {
                Text(
                    stringResource(R.string.nearby_contacts_none_found),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier
                        .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s24)
                        .placeTag(ChatsPlace.CONTACTS_NONE_FOUND),
                )
            }
        }
        if (!searching || near.isNotEmpty()) {
            item(key = "near-label") {
                ListSectionLabel(
                    stringResource(R.string.contacts_near),
                    count = near.size.takeIf { it > 0 },
                    modifier = Modifier.placeTag(ChatsPlace.NEAR_SECTION),
                )
            }
        }
        if (!searching && near.isEmpty()) {
            item(key = "nobody-near") {
                // A mesh messenger with nobody around is normal: quiet words, no alarm (min-ui).
                Text(
                    stringResource(R.string.contacts_nobody_near),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier
                        .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s4)
                        .placeTag(ChatsPlace.NOBODY_NEAR),
                )
            }
        }
        items(near, key = { "n" + it.hashHex }) { p ->
            Box(minItemMotion(nearMoves[p.hashHex] ?: 0)) {
                PeerRow(
                    name = p.name,
                    subtitle = presenceLabel(Presence.Near(p.links)),
                    avatar = { Avatar(name = p.name, size = AVATAR) },
                    action = {
                        PillAction(
                            label = stringResource(R.string.btn_write),
                            outlined = false,
                            onClick = { onOpenChat(p.hashHex, p.name) },
                        )
                    },
                    onClick = { onOpenChat(p.hashHex, p.name) },
                    modifier = Modifier.placeTag(ChatsPlace.NEAR_ROW),
                )
            }
        }
        // TASK-593: other Min devices next to the phone are a number, never
        // rows: who they are is theirs to tell, by a card.
        if (!searching && split.strangers > 0) {
            item(key = "strangers") {
                Text(
                    pluralStringResource(R.plurals.nearby_strangers, split.strangers, split.strangers),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier
                        .padding(start = ROW_TEXT_INSET, end = MinSpacing.s16, bottom = MinSpacing.s4)
                        .placeTag(ChatsPlace.STRANGERS),
                )
            }
        }
        if (!searching) radioItems(hero, error, onOpenNet, onFixBle)
        if (others.isNotEmpty()) {
            item(key = "others-label") {
                ListSectionLabel(
                    stringResource(R.string.contacts_others),
                    count = others.size,
                    modifier = Modifier.placeTag(ChatsPlace.OTHERS_SECTION),
                )
            }
        }
        items(others, key = { it.hash }) { row ->
            Box(minItemMotion(otherMoves[row.hash] ?: 0)) {
                ContactListRow(
                    row = row,
                    onClick = { onOpenChat(row.hash, row.name) },
                    modifier = Modifier.placeTag(ChatsPlace.CONTACT_ROW),
                )
            }
        }
    }
}

/**
 * The list wired to the node state: what searches nearby (TASK-579: Wi-Fi's
 * switch is on the network screen, Bluetooth has none), and a transport
 * error left there, under the line (TASK-462). [wifiCarrier] — TASK-857:
 * the core hears Wi-Fi ([searchHero]).
 */
@Composable
internal fun ContactsListPane(
    ui: NodeUiState,
    split: NearbySplit,
    bleBlocker: BleBlocker?,
    wifiCarrier: Boolean,
    onOpenChat: (String, String) -> Unit,
    onOpenNet: () -> Unit,
    onFixBle: () -> Unit,
    onAddContact: () -> Unit = {},
    requests: @Composable () -> Unit = {},
) {
    ContactsList(
        contacts = contactRows(ui.contacts, ui.blocked, ui.nearby, ui.farContacts, ui.chats, query = ""),
        split = split,
        hero = searchHero(ui.wifiOn, bleBlocker, wifiCarrier),
        onOpenChat = onOpenChat,
        onOpenNet = onOpenNet,
        onFixBle = onFixBle,
        onAddContact = onAddContact,
        error = ui.error?.takeIf { it in org.min.android.service.SET_TRANSPORT_ERRORS },
        requests = requests,
    )
}

/** The radio line, and a transport error under it, announced when it appears (TASK-462). */
private fun LazyListScope.radioItems(
    hero: SearchHeroModel,
    @StringRes error: Int?,
    onOpenNet: () -> Unit,
    onFixBle: () -> Unit,
) {
    item(key = "radio") { RadioLines(hero = hero, onOpenNet = onOpenNet, onFixBle = onFixBle) }
    error?.let {
        item(key = "radio-error") {
            Text(
                stringResource(it),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier
                    .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s4)
                    .semantics { liveRegion = LiveRegionMode.Polite }
                    .placeTag(ChatsPlace.TRANSPORT_ERROR),
            )
        }
    }
}

/**
 * TASK-676 (decision 4): what searches nearby, as one quiet line that leads
 * to the network settings — the radar card with its pills is gone (П10).
 * A Bluetooth that cannot run adds a line with the reason and "Fix", which
 * removes the blocker (TASK-450: the system question, the permission dialog
 * or the location settings); a missing adapter has nothing to fix.
 */
@Composable
internal fun RadioLines(hero: SearchHeroModel, onOpenNet: () -> Unit, onFixBle: () -> Unit) {
    Column(
        modifier = Modifier.padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = MinDimens.touchTarget)
                .clip(MinShapes.card)
                .background(MaterialTheme.minColors.surface2)
                .clickable(role = Role.Button, onClickLabel = stringResource(R.string.nearby_hero_open_net), onClick = onOpenNet)
                .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
                .placeTag(ChatsPlace.RADIO_LINE),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            if (hero.wifi == PillState.ON) RadioGlyph(MinIcons.Wifi)
            if (hero.ble == PillState.ON) RadioGlyph(MinIcons.Bluetooth)
            Text(
                stringResource(radioLineText(hero)),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
            Icon(MinIcons.Chevron, contentDescription = null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(18.dp))
        }
        val down = hero.hint as? HeroHint.BleDown
        if (down != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = MinDimens.touchTarget)
                    .clip(MinShapes.card)
                    .background(MaterialTheme.minColors.surface2)
                    .padding(start = MinSpacing.s16, end = MinSpacing.s4)
                    .placeTag(ChatsPlace.RADIO_FIX),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            ) {
                RadioGlyph(MinIcons.Bluetooth)
                Text(
                    stringResource(R.string.contacts_radio_ble_down, stringResource(bleReason(down.blocker))),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f).padding(vertical = MinSpacing.s8),
                )
                if (hero.bleFixable) {
                    TextButton(onClick = onFixBle) { Text(stringResource(R.string.contacts_radio_fix)) }
                }
            }
        }
    }
}

@Composable
private fun RadioGlyph(icon: androidx.compose.ui.graphics.vector.ImageVector) {
    Icon(icon, contentDescription = null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(16.dp))
}

/** The words of the radio line: what actually listens now. */
@StringRes
internal fun radioLineText(hero: SearchHeroModel): Int = when {
    hero.wifi == PillState.ON && hero.ble == PillState.ON -> R.string.contacts_radio_both
    hero.wifi == PillState.ON -> R.string.contacts_radio_wifi
    hero.ble == PillState.ON -> R.string.contacts_radio_ble
    else -> R.string.contacts_radio_none
}

/** One contact with where it is; the Contacts list, the "+" sheet of the chat list (TASK-455), Forward. */
@Composable
internal fun ContactListRow(row: ContactRow, onClick: () -> Unit, modifier: Modifier = Modifier) {
    PeerRow(
        name = row.name,
        subtitle = presenceLabel(row.presence),
        avatar = { Avatar(name = row.name, size = AVATAR) },
        action = null,
        onClick = onClick,
        modifier = modifier,
    )
}

/** Where a contact is, in the words of the Contacts list; the contact card reads it too. */
@Composable
internal fun presenceLabel(presence: Presence): String = when (presence) {
    is Presence.Near -> linkLabel(presence.links)
        ?.let { stringResource(R.string.nearby_presence_near_via, it) }
        ?: stringResource(R.string.nearby_presence_near)
    Presence.Far -> stringResource(R.string.nearby_presence_far)
    is Presence.Away -> if (presence.lastMs > 0L) {
        val stamp = rowStamp(LocalContext.current, rememberClockFormat(), presence.lastMs, System.currentTimeMillis())
        stringResource(R.string.nearby_presence_away_since, stamp)
    } else {
        stringResource(R.string.nearby_presence_away)
    }
}

/**
 * TASK-406: the links a neighbour is heard on, "Wi-Fi · Bluetooth"; `null`
 * when none is known. TCP is never listed, so it has no name here.
 */
@Composable
private fun linkLabel(links: List<PeerLink>): String? {
    val names = links.mapNotNull { link ->
        when (link) {
            PeerLink.WIFI -> stringResource(R.string.nearby_link_wifi)
            PeerLink.BLE -> stringResource(R.string.nearby_link_ble)
            PeerLink.TCP -> null
        }
    }
    return names.takeIf { it.isNotEmpty() }?.joinToString(stringResource(R.string.nearby_label_separator))
}

/** TASK-454: why the BLE radio is down, as the tail of a sentence. */
@StringRes
internal fun bleReason(blocker: BleBlocker): Int = when (blocker) {
    BleBlocker.NO_ADAPTER -> R.string.nearby_ble_reason_no_adapter
    BleBlocker.ADAPTER_OFF -> R.string.nearby_ble_reason_off
    BleBlocker.NO_PERMISSION -> R.string.nearby_ble_reason_no_permission
    BleBlocker.LOCATION_OFF -> R.string.nearby_ble_reason_location_off
    BleBlocker.RADIO_FAILED -> R.string.nearby_ble_reason_radio_failed
}

@Composable
private fun PeerRow(
    name: String,
    subtitle: String?,
    avatar: @Composable () -> Unit,
    action: (@Composable () -> Unit)?,
    onClick: (() -> Unit)?,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        avatar()
        Column(modifier = Modifier.weight(1f)) {
            Text(
                name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.labelLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        action?.invoke()
    }
}

/** A 36 dp pill inside a 48 dp touch target: "Message" filled, "Add" outlined. */
@Composable
internal fun PillAction(label: String, outlined: Boolean, onClick: () -> Unit) {
    val accent = MaterialTheme.minColors.accent
    Box(
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(CircleShape)
            .clickable(role = Role.Button, onClick = onClick)
            .then(
                if (outlined) {
                    Modifier.border(BorderStroke(1.dp, accent), CircleShape)
                } else {
                    Modifier.background(accent.copy(alpha = 0.14f))
                },
            )
            .heightIn(min = 36.dp)
            .padding(horizontal = MinSpacing.s16),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            label,
            color = if (outlined) MaterialTheme.colorScheme.onSurface else MaterialTheme.minColors.bubbleMeInk,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
        )
    }
}

private val AVATAR = 44.dp

/** Where a row's text starts: the row's inset, the avatar and the gap after it. */
private val ROW_TEXT_INSET = MinSpacing.s16 + AVATAR + MinSpacing.s16

private val anya = NearbyPeer("a3f91c278e40aa01", "Аня", listOf(PeerLink.WIFI, PeerLink.BLE))
private val misha = NearbyPeer("b7c2d1e0f9a8b7c6", "Миша", listOf(PeerLink.BLE))

/** 2.1: two contacts nearby, three strangers, and the others. */
@MinPreviews
@Composable
private fun ContactsListPreview() {
    MinPreviewSurface {
        ContactsList(
            contacts = listOf(
                ContactRow(anya.hashHex, anya.name, Presence.Near(anya.links)),
                ContactRow(misha.hashHex, misha.name, Presence.Near(misha.links)),
                ContactRow("c1d2e3f4a5b6c7d8", "Константин Константинопольский из соседнего двора", Presence.Away(1_700_000_000_000L)),
                ContactRow("e9f8a7b6c5d4e3f2", "Мама", Presence.Far),
            ),
            split = NearbySplit(contacts = listOf(anya, misha), strangers = 3),
            hero = SearchHeroModel(PillState.ON, PillState.ON, HeroHint.Searching),
            onOpenChat = { _, _ -> },
            onOpenNet = {},
        )
    }
}

/** 2.2: nobody nearby, Bluetooth down for want of a permission, a transport error left over. */
@MinPreviews
@Composable
private fun ContactsListBleDownPreview() {
    MinPreviewSurface {
        ContactsList(
            contacts = listOf(
                ContactRow("c1d2e3f4a5b6c7d8", "Дима", Presence.Far),
                ContactRow("e9f8a7b6c5d4e3f2", "Мама", Presence.Away(0L)),
            ),
            split = NearbySplit(contacts = emptyList(), strangers = 0),
            hero = searchHero(wifiOn = true, bleBlocker = BleBlocker.NO_PERMISSION),
            onOpenChat = { _, _ -> },
            onOpenNet = {},
            error = R.string.err_wifi_iface_missing,
        )
    }
}

/** 2.3: no contact yet. */
@MinPreviews
@Composable
private fun ContactsListEmptyPreview() {
    MinPreviewSurface {
        ContactsList(
            contacts = emptyList(),
            split = NearbySplit(contacts = emptyList(), strangers = 0),
            hero = SearchHeroModel(PillState.ON, PillState.ON, HeroHint.Searching),
            onOpenChat = { _, _ -> },
            onOpenNet = {},
        )
    }
}

/** Every state of the radio line. */
@MinPreviews
@Composable
private fun RadioLinesPreview() {
    MinPreviewSurface {
        Column {
            listOf(
                searchHero(wifiOn = true, bleBlocker = null),
                searchHero(wifiOn = false, bleBlocker = null),
                searchHero(wifiOn = true, bleBlocker = BleBlocker.LOCATION_OFF),
                searchHero(wifiOn = false, bleBlocker = BleBlocker.NO_ADAPTER),
                // TASK-857: the switch is on, the phone's Wi-Fi is off.
                searchHero(wifiOn = true, bleBlocker = null, wifiCarrier = false),
                searchHero(wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF, wifiCarrier = false),
            ).forEach { RadioLines(hero = it, onOpenNet = {}, onFixBle = {}) }
        }
    }
}
