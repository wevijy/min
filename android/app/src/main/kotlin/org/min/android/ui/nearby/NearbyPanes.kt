// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.NearbyPeer
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.rowStamp
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.PeerLink

/** Room at the end of a list so the last row clears the FAB. */
private val FAB_CLEARANCE = 88.dp

/** TASK-396: the "Nearby" pane — the hero, contacts heard now, then everyone else. */
@Composable
internal fun NearbyPane(
    split: NearbySplit,
    wifiOn: Boolean,
    bleOn: Boolean,
    onOpenChat: (String, String) -> Unit,
    onAdd: (String) -> Unit,
    onOpenNet: () -> Unit,
    bleDown: Boolean = false,
    bleOff: Boolean = false,
) {
    LazyColumn(modifier = Modifier.fillMaxSize()) {
        item {
            SearchHero(wifiOn = wifiOn, bleOn = bleOn, bleDown = bleDown, bleOff = bleOff, onOpenNet = onOpenNet)
        }
        items(split.contacts, key = { "c" + it.hashHex }) { p ->
            PeerRow(
                name = p.name,
                subtitle = linkLabel(p.links),
                avatar = { Avatar(name = p.name, size = AVATAR) },
                action = {
                    PillAction(
                        label = stringResource(R.string.btn_write),
                        outlined = false,
                        onClick = { onOpenChat(p.hashHex, p.name) },
                    )
                },
                onClick = { onOpenChat(p.hashHex, p.name) },
            )
        }
        if (split.strangers.isNotEmpty()) {
            item { SectionLabel(stringResource(R.string.nearby_not_in_contacts)) }
            items(split.strangers, key = { "s" + it.hashHex }) { p -> StrangerRow(p, onAdd) }
        }
        item { Spacer(Modifier.height(FAB_CLEARANCE)) }
    }
}

@Composable
private fun StrangerRow(p: NearbyPeer, onAdd: (String) -> Unit) {
    PeerRow(
        name = p.name,
        subtitle = listOfNotNull(linkLabel(p.links), shortId(p.hashHex))
            .joinToString(stringResource(R.string.nearby_label_separator)),
        avatar = { DashedAvatar() },
        action = {
            PillAction(
                label = stringResource(R.string.nearby_add),
                outlined = true,
                onClick = { onAdd(p.hashHex) },
            )
        },
        onClick = null,
    )
}

/** TASK-396: the "Contacts" pane — search by name over the durable list. */
@Composable
internal fun ContactsPane(
    contacts: Set<String>,
    blocked: Set<String>,
    nearby: List<NearbyPeer>,
    far: Set<String>,
    chats: List<ChatPreview>,
    onOpenChat: (String, String) -> Unit,
) {
    // Not saveable: a query is content (PlaintextUiStatePolicyTest).
    var query by remember { mutableStateOf("") }
    val rows = contactRows(contacts, blocked, nearby, far, chats, query)
    Column(modifier = Modifier.fillMaxSize()) {
        SearchField(query = query, onQuery = { query = it })
        LazyColumn(modifier = Modifier.weight(1f)) {
            if (rows.isEmpty()) {
                item {
                    val empty = (contacts - blocked).isEmpty()
                    Text(
                        stringResource(if (empty) R.string.nearby_contacts_empty else R.string.nearby_contacts_none_found),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 24.dp),
                    )
                }
            }
            items(rows, key = { it.hash }) { row ->
                ContactListRow(row = row, onClick = { onOpenChat(row.hash, row.name) })
            }
            item { Spacer(Modifier.height(FAB_CLEARANCE)) }
        }
    }
}

/** One contact with where it is; the Contacts pane and the "+" sheet of the chat list (TASK-455). */
@Composable
internal fun ContactListRow(row: ContactRow, onClick: () -> Unit) {
    PeerRow(
        name = row.name,
        subtitle = presenceLabel(row.presence),
        avatar = { Avatar(name = row.name, size = AVATAR) },
        action = null,
        onClick = onClick,
    )
}

@Composable
private fun presenceLabel(presence: Presence): String = when (presence) {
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

@Composable
private fun SearchField(query: String, onQuery: (String) -> Unit) {
    val label = stringResource(R.string.nearby_contacts_search)
    Row(
        modifier = Modifier
            .padding(start = 16.dp, end = 16.dp, bottom = 8.dp)
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clip(MinShapes.avatarTile)
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(MinIcons.Search, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
        Box(modifier = Modifier.weight(1f)) {
            if (query.isEmpty()) {
                Text(label, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyLarge, maxLines = 1)
            }
            BasicTextField(
                value = query,
                onValueChange = onQuery,
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onSurface),
                cursorBrush = SolidColor(MaterialTheme.minColors.accent),
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = label },
            )
        }
    }
}

/**
 * "Searching nearby": a still radar (artboard `Segmented`) and what the radios do.
 * TASK-395: [bleDown] — BLE is on but its radio did not come up; the hero says
 * so and opens the network settings, where the reason is named. TASK-450:
 * [bleOff] — the reason is Bluetooth switched off, and the tap asks to turn
 * it on.
 */
@Composable
private fun SearchHero(
    wifiOn: Boolean,
    bleOn: Boolean,
    bleDown: Boolean,
    bleOff: Boolean,
    onOpenNet: () -> Unit,
) {
    val off = !wifiOn && !bleOn
    val tappable = off || (bleOn && bleDown)
    Row(
        modifier = Modifier
            .padding(start = 16.dp, end = 16.dp, bottom = 8.dp)
            .fillMaxWidth()
            .clip(MinShapes.transportCard)
            .background(MaterialTheme.colorScheme.surface)
            .then(if (tappable) Modifier.clickable(role = Role.Button, onClick = onOpenNet) else Modifier)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Radar(color = if (off) MaterialTheme.minColors.text3 else MaterialTheme.minColors.accent)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                stringResource(if (off) R.string.nearby_hero_off_title else R.string.nearby_hero_title),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                stringResource(
                    when {
                        off -> R.string.nearby_hero_off_hint
                        bleOn && bleOff -> R.string.nearby_hero_ble_off
                        bleOn && bleDown -> R.string.nearby_hero_ble_down
                        wifiOn && bleOn -> R.string.nearby_hero_both
                        wifiOn -> R.string.nearby_hero_wifi
                        else -> R.string.nearby_hero_ble
                    },
                ),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

/** Two rings and a core; still on purpose — the list itself shows arrivals. */
@Composable
private fun Radar(color: Color) {
    Box(
        modifier = Modifier
            .size(56.dp)
            .drawBehind {
                val ring = 1.5.dp.toPx()
                drawCircle(color.copy(alpha = 0.28f), radius = size.minDimension / 2 - ring / 2, style = Stroke(ring))
                drawCircle(color.copy(alpha = 0.5f), radius = size.minDimension / 2 - 12.dp.toPx(), style = Stroke(ring))
                drawCircle(color, radius = size.minDimension / 2 - 23.dp.toPx())
            },
    )
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text.uppercase(),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.labelMedium,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp),
    )
}

@Composable
private fun PeerRow(
    name: String,
    subtitle: String?,
    avatar: @Composable () -> Unit,
    action: (@Composable () -> Unit)?,
    onClick: (() -> Unit)?,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        avatar()
        Column(modifier = Modifier.weight(1f)) {
            Text(
                name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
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
private fun PillAction(label: String, outlined: Boolean, onClick: () -> Unit) {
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
            .padding(horizontal = 14.dp),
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

/** A peer that is not a contact yet: an outline of a person in a dashed ring. */
@Composable
private fun DashedAvatar() {
    val ring = MaterialTheme.minColors.text3
    Box(
        modifier = Modifier
            .size(AVATAR)
            .drawBehind {
                val w = 1.5.dp.toPx()
                drawCircle(
                    ring,
                    radius = size.minDimension / 2 - w / 2,
                    center = Offset(size.width / 2, size.height / 2),
                    style = Stroke(w, pathEffect = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx()))),
                )
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(MinIcons.User, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(22.dp))
    }
}

private val AVATAR = 48.dp

@MinPreviews
@Composable
private fun NearbyPanePreview() {
    MinPreviewSurface {
        NearbyPane(
            split = NearbySplit(
                contacts = listOf(
                    NearbyPeer("a3f91c278e40aa01", "Аня", listOf(PeerLink.WIFI, PeerLink.BLE)),
                    NearbyPeer("b7c2d1e0f9a8b7c6", "Миша", listOf(PeerLink.BLE)),
                ),
                strangers = listOf(NearbyPeer("7c02e91a44d5bb02", "Pixel 7", listOf(PeerLink.WIFI))),
            ),
            wifiOn = true,
            bleOn = true,
            onOpenChat = { _, _ -> },
            onAdd = {},
            onOpenNet = {},
        )
    }
}

/** TASK-395: BLE is on, its radio is not running. */
@MinPreviews
@Composable
private fun NearbyPaneBleDownPreview() {
    MinPreviewSurface {
        NearbyPane(
            split = NearbySplit(contacts = emptyList(), strangers = emptyList()),
            wifiOn = true,
            bleOn = true,
            onOpenChat = { _, _ -> },
            onAdd = {},
            onOpenNet = {},
            bleDown = true,
        )
    }
}

@MinPreviews
@Composable
private fun ContactsPanePreview() {
    MinPreviewSurface {
        ContactsPane(
            contacts = setOf("a3f91c278e40aa01", "c1d2e3f4a5b6c7d8", "e9f8a7b6c5d4e3f2"),
            blocked = emptySet(),
            nearby = listOf(NearbyPeer("a3f91c278e40aa01", "Аня", listOf(PeerLink.BLE))),
            far = setOf("e9f8a7b6c5d4e3f2"),
            chats = listOf(
                ChatPreview("c1d2e3f4a5b6c7d8", "Екатерина Константинопольская", "", 1_700_000_000_000L, 0),
            ),
            onOpenChat = { _, _ -> },
        )
    }
}
