// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.ListSectionLabel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.ContactCardSheet
import org.min.android.ui.nearby.ContactListRow
import org.min.android.ui.nearby.ContactRow
import org.min.android.ui.nfc.CardSource
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-455: what "+" of the chat list opens, as in Telegram — the contact
 * list, where a tap opens the chat, under an "Add contact" row that opens the
 * same card sheet as the Nearby FAB ([CardSheetState.ADD_CONTACT]). The two
 * sheets replace each other; [onClose] closes whichever is up.
 */
@Composable
internal fun NewConversationFlow(
    contacts: List<ContactRow>,
    onClose: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
    onNewGroup: () -> Unit,
    onNewChannel: () -> Unit,
    onCardImported: (hash: String, source: CardSource) -> Unit,
    onAddContact: (hash: String) -> Unit,
    knownAs: (hash: String) -> String?,
) {
    var adding by remember { mutableStateOf(false) }
    if (adding) {
        ContactCardSheet(
            initial = CardSheetState.ADD_CONTACT,
            onDismiss = onClose,
            onOpenChat = onOpenChat,
            onCardImported = onCardImported,
            onAddContact = onAddContact,
            knownAs = knownAs,
        )
    } else {
        NewConversationSheet(
            contacts = contacts,
            onDismiss = onClose,
            onAdd = { adding = true },
            onOpenContact = onOpenChat,
            onNewGroup = onNewGroup,
            onNewChannel = onNewChannel,
        )
    }
}

/**
 * UX-unified, TASK-455: the bottom sheet of the chat-list FAB. A dumb
 * component: "Add contact" first, then — while [GROUPS_AND_CHANNELS_SHOWN]
 * is on — new group and new channel, then the contacts. With no contacts the
 * hint under "Add contact" leads to it too.
 *
 *  - `onNewGroup` — navigate to `Routes.GROUPS` (there the FAB →
 *    `CreateGroupDialog`).
 *  - `onNewChannel` — the create form on `Routes.CHANNEL_DISCOVERY`
 *    (TASK-556: straight to the form, no list in between).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NewConversationSheet(
    contacts: List<ContactRow>,
    onDismiss: () -> Unit,
    onAdd: () -> Unit,
    onOpenContact: (hash: String, name: String) -> Unit,
    onNewGroup: () -> Unit,
    onNewChannel: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        LazyColumn(contentPadding = PaddingValues(bottom = MinSpacing.s24)) {
            item(key = "title") {
                Text(
                    stringResource(R.string.new_conv_title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    // Same start inset as the rows below (20 dp), so the title lines up.
                    modifier = Modifier
                        .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s8)
                        .placeTag(ChatsPlace.NEW_CONV_TITLE),
                )
            }
            item(key = "add") {
                // TASK-676 (§1.5): the actions as settings rows on one card.
                SettingsGroup(modifier = Modifier.padding(bottom = MinSpacing.s4)) {
                    SettingsRow(
                        title = stringResource(R.string.nearby_add_contact),
                        subtitle = stringResource(R.string.new_conv_add_contact_sub),
                        icon = MinIcons.PersonAdd,
                        trailing = Trailing.Chevron,
                        onClick = onAdd,
                        modifier = Modifier.placeTag(ChatsPlace.NEW_CONV_ADD),
                    )
                    if (GROUPS_AND_CHANNELS_SHOWN) {
                        SettingsRow(
                            title = stringResource(R.string.new_conv_group_title),
                            subtitle = stringResource(R.string.new_conv_group_sub),
                            icon = MinIcons.Users,
                            trailing = Trailing.Chevron,
                            onClick = onNewGroup,
                            modifier = Modifier.placeTag(ChatsPlace.NEW_CONV_GROUP_CHANNEL),
                        )
                        SettingsRow(
                            title = stringResource(R.string.new_conv_channel_title),
                            subtitle = stringResource(R.string.new_conv_channel_sub),
                            icon = MinIcons.Megaphone,
                            trailing = Trailing.Chevron,
                            onClick = onNewChannel,
                        )
                    }
                }
            }
            if (contacts.isEmpty()) {
                item(key = "empty") {
                    Text(
                        stringResource(R.string.new_conv_no_contacts),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = MinDimens.touchTarget)
                            .clickable(role = Role.Button, onClick = onAdd)
                            .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s16)
                            .placeTag(ChatsPlace.NEW_CONV_EMPTY),
                    )
                }
            } else {
                item(key = "label") {
                    ListSectionLabel(
                        stringResource(R.string.new_conv_contacts),
                        count = contacts.size,
                        modifier = Modifier.placeTag(ChatsPlace.NEW_CONV_CONTACTS),
                    )
                }
            }
            items(contacts, key = { it.hash }) { row ->
                ContactListRow(row = row, onClick = { onOpenContact(row.hash, row.name) })
            }
        }
    }
}

@Composable
internal fun SheetOption(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = MinSpacing.s20, vertical = MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        Box(
            modifier = Modifier
                .size(MinDimens.rowTile)
                .clip(MinShapes.rowTile)
                .background(MaterialTheme.minColors.surface2),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(22.dp),
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
