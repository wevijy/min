package org.min.android.ui.chats

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.InviteUri
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.NetworkBanner
import org.min.android.ui.theme.minColors

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ChatListScreen(
    nodeVm: NodeViewModel,
    current: String,
    onTab: (String) -> Unit,
    onOpenChat: (String, String) -> Unit,
) {
    val ui by nodeVm.state.collectAsState()
    // rememberSaveable: scan-QR уводит в внешнюю CaptureActivity → под
    // «Don't keep activities»/memory-pressure MainActivity пересоздаётся;
    // диалог обязан переоткрыться, чтобы re-registered launcher принял
    // re-delivered scan-результат (ActivityResultRegistry переживает recreate).
    var showNewChat by rememberSaveable { mutableStateOf(false) }
    // F10 S4b: pending invite, requires user confirmation перед accept'ом.
    var pendingInvite by remember { mutableStateOf<InviteUri?>(null) }
    if (showNewChat) {
        NewChatDialog(
            onDismiss = { showNewChat = false },
            onConfirm = { hash, name, verified ->
                showNewChat = false
                // Непустое имя — сохранить alias (пустое НЕ затирает уже
                // сохранённое). Открыть с резолвом: имя > alias > hex.
                if (name.isNotBlank()) nodeVm.setContactName(hash, name)
                // MSGR-VERIFY: QR-скан при личной встрече = trusted →
                // авто-подтверждение идентичности (advisor).
                if (verified) nodeVm.setContactVerified(hash, true)
                onOpenChat(hash, name.ifBlank { nodeVm.contactName(hash) ?: hash.take(8) })
            },
            onAcceptInvite = { invite ->
                showNewChat = false
                pendingInvite = invite
            },
        )
    }
    pendingInvite?.let { invite ->
        val inviterDisplay = nodeVm.contactName(invite.inviterHashHex)
            ?: invite.inviterHashHex.take(8)
        AlertDialog(
            onDismissRequest = { pendingInvite = null },
            title = { Text(stringResource(R.string.invite_accept_title)) },
            text = {
                Text(stringResource(R.string.invite_accept_body, inviterDisplay))
            },
            confirmButton = {
                TextButton(onClick = {
                    nodeVm.acceptInviteByQr(invite.inviterHashHex, invite.tokenHex)
                    pendingInvite = null
                }) {
                    Text(stringResource(R.string.invite_accept_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingInvite = null }) {
                    Text(stringResource(R.string.invite_accept_cancel))
                }
            },
        )
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                stringResource(R.string.chats_title),
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.displaySmall,
            )
            Icon(
                MinIcons.Search,
                contentDescription = stringResource(R.string.newchat_title),
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .size(22.dp)
                    .clickable { showNewChat = true },
            )
        }
        NetworkBanner(peerCount = ui.peers.size)
        if (ui.chats.isEmpty()) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Text(
                    stringResource(R.string.nearby_empty),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(32.dp),
                )
            }
        } else {
            // MSGR-BLOCK: фильтруем заблокированные превью.
            val visibleChats = remember(ui.chats, ui.blocked) {
                ui.chats.filterNot { ui.blocked.contains(it.peerHashHex) }
            }
            LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth()) {
                items(visibleChats, key = { it.peerHashHex }) { c ->
                    var menuOpen by remember { mutableStateOf(false) }
                    var renameOpen by remember { mutableStateOf(false) }
                    if (renameOpen) {
                        RenameContactDialog(
                            currentName = c.name,
                            onDismiss = { renameOpen = false },
                            onConfirm = { newName ->
                                renameOpen = false
                                nodeVm.setContactName(c.peerHashHex, newName)
                            },
                        )
                    }
                    Box {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .combinedClickable(
                                    onClick = { onOpenChat(c.peerHashHex, c.name) },
                                    onLongClick = { menuOpen = true },
                                )
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Avatar(name = c.name, size = 46.dp)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    c.name,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    style = MaterialTheme.typography.titleMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    c.lastText.ifBlank { "—" },
                                    color = MaterialTheme.minColors.text2,
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (c.unread > 0) {
                                Box(
                                    modifier = Modifier
                                        .clip(CircleShape)
                                        .background(MaterialTheme.colorScheme.primary)
                                        .padding(horizontal = 7.dp, vertical = 2.dp),
                                ) {
                                    Text(
                                        c.unread.toString(),
                                        color = MaterialTheme.colorScheme.onPrimary,
                                        style = MaterialTheme.typography.labelSmall,
                                    )
                                }
                            }
                        }
                        DropdownMenu(
                            expanded = menuOpen,
                            onDismissRequest = { menuOpen = false },
                        ) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.chat_rename_contact)) },
                                onClick = {
                                    menuOpen = false
                                    renameOpen = true
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.chat_block_contact)) },
                                onClick = {
                                    menuOpen = false
                                    nodeVm.setContactBlocked(c.peerHashHex, true)
                                },
                            )
                        }
                    }
                }
            }
        }
        BottomTabBar(current = current, onTab = onTab)
    }
}

/**
 * UX-D: переименовать сохранённый alias контакта. Пустое имя (blank после
 * trim) удаляет запись (см. [org.min.android.ContactStore.setName]) —
 * чат вернётся к live-nearby имени либо hex-заглушке.
 */
@Composable
private fun RenameContactDialog(
    currentName: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var input by remember { mutableStateOf(currentName) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.chat_rename_dialog_title)) },
        text = {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it.take(64) },
                singleLine = true,
                placeholder = { Text(stringResource(R.string.chat_rename_hint)) },
            )
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(input.trim()) }) {
                Text(stringResource(R.string.chat_rename_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.chat_rename_cancel))
            }
        },
    )
}
