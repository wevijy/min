package org.min.android.ui.chats

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.InviteUri
import org.min.android.R
import org.min.android.service.MsgSearchResult
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.NetworkBanner
import org.min.android.ui.theme.minColors

/**
 * UX-unified: Telegram-style главный экран. Один LazyColumn,
 * показывающий 1:1 чаты + MLS-группы + каналы/roster-группы,
 * отсортированные по последней активности. New-conversation FAB
 * открывает [NewConversationSheet] с тремя вариантами.
 *
 * Routing: тап по элементу маршрутизируется наружу через
 * соответствующий callback ([onOpenChat] / [onOpenGroup] /
 * [onOpenChannel]).
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ChatListScreen(
    nodeVm: NodeViewModel,
    current: String,
    onTab: (String) -> Unit,
    onOpenChat: (String, String) -> Unit,
    onOpenGroup: (String, String) -> Unit,
    onOpenChannel: (String, String) -> Unit,
    onOpenRosters: () -> Unit,
    onOpenGroups: () -> Unit,
) {
    val ui by nodeVm.state.collectAsState()
    val feed by nodeVm.unifiedFeed.collectAsState()
    // rememberSaveable: scan-QR уводит в внешнюю CaptureActivity → под
    // «Don't keep activities»/memory-pressure MainActivity пересоздаётся;
    // диалог обязан переоткрыться, чтобы re-registered launcher принял
    // re-delivered scan-результат (ActivityResultRegistry переживает recreate).
    var showNewChat by rememberSaveable { mutableStateOf(false) }
    // UX-unified: bottom-sheet для FAB. Не saveable — пересоздание ничего
    // не теряет (внутри только три кнопки).
    var showNewConv by remember { mutableStateOf(false) }
    // F10 S4b: pending invite, requires user confirmation перед accept'ом.
    var pendingInvite by remember { mutableStateOf<InviteUri?>(null) }
    // MSGR-SEARCH: глобальный поиск по сообщениям. rememberSaveable — переживает
    // recreate (поворот/scan-QR). Пустой запрос ⇒ обычная лента; иначе результаты.
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var searchResults by remember { mutableStateOf<List<MsgSearchResult>>(emptyList()) }
    // Debounce: не дёргаем FFI на каждый символ (decode-on-query расшифровывает).
    LaunchedEffect(searchQuery) {
        val q = searchQuery.trim()
        if (q.isBlank()) {
            searchResults = emptyList()
        } else {
            kotlinx.coroutines.delay(250)
            searchResults = nodeVm.searchMessages(q)
        }
    }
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
                // FT-1: QR несёт только dest_hash (без pub-ключа). Bootstrap
                // identity-обмена (self-announce + PathRequest), чтобы первое
                // сообщение QR-контакту не парк'илось в MISS и получатель мог
                // верифицировать наши входящие. Manual-hash тоже резолвим —
                // тот же MISS-риск, что и QR.
                nodeVm.resolveContact(hash)
                onOpenChat(hash, name.ifBlank { nodeVm.contactName(hash) ?: hash.take(8) })
            },
            onAcceptInvite = { invite ->
                showNewChat = false
                pendingInvite = invite
            },
        )
    }
    if (showNewConv) {
        NewConversationSheet(
            onDismiss = { showNewConv = false },
            onNewChat = {
                showNewConv = false
                showNewChat = true
            },
            onNewGroup = {
                showNewConv = false
                onOpenGroups()
            },
            onNewChannel = {
                showNewConv = false
                onOpenRosters()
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
        }
        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp),
            singleLine = true,
            placeholder = { Text(stringResource(R.string.search_hint)) },
            leadingIcon = {
                Icon(Icons.Default.Search, contentDescription = null)
            },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { searchQuery = "" }) {
                        Icon(
                            Icons.Default.Close,
                            contentDescription = stringResource(R.string.search_clear),
                        )
                    }
                }
            },
        )
        NetworkBanner(peerCount = ui.peers.size)
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (searchQuery.isNotBlank()) {
                // MSGR-SEARCH: режим результатов. Каждое совпадение → открыть чат.
                if (searchResults.isEmpty()) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text(
                            stringResource(R.string.search_no_results),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(32.dp),
                        )
                    }
                } else {
                    LazyColumn(modifier = Modifier.fillMaxSize()) {
                        items(searchResults, key = { "${it.peerHashHex}:${it.timeMs}:${it.mine}" }) { hit ->
                            SearchResultRow(
                                hit = hit,
                                onOpen = { onOpenChat(hit.peerHashHex, hit.peerName) },
                            )
                        }
                    }
                }
            } else if (feed.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        stringResource(R.string.chats_empty),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(32.dp),
                    )
                }
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(feed, key = { it.stableKey }) { item ->
                        when (item) {
                            is FeedItem.Direct -> DirectRow(
                                item = item,
                                onOpen = { onOpenChat(item.peerHashHex, item.title) },
                                onRename = { newName ->
                                    nodeVm.setContactName(item.peerHashHex, newName)
                                },
                                onBlock = {
                                    nodeVm.setContactBlocked(item.peerHashHex, true)
                                },
                            )
                            is FeedItem.Group -> FeedRow(
                                item = item,
                                icon = MinIcons.Nearby,
                                onClick = { onOpenGroup(item.groupIdHex, item.title) },
                            )
                            is FeedItem.Channel -> FeedRow(
                                item = item,
                                icon = MinIcons.Chat,
                                onClick = { onOpenChannel(item.rosterIdHex, item.title) },
                            )
                        }
                    }
                }
            }
            FloatingActionButton(
                onClick = { showNewConv = true },
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(20.dp),
            ) {
                Icon(
                    Icons.Default.Add,
                    contentDescription = stringResource(R.string.new_conv_title),
                )
            }
        }
        BottomTabBar(current = current, onTab = onTab)
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun DirectRow(
    item: FeedItem.Direct,
    onOpen: () -> Unit,
    onRename: (String) -> Unit,
    onBlock: () -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }
    var renameOpen by remember { mutableStateOf(false) }
    if (renameOpen) {
        RenameContactDialog(
            currentName = item.title,
            onDismiss = { renameOpen = false },
            onConfirm = { newName ->
                renameOpen = false
                onRename(newName)
            },
        )
    }
    Box {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .combinedClickable(
                    onClick = onOpen,
                    onLongClick = { menuOpen = true },
                )
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Avatar(name = item.title, size = 46.dp)
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    item.title,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    item.subtitle.ifBlank { "—" },
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (item.unread > 0) {
                Box(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary)
                        .padding(horizontal = 7.dp, vertical = 2.dp),
                ) {
                    Text(
                        item.unread.toString(),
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
                    onBlock()
                },
            )
        }
    }
}

/**
 * UX-unified: общий рендер для group/channel FeedItem. Без long-press
 * меню (rename/block — внутри своих detail-экранов). Type-иконка — слева,
 * квадратный bg с rounded corners, чтобы отличаться от круглого Avatar
 * у 1:1.
 */
@Composable
private fun FeedRow(
    item: FeedItem,
    icon: ImageVector,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.background)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            modifier = Modifier
                .size(46.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(24.dp),
            )
        }
        Column(
            modifier = Modifier.weight(1f),
        ) {
            Text(
                item.title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                item.subtitle.ifBlank { "—" },
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/**
 * MSGR-SEARCH: строка результата поиска. Аватар чата + имя + дата, под ним —
 * текст совпавшего сообщения (с префиксом «Вы:» для исходящих). Тап открывает
 * соответствующий чат.
 */
@Composable
private fun SearchResultRow(
    hit: MsgSearchResult,
    onOpen: () -> Unit,
) {
    val snippet = if (hit.mine) {
        stringResource(R.string.search_you_prefix) + " " + hit.text
    } else {
        hit.text
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onOpen)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Avatar(name = hit.peerName, size = 46.dp)
        Column(modifier = Modifier.weight(1f)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    hit.peerName,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Text(
                    java.text.SimpleDateFormat("dd.MM HH:mm", java.util.Locale.getDefault())
                        .format(java.util.Date(hit.timeMs)),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            Text(
                snippet,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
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
