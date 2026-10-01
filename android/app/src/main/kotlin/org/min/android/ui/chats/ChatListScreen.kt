// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import org.min.android.ui.components.searchKeys
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.ui.platform.LocalContext
import org.min.android.ui.components.rowStamp
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.dateAndTime
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.activity.compose.BackHandler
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.min.android.InviteUri
import org.min.android.R
import org.min.android.service.MsgSearchResult
import org.min.android.service.NodeViewModel
import org.min.android.service.PendingGroupInvite
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FabClearance
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.NoSearchResults
import org.min.android.ui.components.rememberSearch
import org.min.android.ui.components.ConfigIgnoredBanner
import org.min.android.ui.components.StatusChip
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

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
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    val feed by nodeVm.unifiedFeed.collectAsStateWithLifecycle()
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
    // MSGR-SEARCH: глобальный поиск по сообщениям. Пустой запрос ⇒ обычная
    // лента; иначе результаты.
    // `CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE`: строка запроса — это
    // пользовательский текст, и в `Bundle` ей нечего делать (разбор — у
    // `draft` в `ChatScreen`). Соседние `showNewChat` / `searchOpen` /
    // `folderIdx` остаются saveable сознательно: это флаги и индекс, а не
    // содержимое, и `showNewChat` обязан пережить уход в стороннюю
    // CaptureActivity.
    var searchQuery by remember { mutableStateOf("") }
    // UI-REDESIGN M1: search свёрнут под иконку (design-track); folder-tabs фильтр.
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    // TASK-190: Back closes the search before it leaves the app.
    BackHandler(enabled = searchOpen) {
        searchOpen = false
        searchQuery = ""
    }
    var folderIdx by rememberSaveable { mutableStateOf(0) }
    // Debounce: не дёргаем FFI на каждый символ (decode-on-query расшифровывает).
    val search = rememberSearch(searchQuery) { nodeVm.searchMessages(it) }
    val searchResults = search.hits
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
        MinDialog(
            onDismissRequest = { pendingInvite = null },
            title = { Text(stringResource(R.string.invite_accept_title)) },
            text = {
                Text(stringResource(R.string.invite_accept_body, inviterDisplay))
            },
            confirmButton = {
                DialogPrimaryButton(onClick = {
                    nodeVm.acceptInviteByQr(
                        invite.inviterHashHex,
                        invite.inviterKeyHex,
                        invite.groupIdHex,
                        invite.tokenHex,
                    )
                    pendingInvite = null
                }) {
                    Text(stringResource(R.string.invite_accept_confirm))
                }
            },
            dismissButton = {
                DialogGhostButton(onClick = { pendingInvite = null }) {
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
        // UI-REDESIGN M1: app-bar = заголовок + статус-чип слева, search справа.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, end = 6.dp, top = 8.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Text(
                    stringResource(R.string.chats_title),
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.displaySmall,
                )
                StatusChip(
                    // Бейдж «N вблизи» = announce-личности (как экран Nearby),
                    // НЕ transport-пиры: иначе «1 рядом» при пустом Nearby.
                    peerCount = ui.nearby.size,
                    onClick = { onTab("nearby") },
                )
            }
            IconButton(onClick = {
                searchOpen = !searchOpen
                if (!searchOpen) searchQuery = ""
            }) {
                Icon(
                    MinIcons.Search,
                    contentDescription = stringResource(R.string.search_hint),
                    tint = MaterialTheme.colorScheme.onBackground,
                )
            }
            // Единица 12: вход в «Избранное». Отдельная кнопка, а не строка
            // ленты: пустое «Избранное» в ленту не попадает (чата без
            // сообщений в истории нет), и завести его строкой ради
            // обнаружимости значило бы держать в списке чат, который у
            // большинства навсегда останется пустым.
            val savedTitle = stringResource(R.string.saved_title)
            ui.savedChatHash?.let { savedHash ->
                IconButton(onClick = { onOpenChat(savedHash, savedTitle) }) {
                    Icon(
                        MinIcons.Bookmark,
                        contentDescription = stringResource(R.string.saved_open),
                        tint = MaterialTheme.colorScheme.onBackground,
                    )
                }
            }
        }
        // `FFI-CONFIG-ERRORS-SWALLOWED`: узел поднялся на дефолтах, потому что
        // `config.toml` не разобрался. Место — сразу под шапкой главного
        // экрана: это состояние всего узла, а не отдельного чата, и молчать о
        // нём нельзя (решение автора 2026-09-01, вариант 3).
        ui.configFallback?.let { ConfigIgnoredBanner(it) }
        if (searchOpen) {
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
        }
        // Folder-tabs скрыты, когда активен режим результатов поиска.
        if (searchQuery.isBlank()) {
            ChatFolderTabs(
                selected = ChatFolder.entries[folderIdx],
                onSelect = { folderIdx = it.ordinal },
                counts = mapOf(
                    ChatFolder.All to feed.size,
                    ChatFolder.Direct to feed.count { it is FeedItem.Direct },
                    ChatFolder.Groups to feed.count { it is FeedItem.Group },
                    ChatFolder.Channels to feed.count { it is FeedItem.Channel },
                ),
            )
        }
        val filteredFeed = when (ChatFolder.entries[folderIdx]) {
            ChatFolder.All -> feed
            ChatFolder.Direct -> feed.filterIsInstance<FeedItem.Direct>()
            ChatFolder.Groups -> feed.filterIsInstance<FeedItem.Group>()
            ChatFolder.Channels -> feed.filterIsInstance<FeedItem.Channel>()
        }
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (searchQuery.isNotBlank()) {
                // MSGR-SEARCH: режим результатов. Каждое совпадение → открыть чат.
                if (searchResults.isEmpty()) {
                    NoSearchResults(search.pending, Modifier.fillMaxSize().padding(32.dp))
                } else {
                    val keys = remember(searchResults) {
                        searchKeys(searchResults) { "${it.peerHashHex}:${it.timeMs}:${it.mine}" }
                    }
                    LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = FabClearance) {
                        itemsIndexed(searchResults, key = { i, _ -> keys[i] }) { _, hit ->
                            SearchResultRow(
                                hit = hit,
                                onOpen = { onOpenChat(hit.peerHashHex, hit.peerName) },
                            )
                        }
                    }
                }
            } else if (!chatListHasRows(filteredFeed.size, ui.pendingGroupInvites.size, ui.refusedGroupInvites)) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        stringResource(R.string.chats_empty),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(32.dp),
                    )
                }
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = FabClearance) {
                    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: invitations
                    // nobody pinned are questions, not chats — the node has
                    // joined nothing yet. They sit at the top of the list and
                    // raise no notification, deliberately: otherwise a
                    // stranger would own the notification shade for the price
                    // of one message.
                    items(ui.pendingGroupInvites, key = { "invite:" + it.senderHex }) { invite ->
                        GroupInviteRow(
                            invite = invite,
                            onAnswer = { accept -> nodeVm.answerGroupInvite(invite.senderHex, accept) },
                        )
                    }
                    if (ui.refusedGroupInvites > 0L) {
                        item(key = "group-invites-refused") {
                            RefusedInvitesRow(
                                count = ui.refusedGroupInvites,
                                onClear = { nodeVm.clearRefusedGroupInvites() },
                            )
                        }
                    }
                    items(filteredFeed, key = { it.stableKey }) { item ->
                        when (item) {
                            is FeedItem.Direct -> DirectRow(
                                item = item,
                                // Единица 16: микро-аватар собеседника, если
                                // он его прислал (`min:avatar`).
                                photo = ui.peerAvatars[item.peerHashHex],
                                onOpen = { onOpenChat(item.peerHashHex, item.title) },
                                onTogglePin = {
                                    nodeVm.setChatPinned(item.stableKey, !item.pinned)
                                },
                                onRename = { newName ->
                                    nodeVm.setContactName(item.peerHashHex, newName)
                                },
                                onBlock = {
                                    nodeVm.setContactBlocked(item.peerHashHex, true)
                                },
                                onDelete = {
                                    nodeVm.forgetContact(item.peerHashHex)
                                },
                            )
                            is FeedItem.Group -> FeedRow(
                                item = item,
                                icon = MinIcons.Nearby,
                                onClick = { onOpenGroup(item.groupIdHex, item.title) },
                                onTogglePin = {
                                    nodeVm.setChatPinned(item.stableKey, !item.pinned)
                                },
                            )
                            is FeedItem.Channel -> FeedRow(
                                item = item,
                                icon = MinIcons.Chat,
                                onClick = { onOpenChannel(item.rosterIdHex, item.title) },
                                onTogglePin = {
                                    nodeVm.setChatPinned(item.stableKey, !item.pinned)
                                },
                            )
                        }
                    }
                }
            }
            FloatingActionButton(
                onClick = { showNewConv = true },
                shape = RoundedCornerShape(18.dp),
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

/**
 * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: one held invitation.
 *
 * Shows who actually sent it — that address is signature-verified — and, apart
 * from it, the owner the group claims, marked unverified. The two are separate
 * lines on purpose: before this the second was shown as if it were the first,
 * and a group fabricated in a friend's name appeared under his name.
 */
@Composable
private fun GroupInviteRow(
    invite: PendingGroupInvite,
    onAnswer: (Boolean) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        Text(
            stringResource(R.string.group_invite_offered_title, invite.senderHex.take(8)),
            style = MaterialTheme.typography.bodyLarge,
        )
        if (invite.ownerUnverified) {
            Text(
                stringResource(
                    R.string.group_invite_offered_owner_unverified,
                    invite.ownerDestHex.take(8),
                ),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Row {
            TextButton(onClick = { onAnswer(true) }) {
                Text(stringResource(R.string.group_invite_offered_accept))
            }
            TextButton(onClick = { onAnswer(false) }) {
                Text(stringResource(R.string.group_invite_offered_decline))
            }
        }
    }
}

/**
 * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the one aggregate line for
 * invitations the queue had no room for. A count, not rows — showing them as
 * rows is exactly what a flood would want.
 */
@Composable
private fun RefusedInvitesRow(count: Long, onClear: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            stringResource(R.string.group_invites_refused, count),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.weight(1f),
        )
        TextButton(onClick = onClear) {
            Text(stringResource(R.string.group_invites_refused_clear))
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun DirectRow(
    item: FeedItem.Direct,
    photo: ByteArray?,
    onOpen: () -> Unit,
    onTogglePin: () -> Unit,
    onRename: (String) -> Unit,
    onBlock: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }
    var renameOpen by remember { mutableStateOf(false) }
    var deleteOpen by remember { mutableStateOf(false) }
    var blockOpen by remember { mutableStateOf(false) }
    if (blockOpen) {
        // TASK-190: blocking hides the chat, so it is asked like Delete.
        ConfirmStopDialog(
            title = stringResource(R.string.chat_block_dialog_title, item.title),
            body = stringResource(R.string.chat_block_dialog_body),
            confirmLabel = stringResource(R.string.chat_block_contact),
            onConfirm = {
                blockOpen = false
                onBlock()
            },
            onDismiss = { blockOpen = false },
        )
    }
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
    if (deleteOpen) {
        MinDialog(
            onDismissRequest = { deleteOpen = false },
            title = { Text(stringResource(R.string.chat_delete_dialog_title)) },
            text = { Text(stringResource(R.string.chat_delete_dialog_body, item.title)) },
            confirmButton = {
                DialogPrimaryButton(stop = true, onClick = {
                    deleteOpen = false
                    onDelete()
                }) {
                    Text(stringResource(R.string.chat_delete_confirm))
                }
            },
            dismissButton = {
                DialogGhostButton(onClick = { deleteOpen = false }) {
                    Text(stringResource(R.string.chat_delete_cancel))
                }
            },
        )
    }
    Box {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .combinedClickable(
                    onClick = onOpen,
                    onLongClickLabel = stringResource(R.string.chat_row_actions),
                    onLongClick = { menuOpen = true },
                )
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Avatar(name = item.title, size = 46.dp, photo = photo)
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
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (item.pinned) PinMark()
                val time = formatChatTime(item.lastActivityMs)
                if (time.isNotEmpty()) {
                    Text(
                        time,
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
                if (item.unread > 0) {
                    // TASK-190: capped, and read out as words, not a bare number.
                    val unreadDesc = pluralStringResource(R.plurals.chat_unread_cd, item.unread, item.unread)
                    Box(
                        modifier = Modifier
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.primary)
                            .padding(horizontal = 7.dp, vertical = 2.dp)
                            .clearAndSetSemantics { contentDescription = unreadDesc },
                    ) {
                        Text(
                            unreadBadge(item.unread),
                            color = MaterialTheme.colorScheme.onPrimary,
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                }
            }
        }
        DropdownMenu(
            expanded = menuOpen,
            onDismissRequest = { menuOpen = false },
        ) {
            PinMenuItem(
                pinned = item.pinned,
                onClick = {
                    menuOpen = false
                    onTogglePin()
                },
            )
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
                    blockOpen = true
                },
            )
            DropdownMenuItem(
                text = { Text(stringResource(R.string.chat_delete_contact)) },
                onClick = {
                    menuOpen = false
                    deleteOpen = true
                },
            )
        }
    }
}

/**
 * UX-unified: общий рендер для group/channel FeedItem. Type-иконка — слева,
 * квадратный bg с rounded corners, чтобы отличаться от круглого Avatar
 * у 1:1.
 *
 * Единица 11: long-press появился и здесь — ровно с одним пунктом,
 * закреплением. Rename/block по-прежнему живут внутри detail-экранов;
 * закрепление — свойство ЛЕНТЫ, а не собеседника, и группа с каналом
 * стоят в той же ленте, что 1:1.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FeedRow(
    item: FeedItem,
    icon: ImageVector,
    onClick: () -> Unit,
    onTogglePin: () -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }
    // UI-TELEGRAM-POLISH-V1: прототип тонирует тайл канала «покоем» (idle,
    // teal) в отличие от группы (accent) — avatar(…, {tile:'megaphone',
    // idle:true}) vs avatar(…, {tile:'users'}) в app.js.
    val tone = if (item is FeedItem.Channel) MaterialTheme.minColors.idle else MaterialTheme.colorScheme.primary
    Box {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.background)
                .combinedClickable(
                    onClick = onClick,
                    onLongClickLabel = stringResource(R.string.chat_row_actions),
                    onLongClick = { menuOpen = true },
                )
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(46.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(tone.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = tone,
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
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (item.pinned) PinMark()
                val time = formatChatTime(item.lastActivityMs)
                if (time.isNotEmpty()) {
                    Text(
                        time,
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
        }
        DropdownMenu(
            expanded = menuOpen,
            onDismissRequest = { menuOpen = false },
        ) {
            PinMenuItem(
                pinned = item.pinned,
                onClick = {
                    menuOpen = false
                    onTogglePin()
                },
            )
        }
    }
}

/**
 * Единица 11: один пункт меню на все три вида чатов. Текст переключается
 * («Закрепить» ↔ «Открепить») — отдельного индикатора состояния в меню
 * нет, состояние читается по строке, которую пункт предлагает сделать.
 */
@Composable
private fun PinMenuItem(pinned: Boolean, onClick: () -> Unit) {
    DropdownMenuItem(
        text = {
            Text(
                stringResource(if (pinned) R.string.chat_unpin else R.string.chat_pin),
            )
        },
        onClick = onClick,
    )
}

/** Единица 11: метка «закреплён» в правой колонке строки ленты. */
@Composable
private fun PinMark() {
    Icon(
        MinIcons.Pin,
        contentDescription = stringResource(R.string.chat_pinned_cd),
        tint = MaterialTheme.minColors.text2,
        modifier = Modifier.size(14.dp),
    )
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
                    dateAndTime(LocalContext.current, hit.timeMs, System.currentTimeMillis()),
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
    MinDialog(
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
            DialogPrimaryButton(onClick = { onConfirm(input.trim()) }) {
                Text(stringResource(R.string.chat_rename_save))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.chat_rename_cancel))
            }
        },
    )
}

/**
 * UI-REDESIGN M1: правый таймстамп строки чата (Telegram-style). Сегодня →
 * время, иначе → дата (TASK-190: по настройкам телефона, с годом, если он не
 * текущий). 0/неизвестно → пусто (group/channel без активности).
 */
@Composable
private fun formatChatTime(ms: Long): String {
    val context = LocalContext.current
    val clock = rememberClockFormat()
    if (ms <= 0L) return ""
    return rowStamp(context, clock, ms, System.currentTimeMillis())
}

@MinPreviews
@Composable
private fun DirectRowPreview() {
    MinPreviewSurface {
        androidx.compose.foundation.layout.Column {
            DirectRow(
                item = FeedItem.Direct(
                    peerHashHex = "a1b2c3d4",
                    title = "Анна",
                    subtitle = "Увидимся у метро",
                    lastActivityMs = 0L,
                    unread = 2,
                    pinned = true,
                ),
                photo = null,
                onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
            )
            DirectRow(
                item = FeedItem.Direct(
                    peerHashHex = "e5f6a7b8",
                    title = "Константин Константинопольский из соседнего двора",
                    subtitle = "Очень длинное последнее сообщение, которое не помещается в одну строку списка",
                    lastActivityMs = 0L,
                    unread = 0,
                ),
                photo = null,
                onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
            )
        }
    }
}

/**
 * Whether the chat list has anything to show (TASK-190). Group invitations
 * sit above the feed, so an empty feed with pending or refused invitations
 * still shows the list — a newcomer's first invitation arrives exactly then.
 */
internal fun chatListHasRows(feedSize: Int, pendingInvites: Int, refusedInvites: Long): Boolean =
    feedSize > 0 || pendingInvites > 0 || refusedInvites > 0L

/** TASK-190: the unread badge stops growing at [UNREAD_BADGE_CAP]. */
internal fun unreadBadge(count: Int): String =
    if (count > UNREAD_BADGE_CAP) "$UNREAD_BADGE_CAP+" else count.toString()

private const val UNREAD_BADGE_CAP = 99
