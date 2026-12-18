// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.semantics.Role
import org.min.android.ui.components.MinTextField
import androidx.activity.compose.BackHandler
import org.min.android.ui.theme.MinSpacing
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.tooling.preview.PreviewParameter
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.IN_TRANSIT
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.deliveryIcon
import org.min.android.ui.chat.statusWords
import org.min.android.service.MsgSearchResult
import org.min.android.service.NodeUiState
import org.min.android.service.photoOf
import org.min.android.service.NodeViewModel
import org.min.android.service.PendingGroupInvite
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.ConfigIgnoredBanner
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinSearchField
import org.min.android.ui.components.fabClearance
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SheetAction
import org.min.android.ui.components.NoSearchResults
import org.min.android.ui.components.SearchMoreLine
import org.min.android.ui.components.dateAndTime
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.rememberSearch
import org.min.android.ui.components.rowStamp
import org.min.android.ui.components.searchKeys
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.ContactCardSheet
import org.min.android.ui.draft.DirectDrafts
import org.min.android.ui.nearby.contactRows
import org.min.android.ui.takeWithoutSplitting
import org.min.android.ui.theme.LongTextProvider
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinHapticPlayer
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.minItemMotion
import org.min.android.ui.theme.rememberRowMoves
import org.min.android.ui.theme.softFill
import org.min.android.ui.theme.rememberMinHaptics
import org.min.android.uri.InviteUri
import uniffi.min_ffi.SearchCursor

/**
 * UX-unified: a Telegram-style main screen. One LazyColumn
 * showing 1:1 chats + MLS groups + channels / roster groups,
 * sorted by last activity. The new-conversation FAB
 * opens [NewConversationFlow]: the contacts and "Add contact" (TASK-455).
 *
 * Routing: a tap on an item is routed outwards through the
 * matching callback ([onOpenChat] / [onOpenGroup] /
 * [onOpenChannel]).
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ChatListScreen(
    nodeVm: NodeViewModel,
    onOpenChat: (String, String) -> Unit,
    onOpenGroup: (String, String) -> Unit,
    onOpenChannel: (String, String) -> Unit,
    onNewChannel: () -> Unit,
    onOpenGroups: () -> Unit,
    // TASK-656: the height of the tab bar floating over the bottom of this screen.
    barHeight: Dp = 0.dp,
) {
    val ui by nodeVm.state.collectAsStateWithLifecycle()
    val feed by nodeVm.unifiedFeed.collectAsStateWithLifecycle()
    // TASK-673: the long-press peek of a chat row.
    val peekSource = rememberChatPeek(nodeVm)
    // TASK-572: the drafts are read as the list shows, the store unlocked by
    // then; a chat left with one keeps the map in step itself.
    val appCtx = LocalContext.current.applicationContext
    LaunchedEffect(Unit) { (appCtx as? MinApp)?.let { DirectDrafts.refresh(it) } }
    // TASK-677: the row's ✓✓ follows the bubble's switch (ChatScreen's `showRead`).
    val showRead = (appCtx as? MinApp)?.let { it.interfaceStore.showRead && it.sendReadReceipts } ?: true
    // rememberSaveable: the scan-QR hands off to an external CaptureActivity → under
    // "Don't keep activities" / memory pressure MainActivity is recreated;
    // the dialog must reopen so that the re-registered launcher accepts the
    // re-delivered scan result (ActivityResultRegistry survives the recreate).
    // TASK-455: nothing opens it since "+" lists the contacts. Kept, not deleted:
    // NewChatDialog is the only scanner of a group-invite QR (`min://invite`),
    // and groups are paused, not gone (GROUPS_AND_CHANNELS_SHOWN).
    var showNewChat by rememberSaveable { mutableStateOf(false) }
    // UX-unified: bottom sheet for the FAB. Not saveable — recreation loses nothing
    // (a contact list and the card sheet, nothing typed).
    var showNewConv by remember { mutableStateOf(false) }
    // F10 S4b: pending invite, requires user confirmation before accept.
    var pendingInvite by remember { mutableStateOf<InviteUri?>(null) }
    // TASK-396: the new-chat scanner saw a contact-card frame; TASK-676: the
    // empty list's "Add contact" opens the same sheet on "Show".
    var cardSheet by remember { mutableStateOf<CardSheetState?>(null) }
    // MSGR-SEARCH: global search over messages. An empty query ⇒ the normal
    // feed; otherwise the results.
    // `CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE`: the query string is user text, and
    // a `Bundle` has no business with it (the analysis is in
    // `draft` in `ChatScreen`). The neighbouring `showNewChat` / `searchOpen` /
    // `folderIdx` stay saveable on purpose: they are flags and an index, not
    // content, and `showNewChat` must survive leaving for an external
    // CaptureActivity.
    var searchQuery by remember { mutableStateOf("") }
    // UI-REDESIGN M1: search collapsed under an icon (design track); the folder-tabs filter.
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    // TASK-190: Back closes the search before it leaves the app.
    BackHandler(enabled = searchOpen) {
        searchOpen = false
        searchQuery = ""
    }
    var folderIdx by rememberSaveable { mutableStateOf(0) }
    // Debounce: do not call the FFI on every character (decode-on-query decrypts).
    val search = rememberSearch(searchQuery) { q, cursor: SearchCursor? -> nodeVm.messaging.searchMessages(q, cursor) }
    val searchResults = search.hits
    if (showNewChat) {
        NewChatDialog(
            onDismiss = { showNewChat = false },
            onConfirm = { hash, name, verified ->
                showNewChat = false
                // A non-empty name — keep the alias (an empty one does NOT overwrite an already
                // saved one). Open with resolution: name > alias > hex.
                if (name.isNotBlank()) nodeVm.contacts.setContactName(hash, name)
                // MSGR-VERIFY: a QR scan at a personal meeting = trusted →
                // automatic identity confirmation (advisor).
                if (verified) nodeVm.contacts.setContactVerified(hash, true)
                // FT-1: the QR carries only dest_hash (no public key). Bootstrap of the
                // identity exchange (self-announce + PathRequest), so that the first
                // message to a QR contact is not parked in MISS and the recipient can
                // verify our incoming messages. A manual hash is resolved too —
                // the same MISS risk as with the QR.
                nodeVm.signals.resolveContact(hash)
                onOpenChat(hash, name.ifBlank { nodeVm.contacts.contactName(hash) ?: hash.take(8) })
            },
            onAcceptInvite = { invite ->
                showNewChat = false
                pendingInvite = invite
            },
            onScanCard = {
                showNewChat = false
                cardSheet = CardSheetState(CardSheetMode.SCAN)
            },
        )
    }
    cardSheet?.let { opened ->
        CardSheet(initial = opened, nodeVm = nodeVm, onClose = { cardSheet = null }, onOpenChat = onOpenChat)
    }
    if (showNewConv) {
        // TASK-455: "+" lists the contacts and adds one through the Nearby card
        // sheet; it no longer opens NewChatDialog.
        NewConversationFlow(
            contacts = contactRows(ui.contacts, ui.blocked, ui.nearby, ui.farContacts, ui.chats, query = ""),
            onClose = { showNewConv = false },
            onOpenChat = { hash, name ->
                showNewConv = false
                onOpenChat(hash, name)
            },
            onCardImported = nodeVm.contacts::addIntroducedChat,
            onAddContact = nodeVm.contacts::addContact,
            knownAs = nodeVm.contacts::knownAs,
            onNewGroup = {
                showNewConv = false
                onOpenGroups()
            },
            onNewChannel = {
                showNewConv = false
                onNewChannel()
            },
        )
    }
    pendingInvite?.let { invite ->
        val inviterDisplay = nodeVm.contacts.contactName(invite.inviterHashHex)
            ?: invite.inviterHashHex.take(8)
        MinDialog(
            onDismissRequest = { pendingInvite = null },
            title = { Text(stringResource(R.string.invite_accept_title), Modifier.placeTag(ChatsPlace.GROUP_INVITE_DIALOG)) },
            text = {
                Text(stringResource(R.string.invite_accept_body, inviterDisplay))
            },
            confirmButton = {
                DialogPrimaryButton(onClick = {
                    nodeVm.groups.acceptInviteByQr(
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
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        val savedTitle = stringResource(R.string.saved_title)
        ChatListHeader(
            searchOpen = searchOpen,
            query = searchQuery,
            onQuery = { searchQuery = it },
            onOpenSearch = { searchOpen = true },
            onCloseSearch = {
                searchOpen = false
                searchQuery = ""
            },
            onOpenSaved = ui.savedChatHash?.let { savedHash -> { onOpenChat(savedHash, savedTitle) } },
        )
        // `FFI-CONFIG-ERRORS-SWALLOWED`: the node came up on defaults, because
        // `config.toml` did not parse. The place is right under the header of the main
        // screen: this is the state of the whole node, not of a single chat, and it must not be
        // silent about it (the decision 2026-09-01, option 3).
        ui.configFallback?.let { ConfigIgnoredBanner(it) }
        // TASK-455: a saved index of a hidden folder falls back to "All".
        // TASK-676 (decision 1): no tabs at all while every chat is personal.
        val folders = chatFolders()
        val tabs = folderTabsShown(feed)
        val folder = if (tabs) shownFolder(folderIdx, folders) else ChatFolder.All
        // Folder tabs are hidden while the search-results mode is active.
        if (tabs && searchQuery.isBlank()) {
            ChatFolderTabs(
                selected = folder,
                onSelect = { folderIdx = it.ordinal },
                folders = folders,
                counts = folderUnreadCounts(feed),
            )
        }
        val filteredFeed = feed.inFolder(folder)
        val invites = shownGroupInvites(ui.pendingGroupInvites, ui.refusedGroupInvites)
        // TASK-644: the list runs under the tab bar, whose glass blurs it.
        // TASK-656: the bar and its glass belong to the tab pager around this
        // screen ([org.min.android.navigation.MainTabs]); [barHeight] is its height.
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            val mode = when {
                searchQuery.isNotBlank() -> FeedMode.SEARCH
                !chatListHasRows(filteredFeed.size, invites.pending.size, invites.refused) -> FeedMode.EMPTY
                else -> FeedMode.FEED
            }
            AnimatedContent(mode, Modifier.fillMaxSize(), transitionSpec = { MinMotion.contentSwap() }, label = "chat-list") { shown ->
                if (shown == FeedMode.SEARCH) {
                    // MSGR-SEARCH: results mode. Each match → open the chat.
                    if (searchResults.isEmpty()) {
                        NoSearchResults(
                            search,
                            Modifier.fillMaxSize().padding(bottom = barHeight).padding(MinSpacing.s32).placeTag(ChatsPlace.SEARCH_NOTHING),
                        )
                    } else {
                        val keys = remember(searchResults) {
                            searchKeys(searchResults) { "${it.peerHashHex}:${it.timeMs}:${it.mine}" }
                        }
                        LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = fabClearance(barHeight)) {
                            itemsIndexed(searchResults, key = { i, _ -> keys[i] }) { _, hit ->
                                SearchResultRow(
                                    hit = hit,
                                    onOpen = { onOpenChat(hit.peerHashHex, hit.peerName) },
                                )
                            }
                            item(key = "search-more") {
                                Box(Modifier.placeTag(ChatsPlace.SEARCH_MORE)) { SearchMoreLine(search) }
                            }
                        }
                    }
                } else if (shown == FeedMode.EMPTY) {
                    // TASK-676 (1.2, P6): the action under the hand, not a sentence naming "+".
                    // TASK-690/570: and whether anyone with Min is nearby.
                    ChatsEmptyLanding(
                        line = landingLine(nearbyDevices(ui)),
                        onAddContact = { cardSheet = CardSheetState.ADD_CONTACT },
                        modifier = Modifier.padding(top = MinSpacing.s32).placeTag(ChatsPlace.EMPTY_STATE),
                    )
                } else {
                    val moves = rememberRowMoves(filteredFeed.map { it.stableKey })
                    LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = fabClearance(barHeight)) {
                        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: invitations
                        // nobody pinned are questions, not chats — the node has
                        // joined nothing yet. They sit at the top of the list and
                        // raise no notification, deliberately: otherwise a
                        // stranger would own the notification shade for the price
                        // of one message.
                        groupInviteItems(
                            invites = invites,
                            onAnswer = nodeVm.groups::answerGroupInvite,
                            onClearRefused = nodeVm.groups::clearRefusedGroupInvites,
                        )
                        itemsIndexed(filteredFeed, key = { _, it -> it.stableKey }) { index, item ->
                            val divider = index > 0
                            Box(minItemMotion(moves[item.stableKey] ?: 0)) {
                                when (item) {
                                    is FeedItem.Direct -> DirectRow(
                                        item = item,
                                        divider = divider,
                                        // TASK-676 (P3, P4, decision 3): Saved is told apart and keeps only Pin.
                                        saved = item.peerHashHex.equals(ui.savedChatHash, ignoreCase = true),
                                        showRead = showRead,
                                        // Unit 16: a micro avatar of the counterpart, if
                                        // it sent one (`min:avatar`).
                                        photo = ui.photoOf(item.peerHashHex),
                                        onOpen = { onOpenChat(item.peerHashHex, item.title) },
                                        // TASK-673: the peek reads the chat's loaded messages, never its read state.
                                        peek = peekSource(item.peerHashHex),
                                        onTogglePin = {
                                            nodeVm.contacts.setChatPinned(item.stableKey, !item.pinned)
                                        },
                                        onRename = { newName ->
                                            nodeVm.contacts.setContactName(item.peerHashHex, newName)
                                        },
                                        onBlock = {
                                            nodeVm.contacts.setContactBlocked(item.peerHashHex, true)
                                        },
                                        onDelete = {
                                            nodeVm.contacts.forgetContact(item.peerHashHex)
                                        },
                                    )
                                    is FeedItem.Group -> FeedRow(
                                        item = item,
                                        divider = divider,
                                        icon = MinIcons.Users,
                                        onClick = { onOpenGroup(item.groupIdHex, item.title) },
                                        onTogglePin = {
                                            nodeVm.contacts.setChatPinned(item.stableKey, !item.pinned)
                                        },
                                    )
                                    is FeedItem.Channel -> FeedRow(
                                        item = item,
                                        divider = divider,
                                        icon = MinIcons.Megaphone,
                                        onClick = { onOpenChannel(item.rosterIdHex, item.title) },
                                        onTogglePin = {
                                            nodeVm.contacts.setChatPinned(item.stableKey, !item.pinned)
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            }
            // TASK-719 (design audit №28): the Contacts FAB's colours and 16 dp
            // margin, so the button does not move or change between the tabs.
            FloatingActionButton(
                onClick = { showNewConv = true },
                shape = MinShapes.fab,
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(bottom = barHeight)
                    .padding(MinSpacing.s16)
                    .placeTag(ChatsPlace.NEW_CONV_FAB),
            ) {
                Icon(
                    MinIcons.Plus,
                    contentDescription = stringResource(R.string.new_conv_title),
                )
            }
        }
    }
}

/**
 * TASK-676 (design page `chats-v1` §1.1, 1.3): the title with search and
 * Saved, or — while [searchOpen] — the search in its place: "←" closes it,
 * the field takes the keyboard at once (П1), "×" clears it.
 */
@Composable
private fun ChatListHeader(
    searchOpen: Boolean,
    query: String,
    onQuery: (String) -> Unit,
    onOpenSearch: () -> Unit,
    onCloseSearch: () -> Unit,
    onOpenSaved: (() -> Unit)?,
) {
    if (searchOpen) {
        val focus = remember { FocusRequester() }
        LaunchedEffect(Unit) { focus.requestFocus() }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = MinSpacing.s4, end = MinSpacing.s4, top = MinSpacing.s8, bottom = MinSpacing.s8),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onCloseSearch) {
                Icon(MinIcons.Back, contentDescription = stringResource(R.string.chats_search_close), tint = MaterialTheme.colorScheme.onBackground)
            }
            MinSearchField(
                query = query,
                onQuery = onQuery,
                placeholder = stringResource(R.string.search_hint),
                modifier = Modifier.weight(1f).placeTag(ChatsPlace.SEARCH_FIELD),
                fieldModifier = Modifier.focusRequester(focus),
            )
            if (query.isNotEmpty()) {
                IconButton(onClick = { onQuery("") }) {
                    Icon(MinIcons.X, contentDescription = stringResource(R.string.search_clear), tint = MaterialTheme.colorScheme.onBackground)
                }
            } else {
                Spacer(Modifier.width(MinSpacing.s12))
            }
        }
        return
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s16, end = MinSpacing.s8, top = MinSpacing.s8, bottom = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            stringResource(R.string.chats_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            modifier = Modifier.weight(1f).placeTag(ChatsPlace.CHATS_TITLE),
        )
        IconButton(onClick = onOpenSearch, modifier = Modifier.placeTag(ChatsPlace.SEARCH_BUTTON)) {
            Icon(MinIcons.Search, contentDescription = stringResource(R.string.search_hint), tint = MaterialTheme.colorScheme.onBackground)
        }
        // Unit 12: entry into "Favourites". A separate button, not only a row
        // in the feed: an empty "Favourites" does not get into the feed (a chat
        // without messages does not exist in history).
        if (onOpenSaved != null) {
            IconButton(onClick = onOpenSaved, modifier = Modifier.placeTag(ChatsPlace.SAVED_BUTTON)) {
                Icon(MinIcons.Bookmark, contentDescription = stringResource(R.string.saved_open), tint = MaterialTheme.colorScheme.onBackground)
            }
        }
    }
}

/**
 * The held group invitations and the count of turned-away ones, at the top
 * of the list; [invites] is already what [shownGroupInvites] lets through.
 */
internal fun LazyListScope.groupInviteItems(
    invites: ShownGroupInvites,
    onAnswer: (senderHex: String, accept: Boolean) -> Unit,
    onClearRefused: () -> Unit,
) {
    items(invites.pending, key = { "invite:" + it.senderHex }) { invite ->
        GroupInviteRow(
            invite = invite,
            onAnswer = { accept -> onAnswer(invite.senderHex, accept) },
        )
    }
    if (invites.refused > 0L) {
        item(key = "group-invites-refused") {
            RefusedInvitesRow(count = invites.refused, onClear = onClearRefused)
        }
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
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12)
            .placeTag(ChatsPlace.GROUP_INVITE),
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
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
            .placeTag(ChatsPlace.REFUSED_INVITES),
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
    peek: ChatPeekSource = ChatPeekSource(messages = { emptyList() }),
    saved: Boolean = false,
    divider: Boolean = false,
    showRead: Boolean = true,
) {
    var menuOpen by remember { mutableStateOf(false) }
    // TASK-658: the long press, the pin and the confirmed delete answer with a touch.
    val haptics = rememberMinHaptics()
    val togglePin = pinWithHaptic(haptics, item.pinned, onTogglePin)
    var renameOpen by remember { mutableStateOf(false) }
    var deleteOpen by remember { mutableStateOf(false) }
    var blockOpen by remember { mutableStateOf(false) }
    if (blockOpen) {
        BlockContactDialog(
            name = item.title,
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
        DeleteContactDialog(
            name = item.title,
            onConfirm = {
                deleteOpen = false
                haptics.play(MinHaptic.Delete)
                onDelete()
            },
            onDismiss = { deleteOpen = false },
        )
    }
    // TASK-656: a drag toward the end edge shows Pin and Delete, two of the menu's four.
    val swipeActions = listOf(
        pinAction(item.pinned, togglePin),
        RowAction(
            label = stringResource(R.string.chat_delete_confirm),
            icon = MinIcons.Trash,
            fill = MaterialTheme.colorScheme.error,
            ink = MaterialTheme.colorScheme.onError,
            onClick = { deleteOpen = true },
        ),
    )
    val swipe = rememberRowSwipe(swipeActions.size)
    Box {
        RowSwipeActions(swipe, swipeActions, Modifier.matchParentSize())
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .rowSwipe(swipe, rtl = LocalLayoutDirection.current == LayoutDirection.Rtl)
                .background(MaterialTheme.colorScheme.background)
                .combinedClickable(
                    // An open row closes on a tap instead of opening the chat.
                    onClick = { if (swipe.isOpen) swipe.close() else onOpen() },
                    onLongClickLabel = stringResource(R.string.chat_row_actions),
                    hapticFeedbackEnabled = false,
                    onLongClick = {
                        haptics.play(MinHaptic.RowMenu)
                        menuOpen = true
                    },
                )
                .then(if (divider) Modifier.rowDivider() else Modifier)
                .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            if (saved) {
                SavedAvatar(ROW_AVATAR, Modifier.placeTag(ChatsPlace.ROW_SAVED_AVATAR))
            } else {
                Box(Modifier.placeTag(ChatsPlace.ROW_AVATAR)) { Avatar(name = item.title, size = ROW_AVATAR, photo = photo) }
            }
            // TASK-677: the delivery of one's own last message; a draft line
            // is not that message, but a failure shows through it.
            val own = item.lastOwn?.takeIf { item.draft.isNullOrBlank() || it.status == MsgStatus.FAILED }
            RowText(
                item = item,
                mark = own?.let { { RowDelivery(it, showRead) } },
                preview = { RowPreview(item, it) },
            )
        }
        // TASK-673: the long press peeks at the chat without reading it; the
        // chat's actions sit under the peek.
        if (menuOpen) {
            ChatPeekSheet(
                title = item.title,
                photo = photo,
                source = peek,
                onOpen = {
                    menuOpen = false
                    onOpen()
                },
                onDismiss = { menuOpen = false },
                saved = saved,
            ) {
                SheetAction(
                    icon = MinIcons.Pin,
                    label = stringResource(if (item.pinned) R.string.chat_unpin else R.string.chat_pin),
                    modifier = Modifier.placeTag(ChatsPlace.PEEK_PIN),
                ) {
                    menuOpen = false
                    togglePin()
                }
                // TASK-676 (decision 3): the other three are about a peer, and
                // Saved has none — on it Delete erased every note and Block hid
                // Saved from the list (the task file has the code path).
                if (!saved) {
                    SheetAction(
                        icon = MinIcons.Edit,
                        label = stringResource(R.string.chat_rename_contact),
                        modifier = Modifier.placeTag(ChatsPlace.PEEK_RENAME),
                    ) {
                        menuOpen = false
                        renameOpen = true
                    }
                    SheetAction(
                        icon = MinIcons.Block,
                        label = stringResource(R.string.chat_block_contact),
                        modifier = Modifier.placeTag(ChatsPlace.PEEK_BLOCK),
                    ) {
                        menuOpen = false
                        blockOpen = true
                    }
                    SheetAction(
                        icon = MinIcons.Trash,
                        label = stringResource(R.string.chat_delete_contact),
                        stop = true,
                        modifier = Modifier.placeTag(ChatsPlace.PEEK_DELETE),
                    ) {
                        menuOpen = false
                        deleteOpen = true
                    }
                }
            }
        }
    }
}

/**
 * UX-unified: the shared render for a group / channel FeedItem. The type icon is on the left,
 * a square bg with rounded corners, to differ from the round Avatar
 * of a 1:1 chat.
 *
 * Unit 11: long press appeared here too — with exactly one item,
 * pinning. Rename / block still live inside the detail screens;
 * pinning is a property of the FEED, not of the counterpart, and a group and a channel
 * sit in the same feed as 1:1 chats.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FeedRow(
    item: FeedItem,
    icon: ImageVector,
    onClick: () -> Unit,
    onTogglePin: () -> Unit,
    divider: Boolean = false,
) {
    var menuOpen by remember { mutableStateOf(false) }
    val haptics = rememberMinHaptics()
    val togglePin = pinWithHaptic(haptics, item.pinned, onTogglePin)
    // UI-TELEGRAM-POLISH-V1: the prototype tints the channel tile "idle" (calm,
    // teal) unlike the group (accent) — avatar(…, {tile:'megaphone',
    // idle:true}) vs avatar(…, {tile:'users'}) in app.js.
    val tone = if (item is FeedItem.Channel) MaterialTheme.minColors.idle else MaterialTheme.colorScheme.primary
    // TASK-656: a drag toward the end edge shows Pin, the menu's one item.
    val swipeActions = listOf(pinAction(item.pinned, togglePin))
    val swipe = rememberRowSwipe(swipeActions.size)
    Box {
        RowSwipeActions(swipe, swipeActions, Modifier.matchParentSize())
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .rowSwipe(swipe, rtl = LocalLayoutDirection.current == LayoutDirection.Rtl)
                .background(MaterialTheme.colorScheme.background)
                .combinedClickable(
                    onClick = { if (swipe.isOpen) swipe.close() else onClick() },
                    onLongClickLabel = stringResource(R.string.chat_row_actions),
                    hapticFeedbackEnabled = false,
                    onLongClick = {
                        haptics.play(MinHaptic.RowMenu)
                        menuOpen = true
                    },
                )
                .then(if (divider) Modifier.rowDivider() else Modifier)
                .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
                .then(if (item is FeedItem.Channel) Modifier.placeTag(ChatsPlace.CHANNEL_ROW) else Modifier.placeTag(ChatsPlace.GROUP_ROW)),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            Box(
                modifier = Modifier
                    .size(ROW_AVATAR)
                    .clip(MinShapes.avatarTile)
                    .background(softFill(tone)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = tone,
                    modifier = Modifier.size(24.dp),
                )
            }
            RowText(item = item) { modifier ->
                Text(
                    item.subtitle.ifBlank { "—" },
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = modifier,
                )
            }
        }
        DropdownMenu(
            expanded = menuOpen,
            onDismissRequest = { menuOpen = false },
            modifier = Modifier.placeTag(ChatsPlace.FEED_ROW_MENU),
        ) {
            PinMenuItem(
                pinned = item.pinned,
                onClick = {
                    menuOpen = false
                    togglePin()
                },
            )
        }
    }
}

/** TASK-658: [onTogglePin] that answers with the pin's touch first. */
private fun pinWithHaptic(haptics: MinHapticPlayer, pinned: Boolean, onTogglePin: () -> Unit): () -> Unit = {
    haptics.play(if (pinned) MinHaptic.Unpin else MinHaptic.Pin)
    onTogglePin()
}

/** TASK-656: the swipe twin of [PinMenuItem]. */
@Composable
private fun pinAction(pinned: Boolean, onTogglePin: () -> Unit) = RowAction(
    label = stringResource(if (pinned) R.string.chat_unpin else R.string.chat_pin),
    icon = MinIcons.Pin,
    fill = MaterialTheme.colorScheme.primary,
    ink = MaterialTheme.colorScheme.onPrimary,
    onClick = onTogglePin,
)

/**
 * Unit 11: one menu item for all three kinds of chat. The text toggles
 * ("Pin" ↔ "Unpin") — there is no separate state indicator in the menu;
 * the state is read from the row, which the item offers to change.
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

/** Unit 11: the "pinned" mark; TASK-676: on the message line, before the count. */
@Composable
private fun PinMark(modifier: Modifier = Modifier) {
    Icon(
        MinIcons.Pin,
        contentDescription = stringResource(R.string.chat_pinned_cd),
        tint = MaterialTheme.minColors.text3,
        modifier = modifier.size(16.dp),
    )
}

/**
 * TASK-676 (design page `chats-v1` §1.1, П7): the two lines of a feed row —
 * the name with the time at its end (in the accent while something is
 * unread), then [preview] with the pin and the unread count at its end. At
 * font 1.3 each line stays one line and the name and the message end in an
 * ellipsis; the time and the count never wrap (§1.6).
 */
@Composable
private fun RowScope.RowText(
    item: FeedItem,
    mark: (@Composable () -> Unit)? = null,
    preview: @Composable (Modifier) -> Unit,
) {
    Column(modifier = Modifier.weight(1f)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
            Text(
                item.title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).placeTag(ChatsPlace.ROW_NAME),
            )
            mark?.invoke()
            val time = formatChatTime(item.lastActivityMs)
            if (time.isNotEmpty()) {
                Text(
                    time,
                    color = if (item.unread > 0) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    modifier = Modifier.placeTag(ChatsPlace.ROW_TIME),
                )
            }
        }
        Row(
            modifier = Modifier.padding(top = MinSpacing.s2),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            preview(Modifier.weight(1f).placeTag(ChatsPlace.ROW_PREVIEW))
            if (item.pinned) PinMark(Modifier.placeTag(ChatsPlace.ROW_PIN))
            if (item.unread > 0) UnreadBadge(item.unread, Modifier.placeTag(ChatsPlace.ROW_UNREAD))
        }
    }
}

/**
 * TASK-677 (question 7 of the design page `chats-v1`): how far one's own
 * last message got, before the time, as in Telegram — the bubble's glyph
 * ([deliveryIcon]) and its words for TalkBack. The row's ground is not the
 * bubble's, so both ticks take the accent; ✓ and ✓✓ differ by shape. Not
 * delivered is the error colour, always shown.
 */
@Composable
private fun RowDelivery(own: OwnDelivery, showRead: Boolean) {
    val read = showRead && own.read
    Icon(
        deliveryIcon(own.status, read),
        contentDescription = stringResource(statusWords(own.status, read)),
        tint = when {
            own.status == MsgStatus.FAILED -> MaterialTheme.colorScheme.error
            own.status in IN_TRANSIT -> MaterialTheme.minColors.text2
            else -> MaterialTheme.colorScheme.primary
        },
        modifier = Modifier.size(16.dp).placeTag(ChatsPlace.ROW_DELIVERY),
    )
}

/** TASK-190: the unread count, capped, and read out as words, not a bare number. */
@Composable
private fun UnreadBadge(unread: Int, modifier: Modifier = Modifier) {
    val unreadDesc = pluralStringResource(R.plurals.chat_unread_cd, unread, unread)
    Box(
        modifier = modifier
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.primary)
            .defaultMinSize(minWidth = BADGE_MIN)
            .padding(horizontal = MinSpacing.s8, vertical = MinSpacing.s2)
            .clearAndSetSemantics { contentDescription = unreadDesc },
        contentAlignment = Alignment.Center,
    ) {
        Text(
            unreadBadge(unread),
            color = MaterialTheme.colorScheme.onPrimary,
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
        )
    }
}

/**
 * The last line of a 1:1 row: the draft after its accent prefix (TASK-572),
 * or the last message — a file, a photo or a voice note by a glyph of the
 * set instead of the emoji the preview text carries (TASK-676, П5).
 */
@Composable
private fun RowPreview(item: FeedItem.Direct, modifier: Modifier) {
    val draft = item.draft?.isNotBlank() == true
    val glyph = if (draft) null else previewGlyph(item.subtitle)
    Row(modifier = modifier, verticalAlignment = Alignment.CenterVertically) {
        if (glyph != null) {
            Icon(
                glyph.first.icon(),
                contentDescription = null,
                tint = MaterialTheme.minColors.text2,
                modifier = Modifier.padding(end = MinSpacing.s4).size(16.dp),
            )
        }
        Text(
            if (glyph != null) AnnotatedString(glyph.second.ifBlank { "—" })
            else directRowPreview(item, stringResource(R.string.chat_draft_prefix), MaterialTheme.colorScheme.primary),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** What a message without text carries, as the chat list says it ([chatPreviewText]). */
internal enum class PreviewKind(val mark: String) {
    FILE("\uD83D\uDCCE"),
    PHOTO("\uD83D\uDCF7"),
    VOICE("\uD83C\uDFA4"),
}

private fun PreviewKind.icon(): ImageVector = when (this) {
    PreviewKind.FILE -> MinIcons.Paperclip
    PreviewKind.PHOTO -> MinIcons.Image
    PreviewKind.VOICE -> MinIcons.Mic
}

/**
 * The kind a preview line starts with and the rest of it, or `null` for a
 * line of text: [chatPreviewText] writes "<mark> <name>" for a message that
 * only carries something.
 */
internal fun previewGlyph(text: String): Pair<PreviewKind, String>? =
    PreviewKind.entries.firstOrNull { text.startsWith(it.mark + " ") }?.let { it to text.removePrefix(it.mark + " ") }

/** The avatar of Saved: a bookmark in the primary tone, not a letter "S" like a person's (П4). */
@Composable
internal fun SavedAvatar(size: Dp, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier.size(size).clip(CircleShape).background(softFill(MaterialTheme.colorScheme.primary)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(MinIcons.Bookmark, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(size / 2))
    }
}

/** The hairline between feed rows, from where the row's text starts to the end (§1.1). */
@Composable
private fun Modifier.rowDivider(): Modifier {
    val rule = MaterialTheme.minColors.border
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    return drawBehind {
        val inset = ROW_TEXT_INSET.toPx()
        val (from, to) = if (rtl) 0f to size.width - inset else inset to size.width
        drawLine(rule, Offset(from, 0f), Offset(to, 0f), 1.dp.toPx())
    }
}

/** Size of a feed row's avatar or tile (it was 46 dp). */
private val ROW_AVATAR = 50.dp

/** Where a feed row's text starts: the row's inset, the avatar, the gap. */
private val ROW_TEXT_INSET = MinSpacing.s16 + ROW_AVATAR + MinSpacing.s12

/** The unread count's pill is never narrower than it is tall. */
private val BADGE_MIN = 22.dp

/**
 * MSGR-SEARCH: a search result row. The chat avatar + name + date, below it —
 * the text of the matched message (with a "You:" prefix for outgoing ones). A tap opens the
 * matching chat.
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
            .clickable(role = Role.Button, onClick = onOpen)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
            .placeTag(ChatsPlace.SEARCH_RESULT),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Avatar(name = hit.peerName, size = ROW_AVATAR)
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
 * UX-D: rename the saved alias of a contact. An empty name (blank after
 * trim) deletes the entry (see [org.min.android.store.ContactStore.setName]) —
 * the chat falls back to the live nearby name or to the hex placeholder.
 */
@Composable
internal fun RenameContactDialog(
    currentName: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var input by remember { mutableStateOf(currentName) }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.chat_rename_dialog_title)) },
        text = {
            MinTextField(
                value = input,
                onValueChange = { input = it.takeWithoutSplitting(64) },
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
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

/**
 * TASK-190: blocking hides the chat, so it is asked like Delete. TASK-678:
 * the contact's card asks the same.
 */
@Composable
internal fun BlockContactDialog(name: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    ConfirmStopDialog(
        title = stringResource(R.string.chat_block_dialog_title, name),
        body = stringResource(R.string.chat_block_dialog_body),
        confirmLabel = stringResource(R.string.chat_block_contact),
        onConfirm = onConfirm,
        onDismiss = onDismiss,
    )
}

/** "Delete contact?" — the chat row's and (TASK-678) the contact card's. */
@Composable
internal fun DeleteContactDialog(name: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.chat_delete_dialog_title)) },
        text = { Text(stringResource(R.string.chat_delete_dialog_body, name)) },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = onConfirm) {
                Text(stringResource(R.string.chat_delete_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

/**
 * UI-REDESIGN M1: the right-hand timestamp of a chat row (Telegram style). Today →
 * the time, otherwise → the date (TASK-190: per the phone settings, with the year if it is not the
 * current one). 0 / unknown → empty (group / channel without activity).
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
                    title = "Anna",
                    subtitle = "See you at the metro",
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
                    title = "Konstantin Konstantinopolsky from the courtyard next door",
                    subtitle = "A very long last message that does not fit on a single line of the list",
                    lastActivityMs = 0L,
                    unread = 0,
                ),
                photo = null,
                onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
            )
            // TASK-572: a chat left with a draft.
            DirectRow(
                item = FeedItem.Direct(
                    peerHashHex = "c9d0e1f2",
                    title = "bob",
                    subtitle = "See you at the metro",
                    lastActivityMs = 0L,
                    unread = 0,
                    draft = "I will bring the charger and",
                ),
                photo = null,
                onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
            )
        }
    }
}

/** TASK-677: one's own last message delivered, read, on its way and not delivered. */
@MinPreviews
@Composable
private fun DirectRowDeliveryPreview() {
    MinPreviewSurface {
        androidx.compose.foundation.layout.Column {
            listOf(
                "Anna" to OwnDelivery(MsgStatus.DELIVERED, read = false),
                "Boris" to OwnDelivery(MsgStatus.DELIVERED, read = true),
                "Vera" to OwnDelivery(MsgStatus.WAITING, read = false),
                "Gleb" to OwnDelivery(MsgStatus.FAILED, read = false),
            ).forEach { (name, own) ->
                DirectRow(
                    item = FeedItem.Direct(
                        peerHashHex = name,
                        title = name,
                        subtitle = "See you at the metro",
                        lastActivityMs = PREVIEW_ROW_TIME_MS,
                        unread = 0,
                        lastOwn = own,
                    ),
                    photo = null,
                    onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
                )
            }
        }
    }
}

/** A fixed moment for the previews' row time. */
private const val PREVIEW_ROW_TIME_MS = 1_790_685_240_000L

/** TASK-560: a chat row whose name and last line break along [LongTextProvider]. */
@MinPreviews
@Composable
private fun DirectRowLongContentPreview(@PreviewParameter(LongTextProvider::class) text: String) {
    MinPreviewSurface {
        DirectRow(
            item = FeedItem.Direct(
                peerHashHex = "a1b2c3d4",
                title = text,
                subtitle = text,
                lastActivityMs = 0L,
                unread = 1_234,
                pinned = true,
            ),
            photo = null,
            onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
        )
    }
}

/**
 * Whether the chat list has anything to show (TASK-190). Group invitations
 * sit above the feed, so an empty feed with pending or refused invitations
 * still shows the list — a newcomer's first invitation arrives exactly then.
 */
/**
 * The chip under the "Chats" title, wired to the node's state. The "N
 * nearby" count is announce identities (as on the Nearby screen), NOT
 * transport peers: otherwise it would read "1 nearby" with an empty Nearby.
 * TASK-556: contacts heard through the network (a node over TCP) mean the
 * app is online — the chip no longer says "No network" while they answer.
 * TASK-592: phones no longer announce themselves, so a silent neighbour is
 * counted by its link, and a link to a network node is "online" by itself.
 */
/**
 * TASK-572: the line under a 1:1 chat's name — its draft, after [prefix] in
 * [accent], as Telegram does, or else the last message.
 */
internal fun directRowPreview(item: FeedItem.Direct, prefix: String, accent: Color): AnnotatedString {
    val draft = item.draft?.takeIf { it.isNotBlank() }
        ?: return AnnotatedString(item.subtitle.ifBlank { "—" })
    return buildAnnotatedString {
        withStyle(SpanStyle(color = accent)) { append(prefix) }
        append(' ')
        append(draft.replace('\n', ' '))
    }
}

/**
 * TASK-565: a folder's badge is what waits to be read in it — the sum of
 * unread, not the number of chats (a list of read chats showed "12"). Group
 * and channel unread is not tracked yet ([FeedItem.unread] is an honest 0),
 * so their folders show no badge rather than a made-up one.
 */
internal fun folderUnreadCounts(feed: List<FeedItem>): Map<ChatFolder, Int> = mapOf(
    ChatFolder.All to feed.sumOf { it.unread },
    ChatFolder.Direct to feed.filterIsInstance<FeedItem.Direct>().sumOf { it.unread },
    ChatFolder.Groups to feed.filterIsInstance<FeedItem.Group>().sumOf { it.unread },
    ChatFolder.Channels to feed.filterIsInstance<FeedItem.Channel>().sumOf { it.unread },
)

internal fun chatListHasRows(feedSize: Int, pendingInvites: Int, refusedInvites: Long): Boolean =
    feedSize > 0 || pendingInvites > 0 || refusedInvites > 0L

/** TASK-190: the unread badge stops growing at [UNREAD_BADGE_CAP]. */
internal fun unreadBadge(count: Int): String =
    if (count > UNREAD_BADGE_CAP) "$UNREAD_BADGE_CAP+" else count.toString()

private const val UNREAD_BADGE_CAP = 99

/**
 * The card sheet opened from the chat list: on "Scan" from the new-chat
 * scanner (TASK-396), on "Show" from the empty list's "Add contact" (TASK-676).
 */
@Composable
private fun CardSheet(
    initial: CardSheetState,
    nodeVm: NodeViewModel,
    onClose: () -> Unit,
    onOpenChat: (String, String) -> Unit,
) {
    ContactCardSheet(
        initial = initial,
        onDismiss = onClose,
        onOpenChat = { hash, name ->
            onClose()
            onOpenChat(hash, name)
        },
        onCardImported = nodeVm.contacts::addIntroducedChat,
        onAddContact = nodeVm.contacts::addContact,
        knownAs = nodeVm.contacts::knownAs,
    )
}

/** What the list area shows; [AnimatedContent] crossfades between them (TASK-605). */
private enum class FeedMode { SEARCH, EMPTY, FEED }
