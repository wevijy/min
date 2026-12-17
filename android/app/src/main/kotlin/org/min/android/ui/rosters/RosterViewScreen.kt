// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import org.min.android.service.newerAppNotice
import org.min.android.ui.components.MinTextField
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.rememberMinHaptics
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.service.ChannelPost
import org.min.android.service.NodeViewModel
import org.min.android.service.needsNewerApp
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.ErrorNote
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.messageText
import org.min.android.ui.theme.minColors
import timber.log.Timber
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterMemberInfo

/**
 * UI-3 (CHANNEL/GROUP roster track) — roster view: feed posts +
 * composer (owner-only). Live posts from [NodeViewModel.state.channelPosts]
 * (live-only; persistence carry R-S4). 3-dot menu in the header → members /
 * invite-QR (owner) / delete (owner).
 */
@Composable
fun RosterViewScreen(
    rosterIdHex: String,
    rosterName: String,
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val activeIdentity = app.activeIdentity ?: ""
    val scope = rememberCoroutineScope()
    val state by nodeVm.state.collectAsState()

    // We learn our own role via the store (one shot at mount; UI-1 already knows it
    // but we get the screen from bare route parameters, the identity does not drift).
    var myRole by remember { mutableStateOf<FfiRosterRole?>(null) }
    // GROUP-leave-wire S3: the owner's address for sendRosterLeave. It comes from
    // FFI ready-made (`RosterInfo.ownerDestHashHex`) — Kotlin does not derive it,
    // see [ownerWireTarget].
    var ownerDestHashHex by remember { mutableStateOf<String?>(null) }
    // TASK-190: a string resource; the technical cause goes to the log.
    var loadError by remember { mutableStateOf<Int?>(null) }
    var showMenu by remember { mutableStateOf(false) }
    var showMembers by remember { mutableStateOf(false) }
    var showInvite by remember { mutableStateOf(false) }
    // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushes an invite to a
    // known contact instead of a QR code or share link (`showInvite` above).
    var showInviteMember by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    // TASK-190: one delete per confirmation; a second tap while the first
    // is running would start a second delete.
    var deleting by remember { mutableStateOf(false) }
    var showLeaveConfirm by remember { mutableStateOf(false) }
    // TASK-190: relayed posts name their author through the member list.
    var edToDest by remember(rosterIdHex) { mutableStateOf<Map<String, String>>(emptyMap()) }
    // TASK-182 item 13: "No notifications" for this channel.
    var muted by remember(rosterIdHex) {
        mutableStateOf(nodeVm.contacts.isChatMuted(FeedItem.channelKey(rosterIdHex.lowercase())))
    }
    // TASK-736: the channel on screen raises no notification and takes its own.
    DisposableEffect(rosterIdHex) {
        val key = FeedItem.channelKey(rosterIdHex.lowercase())
        AppContainer.setOpenChat(key)
        onDispose { AppContainer.clearOpenChat(key) }
    }

    LaunchedEffect(rosterIdHex, activeIdentity, state.rostersChangedTick) {
        if (activeIdentity.isEmpty()) return@LaunchedEffect
        try {
            val list = nodeVm.rosters.rosterList(activeIdentity)
            val row = list.firstOrNull { it.rosterIdHex == rosterIdHex }
            myRole = row?.myRole
            ownerDestHashHex = row?.let { ownerWireTarget(it) }
        } catch (t: Throwable) {
            Timber.w(t, "roster view: roster list load failed")
            loadError = newerAppNotice(t, R.string.rosters_err_view_load)
        }
        try {
            edToDest = edToDestMap(nodeVm.rosters.rosterMembers(activeIdentity, rosterIdHex))
        } catch (t: Throwable) {
            // Authors keep their key prefix; the posts themselves still load.
            Timber.w(t, "roster view: member list load failed")
        }
        // UI-4 / R-S4: hydrate posts from the DB (sender-verified C-S2 history).
        // The live ChannelPostReceived keeps appending on top of them.
        nodeVm.rosters.loadRosterPosts(rosterIdHex)
    }
    // GROUP-remove-wire S3: we have been removed — the screen pops automatically.
    LaunchedEffect(state.rostersRemovedSelf) {
        if (rosterIdHex in state.rostersRemovedSelf) onBack()
    }

    val posts = state.channelPosts[rosterIdHex].orEmpty()
    val listState = rememberLazyListState()
    // TASK-190: a fresh post is followed only from the bottom or when mine.
    FollowNewest(
        listState = listState,
        count = posts.size,
        lastKey = posts.lastOrNull()?.id,
        lastIsMine = posts.lastOrNull()?.sourceHashHex?.isEmpty() == true,
        followKeyboard = false,
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = rosterName,
            onBack = onBack,
            right = {
                IconButton(onClick = { showMenu = true }) {
                    Icon(
                        MinIcons.More,
                        contentDescription = stringResource(R.string.rosters_view_menu),
                        tint = MaterialTheme.colorScheme.onSurface,
                    )
                }
                DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.rosters_members_title)) },
                        leadingIcon = { MenuIcon(MinIcons.Users) },
                        onClick = { showMenu = false; showMembers = true },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.chat_mute_notifs)) },
                        leadingIcon = { MenuIcon(MinIcons.BellOff) },
                        trailingIcon = { if (muted) MenuCheck() },
                        onClick = {
                            showMenu = false
                            muted = !muted
                            nodeVm.contacts.setChatMuted(FeedItem.channelKey(rosterIdHex.lowercase()), muted)
                        },
                    )
                    if (myRole == FfiRosterRole.OWNER) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.rosters_share_invite)) },
                            leadingIcon = { MenuIcon(MinIcons.Qr) },
                            onClick = { showMenu = false; showInvite = true },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.rosters_invite_member)) },
                            leadingIcon = { MenuIcon(MinIcons.PersonAdd) },
                            onClick = { showMenu = false; showInviteMember = true },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.rosters_delete)) },
                            leadingIcon = { MenuIcon(MinIcons.Trash) },
                            onClick = { showMenu = false; showDeleteConfirm = true },
                        )
                    } else if (myRole != null) {
                        // G-S2: member-side "leave" — removes the roster
                        // locally and signals the owner (GROUP-leave-wire S3,
                        // see [LeaveConfirmDialog]). roster_delete already
                        // works correctly member-side via FK CASCADE.
                        // TASK-182 item 14: the destructive item goes last, after a
                        // divider, in the stop colour (prototype channel menu).
                        HorizontalDivider(color = MaterialTheme.minColors.border)
                        DropdownMenuItem(
                            text = {
                                Text(
                                    stringResource(R.string.rosters_leave),
                                    color = MaterialTheme.colorScheme.error,
                                )
                            },
                            leadingIcon = { MenuIcon(MinIcons.Logout, stop = true) },
                            onClick = { showMenu = false; showLeaveConfirm = true },
                        )
                    }
                }
            },
        )
        Column(modifier = Modifier.weight(1f)) {
            // TASK-190: the error sits above the posts instead of hiding them.
            loadError?.let { ErrorNote(it, onDismiss = { loadError = null }) }
            if (posts.isEmpty()) {
                Text(
                    text = stringResource(R.string.rosters_posts_empty),
                    color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.6f),
                    modifier = Modifier.padding(MinSpacing.s16),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(MinSpacing.s8),
                ) {
                    items(posts, key = { it.id }) { p ->
                        PostBubble(
                            p,
                            mine = p.sourceHashHex.isEmpty(),
                            authorLabel = p.relayedFromHex?.let {
                                relayAuthorLabel(it, edToDest, nodeVm.contacts::contactName)
                            },
                        )
                    }
                }
            }
        }
        // G-S1: the composer is shown to the owner always + to a member in a GROUP.
        // The policy is retrieved once via rosterList above (myRole right now
        // holds only the role; the policy is also needed for filtering). Simple
        // path: the composer is shown if my_role != null (any member or
        // owner). The permission gate in Rust is the final one.
        if (myRole != null) {
            Composer(onSend = { text -> nodeVm.rosters.postChannel(rosterIdHex, text) })
        }
    }

    if (showMembers) {
        MembersDialog(
            rosterIdHex = rosterIdHex,
            membersProvider = { nodeVm.rosters.rosterMembers(activeIdentity, rosterIdHex) },
            nameFor = nodeVm.contacts::contactName,
            // `ROSTER-REMOVE-UI-COMMENT-STALE`: the previous revision said
            // "Rust does not enforce, a wire signal to the removed peer is needed — carry".
            // Both claims are outdated. The wire signal exists
            // (`min_lxmf::RosterRemoveRef`), and the receiver
            // `apply_incoming_roster_remove`
            // (`crates/min-node/src/node.rs:2286`) resolves the sender's role
            // (`roster_actor_role`, owner pin or the role of its row; unidentified
            // ⇒ drop) and runs it through the same matrix as for groups:
            // `roles::can(actor, Action::Kick, target, …)` — `node.rs:2352`.
            // Not entitled ⇒ `warn!` + drop. So enforcement on the wire exists,
            // and this gate is not a replacement for it.
            // A noticed discrepancy (NOT touched here — this is behaviour, not a comment):
            // the UI is stricter than the wire. `roles::can` allows `Kick`
            // for an admin too, but here only the OWNER may exclude, — so an admin
            // sees a prohibition in the interface, although the wire would have accepted its remove
            // from another node.
            canRemove = (myRole == FfiRosterRole.OWNER),
            blockedProvider = { nodeVm.rosters.rosterBlockedAuthors(activeIdentity, rosterIdHex) },
            onBlock = { edHex ->
                nodeVm.rosters.rosterBlockAuthor(activeIdentity, rosterIdHex, edHex)
            },
            onUnblock = { edHex ->
                nodeVm.rosters.rosterUnblockAuthor(activeIdentity, rosterIdHex, edHex)
            },
            onRemove = { member ->
                val memberHex = member.memberIdentityHex
                val memberDest = memberWireTarget(member)
                nodeVm.rosters.rosterRemoveMember(activeIdentity, rosterIdHex, memberHex)
                // GROUP-remove-wire S3: notify the removed member
                // with a wire signal (it pops its own RosterViewScreen).
                // HIT-only — if the path is unknown, the peer will skip it,
                // but this is volatile membership sync (carry).
                nodeVm.rosters.sendRosterRemove(memberDest, rosterIdHex, memberHex)
            },
            onDismiss = { showMembers = false },
        )
    }

    if (showInvite) {
        InviteDialog(
            rosterName = rosterName,
            inviteProvider = {
                val bytes = nodeVm.rosters.rosterShare(activeIdentity, rosterIdHex)
                bytes.joinToString(separator = "") { byte -> "%02x".format(byte.toInt() and 0xFF) }
            },
            onDismiss = { showInvite = false },
        )
    }

    if (showInviteMember) {
        InviteMemberDialog(
            rosterIdHex = rosterIdHex,
            membersProvider = { nodeVm.rosters.rosterMembers(activeIdentity, rosterIdHex) },
            candidates = state.chats
                .distinctBy { it.peerHashHex }
                .map { it.peerHashHex to it.name.ifBlank { it.peerHashHex.take(8) } },
            onInvite = { targetDestHashHex ->
                nodeVm.rosters.rosterInviteMember(targetDestHashHex, rosterIdHex)
                showInviteMember = false
            },
            onDismiss = { showInviteMember = false },
        )
    }

    // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: how the invite sent from this
    // screen ended; the send itself returns before the node decides.
    // TASK-190: a refusal is shown in plain words, the core's reason is logged.
    state.rosterInviteNotice?.takeIf { it.rosterIdHex == rosterIdHex }?.let { notice ->
        MinDialog(
            onDismissRequest = { nodeVm.rosters.dismissRosterInviteNotice() },
            title = { Text(stringResource(R.string.rosters_invite_member)) },
            text = {
                Text(
                    stringResource(
                        if (notice.failedReason != null) R.string.rosters_invite_failed
                        else R.string.rosters_invite_sent,
                    ),
                )
            },
            confirmButton = {
                DialogGhostButton(onClick = { nodeVm.rosters.dismissRosterInviteNotice() }) {
                    Text(stringResource(R.string.close))
                }
            },
        )
    }

    if (showDeleteConfirm) {
        MinDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text(stringResource(R.string.rosters_delete_title)) },
            text = { Text(stringResource(R.string.rosters_delete_confirm, rosterName)) },
            confirmButton = {
                DialogPrimaryButton(stop = true, enabled = !deleting, onClick = {
                    deleting = true
                    scope.launch {
                        try {
                            // Owner-side delete does not need the wire (its own
                            // local one); member-side exit — [LeaveConfirmDialog].
                            nodeVm.rosters.rosterDelete(activeIdentity, rosterIdHex)
                            showDeleteConfirm = false
                            onBack()
                        } catch (t: Throwable) {
                            Timber.w(t, "roster delete failed")
                            loadError = newerAppNotice(t, R.string.rosters_err_delete)
                            showDeleteConfirm = false
                            deleting = false
                        }
                    }
                }) {
                    Text(
                        stringResource(R.string.rosters_delete),
                    )
                }
            },
            dismissButton = {
                DialogGhostButton(onClick = { showDeleteConfirm = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }

    if (showLeaveConfirm) {
        LeaveConfirmDialog(
            rosterName = rosterName,
            onConfirm = {
                showLeaveConfirm = false
                scope.launch {
                    try {
                        // GROUP-leave-wire S3: a member leaves ⇒ BEFORE the
                        // local deletion we signal the owner, so that
                        // it removes us from its rosters.
                        ownerDestHashHex?.let { ownerDest ->
                            nodeVm.rosters.sendRosterLeave(ownerDest, rosterIdHex)
                        }
                        nodeVm.rosters.rosterDelete(activeIdentity, rosterIdHex)
                        onBack()
                    } catch (t: Throwable) {
                        Timber.w(t, "roster leave failed")
                        loadError = newerAppNotice(t, R.string.rosters_err_leave)
                    }
                }
            },
            onDismiss = { showLeaveConfirm = false },
        )
    }
}

/**
 * TASK-182 item 14: member-side "Leave channel". Its own wording instead of the
 * owner's "Delete? This will remove all participants", which was wrong for a member:
 * leaving drops only the local copy (posts cascade with the roster row).
 */
@Composable
private fun LeaveConfirmDialog(
    rosterName: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.rosters_leave_title)) },
        text = { Text(stringResource(R.string.rosters_leave_body, rosterName)) },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = onConfirm) {
                Text(
                    stringResource(R.string.group_leave_confirm),
                )
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

// UI-TELEGRAM-POLISH-V1: the channel post in the prototype (`.msg--post`) — a neutral
// full-width card (surface background, rule border) WITHOUT the two-tone
// mine/them alignment: authorship is carried only by the attribution row below.
@Composable
internal fun PostBubble(post: ChannelPost, mine: Boolean, authorLabel: String?) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = MinSpacing.s4),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MinShapes.post)
                .background(MaterialTheme.colorScheme.surface)
                .border(1.dp, MaterialTheme.minColors.border, MinShapes.post)
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
        ) {
            // G-S1 attribution: "Bob:" if the post came via the owner relay.
            // TASK-190: the name comes from the member list and contacts
            // ([relayAuthorLabel]); an unknown author keeps the key prefix.
            authorLabel?.let { label ->
                Text(
                    text = label,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            // TASK-700 (2): a post this version cannot show says so, in
            // the words and the quiet colour of the chat bubble's stub.
            if (post.needsNewerApp()) {
                Text(
                    text = stringResource(R.string.chat_msg_needs_newer_app),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
            } else {
                // TASK-815: a post's text takes the message size picked in Appearance.
                Text(
                    text = post.content,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.messageText,
                )
            }
            // HUNT-C5-residual: a total failure of the fan-out is about our own node
            // (overloaded, a retry makes sense), unlike a point-wise
            // unreachable recipient in a channel (CHANNEL-POST-UNDELIVERED-
            // MEANS-NOT-QUEUED: decision of 2026-09-14 — we do not make a marker per
            // individual addressee; with an available audience it is almost always
            // on and teaches people to ignore warnings).
            if (mine && post.sendFailed) {
                Text(
                    text = stringResource(R.string.channel_post_send_failed),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
        }
    }
}

@Composable
private fun Composer(onSend: (String) -> Unit) {
    var draft by remember { mutableStateOf("") }
    val haptics = rememberMinHaptics()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        MinTextField(
            value = draft,
            onValueChange = { draft = it },
            modifier = Modifier.weight(1f),
            placeholder = { Text(stringResource(R.string.rosters_post_hint)) },
            maxLines = 4,
        )
        Spacer(modifier = Modifier.size(MinSpacing.s8))
        IconButton(
            onClick = {
                if (draft.isNotBlank()) {
                    // TASK-658: the post is felt as well as seen.
                    haptics.play(MinHaptic.Send)
                    onSend(draft.trim())
                    draft = ""
                }
            },
            enabled = draft.isNotBlank(),
        ) {
            Icon(
                MinIcons.Send,
                contentDescription = stringResource(R.string.rosters_post_send),
                tint = MaterialTheme.colorScheme.primary,
            )
        }
    }
}

@Composable
internal fun MembersDialog(
    rosterIdHex: String,
    membersProvider: suspend () -> List<RosterMemberInfo>,
    // TASK-190: contact name for a member's address (see [memberLabel]).
    nameFor: (String) -> String?,
    canRemove: Boolean,
    onRemove: suspend (RosterMemberInfo) -> Unit,
    // A-S4-group-wire S3 (D4): owner-only moderation of the channel. Block key =
    // 32B Ed25519 (64 hex) of the author. blockedProvider returns the current list
    // (64-hex lowercase from hex::encode); on[Un]Block apply the change.
    blockedProvider: suspend () -> List<String>,
    onBlock: suspend (String) -> Unit,
    onUnblock: suspend (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var members by remember(rosterIdHex) { mutableStateOf<List<RosterMemberInfo>?>(null) }
    // TASK-190: a string resource; the technical cause goes to the log.
    var err by remember(rosterIdHex) { mutableStateOf<Int?>(null) }
    var refreshTick by remember(rosterIdHex) { mutableStateOf(0) }
    var blocked by remember(rosterIdHex) { mutableStateOf<Set<String>>(emptySet()) }
    LaunchedEffect(rosterIdHex, refreshTick) {
        try {
            members = membersProvider()
        } catch (t: Throwable) {
            Timber.w(t, "roster members load failed")
            err = newerAppNotice(t, R.string.rosters_err_load)
        }
    }
    LaunchedEffect(rosterIdHex) {
        if (canRemove) {
            try { blocked = blockedProvider().toSet() } catch (_: Throwable) {}
        }
    }
    // TASK-190: removal is confirmed (the question replaces the list while
    // open), and the list is re-read once the removal has finished.
    var removeTarget by remember(rosterIdHex) { mutableStateOf<RosterMemberInfo?>(null) }
    removeTarget?.let { mem ->
        ConfirmStopDialog(
            title = stringResource(R.string.rosters_member_remove_title),
            confirmLabel = stringResource(R.string.rosters_member_remove),
            onConfirm = {
                removeTarget = null
                scope.launch {
                    try {
                        onRemove(mem)
                    } catch (t: Throwable) {
                        Timber.w(t, "roster member remove failed")
                        err = newerAppNotice(t, R.string.rosters_err_member_remove)
                    }
                    refreshTick += 1
                }
            },
            onDismiss = { removeTarget = null },
        )
        return
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.rosters_members_title)) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                val shownErr = err
                when {
                    shownErr != null -> Text(stringResource(shownErr), color = MaterialTheme.colorScheme.error)
                    members == null -> Text(stringResource(R.string.rosters_members_loading))
                    members!!.isEmpty() -> Text(stringResource(R.string.rosters_members_empty))
                    else -> members!!.forEach { mem ->
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = MinSpacing.s2),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.rosters_member_role, memberLabel(mem.memberDestHashHex, nameFor), roleLabel(mem.role)),
                                color = MaterialTheme.colorScheme.onSurface,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f),
                            )
                            // G-S2: the owner can remove anyone except self
                            // (the Owner role on oneself — one cannot kick oneself
                            // via remove; for that, Delete group is used).
                            if (canRemove && mem.role != FfiRosterRole.OWNER) {
                                // A-S4-group-wire S3: block key = the Ed25519
                                // half of member_identity ([32..64] core =
                                // hex characters [64..128]) — matches rel_from,
                                // which the owner checks at re-fan-out.
                                val edHex = memberEdHex(mem)
                                if (edHex != null) {
                                    val isBlocked = edHex in blocked
                                    TextButton(onClick = {
                                        scope.launch {
                                            try {
                                                if (isBlocked) onUnblock(edHex) else onBlock(edHex)
                                                blocked = blockedProvider().toSet()
                                            } catch (t: Throwable) {
                                                Timber.w(t, "roster member block failed")
                                                err = newerAppNotice(t, R.string.rosters_err_member_block)
                                            }
                                        }
                                    }) {
                                        Text(
                                            stringResource(
                                                if (isBlocked) R.string.rosters_member_unblock
                                                else R.string.rosters_member_block,
                                            ),
                                            color = if (isBlocked) {
                                                MaterialTheme.colorScheme.primary
                                            } else {
                                                MaterialTheme.colorScheme.error
                                            },
                                            style = MaterialTheme.typography.labelSmall,
                                        )
                                    }
                                }
                                TextButton(onClick = { removeTarget = mem }) {
                                    Text(
                                        stringResource(R.string.rosters_member_remove),
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.labelSmall,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        },
    )
}

@Composable
private fun roleLabel(role: FfiRosterRole): String = stringResource(
    when (role) {
        FfiRosterRole.OWNER -> R.string.rosters_role_owner_short
        FfiRosterRole.ADMIN -> R.string.rosters_role_admin_short
        FfiRosterRole.MEMBER -> R.string.rosters_role_member_short
    },
)

@Composable
private fun InviteDialog(
    rosterName: String,
    inviteProvider: suspend () -> String,
    onDismiss: () -> Unit,
) {
    var inviteHex by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        try { inviteHex = inviteProvider() } catch (t: Throwable) { inviteHex = "" }
    }
    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-213: an invite grants membership — no screenshots or recording.
        secure = true,
        title = { Text(rosterName) },
        text = {
            val hex = inviteHex
            when {
                hex == null -> Text(stringResource(R.string.rosters_invite_loading))
                hex.isEmpty() -> Text(stringResource(R.string.rosters_invite_error))
                else -> Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    QrImage(
                        content = "minroster:$hex",
                        sizePx = 640,
                        modifier = Modifier.size(280.dp).background(Color.White),
                    )
                    Spacer(modifier = Modifier.height(MinSpacing.s8))
                    Text(
                        text = stringResource(R.string.rosters_invite_hint),
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        },
    )
}

/**
 * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: known contacts ([candidates], from
 * `state.chats`) minus current members ([membersProvider]). A tap sends the
 * invite and closes the dialog: `SendRosterInvite` takes exactly one target.
 */
@Composable
private fun InviteMemberDialog(
    rosterIdHex: String,
    membersProvider: suspend () -> List<RosterMemberInfo>,
    candidates: List<Pair<String, String>>,
    onInvite: (targetDestHashHex: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var pickable by remember(rosterIdHex) { mutableStateOf<List<Pair<String, String>>?>(null) }
    LaunchedEffect(rosterIdHex) {
        val known = try {
            membersProvider().map { memberWireTarget(it).lowercase() }.toSet()
        } catch (_: Throwable) {
            emptySet()
        }
        pickable = candidates.filter { (hash, _) -> hash.lowercase() !in known }
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.rosters_invite_member_title)) },
        text = {
            val list = pickable
            when {
                list == null -> Text(stringResource(R.string.rosters_members_loading))
                list.isEmpty() -> Text(stringResource(R.string.rosters_invite_member_empty))
                else -> LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp)) {
                    items(list, key = { it.first }) { (hash, name) ->
                        Text(
                            text = name,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onInvite(hash) }
                                .padding(vertical = MinSpacing.s12),
                        )
                    }
                }
            }
        },
        confirmButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        },
    )
}
