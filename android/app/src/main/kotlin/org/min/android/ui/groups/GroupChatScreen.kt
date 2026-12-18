// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import androidx.compose.ui.semantics.Role
import org.min.android.ui.components.MinTextField
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.rememberMinHaptics
import org.min.android.ui.components.rememberClockTime
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.ui.draft.rememberDraft
import uniffi.min_ffi.DraftChatKind
import org.min.android.service.GroupMsg
import org.min.android.service.NodeViewModel
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.messageText
import org.min.android.ui.theme.minColors
import org.min.android.ui.takeWithoutSplitting

/**
 * GROUP-FS F11-S5: a minimal chat screen for an MLS group. LazyColumn of messages +
 * composer. Persistence across restart exists: `groupHistory` FFI over
 * `group_inbox` is loaded into `state.groupMessages[gid]` on opening.
 * Member list / admin actions — F11-S6 (overflow in the header).
 *
 * Source-of-truth: `state.groupMessages[gid]` (mirror channelPosts).
 */
@Composable
fun GroupChatScreen(
    nodeVm: NodeViewModel,
    groupIdHex: String,
    groupName: String,
    onBack: () -> Unit,
) {
    val state by nodeVm.state.collectAsStateWithLifecycle()
    val gid = remember(groupIdHex) { groupIdHex.lowercase() }
    val messages = state.groupMessages[gid] ?: emptyList()
    val listState = rememberLazyListState()
    var menuOpen by remember { mutableStateOf(false) }
    var showAddMember by remember { mutableStateOf(false) }
    // GROUP-ROLES S7: members+roles sheet.
    var showMembers by remember { mutableStateOf(false) }
    // F8 S4: state flags for the Remove + Leave dialogs.
    var showRemoveMember by remember { mutableStateOf(false) }
    var showLeaveConfirm by remember { mutableStateOf(false) }
    // F11 S3 / F10 admin-block: separate flags for the Block + Unblock dialogs.
    var showBlockMember by remember { mutableStateOf(false) }
    var showUnblockMember by remember { mutableStateOf(false) }
    // F10 S4b: show the fresh invite QR.
    var showInviteQr by remember { mutableStateOf(false) }
    // TASK-182 item 13: "Without notifications" for this group.
    var muted by remember(gid) { mutableStateOf(nodeVm.contacts.isChatMuted(FeedItem.groupKey(gid))) }
    // TASK-736: the group on screen raises no notification and takes its own.
    DisposableEffect(gid) {
        val key = FeedItem.groupKey(gid)
        AppContainer.setOpenChat(key)
        onDispose { AppContainer.clearOpenChat(key) }
    }
    // F11-S6: only the owner/admin may invite. On the welcomed-us path the role is
    // Member (see GroupReducer) — the corresponding items are hidden.
    // GROUP-ROLES S7: one's own role is authoritative (GroupRolesSnapshot syncs it into
    // GroupStore). canInvite takes openness into account: a Member may invite only
    // in an open group. Rust enforces it again in any case.
    val role = remember(gid, state.groups, state.groupMemberRoles) { nodeVm.groupRole(gid) }
    val groupIsOpen = state.groupOpen[gid] ?: false
    // The roles snapshot also says whether only the inviter has
    // confirmed this group; ask for it when the chat opens.
    LaunchedEffect(gid) { nodeVm.groups.loadGroupRoles(gid) }
    val canInvite = org.min.android.group.GroupPerms.canInvite(role, groupIsOpen)
    // F8 S4: after the GroupLeft event NodeViewModel removes the gid from
    // state.groups — this is the navigate-back signal. A guard against a false positive
    // on the initial composition (state.groups is still empty / the gid has not yet
    // come up): we remember "the group has appeared at least once"
    // — only after that do we trigger onBack(). Without this tracking flag
    // a user with exactly one group gets stuck after leaving (advisor F8 fix).
    val groupStillExists = state.groups.any { it.groupIdHex == gid }
    var hasBeenPresent by remember { mutableStateOf(false) }
    LaunchedEffect(groupStillExists) {
        if (groupStillExists) hasBeenPresent = true
        if (hasBeenPresent && !groupStillExists) onBack()
    }

    // FT-net4-6: opening the keyboard brings the list to the bottom. Padding is NOT
    // touched (the root already insets safeDrawing together with ime — otherwise an empty
    // strip, FT-net bug-3).
    // TASK-190: new messages are followed only from the bottom or when mine;
    // the first open jumps instead of animating through the history.
    FollowNewest(
        listState = listState,
        count = messages.size,
        lastKey = messages.lastOrNull()?.id,
        lastIsMine = messages.lastOrNull()?.mine == true,
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        // FT-net bug-3: ime/nav insets are NOT here — the root insets safeDrawing
        // together with the keyboard (TASK-190). A duplicate imePadding+navigationBarsPadding
        // gave an empty strip (as in ChatScreen).
    ) {
        ScreenHeader(
            title = groupName,
            onBack = onBack,
            right = {
                GroupChatMenu(
                    expanded = menuOpen,
                    onOpen = {
                        // `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: the blocklist is
                        // empty after a restart; ask the node before it is read.
                        nodeVm.groups.loadGroupBlocklist(gid)
                        menuOpen = true
                    },
                    onDismiss = { menuOpen = false },
                    canInvite = canInvite,
                    // Unblock is shown only when someone is blocked
                    // (groupBlocked[gid] non-empty, hydrated on menu open).
                    hasBlocked = !state.groupBlocked[gid].isNullOrEmpty(),
                    muted = muted,
                    onMembers = {
                        nodeVm.groups.loadGroupRoles(gid)
                        showMembers = true
                    },
                    onAddMember = { showAddMember = true },
                    onInviteQr = {
                        // F10 S4b: token one-shot; each showing is a new QR.
                        nodeVm.groups.generateInviteToken(gid)
                        showInviteQr = true
                    },
                    onRemoveMember = { showRemoveMember = true },
                    onBlockMember = { showBlockMember = true },
                    onUnblockMember = { showUnblockMember = true },
                    onToggleMute = {
                        muted = !muted
                        nodeVm.contacts.setChatMuted(FeedItem.groupKey(gid), muted)
                    },
                    onLeave = { showLeaveConfirm = true },
                )
            },
        )
        // F11-S2: rejoin banner. NodeViewModel sets rejoinAt=now on a
        // welcomed Welcome with previousMembership=true (F9 sticky). The owner and
        // a fresh join have no timestamp ⇒ the banner is not shown.
        val rejoinAt = state.groupRejoinAt[gid]
        if (rejoinAt != null) {
            val timeStr = rememberClockTime(rejoinAt)
            GroupNoticeBanner(stringResource(R.string.group_chat_rejoin_banner, timeStr))
        }
        // Until a member other than the inviter confirms the group,
        // the newcomer cannot tell it from a copy only the inviter is in.
        // No timer: silence for days is normal in a mesh.
        if (state.groupOnlyInviterVouches[gid] == true) {
            GroupNoticeBanner(stringResource(R.string.group_chat_only_inviter_banner))
        }
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (messages.isEmpty()) {
                Text(
                    text = stringResource(R.string.group_chat_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(MinSpacing.s16).align(Alignment.Center),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(horizontal = MinSpacing.s8),
                ) {
                    items(messages, key = { it.id }) { msg ->
                        GroupBubble(
                            msg = msg,
                            nameFor = nodeVm.contacts::contactName,
                            onRetry = { nodeVm.groups.retryGroupMessage(gid, msg) },
                        )
                    }
                }
            }
        }
        GroupComposer(groupIdHex = gid, onSend = { text -> nodeVm.groups.sendGroupMessage(gid, text) })
    }

    if (showAddMember) {
        // Hide the already-members from the candidates list. knownMembers are
        // the others; one cannot add oneself (Rust hard-fails on the server side).
        val knownSet = nodeVm.groupKnownMembers(gid).toSet()
        val candidates = state.chats
            .distinctBy { it.peerHashHex }
            .filter { it.peerHashHex.lowercase() !in knownSet }
            .map { it.peerHashHex to it.name.ifBlank { it.peerHashHex.take(8) } }
        AddGroupMemberDialog(
            candidates = candidates,
            onDismiss = { showAddMember = false },
            onAdd = { selected ->
                selected.forEach { hash -> nodeVm.groups.addGroupMember(gid, hash) }
                showAddMember = false
            },
        )
    }

    if (showMembers) {
        // GROUP-ROLES S7: the self row + known members, roles from the authoritative
        // snapshot (`state.groupMemberRoles`, default Member until it arrives). Kick =
        // the same removeGroupMember (owner/admin remove). loadGroupRoles is already
        // triggered when the menu is opened.
        val me = nodeVm.selfDestHashHex()?.lowercase()
        val roleMap = state.groupMemberRoles[gid] ?: emptyMap()
        val rows = buildList {
            if (me != null) add(Triple(me, nodeVm.contacts.contactName(me) ?: me.take(8), role))
            nodeVm.groupKnownMembers(gid).forEach { h ->
                val hl = h.lowercase()
                if (hl != me) {
                    add(
                        Triple(
                            hl,
                            nodeVm.contacts.contactName(h) ?: h.take(8),
                            roleMap[hl] ?: org.min.android.store.GroupRole.Member,
                        ),
                    )
                }
            }
        }
        MembersRolesDialog(
            members = rows,
            selfDestHex = me ?: "",
            selfRole = role,
            onChangeRole = { hash, newRole -> nodeVm.groups.changeGroupRole(gid, hash, newRole) },
            onKick = { hash -> nodeVm.groups.removeGroupMember(gid, hash) },
            onDismiss = { showMembers = false },
        )
    }

    if (showRemoveMember) {
        // F8 S4: the list of KNOWN members as candidates for removal.
        // Names via contactName with a hex-prefix fallback (as in Bubble).
        val members = nodeVm.groupKnownMembers(gid)
            .map { it to (nodeVm.contacts.contactName(it) ?: it.take(8)) }
        RemoveGroupMemberDialog(
            members = members,
            onDismiss = { showRemoveMember = false },
            onRemove = { selected ->
                selected.forEach { hash -> nodeVm.groups.removeGroupMember(gid, hash) }
                showRemoveMember = false
            },
        )
    }

    if (showLeaveConfirm) {
        LeaveGroupConfirmDialog(
            groupName = groupName,
            onDismiss = { showLeaveConfirm = false },
            onConfirm = {
                showLeaveConfirm = false
                nodeVm.groups.leaveGroup(gid)
                // nav-back is done by LaunchedEffect(groupStillExists), when the
                // GroupLeft event updates state.groups.
            },
        )
    }

    if (showBlockMember) {
        // F10 S2 / F11 S3: block the known members AND/OR contacts
        // (an admin block may be pre-emptive for non-members). Also from chats:
        // dedup by peerHashHex, excluding the already blocked and ourselves.
        val blockedSet = state.groupBlocked[gid] ?: emptySet()
        val candidates = state.chats
            .distinctBy { it.peerHashHex }
            .filter { it.peerHashHex.lowercase() !in blockedSet }
            .map { it.peerHashHex.lowercase() to it.name.ifBlank { it.peerHashHex.take(8) } }
        RemoveGroupMemberDialog(
            members = candidates,
            onDismiss = { showBlockMember = false },
            onRemove = { selected ->
                selected.forEach { hash -> nodeVm.groups.blockGroupMember(gid, hash) }
                showBlockMember = false
            },
            title = stringResource(R.string.group_block_title),
            confirmLabel = stringResource(R.string.group_block_confirm),
        )
    }

    if (showUnblockMember) {
        val blockedSet = state.groupBlocked[gid] ?: emptySet()
        val items = blockedSet
            .map { hash -> hash to (nodeVm.contacts.contactName(hash) ?: hash.take(8)) }
        RemoveGroupMemberDialog(
            members = items,
            onDismiss = { showUnblockMember = false },
            onRemove = { selected ->
                selected.forEach { hash -> nodeVm.groups.unblockGroupMember(gid, hash) }
                showUnblockMember = false
            },
            title = stringResource(R.string.group_unblock_title),
            confirmLabel = stringResource(R.string.group_unblock_confirm),
        )
    }

    if (showInviteQr) {
        InviteQrDialog(
            url = state.groupInviteUrls[gid],
            failed = gid in state.groupInviteFailed,
            onDismiss = { showInviteQr = false },
        )
    }
}

/**
 * Overflow menu of [GroupChatScreen]. Extracted from the screen (TASK-190,
 * size of the composable): every item closes the menu, then runs its action.
 */
@Composable
private fun GroupChatMenu(
    expanded: Boolean,
    onOpen: () -> Unit,
    onDismiss: () -> Unit,
    canInvite: Boolean,
    hasBlocked: Boolean,
    muted: Boolean,
    onMembers: () -> Unit,
    onAddMember: () -> Unit,
    onInviteQr: () -> Unit,
    onRemoveMember: () -> Unit,
    onBlockMember: () -> Unit,
    onUnblockMember: () -> Unit,
    onToggleMute: () -> Unit,
    onLeave: () -> Unit,
) {
    IconButton(onClick = onOpen) {
        Icon(
            MinIcons.More,
            contentDescription = stringResource(R.string.group_chat_menu),
            tint = MaterialTheme.colorScheme.primary,
        )
    }
    DropdownMenu(
        expanded = expanded,
        onDismissRequest = onDismiss,
    ) {
        // GROUP-ROLES S7: "Members" is visible to everyone (viewing roles);
        // actions inside are gated by one's own role.
        DropdownMenuItem(
            text = { Text(stringResource(R.string.group_members_title)) },
            leadingIcon = { MenuIcon(MinIcons.Users) },
            onClick = {
                onDismiss()
                onMembers()
            },
        )
        if (canInvite) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.group_chat_add_member)) },
                leadingIcon = { MenuIcon(MinIcons.PersonAdd) },
                onClick = {
                    onDismiss()
                    onAddMember()
                },
            )
            DropdownMenuItem(
                text = { Text(stringResource(R.string.group_chat_invite_qr)) },
                leadingIcon = { MenuIcon(MinIcons.Qr) },
                onClick = {
                    onDismiss()
                    onInviteQr()
                },
            )
            DropdownMenuItem(
                text = { Text(stringResource(R.string.group_chat_remove_member)) },
                leadingIcon = { MenuIcon(MinIcons.PersonRemove) },
                onClick = {
                    onDismiss()
                    onRemoveMember()
                },
            )
            DropdownMenuItem(
                text = { Text(stringResource(R.string.group_chat_block_member)) },
                leadingIcon = { MenuIcon(MinIcons.Block) },
                onClick = {
                    onDismiss()
                    onBlockMember()
                },
            )
            if (hasBlocked) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.group_chat_unblock_member)) },
                    leadingIcon = { MenuIcon(MinIcons.Unblock) },
                    onClick = {
                        onDismiss()
                        onUnblockMember()
                    },
                )
            }
        }
        DropdownMenuItem(
            text = { Text(stringResource(R.string.chat_mute_notifs)) },
            leadingIcon = { MenuIcon(MinIcons.BellOff) },
            trailingIcon = { if (muted) MenuCheck() },
            onClick = {
                onDismiss()
                onToggleMute()
            },
        )
        HorizontalDivider(color = MaterialTheme.minColors.border)
        DropdownMenuItem(
            text = {
                Text(
                    stringResource(R.string.group_chat_leave),
                    color = MaterialTheme.colorScheme.error,
                )
            },
            leadingIcon = { MenuIcon(MinIcons.Logout, stop = true) },
            onClick = {
                onDismiss()
                onLeave()
            },
        )
    }
}

/** A full-width notice line under the group header (rejoin, only-inviter). */
@Composable
private fun GroupNoticeBanner(text: String) {
    Text(
        text = text,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
    )
}

/**
 * Message composer of [GroupChatScreen]; its draft is kept in the store
 * (TASK-553). A sent text leaves the field at once: a group message that
 * fails stays in the chat as a bubble to retry, so nothing typed is lost.
 */
@Composable
private fun GroupComposer(groupIdHex: String, onSend: (String) -> Unit) {
    val groupDraft = rememberDraft<Nothing>(DraftChatKind.GROUP, groupIdHex, null)
    var draft by groupDraft::text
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
            onValueChange = { draft = it.takeWithoutSplitting(4096) },
            modifier = Modifier.weight(1f),
            placeholder = { Text(stringResource(R.string.group_chat_placeholder)) },
            singleLine = false,
            maxLines = 4,
        )
        IconButton(
            onClick = {
                val text = draft.trim()
                if (text.isNotEmpty()) {
                    // TASK-658: the send is felt as well as seen.
                    haptics.play(MinHaptic.Send)
                    onSend(text)
                    draft = ""
                }
            },
        ) {
            Icon(
                MinIcons.Send,
                contentDescription = stringResource(R.string.group_chat_send),
                tint = MaterialTheme.colorScheme.primary,
            )
        }
    }
}

@Composable
private fun RemoveGroupMemberDialog(
    members: List<Pair<String, String>>,
    onDismiss: () -> Unit,
    onRemove: (selected: List<String>) -> Unit,
    title: String = stringResource(R.string.group_remove_title),
    confirmLabel: String = stringResource(R.string.group_remove_confirm),
) {
    val selected = remember { mutableStateOf(setOf<String>()) }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            if (members.isEmpty()) {
                Text(
                    stringResource(R.string.group_remove_no_members),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                MemberCheckList(
                    people = members,
                    selected = selected.value,
                    onToggle = { selected.value = selected.value.toggled(it) },
                    maxHeight = 280.dp,
                )
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = { onRemove(selected.value.toList()) },
                enabled = selected.value.isNotEmpty(),
            ) {
                Text(confirmLabel)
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
 * GROUP-ROLES S7: the list of group members with roles (authoritative snapshot) and
 * affordances. `members` = (dest_hash-hex, name, role); `selfDestHex`/`selfRole`
 * — our row (no actions over oneself). Actions are visible only where
 * [org.min.android.group.GroupPerms] allows them; Rust enforces again
 * (fail-closed), so the UI side is only a hint.
 */
@Composable
internal fun MembersRolesDialog(
    members: List<Triple<String, String, org.min.android.store.GroupRole>>,
    selfDestHex: String,
    selfRole: org.min.android.store.GroupRole,
    onChangeRole: (destHex: String, newRole: org.min.android.store.GroupRole) -> Unit,
    onKick: (destHex: String) -> Unit,
    onDismiss: () -> Unit,
) {
    // TASK-190: a kick is confirmed; the question replaces the list while open.
    var kickTarget by remember { mutableStateOf<Pair<String, String>?>(null) }
    kickTarget?.let { (hash, name) ->
        ConfirmStopDialog(
            title = stringResource(R.string.group_kick_dialog_title, name),
            confirmLabel = stringResource(R.string.group_members_kick),
            onConfirm = {
                kickTarget = null
                onKick(hash)
            },
            onDismiss = { kickTarget = null },
        )
        return
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.group_members_title)) },
        text = {
            if (members.isEmpty()) {
                Text(
                    stringResource(R.string.group_remove_no_members),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp),
                ) {
                    items(members, key = { it.first }) { (hash, displayName, role) ->
                        val isSelf = hash.equals(selfDestHex, ignoreCase = true)
                        val roleTargets = if (isSelf) emptyList() else
                            org.min.android.group.GroupPerms.allowedRoleTargets(selfRole, role)
                        val kickable = !isSelf &&
                            org.min.android.group.GroupPerms.canKick(selfRole, role)
                        var menuOpen by remember(hash) { mutableStateOf(false) }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = MinSpacing.s8),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (isSelf) {
                                        stringResource(R.string.group_members_you, displayName)
                                    } else {
                                        displayName
                                    },
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = roleLabel(role),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (roleTargets.isNotEmpty() || kickable) {
                                Box {
                                    IconButton(onClick = { menuOpen = true }) {
                                        Icon(
                                            MinIcons.More,
                                            contentDescription = stringResource(
                                                R.string.group_members_actions,
                                            ),
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                    DropdownMenu(
                                        expanded = menuOpen,
                                        onDismissRequest = { menuOpen = false },
                                    ) {
                                        roleTargets.forEach { target ->
                                            DropdownMenuItem(
                                                text = {
                                                    Text(
                                                        stringResource(
                                                            R.string.group_members_set_role,
                                                            roleLabel(target),
                                                        ),
                                                    )
                                                },
                                                onClick = {
                                                    menuOpen = false
                                                    onChangeRole(hash, target)
                                                },
                                            )
                                        }
                                        if (kickable) {
                                            DropdownMenuItem(
                                                text = {
                                                    Text(stringResource(R.string.group_members_kick))
                                                },
                                                onClick = {
                                                    menuOpen = false
                                                    kickTarget = hash to displayName
                                                },
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.close))
            }
        },
    )
}

/** GROUP-ROLES S7: localized role label (the same one GroupsScreen reads). */
@Composable
internal fun roleLabel(role: org.min.android.store.GroupRole): String = when (role) {
    org.min.android.store.GroupRole.Owner -> stringResource(R.string.groups_role_owner)
    org.min.android.store.GroupRole.Admin -> stringResource(R.string.groups_role_admin)
    org.min.android.store.GroupRole.Member -> stringResource(R.string.groups_role_member)
}

@Composable
private fun InviteQrDialog(url: String?, failed: Boolean, onDismiss: () -> Unit) {
    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-213: an invite grants membership — no screenshots or recording.
        secure = true,
        title = { Text(stringResource(R.string.group_invite_qr_title)) },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    stringResource(R.string.group_invite_qr_body),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(MinSpacing.s12))
                if (url == null) {
                    Text(
                        stringResource(
                            if (failed) R.string.group_invite_qr_failed else R.string.group_invite_qr_generating,
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    QrImage(content = url, modifier = Modifier.fillMaxWidth())
                }
            }
        },
        confirmButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.close))
            }
        },
    )
}

@Composable
private fun LeaveGroupConfirmDialog(
    groupName: String,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.group_leave_title)) },
        text = {
            Text(
                text = stringResource(R.string.group_leave_body, groupName),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
        confirmButton = {
            DialogPrimaryButton(stop = true, onClick = onConfirm) {
                Text(stringResource(R.string.group_leave_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

@Composable
private fun AddGroupMemberDialog(
    candidates: List<Pair<String, String>>,
    onDismiss: () -> Unit,
    onAdd: (selected: List<String>) -> Unit,
) {
    val selected = remember { mutableStateOf(setOf<String>()) }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.group_add_title)) },
        text = {
            if (candidates.isEmpty()) {
                Text(
                    stringResource(R.string.group_add_no_candidates),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                MemberCheckList(
                    people = candidates,
                    selected = selected.value,
                    onToggle = { selected.value = selected.value.toggled(it) },
                    maxHeight = 280.dp,
                )
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = { onAdd(selected.value.toList()) },
                enabled = selected.value.isNotEmpty(),
            ) {
                Text(stringResource(R.string.group_add_confirm))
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
 * One group message. A failed send of ours says so in words and resends on tap
 * (TASK-190): the message is already on screen, so its loss must not be silent.
 */
@Composable
internal fun GroupBubble(msg: GroupMsg, nameFor: (String) -> String?, onRetry: () -> Unit) {
    val retryLabel = stringResource(R.string.chat_retry)
    val time = rememberClockTime(msg.timeMs)
    // TASK-317: an author the core cannot name yet is "a group member".
    val unknownAuthor = stringResource(R.string.group_author_unknown)
    val displayName = when {
        msg.mine -> null
        msg.senderHex == null -> unknownAuthor
        else -> nameFor(msg.senderHex) ?: msg.senderHex.take(8)
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = MinSpacing.s2),
        horizontalArrangement = if (msg.mine) Arrangement.End else Arrangement.Start,
    ) {
        Column(
            modifier = Modifier
                .clip(MinShapes.post)
                .background(
                    if (msg.mine) MaterialTheme.minColors.bubbleMe
                    else MaterialTheme.minColors.bubbleThem,
                )
                // Only a failed bubble is actionable; a disabled clickable on
                // every other one would read as "disabled" to TalkBack.
                .then(
                    if (msg.failed) Modifier.clickable(onClickLabel = retryLabel, role = Role.Button, onClick = onRetry)
                    else Modifier,
                )
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
        ) {
            if (displayName != null) {
                Text(
                    displayName,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            // TASK-815: message text takes the size the person picked in Appearance.
            Text(
                msg.text,
                color = if (msg.mine) MaterialTheme.minColors.bubbleMeInk
                        else MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.messageText,
            )
            if (msg.failed) {
                Text(
                    stringResource(R.string.group_msg_not_sent),
                    color = MaterialTheme.minColors.bubbleMeErrInk,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.align(Alignment.End),
                )
            }
            Text(
                time,
                color = if (msg.mine) MaterialTheme.minColors.bubbleMeMeta
                        else MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.align(Alignment.End),
            )
        }
    }
}
