// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.GroupMsg
import org.min.android.service.NodeViewModel
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * GROUP-FS F11-S5: минимальный экран чата MLS-группы. LazyColumn сообщений +
 * композер. Persist-cross-restart есть: `groupHistory` FFI поверх
 * `group_inbox` подгружается в `state.groupMessages[gid]` при открытии.
 * Member list / admin actions — F11-S6 (overflow в header).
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
    val state by nodeVm.state.collectAsState()
    val gid = remember(groupIdHex) { groupIdHex.lowercase() }
    val messages = state.groupMessages[gid] ?: emptyList()
    var draft by remember { mutableStateOf("") }
    val listState = rememberLazyListState()
    var menuOpen by remember { mutableStateOf(false) }
    var showAddMember by remember { mutableStateOf(false) }
    // GROUP-ROLES S7: members+roles sheet.
    var showMembers by remember { mutableStateOf(false) }
    // F8 S4: state-флаги для Remove + Leave диалогов.
    var showRemoveMember by remember { mutableStateOf(false) }
    var showLeaveConfirm by remember { mutableStateOf(false) }
    // F11 S3 / F10 admin-block: separate-флаги для Block + Unblock диалогов.
    var showBlockMember by remember { mutableStateOf(false) }
    var showUnblockMember by remember { mutableStateOf(false) }
    // F10 S4b: показ свежего invite-QR.
    var showInviteQr by remember { mutableStateOf(false) }
    // TASK-182 п. 13: «Без уведомлений» for this group.
    var muted by remember(gid) { mutableStateOf(nodeVm.isChatMuted(FeedItem.groupKey(gid))) }
    // F11-S6: только owner/admin может приглашать. На welcomed-нам пути роль
    // Member (см. GroupReducer) — соответствующие пункты прячем.
    // GROUP-ROLES S7: своя роль авторитетна (GroupRolesSnapshot синкает её в
    // GroupStore). canInvite учитывает openness: Member вправе инвайтить лишь
    // в open-группе. Rust enforce'ит повторно в любом случае.
    val role = remember(gid, state.groups, state.groupMemberRoles) { nodeVm.groupRole(gid) }
    val groupIsOpen = state.groupOpen[gid] ?: false
    // The roles snapshot also says whether only the inviter has
    // confirmed this group; ask for it when the chat opens.
    LaunchedEffect(gid) { nodeVm.loadGroupRoles(gid) }
    val canInvite = org.min.android.GroupPerms.canInvite(role, groupIsOpen)
    // F8 S4: после GroupLeft event NodeViewModel выкидывает gid из
    // state.groups — это сигнал navigate-back. Защита от false-positive
    // на initial composition (state.groups ещё пуст / gid не успел
    // подтянуться): запоминаем «группа хотя бы раз появлялась»
    // — только после этого триггерим onBack(). Без этого track-flag'а
    // юзер с ровно одной группой залипает после leave (advisor F8 fix).
    val groupStillExists = state.groups.any { it.groupIdHex == gid }
    var hasBeenPresent by remember { mutableStateOf(false) }
    LaunchedEffect(groupStillExists) {
        if (groupStillExists) hasBeenPresent = true
        if (hasBeenPresent && !groupStillExists) onBack()
    }

    // Авто-скролл вниз при новом сообщении.
    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }
    // FT-net4-6: открытие клавиатуры ресайзит окно (adjustResize), но список
    // сам не доскролливается — свежие сообщения уезжают под composer. Ловим
    // появление IME (bottom>0) и доводим до низа. Padding НЕ трогаем (root уже
    // инсетит safeDrawing.exclude(ime) — иначе пустая полоса, FT-net bug-3).
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    LaunchedEffect(imeVisible) {
        if (imeVisible && messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        // FT-net bug-3: ime/nav-инсеты НЕ здесь — root инсетит system bars
        // (safeDrawing minus ime), а под клавиатуру окно ресайзится. Дубль
        // imePadding+navigationBarsPadding давал пустую полосу (как ChatScreen).
    ) {
        ScreenHeader(
            title = groupName,
            onBack = onBack,
            right = {
                IconButton(
                    onClick = {
                        // `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: the blocklist is
                        // empty after a restart; ask the node before it is read.
                        nodeVm.loadGroupBlocklist(gid)
                        menuOpen = true
                    },
                ) {
                    Icon(
                        MinIcons.More,
                        contentDescription = stringResource(R.string.group_chat_menu),
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
                DropdownMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                ) {
                    // GROUP-ROLES S7: «Участники» виден всем (просмотр ролей);
                    // действия внутри гейтятся по своей роли.
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.group_members_title)) },
                        leadingIcon = { MenuIcon(MinIcons.Users) },
                        onClick = {
                            menuOpen = false
                            nodeVm.loadGroupRoles(gid)
                            showMembers = true
                        },
                    )
                    if (canInvite) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.group_chat_add_member)) },
                            leadingIcon = { MenuIcon(MinIcons.PersonAdd) },
                            onClick = {
                                menuOpen = false
                                showAddMember = true
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.group_chat_invite_qr)) },
                            leadingIcon = { MenuIcon(MinIcons.Qr) },
                            onClick = {
                                menuOpen = false
                                // F10 S4b: token one-shot; каждый показ — новый QR.
                                nodeVm.generateInviteToken(gid)
                                showInviteQr = true
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.group_chat_remove_member)) },
                            leadingIcon = { MenuIcon(MinIcons.PersonRemove) },
                            onClick = {
                                menuOpen = false
                                showRemoveMember = true
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.group_chat_block_member)) },
                            leadingIcon = { MenuIcon(MinIcons.Block) },
                            onClick = {
                                menuOpen = false
                                showBlockMember = true
                            },
                        )
                        // Unblock is shown only when someone is blocked
                        // (groupBlocked[gid] non-empty, hydrated on menu open).
                        if (!state.groupBlocked[gid].isNullOrEmpty()) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.group_chat_unblock_member)) },
                                leadingIcon = { MenuIcon(MinIcons.Unblock) },
                                onClick = {
                                    menuOpen = false
                                    showUnblockMember = true
                                },
                            )
                        }
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.chat_mute_notifs)) },
                        leadingIcon = { MenuIcon(MinIcons.BellOff) },
                        trailingIcon = { if (muted) MenuCheck() },
                        onClick = {
                            menuOpen = false
                            muted = !muted
                            nodeVm.setChatMuted(FeedItem.groupKey(gid), muted)
                        },
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = {
                            Text(
                                stringResource(R.string.group_chat_leave),
                                color = MaterialTheme.colorScheme.error,
                            )
                        },
                        leadingIcon = { MenuIcon(MinIcons.Logout, stop = true) },
                        onClick = {
                            menuOpen = false
                            showLeaveConfirm = true
                        },
                    )
                }
            },
        )
        // F11-S2: rejoin-banner. NodeViewModel выставляет rejoinAt=now при
        // welcomed-Welcome с previousMembership=true (F9 sticky). Owner и
        // fresh-join не имеют ts ⇒ banner не показывается.
        val rejoinAt = state.groupRejoinAt[gid]
        if (rejoinAt != null) {
            val timeStr = remember(rejoinAt) {
                SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(rejoinAt))
            }
            Text(
                text = stringResource(R.string.group_chat_rejoin_banner, timeStr),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )
        }
        // Until a member other than the inviter confirms the group,
        // the newcomer cannot tell it from a copy only the inviter is in.
        // No timer: silence for days is normal in a mesh.
        if (state.groupOnlyInviterVouches[gid] == true) {
            Text(
                text = stringResource(R.string.group_chat_only_inviter_banner),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )
        }
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (messages.isEmpty()) {
                Text(
                    text = stringResource(R.string.group_chat_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(16.dp).align(Alignment.Center),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp),
                ) {
                    items(messages, key = { it.id }) { msg ->
                        GroupBubble(
                            msg = msg,
                            nameFor = nodeVm::contactName,
                            onRetry = { nodeVm.retryGroupMessage(gid, msg) },
                        )
                    }
                }
            }
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it.take(4096) },
                modifier = Modifier.weight(1f),
                placeholder = { Text(stringResource(R.string.group_chat_placeholder)) },
                singleLine = false,
            )
            IconButton(
                onClick = {
                    val text = draft.trim()
                    if (text.isNotEmpty()) {
                        nodeVm.sendGroupMessage(gid, text)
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

    if (showAddMember) {
        // Скрываем уже-членов из списка кандидатов. knownMembers — это
        // другие; меня самого добавить нельзя (Rust hard-fail на сервер-side).
        val knownSet = nodeVm.groupKnownMembers(gid).toSet()
        val candidates = state.chats
            .distinctBy { it.peerHashHex }
            .filter { it.peerHashHex.lowercase() !in knownSet }
            .map { it.peerHashHex to it.name.ifBlank { it.peerHashHex.take(8) } }
        AddGroupMemberDialog(
            candidates = candidates,
            onDismiss = { showAddMember = false },
            onAdd = { selected ->
                selected.forEach { hash -> nodeVm.addGroupMember(gid, hash) }
                showAddMember = false
            },
        )
    }

    if (showMembers) {
        // GROUP-ROLES S7: self-строка + известные члены, роли из authoritative
        // snapshot (`state.groupMemberRoles`, дефолт Member до прихода). Kick =
        // тот же removeGroupMember (owner/admin remove). loadGroupRoles уже
        // дёрнут при открытии меню.
        val me = nodeVm.selfDestHashHex()?.lowercase()
        val roleMap = state.groupMemberRoles[gid] ?: emptyMap()
        val rows = buildList {
            if (me != null) add(Triple(me, nodeVm.contactName(me) ?: me.take(8), role))
            nodeVm.groupKnownMembers(gid).forEach { h ->
                val hl = h.lowercase()
                if (hl != me) {
                    add(
                        Triple(
                            hl,
                            nodeVm.contactName(h) ?: h.take(8),
                            roleMap[hl] ?: org.min.android.GroupRole.Member,
                        ),
                    )
                }
            }
        }
        MembersRolesDialog(
            members = rows,
            selfDestHex = me ?: "",
            selfRole = role,
            onChangeRole = { hash, newRole -> nodeVm.changeGroupRole(gid, hash, newRole) },
            onKick = { hash -> nodeVm.removeGroupMember(gid, hash) },
            onDismiss = { showMembers = false },
        )
    }

    if (showRemoveMember) {
        // F8 S4: список ИЗВЕСТНЫХ членов как кандидатов на удаление.
        // Имена через contactName fallback на hex-prefix (как Bubble).
        val members = nodeVm.groupKnownMembers(gid)
            .map { it to (nodeVm.contactName(it) ?: it.take(8)) }
        RemoveGroupMemberDialog(
            members = members,
            onDismiss = { showRemoveMember = false },
            onRemove = { selected ->
                selected.forEach { hash -> nodeVm.removeGroupMember(gid, hash) }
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
                nodeVm.leaveGroup(gid)
                // nav-back делает LaunchedEffect(groupStillExists), когда
                // GroupLeft event обновит state.groups.
            },
        )
    }

    if (showBlockMember) {
        // F10 S2 / F11 S3: блокируем известных членов И/ИЛИ контактов
        // (admin-block может быть pre-emptive для не-членов). Тоже из chats:
        // dedup по peerHashHex, исключаем уже-блокированных и нас самих.
        val blockedSet = state.groupBlocked[gid] ?: emptySet()
        val candidates = state.chats
            .distinctBy { it.peerHashHex }
            .filter { it.peerHashHex.lowercase() !in blockedSet }
            .map { it.peerHashHex.lowercase() to it.name.ifBlank { it.peerHashHex.take(8) } }
        RemoveGroupMemberDialog(
            members = candidates,
            onDismiss = { showBlockMember = false },
            onRemove = { selected ->
                selected.forEach { hash -> nodeVm.blockGroupMember(gid, hash) }
                showBlockMember = false
            },
            title = stringResource(R.string.group_block_title),
            confirmLabel = stringResource(R.string.group_block_confirm),
        )
    }

    if (showUnblockMember) {
        val blockedSet = state.groupBlocked[gid] ?: emptySet()
        val items = blockedSet
            .map { hash -> hash to (nodeVm.contactName(hash) ?: hash.take(8)) }
        RemoveGroupMemberDialog(
            members = items,
            onDismiss = { showUnblockMember = false },
            onRemove = { selected ->
                selected.forEach { hash -> nodeVm.unblockGroupMember(gid, hash) }
                showUnblockMember = false
            },
            title = stringResource(R.string.group_unblock_title),
            confirmLabel = stringResource(R.string.group_unblock_confirm),
        )
    }

    if (showInviteQr) {
        InviteQrDialog(
            url = state.groupInviteUrls[gid],
            onDismiss = { showInviteQr = false },
        )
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
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 280.dp),
                ) {
                    items(members, key = { it.first }) { (hash, displayName) ->
                        val isOn = hash in selected.value
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    selected.value = if (isOn) {
                                        selected.value - hash
                                    } else {
                                        selected.value + hash
                                    }
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(checked = isOn, onCheckedChange = null)
                            Text(
                                text = displayName,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier
                                    .padding(start = 8.dp)
                                    .fillMaxWidth(),
                            )
                        }
                    }
                }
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
                Text(stringResource(R.string.groups_cancel))
            }
        },
    )
}

/**
 * GROUP-ROLES S7: список членов группы с ролями (authoritative snapshot) и
 * affordances. `members` = (dest_hash-hex, имя, роль); `selfDestHex`/`selfRole`
 * — наша строка (без действий над собой). Действия видны лишь там, где
 * [org.min.android.GroupPerms] их разрешает; Rust enforce'ит повторно
 * (fail-closed), поэтому UI-сторона — только подсказка.
 */
@Composable
internal fun MembersRolesDialog(
    members: List<Triple<String, String, org.min.android.GroupRole>>,
    selfDestHex: String,
    selfRole: org.min.android.GroupRole,
    onChangeRole: (destHex: String, newRole: org.min.android.GroupRole) -> Unit,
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
                            org.min.android.GroupPerms.allowedRoleTargets(selfRole, role)
                        val kickable = !isSelf &&
                            org.min.android.GroupPerms.canKick(selfRole, role)
                        var menuOpen by remember(hash) { mutableStateOf(false) }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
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

/** GROUP-ROLES S7: локализованная подпись роли (зеркало GroupsScreen). */
@Composable
private fun roleLabel(role: org.min.android.GroupRole): String = when (role) {
    org.min.android.GroupRole.Owner -> stringResource(R.string.groups_role_owner)
    org.min.android.GroupRole.Admin -> stringResource(R.string.groups_role_admin)
    org.min.android.GroupRole.Member -> stringResource(R.string.groups_role_member)
}

@Composable
private fun InviteQrDialog(url: String?, onDismiss: () -> Unit) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.group_invite_qr_title)) },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    stringResource(R.string.group_invite_qr_body),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                if (url == null) {
                    Text(
                        stringResource(R.string.group_invite_qr_generating),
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
                Text(stringResource(R.string.groups_cancel))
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
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 280.dp),
                ) {
                    items(candidates, key = { it.first }) { (hash, displayName) ->
                        val isOn = hash in selected.value
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    selected.value = if (isOn) {
                                        selected.value - hash
                                    } else {
                                        selected.value + hash
                                    }
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(checked = isOn, onCheckedChange = null)
                            Spacer(modifier = Modifier.height(0.dp))
                            Text(
                                text = displayName,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier
                                    .padding(start = 8.dp)
                                    .fillMaxWidth(),
                            )
                        }
                    }
                }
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
                Text(stringResource(R.string.groups_cancel))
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
    val time = remember(msg.timeMs) {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(msg.timeMs))
    }
    val displayName = if (msg.mine) null else (nameFor(msg.senderHex) ?: msg.senderHex.take(8))
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        horizontalArrangement = if (msg.mine) Arrangement.End else Arrangement.Start,
    ) {
        Column(
            modifier = Modifier
                .clip(RoundedCornerShape(12.dp))
                .background(
                    if (msg.mine) MaterialTheme.minColors.bubbleMe
                    else MaterialTheme.minColors.bubbleThem,
                )
                // Only a failed bubble is actionable; a disabled clickable on
                // every other one would read as "disabled" to TalkBack.
                .then(
                    if (msg.failed) Modifier.clickable(onClickLabel = retryLabel, onClick = onRetry)
                    else Modifier,
                )
                .padding(horizontal = 10.dp, vertical = 6.dp),
        ) {
            if (displayName != null) {
                Text(
                    displayName,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            Text(
                msg.text,
                color = if (msg.mine) MaterialTheme.minColors.bubbleMeInk
                        else MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
            )
            if (msg.failed) {
                Text(
                    stringResource(R.string.group_msg_not_sent),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.align(Alignment.End),
                )
            }
            Text(
                time,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.align(Alignment.End),
            )
        }
    }
}
