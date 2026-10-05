// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import androidx.compose.foundation.background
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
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
import org.min.android.service.ChannelPost
import org.min.android.service.NodeViewModel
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
import org.min.android.ui.theme.minColors
import timber.log.Timber
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterMemberInfo

/**
 * UI-3 (CHANNEL/GROUP roster track) — view roster'а: feed posts +
 * композер (owner-only). Live posts из [NodeViewModel.state.channelPosts]
 * (live-only; persistence carry R-S4). 3-dot menu в header → members /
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

    // Узнаём свою роль через store (один shot при mount; UI-1 уже её знает
    // но мы получаем экран по голым route-параметрам, identity не дрейфит).
    var myRole by remember { mutableStateOf<FfiRosterRole?>(null) }
    // GROUP-leave-wire S3: адрес owner'а для sendRosterLeave. Приходит из
    // FFI готовым (`RosterInfo.ownerDestHashHex`) — Kotlin его не выводит,
    // см. [ownerWireTarget].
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
    // TASK-182 п. 13: «Без уведомлений» for this channel.
    var muted by remember(rosterIdHex) {
        mutableStateOf(nodeVm.isChatMuted(FeedItem.channelKey(rosterIdHex.lowercase())))
    }

    LaunchedEffect(rosterIdHex, activeIdentity, state.rostersChangedTick) {
        if (activeIdentity.isEmpty()) return@LaunchedEffect
        try {
            val list = nodeVm.rosterList(activeIdentity)
            val row = list.firstOrNull { it.rosterIdHex == rosterIdHex }
            myRole = row?.myRole
            ownerDestHashHex = row?.let { ownerWireTarget(it) }
        } catch (t: Throwable) {
            Timber.w(t, "roster view: roster list load failed")
            loadError = R.string.rosters_err_view_load
        }
        try {
            edToDest = edToDestMap(nodeVm.rosterMembers(activeIdentity, rosterIdHex))
        } catch (t: Throwable) {
            // Authors keep their key prefix; the posts themselves still load.
            Timber.w(t, "roster view: member list load failed")
        }
        // UI-4 / R-S4: hydrate posts из БД (sender-verified C-S2 history).
        // Live ChannelPostReceived продолжит аппендиться поверх.
        nodeVm.loadRosterPosts(rosterIdHex)
    }
    // GROUP-remove-wire S3: меня удалили — экран pop'ится автоматически.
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
                            nodeVm.setChatMuted(FeedItem.channelKey(rosterIdHex.lowercase()), muted)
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
                        // G-S2: member-side «выйти» — удаляет roster
                        // локально и сигналит owner'у (GROUP-leave-wire S3,
                        // см. [LeaveConfirmDialog]). roster_delete уже
                        // корректно работает member-side через FK CASCADE.
                        // TASK-182 п. 14: destructive item goes last, after a
                        // divider, in the stop colour (prototype channel menu).
                        HorizontalDivider()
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
                    modifier = Modifier.padding(16.dp),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(8.dp),
                ) {
                    items(posts, key = { it.id }) { p ->
                        PostBubble(
                            p,
                            mine = p.sourceHashHex.isEmpty(),
                            authorLabel = p.relayedFromHex?.let {
                                relayAuthorLabel(it, edToDest, nodeVm::contactName)
                            },
                        )
                    }
                }
            }
        }
        // G-S1: composer показываем owner'у всегда + member'у в GROUP.
        // Policy retrieve один раз через rosterList выше (myRole сейчас
        // содержит только роль; нужна также policy для filter). Простой
        // путь: composer показываем если my_role != null (любой member или
        // owner). Permission gate в Rust окончательный.
        if (myRole != null) {
            Composer(onSend = { text -> nodeVm.postChannel(rosterIdHex, text) })
        }
    }

    if (showMembers) {
        MembersDialog(
            rosterIdHex = rosterIdHex,
            membersProvider = { nodeVm.rosterMembers(activeIdentity, rosterIdHex) },
            nameFor = nodeVm::contactName,
            // `ROSTER-REMOVE-UI-COMMENT-STALE`: прежняя редакция говорила
            // «Rust не enforce'ит, нужен wire-сигнал removed-peer'у — carry».
            // Оба утверждения устарели. Wire-сигнал есть
            // (`min_lxmf::RosterRemoveRef`), а приёмник
            // `apply_incoming_roster_remove`
            // (`crates/min-node/src/node.rs:2286`) резолвит роль отправителя
            // (`roster_actor_role`, owner-пин либо роль его строки; неопознан
            // ⇒ drop) и гоняет её через ту же матрицу, что и группы:
            // `roles::can(actor, Action::Kick, target, …)` — `node.rs:2352`.
            // Не вправе ⇒ `warn!` + drop. Так что enforcement на проводе есть,
            // и этот gate ему не замена.
            // Замеченное расхождение (НЕ трогаем здесь — это поведение, не
            // комментарий): UI строже провода. `roles::can` разрешает `Kick`
            // и админу, а здесь исключать может только OWNER, — то есть админ
            // видит запрет в интерфейсе, хотя его remove чужой узел бы принял.
            canRemove = (myRole == FfiRosterRole.OWNER),
            blockedProvider = { nodeVm.rosterBlockedAuthors(activeIdentity, rosterIdHex) },
            onBlock = { edHex ->
                nodeVm.rosterBlockAuthor(activeIdentity, rosterIdHex, edHex)
            },
            onUnblock = { edHex ->
                nodeVm.rosterUnblockAuthor(activeIdentity, rosterIdHex, edHex)
            },
            onRemove = { member ->
                val memberHex = member.memberIdentityHex
                val memberDest = memberWireTarget(member)
                nodeVm.rosterRemoveMember(activeIdentity, rosterIdHex, memberHex)
                // GROUP-remove-wire S3: уведомить removed-member'а
                // wire-сигналом (он pop'ит свой RosterViewScreen).
                // HIT-only — если path неизвестен, peer пропустит,
                // но это volatile membership-sync (carry).
                nodeVm.sendRosterRemove(memberDest, rosterIdHex, memberHex)
            },
            onDismiss = { showMembers = false },
        )
    }

    if (showInvite) {
        InviteDialog(
            rosterName = rosterName,
            inviteProvider = {
                val bytes = nodeVm.rosterShare(activeIdentity, rosterIdHex)
                bytes.joinToString(separator = "") { byte -> "%02x".format(byte.toInt() and 0xFF) }
            },
            onDismiss = { showInvite = false },
        )
    }

    if (showInviteMember) {
        InviteMemberDialog(
            rosterIdHex = rosterIdHex,
            membersProvider = { nodeVm.rosterMembers(activeIdentity, rosterIdHex) },
            candidates = state.chats
                .distinctBy { it.peerHashHex }
                .map { it.peerHashHex to it.name.ifBlank { it.peerHashHex.take(8) } },
            onInvite = { targetDestHashHex ->
                nodeVm.rosterInviteMember(targetDestHashHex, rosterIdHex)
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
            onDismissRequest = { nodeVm.dismissRosterInviteNotice() },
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
                DialogGhostButton(onClick = { nodeVm.dismissRosterInviteNotice() }) {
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
                            // Owner-side delete не требует wire (своё
                            // локальное); member-side выход — [LeaveConfirmDialog].
                            nodeVm.rosterDelete(activeIdentity, rosterIdHex)
                            showDeleteConfirm = false
                            onBack()
                        } catch (t: Throwable) {
                            Timber.w(t, "roster delete failed")
                            loadError = R.string.rosters_err_delete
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
                    Text(stringResource(R.string.rosters_cancel))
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
                        // GROUP-leave-wire S3: member выходит ⇒ ПЕРЕД
                        // локальным удалением сигналим owner'у, чтобы
                        // он снял нас из своих rosters.
                        ownerDestHashHex?.let { ownerDest ->
                            nodeVm.sendRosterLeave(ownerDest, rosterIdHex)
                        }
                        nodeVm.rosterDelete(activeIdentity, rosterIdHex)
                        onBack()
                    } catch (t: Throwable) {
                        Timber.w(t, "roster leave failed")
                        loadError = R.string.rosters_err_leave
                    }
                }
            },
            onDismiss = { showLeaveConfirm = false },
        )
    }
}

/**
 * TASK-182 п. 14: member-side «Покинуть канал». Its own wording instead of the
 * owner's «Удалить? Это снимет всех участников», which was wrong for a member:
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
                Text(stringResource(R.string.rosters_cancel))
            }
        },
    )
}

// UI-TELEGRAM-POLISH-V1: канал-пост в прототипе (`.msg--post`) — нейтральная
// полноширинная карточка (surface-фон, rule-бордер) БЕЗ two-tone
// mine/them-выравнивания: авторство несёт только строка attribution ниже.
@Composable
private fun PostBubble(post: ChannelPost, mine: Boolean, authorLabel: String?) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MinShapes.post)
                .background(MaterialTheme.colorScheme.surface)
                .border(1.dp, MaterialTheme.minColors.border, MinShapes.post)
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            // G-S1 attribution: «Bob:» если post пришёл через owner-relay.
            // TASK-190: the name comes from the member list and contacts
            // ([relayAuthorLabel]); an unknown author keeps the key prefix.
            authorLabel?.let { label ->
                Text(
                    text = label,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            Text(
                text = post.content,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
            )
            // HUNT-C5-residual: тотальный провал fan-out'а — это про свой узел
            // (перегружен, повтор осмысленен), в отличие от точечного
            // недоступного получателя в канале (CHANNEL-POST-UNDELIVERED-
            // MEANS-NOT-QUEUED: решение автора 2026-09-14 — маркер по
            // отдельным адресатам не делаем, при доступной аудитории он
            // почти всегда включён и приучает игнорировать предупреждения).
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
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedTextField(
            value = draft,
            onValueChange = { draft = it },
            modifier = Modifier.weight(1f),
            placeholder = { Text(stringResource(R.string.rosters_post_hint)) },
            maxLines = 4,
        )
        Spacer(modifier = Modifier.size(8.dp))
        IconButton(
            onClick = {
                if (draft.isNotBlank()) {
                    onSend(draft.trim())
                    draft = ""
                }
            },
            enabled = draft.isNotBlank(),
        ) {
            Icon(
                Icons.AutoMirrored.Filled.Send,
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
    // A-S4-group-wire S3 (D4): owner-only модерация канала. Блок-ключ =
    // 32B Ed25519 (64 hex) автора. blockedProvider возвращает текущий список
    // (64-hex lowercase из hex::encode); on[Un]Block применяют изменение.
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
            err = R.string.rosters_err_load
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
                        err = R.string.rosters_err_member_remove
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
                            modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "${roleLabel(mem.role)} ${memberLabel(mem.memberDestHashHex, nameFor)}",
                                color = MaterialTheme.colorScheme.onSurface,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f),
                            )
                            // G-S2: owner может remove'ить любого кроме self
                            // (роль Owner на себе — нельзя выкинуть себя через
                            // remove, для этого Delete group).
                            if (canRemove && mem.role != FfiRosterRole.OWNER) {
                                // A-S4-group-wire S3: block-ключ = Ed25519-
                                // половина member_identity ([32..64] core =
                                // hex-символы [64..128]) — совпадает с rel_from,
                                // который owner проверяет при re-fan-out.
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
                                                err = R.string.rosters_err_member_block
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
                    Spacer(modifier = Modifier.height(8.dp))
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
                                .padding(vertical = 12.dp),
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
