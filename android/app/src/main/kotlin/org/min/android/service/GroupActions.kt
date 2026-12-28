// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.group.GroupReducer
import org.min.android.store.GroupRole
import org.min.android.store.GroupStore
import org.min.android.uri.InviteUri
import org.min.android.MinApp
import org.min.android.R
import org.min.android.coroutine.launchFfi
import timber.log.Timber
import uniffi.min_ffi.NodeEvent

/**
 * Group actions of [NodeViewModel] (TASK-167 row K): membership, roles and
 * blocks, QR and held invitations, and group sends. The state they change is
 * the view model's [NodeUiState]; naming a new group stays in the view model,
 * which pairs the name with the `GroupCreated` event.
 */
class GroupActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    private val groupStore: GroupStore,
    private val selfDest: () -> String?,
) {
    /**
     * TASK-554: a group change the user asked for. A refusal of the call is
     * shown through [NodeUiState.error] (the notice host), not only logged:
     * the member sheet used to look as if the change was made.
     */
    private fun launchMemberAction(label: String, @StringRes error: Int, block: suspend () -> Unit) {
        scope.launch(Dispatchers.IO) {
            runCatching { block() }.onFailure { e ->
                Timber.tag(label).w(e, "group action failed")
                state.update { it.copy(error = newerAppNotice(e, error)) }
            }
        }
    }

    /** F11-S4: add a member to an existing group (admin/owner action). */
    fun addGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        launchMemberAction("addGroupMember", R.string.err_group_action) {
            nodeApi.addGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F8 S4: remove a member from a group (owner-only action). */
    fun removeGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        launchMemberAction("removeGroupMember", R.string.err_group_member_remove) {
            nodeApi.removeGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /**
     * GROUP-ROLES S7: request a snapshot of the members' roles in the group (incl. self) for
     * UI hydration. The reply is the `GroupRolesSnapshot` event, which updates
     * `state.groupMemberRoles`/`groupOpen`. Called when the members-
     * sheet opens. An empty member set ⇒ no-op.
     */
    fun loadGroupRoles(groupIdHex: String) {
        val gid = groupIdHex.lowercase()
        val me = selfDest()?.lowercase()
        val dests = (groupStore.knownMembers(gid) + listOfNotNull(me)).distinct()
        if (dests.isEmpty()) return
        val nodeApi by lazy { app.nodeRepository }
        scope.launchFfi("loadGroupRoles") {
            nodeApi.requestGroupRoles(gid, dests)
        }
    }

    /**
     * GROUP-ROLES S7: admin action promote/demote of a member. Rust authorizes it
     * against the role registry (fail-closed) and commits the new registry to the group;
     * the self-view comes back as `GroupRoleChanged`. Rejection is silent (no event).
     */
    fun changeGroupRole(groupIdHex: String, targetDestHashHex: String, newRole: GroupRole) {
        val nodeApi by lazy { app.nodeRepository }
        launchMemberAction("changeGroupRole", R.string.err_group_action) {
            nodeApi.changeGroupRole(groupIdHex, targetDestHashHex, newRole.toU8())
        }
    }

    /**
     * F8 S4: voluntarily leave the group. Local drop on the self side; best-effort
     * `min:mls_left` hint to the remaining members (Rust). The caller (UI) must nav back
     * after the GroupLeft event.
     */
    fun leaveGroup(groupIdHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        launchMemberAction("leaveGroup", R.string.err_group_leave) {
            nodeApi.leaveGroup(groupIdHex)
        }
    }

    /**
     * `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: hydrate `state.groupBlocked[gid]` from
     * the node, which keeps blocking across a restart while this map starts
     * empty. The answer is one `GroupMemberBlocked(inserted = false)` per member
     * blocked now, on the same ordered band as the live acks, so an unblock of
     * a later command arrives after it and wins in [NodeStateReducer]. Called
     * when the group menu opens: every reader of the map sits behind it.
     */
    fun loadGroupBlocklist(groupIdHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        scope.launchFfi("loadGroupBlocklist") {
            nodeApi.requestGroupBlocklist(groupIdHex.lowercase())
        }
    }

    /**
     * F10 S2: put `member_dest_hash` into the group's admin block set. Any
     * subsequent `addGroupMember(gid, member)` is dropped on the send side
     * (GroupMemberBlockedReject), and an incoming kp_req from the member is silently dropped.
     * The block is NOT per-node-local: GROUP-ROLES S6c broadcasts the action as a signed
     * `min:member_block` and merges the copies per target with an LWW register.
     */
    fun blockGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        launchMemberAction("blockGroupMember", R.string.err_group_action) {
            nodeApi.blockGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F10 S2: lift the block on `member_dest_hash`; AddGroupMember is allowed again. */
    fun unblockGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        launchMemberAction("unblockGroupMember", R.string.err_group_action) {
            nodeApi.unblockGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /**
     * F10 S4: ask Rust to generate a new QR-invite token for the group.
     * The reply arrives asynchronously via `NodeEvent.InviteTokenGenerated`;
     * the handler saves the URL in [NodeUiState.groupInviteUrls] for UI rendering.
     */
    fun generateInviteToken(groupIdHex: String) {
        // TASK-190: the token is one-shot. Until the new one arrives the
        // dialog shows "generating", not the previous, possibly spent, QR.
        val gid = groupIdHex.lowercase()
        state.update {
            it.copy(
                groupInviteUrls = it.groupInviteUrls - gid,
                groupInviteFailed = it.groupInviteFailed - gid,
            )
        }
        val nodeApi by lazy { app.nodeRepository }
        scope.launchFfi("generateInviteToken") {
            nodeApi.generateInviteToken(groupIdHex)
        }
    }

    /**
     * F10 S4: scanner side. Send the inviter a `min:qr_invite` with the token.
     * The UI calls this after a successful `InviteUri.parse(QR-bytes)`. The reply is
     * `NodeEvent.GroupCreated` (welcomed path) or silence (token expired /
     * already used). MVP without a negative-feedback event (carry).
     */
    fun acceptInviteByQr(
        inviterDestHashHex: String,
        inviterKeyHex: String,
        groupIdHex: String,
        tokenHex: String,
    ) {
        val nodeApi by lazy { app.nodeRepository }
        scope.launchFfi("acceptInviteByQr") {
            nodeApi.acceptInviteByQr(inviterDestHashHex, inviterKeyHex, groupIdHex, tokenHex)
        }
    }

    /**
     * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: answer one held invitation.
     * `accept = true` joins from the Welcome the core kept and brings
     * `GroupCreated`; `false` forgets it and gives back the KeyPackage it
     * held. The sender is told nothing either way. The row is dropped here
     * immediately — the core has already removed it, and leaving it on screen
     * until the next event would invite a second answer.
     */
    fun answerGroupInvite(senderHex: String, accept: Boolean) {
        val nodeApi by lazy { app.nodeRepository }
        state.update { st ->
            st.copy(pendingGroupInvites = st.pendingGroupInvites.filterNot { it.senderHex == senderHex })
        }
        scope.launchFfi("answerGroupInvite") {
            nodeApi.answerGroupInvite(senderHex, accept)
        }
    }

    /** Clears the aggregate "invitations not shown" line. */
    fun clearRefusedGroupInvites() {
        state.update { it.copy(refusedGroupInvites = 0L) }
    }

    /**
     * F11-S5: send a group app message. Local echo is synchronous
     * (mine=true), plus an async FFI call (Rust fans out to the other members,
     * and does not send it back to us — no double echo). The send_id correlation
     * is carry; delivery status = honest boundary (no per-member ack event).
     */
    fun sendGroupMessage(groupIdHex: String, plaintext: String) {
        val text = plaintext.trim()
        if (text.isEmpty()) return
        val gid = groupIdHex.lowercase()
        val me = selfDest()?.lowercase() ?: "me"
        val now = System.currentTimeMillis()
        val msg = GroupMsg(
            id = "gtx-$now-${java.util.UUID.randomUUID()}",
            mine = true,
            senderHex = me,
            text = text,
            timeMs = now,
        )
        state.update { st ->
            val current = st.groupMessages[gid] ?: emptyList()
            val updated = st.groupMessages.toMutableMap()
            updated[gid] = NodeStateReducer.placeByTime(current, msg)
            st.copy(groupMessages = updated)
        }
        launchGroupSend(gid, msg)
    }

    /** TASK-190: send [msg] again after a failure, in place. */
    fun retryGroupMessage(groupIdHex: String, msg: GroupMsg) {
        val gid = groupIdHex.lowercase()
        state.update { NodeStateReducer.applyGroupSendFailed(it, gid, msg.id, failed = false) }
        launchGroupSend(gid, msg)
    }

    /**
     * TASK-190: the message is already on screen, so a failure must mark it
     * rather than only reach the log (`launchFfi` is log-only by contract).
     */
    private fun launchGroupSend(gid: String, msg: GroupMsg) {
        val nodeApi by lazy { app.nodeRepository }
        // TASK-286: each attempt names itself, so a late Failed of an earlier
        // attempt cannot mark a retry that is still under way.
        val sendId = "gsnd-${System.currentTimeMillis()}-${(0 until 0xFFFFFF).random().toString(16)}"
        state.update { NodeStateReducer.applyGroupSendId(it, gid, msg.id, sendId) }
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) { nodeApi.sendGroupMessage(sendId, gid, msg.text) }
            }.onFailure { e ->
                Timber.w(e, "sendGroupMessage failed")
                state.update { NodeStateReducer.applyGroupSendFailed(it, gid, msg.id, failed = true) }
            }
        }
    }

    /** F11-S3: recompute `state.groups` from `GroupStore`. Cheap O(N) read. */
    internal fun refreshGroups() {
        val list = groupStore.allGroupIds().map { gid ->
            val name = groupStore.nameFor(gid)?.takeIf { it.isNotBlank() }
                ?: "Group ${gid.take(8)}"
            // +1 for ourselves: the store holds ONLY the other known members
            // (mirrors ContactStore.nameFor — we never store our own name).
            val memberCount = groupStore.knownMembers(gid).size + 1
            GroupSummary(
                groupIdHex = gid,
                name = name,
                memberCount = memberCount,
                role = groupStore.roleFor(gid),
            )
        }
        state.update { it.copy(groups = list) }
    }

    /**
     * The node's group events, folded into [NodeUiState] (moved here from the
     * view model's reducer). `GroupCreated` stays there: it pairs the name
     * the view model queued with the new group.
     * @return `false` for an event that is not handled here.
     */
    internal fun onEvent(ev: NodeEvent): Boolean {
        when (ev) {
            is NodeEvent.GroupInviteOffered -> {
                // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: nothing was joined
                // and nothing is notified. One row per sender: a newer
                // invitation from the same sender replaced the older one in
                // the core, so it replaces it here too.
                state.update { NodeStateReducer.applyGroupInviteOffered(it, ev) }
            }
            is NodeEvent.GroupInvitesRefused -> {
                state.update { it.copy(refusedGroupInvites = ev.count.toLong()) }
            }
            is NodeEvent.GroupMemberAdded -> {
                val me = selfDest() ?: return true
                // Self-filter at the caller level: F6 emits GroupMemberAdded ONLY
                // for newly joined members, ≠ us. If Rust ever breaks this
                // invariant, GroupReducer hard-fails, which is better than a silent
                // double-count.
                if (ev.memberDestHashHex.lowercase() == me.lowercase()) return true
                GroupReducer.onGroupMemberAdded(
                    store = groupStore,
                    groupIdHex = ev.groupIdHex,
                    memberDestHashHex = ev.memberDestHashHex,
                    myDestHashHex = me,
                )
                refreshGroups()
            }
            is NodeEvent.GroupMemberInviteFailed -> {
                // The pending kp_req TTL=1h expired (offline / path miss / refusal).
                // The store is not touched (the member was never in knownMembers);
                // the UI chip "could not invite" is set via state.
                val (gid, member) = GroupReducer.onGroupMemberInviteFailed(
                    ev.groupIdHex, ev.memberSourceHashHex,
                )
                state.update { st ->
                    val updated = st.groupMemberInviteFailed.toMutableMap()
                    updated[gid] = (updated[gid] ?: emptySet()) + member
                    st.copy(groupMemberInviteFailed = updated)
                }
            }
            is NodeEvent.GroupCommitApplied -> {
                // receiver-side confirmation of the advance to the new epoch.
                // There is no UI effect yet (member diff = F9 carry); the event serves
                // for diagnostics/logging.
                Timber.d(
                    "GroupCommitApplied gid=%s epoch=%d",
                    ev.groupIdHex, ev.newEpoch.toLong(),
                )
            }
            is NodeEvent.GroupMessageReceived -> {
                // F11-S5: append an incoming message to groupMessages.
                // Plaintext UTF-8; gid lowercase for compatibility with UI keys.
                val gid = ev.groupIdHex.lowercase()
                val text = ev.plaintext.toString(Charsets.UTF_8)
                // TASK-291: the time the core stored the row under, so a
                // parked event and the history row it duplicates match.
                val msg = GroupMsg(
                    id = "grx-${ev.tsMs}-${java.util.UUID.randomUUID()}",
                    mine = false,
                    senderHex = ev.senderHex?.lowercase(),
                    text = text,
                    timeMs = ev.tsMs,
                    senderKeyHex = ev.senderKeyHex.lowercase(),
                )
                state.update { NodeStateReducer.appendGroupMessage(it, gid, msg) }
            }
            is NodeEvent.GroupMemberRemoved -> {
                // F8 S4: owner-side emit — someone was removed from the group. Drop
                // them from knownMembers + refresh.
                val me = selfDest() ?: return true
                if (ev.memberDestHashHex.lowercase() == me.lowercase()) return true
                GroupReducer.onGroupMemberRemoved(
                    store = groupStore,
                    groupIdHex = ev.groupIdHex,
                    memberDestHashHex = ev.memberDestHashHex,
                    myDestHashHex = me,
                )
                refreshGroups()
            }
            is NodeEvent.GroupMemberRemoveFailed -> {
                // TASK-274: the removal the admin asked for did not happen.
                Timber.w("GroupMemberRemoveFailed gid=%s: %s", ev.groupIdHex, ev.reason)
                state.update { it.copy(error = R.string.err_group_member_remove) }
            }
            is NodeEvent.GroupLeft -> {
                // F8 S4: self-leave confirmed by Rust. Clean up the store
                // + state.groupMessages + groupRejoinAt for the gid. The UI
                // (GroupChatScreen) navigates back via its own
                // LaunchedEffect(groups).
                val gid = ev.groupIdHex.lowercase()
                GroupReducer.onGroupLeft(groupStore, gid)
                state.update { st ->
                    val updatedMsgs = st.groupMessages.toMutableMap()
                    updatedMsgs.remove(gid)
                    val updatedRejoin = st.groupRejoinAt.toMutableMap()
                    updatedRejoin.remove(gid)
                    st.copy(
                        groupMessages = updatedMsgs,
                        groupRejoinAt = updatedRejoin,
                    )
                }
                refreshGroups()
            }
            is NodeEvent.GroupMemberLeft -> {
                // F8 S4: a hint from the leaving member (member_identity_hash —
                // identity hash, not the LXMF dest_hash). MVP: log + nothing else;
                // the store is not touched (the other members' epochs are NOT advanced
                // automatically; an owner-driven Remove is needed). Carry: a UI prompt
                // for the owner to remove manually.
                Timber.d(
                    "GroupMemberLeft hint: gid=%s member_identity=%s",
                    ev.groupIdHex,
                    ev.memberIdentityHashHex,
                )
            }
            is NodeEvent.GroupLivenessConfirmed -> {
                // A member other than the inviter confirmed the
                // group — the banner goes for good.
                val gid = ev.groupIdHex.lowercase()
                state.update { st ->
                    st.copy(groupOnlyInviterVouches = st.groupOnlyInviterVouches - gid)
                }
            }
            is NodeEvent.GroupKicked -> {
                // F9 S3: we were kicked from the group (min:mls_kicked from the owner).
                // Rust has already made the leave_group tombstone (blob=&[], prev=true);
                // the UI cleans up GroupStore + groupMessages + rejoin-ts + blocked set.
                // GroupChatScreen is popped via LaunchedEffect(state.groups).
                val gid = ev.groupIdHex.lowercase()
                GroupReducer.onGroupLeft(groupStore, gid)
                state.update { st ->
                    val updatedMsgs = st.groupMessages.toMutableMap()
                    updatedMsgs.remove(gid)
                    val updatedRejoin = st.groupRejoinAt.toMutableMap()
                    updatedRejoin.remove(gid)
                    val updatedBlocked = st.groupBlocked.toMutableMap()
                    updatedBlocked.remove(gid)
                    st.copy(
                        groupMessages = updatedMsgs,
                        groupRejoinAt = updatedRejoin,
                        groupBlocked = updatedBlocked,
                    )
                }
                refreshGroups()
            }
            is NodeEvent.GroupMemberBlocked -> {
                // F10 S2: incremental update — add to blocked-set. Idempotent
                // (Set semantics). `inserted=false` is a repeat or a
                // `loadGroupBlocklist` hydration: it is added all the same.
                state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.GroupMemberUnblocked -> {
                state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.GroupMemberBlockedReject -> {
                // F10 S2: AddGroupMember was rejected by the admin-block check on the send
                // side. UI effect: a log + (carry) a chip "Y is blocked, cannot
                // invite" — added to groupMemberInviteFailed (the same
                // chip channel) for visual feedback. The member was NOT added.
                val gid = ev.groupIdHex.lowercase()
                val member = ev.memberDestHashHex.lowercase()
                Timber.d("GroupMemberBlockedReject gid=%s member=%s", gid, member)
                state.update { st ->
                    val updated = st.groupMemberInviteFailed.toMutableMap()
                    updated[gid] = (updated[gid] ?: emptySet()) + member
                    st.copy(groupMemberInviteFailed = updated)
                }
            }
            is NodeEvent.InviteTokenGenerated -> {
                // F10 S4b: Rust generated the token; we assemble the min://invite URL for the QR.
                val gid = ev.groupIdHex.lowercase()
                val me = selfDest()
                if (me == null) {
                    Timber.w("InviteTokenGenerated arrived before selfDest() loaded")
                    return true
                }
                val url = InviteUri.build(
                    groupIdHex = gid,
                    inviterHashHex = me,
                    // `GROUP-FABRICATED-IN-OWNERS-NAME`: the signing key arrives in an
                    // event. It cannot be derived from the address — the address is its hash.
                    inviterKeyHex = ev.inviterKeyHex,
                    tokenHex = ev.tokenHex,
                )
                state.update { st ->
                    st.copy(groupInviteUrls = st.groupInviteUrls + (gid to url))
                }
            }
            is NodeEvent.QrInviteAccepted -> {
                // F10 S4b: owner-side notification. The UI rarely shows this hint;
                // the member list is refreshed via the regular GroupMemberAdded.
                Timber.d(
                    "QrInviteAccepted gid=%s scanner=%s",
                    ev.groupIdHex,
                    ev.scannerDestHashHex,
                )
            }
            is NodeEvent.GroupRolesSnapshot -> {
                // GROUP-ROLES S7: snapshot of authoritative roles (reply to
                // loadGroupRoles). We overwrite the per-group map entirely +
                // openness. We sync our own role into GroupStore (the snapshot
                // includes our dest) so that groupRole() stays authoritative.
                val gid = ev.groupIdHex.lowercase()
                val roleMap = ev.members.associate {
                    it.destHashHex.lowercase() to GroupRole.fromU8(it.role)
                }
                state.update { st ->
                    st.copy(
                        groupMemberRoles = st.groupMemberRoles + (gid to roleMap),
                        groupOpen = st.groupOpen + (gid to ev.open),
                        groupOnlyInviterVouches =
                            st.groupOnlyInviterVouches + (gid to ev.onlyInviterVouches),
                    )
                }
                val me = selfDest()?.lowercase()
                if (me != null) roleMap[me]?.let { groupStore.setRole(gid, it) }
            }
            is NodeEvent.GroupRoleChanged -> {
                // GROUP-ROLES S3/S4: incremental delta of a member's role
                // (an applied role-registry commit). We update the map; if
                // OUR role changed — we write to GroupStore + refreshGroups
                // (the main screen shows our role on the group chip).
                val gid = ev.groupIdHex.lowercase()
                val target = ev.targetDestHashHex.lowercase()
                val role = GroupRole.fromU8(ev.newRole)
                state.update { st ->
                    val cur = st.groupMemberRoles[gid] ?: emptyMap()
                    st.copy(groupMemberRoles = st.groupMemberRoles + (gid to (cur + (target to role))))
                }
                val me = selfDest()?.lowercase()
                if (me != null && target == me) {
                    groupStore.setRole(gid, role)
                    refreshGroups()
                }
            }
            else -> return false
        }
        return true
    }
}
