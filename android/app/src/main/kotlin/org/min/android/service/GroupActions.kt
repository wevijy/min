// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.GroupRole
import org.min.android.GroupStore
import org.min.android.InviteUri
import org.min.android.MinApp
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
    /** F11-S4: add a member to an existing group (admin/owner action). */
    fun addGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = app.nodeRepository
        scope.launchFfi("addGroupMember") {
            nodeApi.addGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F8 S4: remove a member from a group (owner-only action). */
    fun removeGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = app.nodeRepository
        scope.launchFfi("removeGroupMember") {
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
        val nodeApi = app.nodeRepository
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
        val nodeApi = app.nodeRepository
        scope.launchFfi("changeGroupRole") {
            nodeApi.changeGroupRole(groupIdHex, targetDestHashHex, newRole.toU8())
        }
    }

    /**
     * F8 S4: voluntarily leave the group. Local drop on the self side; best-effort
     * `min:mls_left` hint to the remaining members (Rust). The caller (UI) must nav back
     * after the GroupLeft event.
     */
    fun leaveGroup(groupIdHex: String) {
        val nodeApi = app.nodeRepository
        scope.launchFfi("leaveGroup") {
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
        val nodeApi = app.nodeRepository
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
        val nodeApi = app.nodeRepository
        scope.launchFfi("blockGroupMember") {
            nodeApi.blockGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F10 S2: lift the block on `member_dest_hash`; AddGroupMember is allowed again. */
    fun unblockGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = app.nodeRepository
        scope.launchFfi("unblockGroupMember") {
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
        state.update { it.copy(groupInviteUrls = it.groupInviteUrls - gid) }
        val nodeApi = app.nodeRepository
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
        val nodeApi = app.nodeRepository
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
        val nodeApi = app.nodeRepository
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
            updated[gid] = current + msg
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
        val nodeApi = app.nodeRepository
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
}
