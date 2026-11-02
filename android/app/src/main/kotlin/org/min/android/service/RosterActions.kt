// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.coroutine.launchFfi
import timber.log.Timber
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo

/**
 * Roster actions of [NodeViewModel] (TASK-167 row K): the roster list and its
 * members, pushed invites, leave and remove signals, and roster posts. The
 * state they change is the view model's [NodeUiState].
 */
class RosterActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
) {
    /**
     * UX-unified: re-read the roster list from the Rust DB. Call on init and
     * after roster-membership events. Idempotent. On a fresh device,
     * before onboarding completes `activeIdentity == null` — silently skip.
     */
    fun refreshRosters() {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi by lazy { app.nodeRepository }
        scope.launch(Dispatchers.IO) {
            // TASK-503 (2): the VM of a recreated Activity reads before the unlock lands.
            val list = loadOnceUnlocked(app.dekUnlocks, label = "refreshRosters") {
                nodeApi.rosterList(identity)
            } ?: return@launch
            state.update { it.copy(rosters = list) }
            // TASK-515 (4): the feed places and previews a channel by its last
            // post; the posts otherwise come only when its screen opens.
            NodeStateReducer.rostersToHydrate(list.map { it.rosterIdHex }, state.value.channelPosts)
                .forEach { loadRosterPosts(it, limit = 1) }
        }
    }

    /**
     * `FFI-CALLS-SCATTERED-INTO-UI`: the roster screens (`RostersScreen`,
     * `RosterViewScreen`) had no ViewModel at all and called `app.nodeRepository`
     * directly from the composable body (11 of 19 composable-embedded FFI sites,
     * finding 4). These suspend wrappers are the single point through which the
     * roster screens now reach the core; each one itself moves to
     * `Dispatchers.IO`, where the original call site already did so.
     */
    suspend fun rosterList(identity: String): List<RosterInfo> =
        withContext(Dispatchers.IO) { app.nodeRepository.rosterList(identity) }

    suspend fun rosterAccept(identity: String, inviteBytes: ByteArray): RosterInfo =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterAccept(identity, inviteBytes)
        }

    suspend fun rosterMembers(identity: String, rosterIdHex: String): List<RosterMemberInfo> =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterMembers(identity, rosterIdHex)
        }

    suspend fun rosterBlockedAuthors(identity: String, rosterIdHex: String): List<String> =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterBlockedAuthors(identity, rosterIdHex)
        }

    suspend fun rosterBlockAuthor(identity: String, rosterIdHex: String, authorEd25519Hex: String) =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterBlockAuthor(identity, rosterIdHex, authorEd25519Hex)
        }

    suspend fun rosterUnblockAuthor(identity: String, rosterIdHex: String, authorEd25519Hex: String) =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterUnblockAuthor(identity, rosterIdHex, authorEd25519Hex)
        }

    suspend fun rosterRemoveMember(identity: String, rosterIdHex: String, memberIdentityHex: String) =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterRemoveMember(identity, rosterIdHex, memberIdentityHex)
        }

    suspend fun rosterShare(identity: String, rosterIdHex: String): ByteArray =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterShare(identity, rosterIdHex)
        }

    suspend fun rosterDelete(identity: String, rosterIdHex: String) =
        withContext(Dispatchers.IO) {
            app.nodeRepository.rosterDelete(identity, rosterIdHex)
        }

    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: drop a pushed-invite prompt from
     * the queue, after accept (done by a separate [rosterAccept] call) or after
     * decline (the invite is simply forgotten; the owner is not told).
     */
    fun dismissRosterInvite(rosterIdHex: String) {
        state.update { st ->
            st.copy(
                pendingRosterInvites = st.pendingRosterInvites.filterNot { it.rosterIdHex == rosterIdHex },
            )
        }
    }

    /**
     * GROUP-leave-wire S3: send the owner of roster R a "I am leaving" signal
     * BEFORE the local roster_delete. Fire-and-forget; a failure is silently
     * dropped (HIT-only opportunistic — the owner may miss it, but this is
     * volatile membership sync, not a critical path).
     */
    fun sendRosterLeave(ownerHashHex: String, rosterIdHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        scope.launchFfi("sendRosterLeave") {
            nodeApi.sendRosterLeave(ownerHashHex, rosterIdHex)
        }
    }

    /**
     * GROUP-remove-wire S3: the owner sends the signal "member M was removed from
     * roster R" AFTER the local roster_remove_member. The core sends two
     * notifications: to the removed member (HIT-only) and a fan-out to the remaining members
     * of the roster (`ROSTER-REMOVE-NO-FANOUT` is closed).
     */
    fun sendRosterRemove(
        memberHashHex: String,
        rosterIdHex: String,
        memberIdentityHex: String,
    ) {
        val nodeApi by lazy { app.nodeRepository }
        scope.launchFfi("sendRosterRemove") {
            nodeApi.sendRosterRemove(memberHashHex, rosterIdHex, memberIdentityHex)
        }
    }

    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushes an invite into
     * [rosterIdHex] to a known contact instead of a QR code or share link.
     * The outcome comes back as a `SendReceipt` under a locally made `sendId`
     * and lands in [NodeUiState.rosterInviteNotice]; a failed FFI call lands
     * there too. The owner is not told about a decline: as with a QR invite, a
     * new member shows up only when their join arrives.
     */
    fun rosterInviteMember(targetDestHashHex: String, rosterIdHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        val sendId = "inv-${System.currentTimeMillis()}-${(0 until 0xFFFFFF).random().toString(16)}"
        state.update { it.copy(rosterInviteSends = it.rosterInviteSends + (sendId to rosterIdHex)) }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.rosterInviteMember(sendId, targetDestHashHex, rosterIdHex) }
                .onFailure { e ->
                    Timber.w(e, "rosterInviteMember failed")
                    state.update {
                        it.copy(
                            rosterInviteSends = it.rosterInviteSends - sendId,
                            rosterInviteNotice = RosterInviteNotice(
                                rosterIdHex,
                                e.message ?: e.javaClass.simpleName,
                            ),
                        )
                    }
                }
        }
    }

    /** `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the invite outcome was seen. */
    fun dismissRosterInviteNotice() {
        state.update { it.copy(rosterInviteNotice = null) }
    }

    /**
     * UI-4 / R-S4: hydrate channel posts from the `roster_posts` DB when the
     * RosterViewScreen opens. Idempotent: a repeat call overwrites the
     * map entry (does not duplicate) — the ASC order is already sorted by the Rust side.
     * Live posts keep being appended via `reduce(ChannelPostReceived)`.
     * [limit] — the last posts to read; the feed reads one, a channel's screen
     * [ROSTER_POSTS_LIMIT].
     */
    fun loadRosterPosts(rosterIdHex: String, limit: Int = ROSTER_POSTS_LIMIT) {
        val identity = app.activeIdentity ?: return
        val nodeApi by lazy { app.nodeRepository }
        scope.launch(Dispatchers.IO) {
            val readStartMs = System.currentTimeMillis()
            val items = runCatching {
                nodeApi.rosterPosts(identity, rosterIdHex, limit.toUInt())
            }.onFailure { Timber.w(it, "roster_posts load failed") }
                .getOrNull() ?: return@launch
            val mapped = items.mapIndexed { i, p ->
                ChannelPost(
                    id = "cp-hist-${p.lxmfTimestampF64}-${p.sourceHashHex.take(8)}-$i",
                    rosterIdHex = p.rosterIdHex,
                    sourceHashHex = p.sourceHashHex,
                    timestampUnix = p.lxmfTimestampF64,
                    content = p.content,
                    timeMs = p.receivedAtMs,
                    // G-S1 carry: rel_from attribution is not persisted in the DB
                    // (a separate column roster_posts.rel_from_hex = TODO).
                    relayedFromHex = null,
                )
            }
            // TASK-515 (4): posts that came while the store was read stay.
            state.update { st ->
                val live = st.channelPosts[rosterIdHex].orEmpty()
                st.copy(
                    channelPosts = st.channelPosts +
                        (rosterIdHex to NodeStateReducer.mergeRosterPosts(mapped, live, readStartMs)),
                )
            }
        }
    }

    /**
     * UI-3: post to a channel/group (owner-only — Rust re-checks).
     * Live echo: an optimistic append to channelPosts BEFORE the Rust reply
     * (owner flow: a successful fan-out usually takes ~100 ms; the user
     * sees their own post instantly, like Telegram).
     */
    fun postChannel(rosterIdHex: String, content: String) {
        if (content.isBlank()) return
        val identity = app.activeIdentity ?: return
        val nodeApi by lazy { app.nodeRepository }
        val now = System.currentTimeMillis()
        // Local echo: we use a placeholder for sourceHash until the real
        // event arrives (it will NOT go through fan-out to ourselves — the owner is NOT
        // in the recipient list). Simple UX: show it immediately.
        val postId = "${NodeStateReducer.ECHO_POST_PREFIX}$now-${state.value.channelPosts[rosterIdHex]?.size ?: 0}"
        state.update { st ->
            val cur = st.channelPosts[rosterIdHex] ?: emptyList()
            st.copy(
                channelPosts = st.channelPosts + (rosterIdHex to (cur + ChannelPost(
                    id = postId,
                    rosterIdHex = rosterIdHex,
                    sourceHashHex = "",
                    timestampUnix = (now / 1000.0),
                    content = content,
                    timeMs = now,
                ))),
            )
        }
        // HUNT-C5-residual: NOT fire-and-forget — we catch the outcome of the fan-out.
        // A targeted `skippedMembers` is no longer marked on the post
        // (CHANNEL-POST-UNDELIVERED-MEANS-NOT-QUEUED, decision
        // 2026-09-14). A total failure = FfiException → `sendFailed`
        // (the node is overloaded, retry).
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.rosterPost(identity, rosterIdHex, content) }
                .onFailure { e ->
                    Timber.w(e, "rosterPost failed")
                    updateChannelPost(rosterIdHex, postId) { it.copy(sendFailed = true) }
                }
        }
    }

    /** HUNT-C5-residual: point-update our own channel post by id (delivery status). */
    private fun updateChannelPost(
        rosterIdHex: String,
        postId: String,
        transform: (ChannelPost) -> ChannelPost,
    ) {
        state.update { st ->
            val cur = st.channelPosts[rosterIdHex] ?: return@update st
            st.copy(
                channelPosts = st.channelPosts +
                    (rosterIdHex to cur.map { if (it.id == postId) transform(it) else it }),
            )
        }
    }

    /**
     * The node's roster events, folded into [NodeUiState] (moved here from
     * the view model's reducer).
     * @return `false` for an event that is not about rosters.
     */
    internal fun onEvent(ev: NodeEvent): Boolean {
        when (ev) {
            is NodeEvent.ChannelPostReceived -> {
                // UI-3: append to posts for this roster. Sender verification is
                // already done on the Rust side (forging is blocked). live-only;
                // R-S4 carry — schema v11 roster_posts.
                state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.RosterMemberLeft -> {
                // GROUP-leave-wire S3: the owner received a notice that a member left.
                // Rust has already run roster_remove_member; the UI just bumps the
                // tick to re-read rosterMembers if it is open.
                state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterMemberJoined -> {
                // ONBOARD-3: the owner checked the join request via the link; Rust has already
                // run roster_add_member. The UI bumps the tick, as for Left.
                state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterMemberRemoved -> {
                // GROUP-remove-wire S3: I am another member, the owner removed someone.
                // Rust ran roster_remove_member. The UI bumps the tick.
                state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterRemovedSelf -> {
                // GROUP-remove-wire S3: I was removed from the roster. Rust ran
                // roster_delete locally. The UI must pop the screen if it is open
                // with this rosterIdHex; the rosters list is redrawn
                // on the tick.
                state.update { st ->
                    st.copy(
                        rostersChangedTick = st.rostersChangedTick + 1,
                        rostersRemovedSelf = st.rostersRemovedSelf + ev.rosterIdHex,
                    )
                }
                refreshRosters()
            }
            is NodeEvent.RosterInviteReceived -> {
                // ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH: the core has not touched
                // the store, so only the prompt is queued; rosterList stays as
                // is until the user accepts through rosterAccept.
                state.update { NodeStateReducer.applyRosterInviteReceived(it, ev) }
            }
            else -> return false
        }
        return true
    }

    private companion object {
        // UI-4 / R-S4: cap on the single-roster history hydrate (zip with the RAM
        // ChannelPost buffer; beyond that the user scrolls down).
        const val ROSTER_POSTS_LIMIT = 200
    }
}
