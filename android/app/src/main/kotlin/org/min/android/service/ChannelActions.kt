// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.channel.ChannelFeed
import org.min.android.store.ChannelHideStore
import org.min.android.channel.ChannelJoinState
import org.min.android.channel.ChannelPostView
import org.min.android.uri.ChannelUri
import org.min.android.channel.FoundChannel
import org.min.android.channel.HostedChannel
import org.min.android.MinApp
import org.min.android.R
import timber.log.Timber
import uniffi.min_ffi.ChannelCursorEntry
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.PulledChannelPost

/**
 * Channel actions of [NodeViewModel] (TASK-167 row K): discovery, joins by
 * invite, hosting, publishing and pulling feeds. The state they change is the
 * view model's [NodeUiState]; this class owns only the joins that wait for a
 * channel card.
 */
class ChannelActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    private val hideStore: ChannelHideStore,
    private val sendText: (peerHashHex: String, text: String) -> Unit,
) {
    /** Hide [channelHex] from the found list on this device, or show it again. */
    fun setChannelHidden(channelHex: String, hidden: Boolean) {
        hideStore.setHidden(channelHex, hidden)
        state.update { it.copy(hiddenChannels = hideStore.hidden()) }
    }

    /** Show every hidden channel again. */
    fun unhideAllChannels() {
        state.value.hiddenChannels.forEach { hideStore.setHidden(it, false) }
        state.update { it.copy(hiddenChannels = emptySet()) }
    }

    /** `CHANNEL-S4`: reread the found channels from the Rust store. */
    fun refreshFoundChannels() {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi by lazy { app.nodeRepository }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelsDiscovered(identity) }
                .onSuccess { rows ->
                    val found = rows.map {
                        FoundChannel(
                            channelHex = it.channelHex,
                            isPrivate = it.isPrivate,
                            cardHashHex = it.cardHashHex,
                            name = it.name,
                            introduced = it.introduced,
                            heardAtMs = it.heardAtMs,
                            hasCard = it.hasCard,
                            ownerLxmfHex = it.ownerLxmfHex,
                        )
                    }
                    state.update { it.copy(foundChannels = found) }
                }
                .onFailure { Timber.w(it, "refreshFoundChannels failed") }
        }
    }

    /**
     * `CHANNEL-S4`: add a channel from a `min://channel` link.
     * @return `false` when the text is not a channel link.
     */
    fun introduceChannel(link: String): Boolean {
        val parsed = ChannelUri.parse(link) ?: return false
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return false
        val nodeApi by lazy { app.nodeRepository }
        state.update { it.copy(channelDiscoveryError = null) }
        parsed.inviteHex?.let { invite ->
            pendingChannelJoins[parsed.channelHex] = invite
            setChannelJoin(parsed.channelHex, ChannelJoinState.JOINING)
        }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelIntroduce(identity, parsed.channelHex, parsed.cardHashHex) }
                .onFailure { e ->
                    Timber.w(e, "channelIntroduce failed")
                    state.update { it.copy(channelDiscoveryError = newerAppNotice(e, R.string.channel_err_link)) }
                    if (pendingChannelJoins.remove(parsed.channelHex) != null) {
                        setChannelJoin(parsed.channelHex, ChannelJoinState.FAILED)
                    }
                }
            refreshFoundChannels()
            joinPendingChannels()
        }
        return true
    }

    /**
     * TASK-246: invites waiting for their channel's card, per channel address.
     * The join needs the card, and the card arrives after the link
     * introduced the channel; each discovery answer tries them again.
     */
    private val pendingChannelJoins = ConcurrentHashMap<String, String>()

    internal fun setChannelJoin(channelHex: String, joinState: ChannelJoinState) {
        state.update { it.copy(channelJoins = it.channelJoins + (channelHex to joinState)) }
    }

    /**
     * TASK-246: send the pending joins whose card is here now. An invite
     * admits once, so each one is taken out of the map before it is sent;
     * one refused for a missing card goes back to wait.
     */
    internal fun joinPendingChannels() {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi by lazy { app.nodeRepository }
        scope.launch(Dispatchers.IO) {
            for ((channelHex, invite) in pendingChannelJoins.toMap()) {
                if (!pendingChannelJoins.remove(channelHex, invite)) continue
                runCatching { nodeApi.channelJoin(identity, channelHex, invite) }
                    .onFailure { e ->
                        Timber.d("channel join waits for the card: %s", e.message)
                        pendingChannelJoins.putIfAbsent(channelHex, invite)
                    }
            }
        }
    }

    /**
     * TASK-246: invite a contact to a private channel hosted here. The
     * invite is signed for the contact's address and goes to them as a chat
     * message holding a `min://channel` link with `&i=`.
     */
    fun inviteToChannel(channelHex: String, peerHashHex: String) {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val hosted = state.value.hostedChannels.firstOrNull { it.channelHex == channelHex } ?: return
        val nodeApi by lazy { app.nodeRepository }
        state.update { it.copy(channelError = null) }
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    nodeApi.channelInvite(identity, channelHex, peerHashHex, CHANNEL_INVITE_VALID_SECS)
                }
            }
                .onSuccess { invite ->
                    sendText(peerHashHex, ChannelUri(channelHex, hosted.cardHashHex, invite).format())
                }
                .onFailure { e ->
                    Timber.w(e, "channelInvite failed")
                    state.update { it.copy(channelError = ChannelError(channelHex, newerAppNotice(e, R.string.channel_err_invite))) }
                }
        }
    }

    /** `CHANNEL-S4`: fetch the card a found channel points at. */
    fun fetchChannelCard(channel: FoundChannel) {
        val nodeApi by lazy { app.nodeRepository }
        state.update {
            it.copy(
                channelDiscoveryError = null,
                channelDiscoveryFetching = it.channelDiscoveryFetching + channel.channelHex,
            )
        }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelFetchCard(channel.channelHex, channel.cardHashHex) }
                .onFailure { e ->
                    Timber.w(e, "channelFetchCard failed")
                    state.update {
                        it.copy(
                            channelDiscoveryError = newerAppNotice(e, R.string.channel_err_card),
                            channelDiscoveryFetching = it.channelDiscoveryFetching - channel.channelHex,
                        )
                    }
                }
        }
    }

    /** Reread the channels this node hosts. */
    fun refreshHostedChannels() {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi by lazy { app.nodeRepository }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelsHosted(identity) }
                .onSuccess { rows ->
                    val hosted = rows.map {
                        HostedChannel(
                            channelHex = it.channelHex,
                            name = it.name,
                            description = it.description,
                            isPrivate = it.isPrivate,
                            cardHashHex = it.cardHashHex,
                            posts = it.posts.toInt(),
                        )
                    }
                    state.update { it.copy(hostedChannels = hosted) }
                }
                .onFailure { Timber.w(it, "refreshHostedChannels failed") }
        }
    }

    /**
     * Create and host a channel owned by this identity. The card
     * stamp takes seconds on a phone; the list is reread on `ChannelHosted`.
     */
    fun createChannel(name: String, description: String, isPrivate: Boolean) {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi by lazy { app.nodeRepository }
        state.update { it.copy(channelError = null) }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelCreate(identity, name, description, isPrivate, true) }
                .onFailure { e ->
                    Timber.w(e, "channelCreate failed")
                    state.update { it.copy(channelError = ChannelError(null, newerAppNotice(e, R.string.channel_err_create))) }
                }
        }
    }

    /**
     * Publish [body] to a channel hosted here; true when it went out.
     * TASK-553: the composer clears its text only on true.
     */
    suspend fun publishToChannel(channelHex: String, body: String): Boolean {
        state.update { it.copy(channelError = null) }
        return withContext(Dispatchers.IO) {
            val identity = app.activeIdentity
            if (identity.isNullOrBlank()) return@withContext false
            runCatching { app.nodeRepository.channelPublish(identity, channelHex, body) }
                .onFailure { e ->
                    Timber.w(e, "channelPublish failed")
                    state.update {
                        it.copy(channelError = ChannelError(channelHex, newerAppNotice(e, R.string.channel_err_publish)))
                    }
                }
                .isSuccess
        }
    }

    /**
     * Refresh a channel's feed. A host cannot pull from itself, so
     * a channel hosted here is read from the store; any other is pulled past
     * the posts the feed already holds.
     *
     * Whether the channel is hosted here is asked of the store, not of
     * [NodeUiState.hostedChannels]: on the first open that list may still be
     * loading, and the host would then pull from itself and time out.
     */
    fun pullChannel(channelHex: String) {
        val identity = app.activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi by lazy { app.nodeRepository }
        state.update { it.copy(channelError = null, channelsPulling = it.channelsPulling + channelHex) }
        scope.launch(Dispatchers.IO) {
            runCatching {
                val hostedHere = nodeApi.channelsHosted(identity).any { it.channelHex == channelHex }
                if (hostedHere) {
                    mergeChannelPosts(channelHex, nodeApi.channelHostedPosts(identity, channelHex), more = false)
                } else {
                    val held = state.value.channelFeeds[channelHex].orEmpty()
                    val cursor = ChannelFeed.cursor(held).map { (publisher, seq) ->
                        ChannelCursorEntry(publisher, seq.toULong())
                    }
                    nodeApi.channelPull(identity, channelHex, cursor, null)
                }
            }.onFailure { e ->
                Timber.w(e, "channel pull failed")
                state.update {
                    it.copy(
                        channelError = ChannelError(channelHex, newerAppNotice(e, R.string.channel_err_pull)),
                        channelsPulling = it.channelsPulling - channelHex,
                    )
                }
            }
        }
    }

    /** Merge posts into a channel's feed; pull again while the source holds [more]. */
    internal fun mergeChannelPosts(channelHex: String, posts: List<PulledChannelPost>, more: Boolean) {
        val pulled = posts.map {
            ChannelPostView(
                publisherHex = it.publisherHex,
                seq = it.seq.toLong(),
                createdAtS = it.createdAtS.toLong(),
                body = it.body,
            )
        }
        state.update { st ->
            val held = st.channelFeeds[channelHex].orEmpty()
            st.copy(
                channelFeeds = st.channelFeeds + (channelHex to ChannelFeed.merge(held, pulled)),
                // The pull is answered once the source holds nothing more.
                channelsPulling = if (more) st.channelsPulling else st.channelsPulling - channelHex,
            )
        }
        if (more) pullChannel(channelHex)
    }

    /** `CHANNEL-S4`: ask a propagation node for the channels it archives. */
    fun fetchChannelCatalog(nodeHex: String) {
        val nodeApi by lazy { app.nodeRepository }
        state.update {
            it.copy(channelDiscoveryError = null, channelDiscoveryFetching = it.channelDiscoveryFetching + nodeHex)
        }
        scope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelFetchCatalog(nodeHex) }
                .onFailure { e ->
                    Timber.w(e, "channelFetchCatalog failed")
                    state.update {
                        it.copy(
                            channelDiscoveryError = newerAppNotice(e, R.string.channel_err_catalog),
                            channelDiscoveryFetching = it.channelDiscoveryFetching - nodeHex,
                        )
                    }
                }
        }
    }

    /**
     * Discovery answers carry no request: a join still waiting for its card
     * is told the fetch failed and can be asked again.
     */
    internal fun failPendingJoins() {
        for (channelHex in pendingChannelJoins.keys.toList()) {
            if (pendingChannelJoins.remove(channelHex) != null) {
                setChannelJoin(channelHex, ChannelJoinState.FAILED)
            }
        }
    }

    /**
     * The node's channel events, folded into [NodeUiState] (moved here from
     * the view model's reducer).
     * @return `false` for an event that is not about channels.
     */
    internal fun onEvent(ev: NodeEvent): Boolean {
        when (ev) {
            is NodeEvent.ChannelDiscoveryChanged -> {
                state.update { it.copy(channelDiscoveryFetching = emptySet()) }
                refreshFoundChannels()
                joinPendingChannels()
            }
            is NodeEvent.ChannelDiscoveryFailed -> {
                Timber.w("channel discovery failed: %s", ev.reason)
                state.update {
                    it.copy(
                        channelDiscoveryError = R.string.channel_err_discovery,
                        channelDiscoveryFetching = emptySet(),
                    )
                }
                failPendingJoins()
            }
            is NodeEvent.ChannelJoined -> {
                setChannelJoin(ev.channelHex, ChannelJoinState.JOINED)
                refreshFoundChannels()
            }
            is NodeEvent.ChannelJoinFailed -> {
                Timber.w("channel join failed: %s", ev.reason)
                setChannelJoin(ev.channelHex, ChannelJoinState.FAILED)
            }
            is NodeEvent.ChannelHosted -> refreshHostedChannels()
            is NodeEvent.ChannelPostPublished -> {
                refreshHostedChannels()
                pullChannel(ev.channelHex)
            }
            is NodeEvent.ChannelPostsPulled -> mergeChannelPosts(ev.channelHex, ev.posts, ev.more)
            is NodeEvent.ChannelHostRefused -> {
                Timber.w("channel host refused: %s", ev.reason)
                state.update { it.copy(channelError = ChannelError(null, R.string.channel_err_create)) }
            }
            is NodeEvent.ChannelPostRefused -> {
                Timber.w("channel post refused: %s", ev.reason)
                state.update {
                    it.copy(channelError = ChannelError(ev.channelHex, R.string.channel_err_publish))
                }
            }
            is NodeEvent.ChannelPullFailed -> {
                Timber.w("channel pull failed: %s", ev.reason)
                state.update {
                    it.copy(
                        channelError = ChannelError(ev.channelHex, R.string.channel_err_pull),
                        channelsPulling = it.channelsPulling - ev.channelHex,
                    )
                }
            }
            else -> return false
        }
        return true
    }

    private companion object {
        // TASK-246: how long an invite to a private channel admits.
        const val CHANNEL_INVITE_VALID_SECS: ULong = 604_800uL // seven days
    }
}
