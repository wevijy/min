// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.content.Context
import android.os.SystemClock
import androidx.annotation.StringRes
import androidx.annotation.VisibleForTesting
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.store.ChannelHideStore
import org.min.android.ui.settings.addNode
import org.min.android.uri.ChannelUri
import org.min.android.store.ChatMuteStore
import org.min.android.store.ChatPinStore
import org.min.android.store.ContactPrefs
import org.min.android.media.fullPhotoHash
import org.min.android.store.ContactPhotoStore
import org.min.android.store.ContactStore
import org.min.android.group.GroupReducer
import org.min.android.store.GroupRole
import org.min.android.store.GroupStore
import org.min.android.MinApp
import org.min.android.store.PendingCreateName
import org.min.android.security.PrefSealer
import org.min.android.store.PropagationNodeInfo
import org.min.android.store.PropagationNodeStore
import org.min.android.security.sealedContactPrefs
import org.min.android.di.AppContainer
import org.min.android.diag.StandLines
import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.previewText
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.chats.lastOwnDelivery
import org.min.android.ui.draft.DirectDrafts
import org.min.android.ui.chats.orderedForFeed
import org.min.android.ui.components.MinNotices
import org.min.android.uri.nodeExpectIdOf
import timber.log.Timber
import uniffi.min_ffi.Attachment
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore
import uniffi.min_ffi.RefusedCommand
import uniffi.min_ffi.SendStatus

/**
 * Activity-scoped event hub. The only consumer of `binder.events` (MinService
 * — fan-out). Folds Peer events / AnnounceReceived / LxmfReceived /
 * SendReceipt into [NodeUiState]: peers, nearby, chats, messages (per-peer).
 * Messages are in-memory — not persisted across app launches (Phase 4e limit).
 */
class NodeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NodeUiState())
    val state: StateFlow<NodeUiState> = _state.asStateFlow()

    private val nearbyRoster = NearbyRoster()
    private val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
    private val chatMap = linkedMapOf<String, ChatPreview>()
    // `PROP-ACK-MVP`: in-memory mirror of `propagationNodeStore`, hydrated at
    // VM init and updated on each `PropagationNodeAnnounced`.
    private val propagationNodes = linkedMapOf<String, PropagationNodeInfo>()
    // MSGR-TYPING: per-peer absolute deadline for hiding the indicator.
    // If a new TypingReceived arrives — extend it; the scheduled lambda
    // removes the peer from typingPeers only if the deadline did not move.
    private val typingExpiresAtMs = mutableMapOf<String, Long>()

    // UX-B: persistent address book (alias by dest-hash). The same
    // prefs file as MinApp (keys namespaced "contact." — no collisions).
    // SEC-1c: values are sealed at rest via [SealingContactPrefs]
    // (Keystore AES-256-GCM, [PrefSealer]); legacy plaintext migrates
    // transparently on first read.
    private val contactStore = ContactStore(sealedPrefs())

    /**
     * TASK-402: a contact's full photo arrived over the pair (empty: the
     * contact removed it). Kept in its sealed file, shown over the micro.
     */
    private fun onContactPhoto(peer: String, photo: ByteArray) {
        val app = getApplication<MinApp>()
        viewModelScope.launch(Dispatchers.IO) {
            val store = ContactPhotoStore.of(app)
            // TASK-830: a new version is a new square; its large photo is asked anew.
            store.removeLarge(peer)
            if (photo.isEmpty()) store.remove(peer) else store.setPhoto(peer, photo)
        }
        _state.update { st ->
            st.copy(
                peerPhotos = if (photo.isEmpty()) st.peerPhotos - peer else st.peerPhotos + (peer to photo),
                peerLargePhotos = st.peerLargePhotos - peer,
            )
        }
    }

    /**
     * TASK-830: a person opened [peer]'s photo full screen. The full photo
     * shows at once; the large one comes from its sealed file, or else the
     * node pulls it over the pair and [onContactPhotoLarge] swaps it in.
     * Nothing comes without an answer, and the full photo stays.
     */
    fun openContactPhoto(peer: String) {
        val full = _state.value.peerPhotos[peer] ?: return
        if (peer in _state.value.peerLargePhotos) return
        val app = getApplication<MinApp>()
        viewModelScope.launch(Dispatchers.IO) {
            val held = ContactPhotoStore.of(app).large(peer, fullPhotoHash(full))
            if (held != null) {
                _state.update { st ->
                    if (st.peerPhotos[peer] === full) st.copy(peerLargePhotos = st.peerLargePhotos + (peer to held)) else st
                }
                return@launch
            }
            runCatching { app.nodeRepository.requestContactPhotoLarge(peer) }
                .onFailure { Timber.w(it, "TASK-830: requestContactPhotoLarge failed") }
        }
    }

    /** TASK-830: [peer]'s large photo arrived, cut with the full photo of [version]. */
    private fun onContactPhotoLarge(peer: String, version: ByteArray, photo: ByteArray) {
        val full = _state.value.peerPhotos[peer]
        if (full == null || !fullPhotoHash(full).contentEquals(version)) {
            Timber.w("TASK-830: a large photo of another version; dropped")
            return
        }
        val app = getApplication<MinApp>()
        viewModelScope.launch(Dispatchers.IO) { ContactPhotoStore.of(app).setLarge(peer, version, photo) }
        _state.update { it.copy(peerLargePhotos = it.peerLargePhotos + (peer to photo)) }
    }

    /**
     * GROUP-FS F11-S2: UI metadata of MLS groups (name/role/members) on top of
     * the same sealed prefs. Namespace "group.*" — does not overlap with "contact.*".
     */
    private val groupStore = GroupStore(sealedPrefs())

    /** Group membership, roles, invitations and sends (TASK-167 row K). */
    val groups = GroupActions(getApplication(), viewModelScope, _state, groupStore) { myDestHashHex }

    /** Rosters: their lists, members, invites and posts (TASK-167 row K). */
    val rosters = RosterActions(getApplication(), viewModelScope, _state)

    /**
     * Unit 11: pinned chats. Namespace `chats.pinned` — does not
     * overlap with `contact.*` or `group.*`.
     */
    private val chatPinStore = ChatPinStore(sealedPrefs())

    /** TASK-182 item 13: muted groups and channels. Namespace `chats.muted`. */
    private val chatMuteStore = ChatMuteStore(sealedPrefs())

    /** Hidden channels. Namespace `channels.hidden`. */
    private val channelHideStore = ChannelHideStore(sealedPrefs())

    /** Channel discovery, joins, hosting and feeds (TASK-167 row K). */
    val channels = ChannelActions(getApplication(), viewModelScope, _state, channelHideStore) { peer, text ->
        messaging.send(peer, text)
    }

    /** Transports: the Wi-Fi, BLE and TCP node set, endpoint hints (TASK-323). */
    val transport = TransportActions(getApplication(), viewModelScope, _state, nearbyRoster)

    /** TASK-877: a node put on the person's own server, saved and dialled as one from a link. */
    val nodeSetup = NodeSetup(viewModelScope, add = ::addOwnNode, onUnseenEnd = { getApplication<MinApp>().noticeOf(it) })

    private fun addOwnNode(link: String): String {
        val app = getApplication<MinApp>()
        val nodes = app.nodeAddresses
        savedNodeOf(nodes, link)?.let {
            transport.connect(it)
            return it
        }
        addNode(nodes, link, save = { app.nodeAddresses = it }, connect = transport::connect)
        return link
    }

    /** Contact labels, pins, mutes, blocks and forgetting (TASK-323). */
    val contacts = ContactActions(
        getApplication(), viewModelScope, _state, contactStore, chatPinStore, chatMuteStore,
        nearbyRoster, msgMap, chatMap, ::publish, ::nameFor, { loadHistory(only = it) },
    )

    /** 1:1 sends, edits, notes, read marks, search and attachments (TASK-323). */
    val messaging = MessageActions(
        getApplication(), viewModelScope, _state, contactStore, msgMap, chatMap,
        ::publish, ::nameFor,
    ) { myDestHashHex }

    /** Files by reference: download, pause, open, share, save (TASK-334). */
    val files = FileActions(getApplication(), viewModelScope, _state, onFreed = ::rereadChats)

    /** Typing, chat policy, receipts, reactions and the secure session (TASK-323). */
    val signals = PeerSignals(getApplication(), viewModelScope, _state, contactStore)

    /**
     * `PROP-ACK-MVP`: device-local index of propagation nodes heard via
     * announce. Namespace `pn.*` — does not overlap with `contact.*`/`group.*`.
     */
    private val propagationNodeStore = PropagationNodeStore(sealedPrefs())

    /**
     * SEC-1c: shared backing for device-local labels — the same prefs file as
     * [MinApp] (keys namespaced, no collisions), values sealed under the
     * Keystore key ([PrefSealer]), legacy plaintext migrates transparently
     * on first read. Unit 11 merged two verbatim copies of this anonymous
     * object here: adding a third next to them was already dishonest.
     */
    private fun sealedPrefs(): ContactPrefs = sealedContactPrefs(
        getApplication<Application>().getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE),
    )

    /**
     * F11-S4: own LXMF dest_hash (hex). Needed for the self-filter in the group-event
     * reducer (see [GroupReducer]). Lazily loaded from identityLoad at
     * VM start. `null` until loaded — group events are skipped with a warning.
     */
    @Volatile
    private var myDestHashHex: String? = null

    /**
     * One-shot flag for the catch-up load after a binder appears
     * (RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART). `collectLatest`
     * restarts on every new binder — without the flag, the reload would repeat
     * on every reconnection to the service and would cost
     * extra requests for no reason.
     */
    private var postBindReloadDone = false

    /** TASK-544: the last full history read ([loadHistory] of every chat), which a first-look reread waits for. */
    private var historyLoad: Job? = null

    /** TASK-536 / TASK-544: the looks at [MinBinder.contentLost]. */
    private val contentLoss = ContentLossLooks(viewModelScope, { historyLoad }, ::rereadAfterLoss)

    /**
     * UX-unified: Telegram-style single feed — 1:1 chats + MLS groups +
     * channels / roster groups. A field derived from `_state` (no
     * sources of its own) — recomputed O(N) on every emit of `_state`.
     * Sorted by `lastActivityMs` desc. Direct items are filtered by
     * `state.blocked` (mirrors the old ChatListScreen). Channel/group
     * unread = 0 (read-state is not tracked for them — an honest scope cut).
     */
    val unifiedFeed: StateFlow<List<FeedItem>> = _state
        .map { st -> computeUnifiedFeed(st) }
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000),
            emptyList(),
        )

    private var configFallbackJob: Job? = null

    /** TASK-548: the address read in flight, which may wait for the key. */
    private var myDestHashLoad: Job? = null

    /**
     * F11-S4: FIFO queue of names PENDING for the matching GroupCreated event.
     * The owner pushes here after `createGroup(name)`; the reducer on GroupCreated with
     * `members=[me]` takes the first one. Race-safe for several createGroup calls in a row
     * (submission order = event order; gids differ).
     */
    private val pendingCreateNames = ArrayDeque<String>()

    init {
        // FT-net4 bug-3: transport toggles are hydrated from prefs — otherwise a reopen
        // after process restart would show OFF, and the first flip of one toggle
        // would overwrite the other (setTransport sends BOTH values).
        getApplication<MinApp>().let { app ->
            val wifi = app.wifiOn
            val ble = app.bleOn
            // ANDROID-TCP-CLIENT: the TCP mode is hydrated into nodeRunning too — otherwise
            // after a process restart the service would re-arm the TCP client (FGS),
            // and the UI would show a "Connect" button instead of "Disconnect" (running
            // = nodeRunning), and the user could not stop the live node.
            // wifiOn/bleOn stay false (mutually exclusive mode).
            val tcp = app.tcpOn
            val active = if (tcp) app.activeNodes else emptyList()
            if (wifi || ble || tcp) {
                _state.update {
                    it.copy(
                        wifiOn = wifi,
                        bleOn = ble,
                        tcpOn = tcp,
                        activeNodes = active,
                        nodeRunning = true,
                    )
                }
            }
        }
        // TASK-456: Wi-Fi / Bluetooth switched from the service notification.
        viewModelScope.launch { ShadeTransport.applied.collect(transport::onShadeApplied) }
        // TASK-473: a transport switched off sends no disconnects, so its links leave
        // Nearby here, from the toggles the switch sets (in the app or in the shade).
        viewModelScope.launch {
            _state.map(::linksUp).distinctUntilChanged().collect { up ->
                StandLines.linksUp(up)
                if (nearbyRoster.keepLinksOf(up)) publish()
            }
        }
        // TASK-473: "Stop" in the shade and a lost node change no toggle; the
        // service counts them, and a change of the count takes every link off.
        viewModelScope.launch {
            var seen: Long? = null
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                binder.nodeDowns.collect { downs ->
                    if (seen != null && downs != seen) {
                        nearbyRoster.clear()
                        publish()
                    }
                    seen = downs
                }
            }
        }
        viewModelScope.launch {
            DirectDrafts.texts.collect { drafts -> _state.update { it.copy(drafts = drafts) } }
        }
        // RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART: we remember whether an
        // identity was present at init. If it was not, ALL guarded
        // loaders came back empty, and the chat history restored from a backup would
        // stay invisible until the app restarts.
        val identityAtInit = getApplication<MinApp>().activeIdentity != null
        readAccount()
        refreshConfigFallback()
        // TASK-730: a restore over the account on this phone replaced its
        // store while this model held the chats it had read; with an identity
        // at init nothing read them again until the process restarted.
        viewModelScope.launch {
            AppContainer.accountSwaps.drop(1).collect {
                forgetAccount()
                readAccount()
            }
        }
        viewModelScope.launch {
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                // Unit 12: on a FRESH onboarding, init ran before
                // an identity appeared, and `loadMyDestHash` exited on its guard
                // — the "Favorites" button was invisible until restart (caught by
                // a smoke test). The binder appearing = the moment `bindNode()` runs after
                // onboarding; repeat exactly once.
                if (_state.value.savedChatHash == null) loadMyDestHash()
                // RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART: the same cause as
                // "Unit 12", but it was fixed POINTWISE — for one
                // loader out of four. The guard `activeIdentity == null` is still
                // in `loadHistory`, `loadGroupHistory` and `refreshRosters`
                // (enumerated with grep; `refreshGroups` does not count — it reads the
                // local `groupStore` and does not need an identity). After
                // restoring from a backup, init runs before the identity appears, so
                // conversations, rosters and group history
                // stayed empty until the app restarted.
                //
                // Fix by class, not by site: a pointwise edit to one
                // loader is exactly how the defect survived this long.
                if (!identityAtInit && !postBindReloadDone) {
                    postBindReloadDone = true
                    loadHistory()
                    loadGroupHistory()
                    rosters.refreshRosters()
                }
                // `FFI-CONFIG-ERRORS-SWALLOWED`: the moment the binder appears =
                // the service started the node, so `start_*` has already re-read the config.
                // The value from `init` was taken before that and could lag by one
                // file edit.
                refreshConfigFallback()
                coroutineScope {
                    // TASK-536: the service's parking lost an event about
                    // content while no one listened; the lists it would have
                    // changed are read again. TASK-547: looked at only here,
                    // after the post-bind read above has set `historyLoad`,
                    // so a first-look reread waits for it by the order of the
                    // code — in its own collector it raced this one on the
                    // main thread's dispatch order when init had no identity.
                    launch { binder.contentLost.collect(contentLoss::look) }
                    // TASK-896: told once, maybe to a model that is gone. What
                    // changed since is still in the parking, and comes next.
                    binder.toldNow().forEach(::reduce)
                    binder.events.collect { ev -> reduce(ev) }
                }
            }
        }
        // TASK-581: a request that came or was settled moves its chat.
        viewModelScope.launch { AppContainer.requests.peers.collect { publish() } }
        // TASK-406: a neighbour whose link stays up but who went silent
        // leaves Nearby a lifetime after its last card. Main, as `reduce`.
        viewModelScope.launch {
            while (true) {
                delay(NEARBY_SWEEP_MS)
                if (nearbyRoster.expire(System.currentTimeMillis())) publish()
            }
        }
        // NET-RENDEZVOUS item 3: a separate coroutine — `binder.events.collect`
        // above does not return while the current binder is alive, and a second subscription in
        // the same coroutine could not be placed there. `MinService` cannot pass the
        // fail-closed refusal of `start_combined` through `NodeEvent` (the event channel is
        // created only once the node has ALREADY started — and here it has not started),
        // so it has a separate transport error channel.
        // TASK-428: the links the service has up now — never a set the UI
        // keeps from events, which a stopped node leaves standing.
        viewModelScope.launch {
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                binder.peers.collect { live -> _state.update { it.copy(peers = live) } }
            }
        }
        viewModelScope.launch {
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                binder.transportError.collect { msg ->
                    Timber.w("transport start refused: %s", msg)
                    _state.update { it.copy(error = transportErrorText(msg)) }
                }
            }
        }
    }

    /**
     * Everything the model reads of the active account. `init` reads it
     * once; a restore that put an account in place reads it again over the
     * model [forgetAccount] emptied (TASK-730).
     */
    private fun readAccount() {
        // Unit 11: pins are read as ONE value before the first
        // frame of the feed — otherwise after a restart the chat would drop down and jump
        // up once hydration arrives.
        chatPinStore.pinned().takeIf { it.isNotEmpty() }?.let { pins ->
            _state.update { it.copy(pinnedChats = pins) }
        }
        _state.update { it.copy(hiddenChannels = channelHideStore.hidden()) }
        contacts.refreshContacts()
        loadHistory()
        groups.refreshGroups()
        hydratePropagationNodes()
        loadGroupHistory()
        loadMyDestHash()
        restorePendingCreateNames()
        rosters.refreshRosters()
    }

    /**
     * TASK-730: drops what the model holds of the account a restore
     * replaced, so [readAccount] fills it as a fresh model's start would.
     * The state starts over from its defaults: what this device keeps for
     * itself (Wi-Fi and Bluetooth, the config verdict) is carried over, and
     * the files epoch moves so the screens keyed by it read again. The drafts
     * are the account's (TASK-732): carried here only as the mirror of
     * [DirectDrafts], which the restore's `MinApp.resetNode` has emptied.
     * The history and address reads of the old account still in flight are
     * cancelled: their rows, merged after this, would come back.
     */
    private fun forgetAccount() {
        historyLoad?.cancel()
        historyLoad = null
        myDestHashLoad?.cancel()
        myDestHashLoad = null
        myDestHashHex = null
        // The new account is read here, so the post-bind read is not owed.
        postBindReloadDone = true
        msgMap.clear()
        chatMap.clear()
        nearbyRoster.clear()
        propagationNodes.clear()
        pendingCreateNames.clear()
        typingExpiresAtMs.clear()
        // TASK-931: the nodes in use came with the account.
        val app = getApplication<MinApp>()
        val active = if (app.tcpOn) app.activeNodes else emptyList()
        _state.update { st ->
            NodeUiState(
                configFallback = st.configFallback,
                wifiOn = st.wifiOn,
                bleOn = st.bleOn,
                tcpOn = active.isNotEmpty(),
                activeNodes = active,
                nodeRunning = st.nodeRunning,
                drafts = st.drafts,
                filesEpoch = st.filesEpoch + 1,
            )
        }
    }

    /**
     * UX-bug-2: rehydrate [pendingCreateNames] from sealed prefs so that a
     * `GroupCreated` event arriving after process restart still finds the
     * UI-side name and writes it to [GroupStore]. Entries older than
     * [PENDING_NAME_MAX_AGE_MS] are dropped (Rust side does not remember
     * the request after its own restart; carrying them would mis-name a
     * future, unrelated owner-create).
     */
    private fun restorePendingCreateNames() {
        val now = System.currentTimeMillis()
        val survivors = groupStore.prunePendingCreateNames(
            nowMs = now,
            maxAgeMs = PENDING_NAME_MAX_AGE_MS,
        )
        if (survivors.isEmpty()) return
        survivors.forEach { pendingCreateNames.addLast(it.name) }
        Timber.d("restored %d pending group name(s) from sealed-prefs", survivors.size)
    }

    private fun computeUnifiedFeed(st: NodeUiState): List<FeedItem> {
        val direct = st.chats
            .asSequence()
            .filterNot { st.blocked.contains(it.peerHashHex) }
            .map { c ->
                FeedItem.Direct(
                    peerHashHex = c.peerHashHex,
                    // Unit 12: the chat with its own address — "Favorites".
                    // The substitution happens here, not in `nameFor`: the address arrives
                    // asynchronously, and the feed must redraw once it has
                    // arrived (see `NodeUiState.savedChatHash`).
                    title = if (c.peerHashHex.equals(st.savedChatHash, ignoreCase = true)) {
                        getApplication<Application>().getString(R.string.saved_title)
                    } else {
                        c.name.ifBlank { c.peerHashHex.take(8) }
                    },
                    // TASK-246: a channel invite is a few kilobytes of hex.
                    subtitle = if (ChannelUri.parse(c.lastText)?.inviteHex != null) {
                        getApplication<Application>().getString(R.string.channel_invite_msg)
                    } else {
                        c.lastText
                    },
                    lastActivityMs = c.lastMs,
                    unread = c.unread,
                    pinned = FeedItem.directKey(c.peerHashHex) in st.pinnedChats,
                    draft = st.drafts[c.peerHashHex.lowercase()],
                    // TASK-677: the row tells how far one's own last message got.
                    lastOwn = lastOwnDelivery(st.messages[c.peerHashHex]),
                )
            }
        val groups = st.groups.asSequence().map { g ->
            val msgs = st.groupMessages[g.groupIdHex.lowercase()].orEmpty()
            val last = msgs.lastOrNull()
            FeedItem.Group(
                groupIdHex = g.groupIdHex,
                title = g.name,
                subtitle = last?.text.orEmpty(),
                lastActivityMs = last?.timeMs ?: 0L,
                unread = 0,
                pinned = FeedItem.groupKey(g.groupIdHex) in st.pinnedChats,
            )
        }
        val channels = st.rosters.asSequence().map { r ->
            val posts = st.channelPosts[r.rosterIdHex].orEmpty()
            val last = posts.lastOrNull()
            FeedItem.Channel(
                rosterIdHex = r.rosterIdHex,
                title = r.name,
                subtitle = last?.let {
                    channelPostLine(it, getApplication<Application>().getString(R.string.chat_msg_needs_newer_app))
                }.orEmpty(),
                lastActivityMs = last?.timeMs ?: r.joinedAtMs,
                unread = 0,
                pinned = FeedItem.channelKey(r.rosterIdHex) in st.pinnedChats,
            )
        }
        return (direct + groups + channels).toList().orderedForFeed()
    }

    /**
     * TASK-548: the address read waits for the key like the history does.
     * A sealed identity read with the key locked fails `Identity` ("DEK not
     * provided"), not `DekLocked` (field log 2026-11-01: twice behind the app
     * lock, and "Favorites" stayed hidden). Any `Identity` failure is taken
     * for the lock: one that is not costs one read per unlock. One read at a
     * time: init and the binder both call this.
     */
    private fun loadMyDestHash() {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        if (myDestHashLoad?.isActive == true) return
        myDestHashLoad = viewModelScope.launch(Dispatchers.IO) {
            val hex = loadOnceUnlocked(
                getApplication<MinApp>().dekUnlocks,
                label = "loadMyDestHash",
                isLocked = { isDekLocked(it) || it is FfiException.Identity },
            ) {
                getApplication<MinApp>().nodeRepository.identityLoad(identity).destinationHashHex
            } ?: return@launch
            myDestHashHex = hex
            // Unit 12: the same address — the key of the "Favorites" chat.
            _state.update { it.copy(savedChatHash = hex) }
        }
    }

    /**
     * `FFI-CONFIG-ERRORS-SWALLOWED`: re-read the node's verdict on `config.toml`.
     *
     * Cheap (Rust hands back the remembered value under a sync mutex, the file is
     * untouched), needs no identity and works before the node starts: `NodeApi::new`
     * reads the config at once, and every `start_*` refreshes it. Hence it is called from
     * `init` (the app opened) and when the binder appears (the service started the
     * node with a possibly just-rewritten file).
     *
     * An FFI failure is swallowed into `null` on purpose: the badge is diagnostics, and
     * the screen must not crash because of it.
     */
    fun refreshConfigFallback() {
        // TASK-213: FFI off the main thread. The later call wins: an earlier
        // read still in flight is cancelled, so it cannot overwrite a newer one.
        configFallbackJob?.cancel()
        configFallbackJob = viewModelScope.launch {
            val fallback = withContext(Dispatchers.IO) {
                runCatching {
                    getApplication<MinApp>().nodeRepository.configFallback()
                }.onFailure { Timber.w(it, "configFallback failed") }.getOrNull()
            }
            _state.update { it.copy(configFallback = fallback) }
        }
    }

    /** TASK-930: the saved [node] is removed whole: its link, the mail kept on it, its heard card. */
    fun deleteNode(node: String) {
        val app = getApplication<MinApp>()
        if (node in _state.value.activeNodes) transport.disconnect(node)
        app.nodeAddresses = app.nodeAddresses - node
        nodeExpectIdOf(node)?.let(::forgetMailNode)
    }

    /**
     * TASK-930: the node [idHex] keeps my mail no more and leaves the heard
     * ones. One that is still there comes back with its next announce.
     */
    fun forgetMailNode(idHex: String) {
        val app = getApplication<MinApp>()
        if (idHex.equals(app.propagationNodeHex, ignoreCase = true)) app.propagationNodeHex = null
        propagationNodeStore.forget(idHex)
        propagationNodes.keys.removeAll { it.equals(idHex, ignoreCase = true) }
        _state.update { it.copy(propagationNodes = propagationNodes.values.toList()) }
    }

    /**
     * `PROP-ACK-MVP`: hydrate the in-memory propagation-node map from the
     * persisted [propagationNodeStore] at VM init, so the list is not empty
     * before the first live announce of this session.
     */
    private fun hydratePropagationNodes() {
        propagationNodeStore.known().forEach { propagationNodes[it.destinationHashHex] = it }
        _state.update { it.copy(propagationNodes = propagationNodes.values.toList()) }
    }


    // F11-S3 getters/setters for GroupsScreen / CreateGroupDialog (S4).
    fun groupName(gid: String): String? = groupStore.nameFor(gid)
    fun setGroupName(gid: String, name: String?) {
        groupStore.setName(gid, name)
        groups.refreshGroups()
    }
    fun groupKnownMembers(gid: String): List<String> = groupStore.knownMembers(gid)
    fun groupRole(gid: String): GroupRole = groupStore.roleFor(gid)

    /** GROUP-ROLES S7: our LXMF dest_hash-hex (for the self row in the members UI). */
    fun selfDestHashHex(): String? = myDestHashHex

    /**
     * F11-S4: create an MLS group. `name` is stored in the FIFO, then the
     * command goes to node_loop; the name is applied on the next
     * NodeEvent::GroupCreated with `members=[me]`. `initialMembersHex` —
     * 16-byte dest_hash hex without ours.
     */
    fun createGroup(name: String, initialMembersHex: List<String>) {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) return
        pendingCreateNames.addLast(trimmed)
        // UX-bug-2: shadow into sealed prefs so the name survives a process
        // death between this call and the async `GroupCreated` event.
        groupStore.addPendingCreateName(trimmed, System.currentTimeMillis())
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { it.copy(groupCreateError = null) }
        // C8: launch on Main; only the FFI call goes to IO. The onFailure rollback
        // mutates pendingCreateNames (ArrayDeque, not thread-safe), which is also
        // mutated from reduce(GroupCreated) on Main — the previous
        // launch(IO){...onFailure} popped the deque from an IO thread = a race (a misnamed
        // group, or an AIOOBE/NoSuchElement crash in the event collector).
        // Mirrors the send()/sendSecure() pattern.
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    nodeApi.createGroup(trimmed, initialMembersHex)
                }
            }.onFailure {
                Timber.w(it, "createGroup failed")
                // Roll back the name in case the FFI call fails (no event occurred)
                pendingCreateNames.remove(trimmed)
                syncPendingCreateNamesToPrefs()
                _state.update { s -> s.copy(groupCreateError = groupCreateErrorFor(it)) }
            }
        }
    }

    /** TASK-190: the create-group failure has been seen. */
    fun clearGroupCreateError() = _state.update { it.copy(groupCreateError = null) }

    /** TASK-565: the created group has been opened. */
    fun consumeCreatedGroup() = _state.update { it.copy(createdGroup = null) }

    /**
     * UX-bug-2: re-serialize the in-memory [pendingCreateNames] into sealed
     * prefs. Called whenever a name is popped (consumed by `GroupCreated`)
     * or rolled back (FFI failure). Cheap: queue typically holds 0–2 items.
     * Timestamps are preserved across the roundtrip by matching surviving
     * names against the persisted snapshot; names that no longer exist in
     * memory are dropped, names without a recorded timestamp default to
     * `now` (covers the rare race where memory has more than prefs).
     *
     * Honest limitation: two queued items sharing the SAME name
     * (`["X","X"]` ↔ `[(X,t1),(X,t2)]`) re-bind to `t1` after the first
     * consume even though the survivor is logically `t2`. The name itself
     * is correct; only its TTL-expiry shifts (preserved longer, never
     * shorter). Acceptable: group-name uniqueness is a soft UX nudge.
     */
    private fun syncPendingCreateNamesToPrefs() {
        val now = System.currentTimeMillis()
        val persistedByName = groupStore.loadPendingCreateNames()
            .groupBy { it.name }
            .mapValues { (_, v) -> ArrayDeque(v.map { it.createdAtMs }) }
            .toMutableMap()
        val rebuilt = pendingCreateNames.map { name ->
            val ts = persistedByName[name]?.removeFirstOrNull() ?: now
            PendingCreateName(name = name, createdAtMs = ts)
        }
        groupStore.replacePendingCreateNames(rebuilt)
    }

    /**
     * F5-group-history-ffi: backfill of group messages from on-device
     * `messages.db` (FFI `groupHistory`, source-of-truth — `group_inbox`
     * sealed under the device DEK). Loaded once when the VM is created; live
     * `GroupMessageReceived` reducer appends new ones; duplicates are excluded by
     * receiving "after backfill, before live" (init: refreshGroups →
     * loadGroupHistory → events via select). Mirrors the loadHistory()
     * pattern for 1:1 chats.
     */
    private fun loadGroupHistory() {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        val gids = groupStore.allGroupIds()
        if (gids.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val nodeApi = getApplication<MinApp>().nodeRepository
            val loaded = loadGroupsOnceUnlocked(gids, getApplication<MinApp>().dekUnlocks) { gid ->
                nodeApi.groupHistory(identity, gid, GROUP_HISTORY_LIMIT)
            }
            val per: MutableMap<String, List<GroupMsg>> = mutableMapOf()
            for ((gid, items) in loaded) {
                per[gid] = items.mapIndexed { idx, it ->
                    GroupMsg(
                        id = if (it.mine) "gtx-hist-${it.tsMs}-$idx"
                             else "grx-hist-${it.tsMs}-$idx",
                        mine = it.mine,
                        senderHex = it.senderHex,
                        text = it.text,
                        timeMs = it.tsMs,
                        senderKeyHex = it.senderKeyHex,
                    )
                }
            }
            if (per.isNotEmpty()) {
                _state.update { st ->
                    // Merge: backfill goes BEFORE live, so if something is already
                    // in state.groupMessages[gid] (an event arrived before the backfill
                    // because of a race), backfill is prepended BEFORE it —
                    // ordering by ts is correct only if
                    // backfill < live, which is usually true (live is emitted
                    // now, backfill has old ts).
                    val merged = st.groupMessages.toMutableMap()
                    for ((gid, hist) in per) {
                        val live = merged[gid] ?: emptyList()
                        merged[gid] = NodeStateReducer.mergeGroupHistory(hist, live)
                    }
                    st.copy(groupMessages = merged)
                }
            }
        }
    }

    /**
     * Backfill of chats/messages from the on-device `messages.db` (FFI `history`,
     * source of truth). Loaded once when the VM is created; live `recvEvent`
     * does not replay the old inbox → no duplicates. Outbox item.id = sendId, so that
     * a late SendReceipt correlates with the restored bubble.
     * [only] — reload just that peer (unblock); a full reload would double every chat.
     */
    private fun loadHistory(only: String? = null) {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        val load = viewModelScope.launch(Dispatchers.IO) {
            // TASK-821 K4: the last read's start, after any wait for the unlock.
            var readAt = 0L
            var readMs = 0L
            var unreadOlder = emptyMap<String, Int>()
            val items = loadOnceUnlocked(getApplication<MinApp>().dekUnlocks) {
                readAt = SystemClock.elapsedRealtime()
                unreadOlder = readUnreadOlder(identity)
                getApplication<MinApp>().nodeRepository.history(identity, HISTORY_LIMIT)
                    .also { readMs = SystemClock.elapsedRealtime() - readAt }
            } ?: return@launch
            // MSGR-BLOCK: hydrate state.blocked from the persistent pref +
            // filter right away — a blocked peer does not get into
            // msgMap/chatMap (consistent with the reduce LxmfReceived path).
            val blockedPeers = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .filter { contactStore.isBlocked(it) }
                .toSet()
            if (blockedPeers.isNotEmpty()) {
                _state.update { it.copy(blocked = it.blocked + blockedPeers) }
            }
            // SCRSEC-2 A: hydrate noScreenshotPeers from sealed prefs — a chat with a
            // peer who asked earlier gets FLAG_SECURE right away when it is opened.
            val nossPeers = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .filter { contactStore.peerNoScreenshot(it) }
                .toSet()
            if (nossPeers.isNotEmpty()) {
                _state.update { it.copy(noScreenshotPeers = it.noScreenshotPeers + nossPeers) }
            }
            // FWD-POLICY: the same for the no-forward ban — otherwise the chat would open with an
            // available "Save to favorites" action until the first live packet.
            val nofwdPeers = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .filter { contactStore.peerNoForward(it) }
                .toSet()
            if (nofwdPeers.isNotEmpty()) {
                _state.update { it.copy(noForwardPeers = it.noForwardPeers + nofwdPeers) }
            }
            // MSGR-PROFILE: counterpart avatars from sealed prefs — the chat list must
            // open with photos, not initials, before the first
            // live packet.
            val avatars = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .mapNotNull { h -> contactStore.peerAvatar(h)?.let { h to it } }
                .toMap()
            if (avatars.isNotEmpty()) {
                _state.update { it.copy(peerAvatars = it.peerAvatars + avatars) }
            }
            // TASK-402: the full photos pulled before, from their sealed files.
            val photos = ContactPhotoStore.of(getApplication())
                .all(items.asSequence().map { it.peerHashHex }.distinct().toList())
            if (photos.isNotEmpty()) {
                _state.update { it.copy(peerPhotos = it.peerPhotos + photos) }
            }
            // items are already sorted by timestamp ASC (FFI).
            // PROD-ANDROID-CONC: mutations of msgMap/chatMap/nearbyRoster (and reads of them
            // in nameFor) must run on Main — otherwise a race with reduce(), which
            // lives on Main (viewModelScope default). The FFI history() stays on
            // IO above; we arrive here already with the ready `items`.
            // TASK-396: an alias set before the contact list existed made a
            // contact; carry those onto the list (one write at most).
            if (only == null) contactStore.adoptAliased(items.asSequence().map { it.peerHashHex }.distinct().asIterable())
            // TASK-581: the open requests, before the chats are shown.
            AppContainer.requests.load { getApplication<MinApp>().nodeRepository.contactRequests(identity) }
            // TASK-593: names and statuses strangers announced before their
            // writes stopped leave the disk once the list says who is a contact.
            // TASK-619: an open request keeps the name its profile brought.
            if (only == null) contactStore.purgeStrangerNames(keep = AppContainer.requests.peers.value)
            val stored = contactStore.contacts()
            val blockedContacts = stored.filter { contactStore.isBlocked(it) }.toSet()
            // TASK-631, TASK-865: whoever is blocked stays in «Blocked», in a chat or not.
            val startBlocked = contactStore.blocked()
            if (startBlocked.isNotEmpty()) _state.update { it.copy(blocked = it.blocked + startBlocked) }
            withContext(Dispatchers.Main) {
            mergeHistory(
                items, msgMap, chatMap, blockedPeers, ::nameFor,
                getApplication<Application>().previewLabels(), only, unreadOlder,
            )
            // TASK-396: a contact who never wrote still has a row after a restart.
            // TASK-631: and after an unblock, whose reload of one address
            // rebuilt the row from the history alone (none, so no row and
            // the address for a name in «Contacts»).
            val seeded = if (only == null) stored else stored.filterTo(HashSet()) { it == only }
            seedContactChats(chatMap, seeded, blockedContacts, ::nameFor)
            contacts.refreshContacts()
            publish()
            if (only == null) StandLines.history(items.size, SystemClock.elapsedRealtime() - readAt, readMs)
            }
        }
        if (only == null) historyLoad = load
    }

    /**
     * TASK-536: the 1:1 chats rebuilt from the store ([rereadHistory]) and the
     * group history read again, after the parking lost an event about content.
     */
    private fun rereadAfterLoss() {
        Timber.i("content event lost in the parking: reading the history again")
        loadGroupHistory()
        rereadChats()
    }

    /**
     * The 1:1 chats rebuilt from the store ([rereadHistory]): after a lost
     * event (TASK-536), and after "Data and storage" freed attachments
     * inside messages (TASK-858), which no event tells.
     */
    private fun rereadChats() {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        viewModelScope.launch(Dispatchers.IO) {
            var unreadOlder = emptyMap<String, Int>()
            val items = loadOnceUnlocked(getApplication<MinApp>().dekUnlocks) {
                unreadOlder = readUnreadOlder(identity)
                getApplication<MinApp>().nodeRepository.history(identity, HISTORY_LIMIT)
            } ?: return@launch
            withContext(Dispatchers.Main) {
                rereadHistory(
                    items, msgMap, chatMap, _state.value.blocked, ::nameFor,
                    getApplication<Application>().previewLabels(), unreadOlder,
                )
                publish()
            }
        }
    }

    /** TASK-537: the unread messages of each chat before its last [HISTORY_LIMIT]. */
    private fun readUnreadOlder(identity: String): Map<String, Int> =
        getApplication<MinApp>().nodeRepository.historyUnreadOlder(identity, HISTORY_LIMIT)
            .mapValues { it.value.toInt() }

    // Priority: the user's alias > live nearby announce > the stored
    // announce name > name from the session chat > hex placeholder
    // ([NodeStateReducer.peerName], TASK-514).
    private fun nameFor(hash: String): String =
        // Unit 12: our own address is "Favorites", and the name has to be
        // one and the same in ALL places, not just in the feed: search results and
        // chat previews take the name from here, and without this line the note was found
        // in a chat with eight hex characters instead of the title (caught by a smoke test).
        // The substitution in the feed (`computeUnifiedFeed`) remains anyway: the address
        // arrives asynchronously, and previews built before it would otherwise
        // keep the hex until a restart.
        if (hash.equals(myDestHashHex, ignoreCase = true)) {
            getApplication<Application>().getString(R.string.saved_title)
        } else {
            NodeStateReducer.peerName(
                hash = hash,
                alias = contactStore.nameFor(hash),
                heard = nearbyRoster.nameOf(hash),
                // FT-net3 bug-3a: survives a restart
                cached = contactStore.cachedName(hash),
                shown = chatMap[hash]?.name,
            )
        }

    private fun publish() {
        // TASK-581: an open request's chat is under Contacts, not in Chats.
        val asking = AppContainer.requests.peers.value
        val (chats, requests) = splitRequests(chatMap.values, msgMap, asking, ::nameFor)
        _state.update {
            it.copy(
                // TASK-860: a mark carries no name, so the row takes the one known now.
                nearby = nearbyRoster.peers()
                    .filter { p -> p.hashHex !in asking }
                    .map { p -> p.copy(name = nameFor(p.hashHex)) },
                farContacts = nearbyRoster.farKeys,
                chats = chats.sortedByDescending { c -> c.lastMs },
                messages = msgMap.mapValues { e -> e.value.toList() },
                requests = requests,
            )
        }
    }

    /** Folds one node event into the state; `internal` for tests (TASK-526). */
    @VisibleForTesting
    internal fun reduce(ev: NodeEvent) {
        when (ev) {
            is NodeEvent.PeerConnected ->
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            is NodeEvent.ContactNearby -> {
                // TASK-593: a contact next to the phone, found by the exchange
                // of tags; its link's disconnect takes the mark off.
                // TASK-860: the core tells it once, so an open request's mark is
                // kept too; [publish] shows it when the request is accepted.
                val st = _state.value
                val known = ev.peerHashHex in st.contacts || AppContainer.requests.isRequest(ev.peerHashHex)
                if (!known || ev.peerHashHex in st.blocked) return
                nearbyRoster.onContactNearby(
                    ev.peerHashHex,
                    ev.addr,
                    ev.link,
                    System.currentTimeMillis(),
                )
                publish()
            }
            is NodeEvent.PeerDisconnected -> {
                // TASK-406: a neighbour whose link went leaves Nearby at once.
                if (nearbyRoster.onDisconnected(ev.addr)) publish()
                // TASK-657: so does its visible window.
                _state.update { st ->
                    if (st.visibleNearby.none { it.addr == ev.addr }) st
                    else st.copy(visibleNearby = st.visibleNearby.filterNot { it.addr == ev.addr })
                }
            }
            is NodeEvent.VisibleWindow ->
                _state.update { it.copy(visible = VisibleWindowUi(ev.code, ev.untilUnixMs.toLong())) }
            is NodeEvent.VisibleWindowEnded -> _state.update { it.copy(visible = null) }
            is NodeEvent.More -> when (val more = ev.event) {
                is NodeEventMore.ContactPhoto -> onContactPhoto(more.peerHashHex, more.photo)
                is NodeEventMore.ContactPhotoLarge -> onContactPhotoLarge(more.peerHashHex, more.version, more.photo)
                // TASK-854: the neighbour no longer shows the pair (a delete or
                // block on its side); the link stays, the mark goes.
                is NodeEventMore.ContactNotNearby ->
                    if (nearbyRoster.onContactNotNearby(more.peerHashHex, more.addr)) publish()
                // TASK-871: the service keeps it (`AppContainer.peerClocks`).
                is NodeEventMore.ContactClock -> Unit
            }
            is NodeEvent.VisibleNearby -> _state.update {
                it.copy(
                    visibleNearby = it.visibleNearby.withVisible(
                        ev.addr,
                        ev.code,
                        ev.minutesLeft.toInt(),
                        System.currentTimeMillis(),
                    ),
                )
            }
            is NodeEvent.AnnounceReceived -> {
                val name = ev.appData.ifBlank { ev.destinationHashHex.take(8) }
                val isContact = ev.destinationHashHex in _state.value.contacts
                // TASK-593: what a stranger calls itself is not written to disk.
                if (isContact) {
                    // FT-net3 bug-3a: persist the real announce name (not the hex
                    // placeholder), so the chat does not fall back to the hash after a restart.
                    if (ev.appData.isNotBlank()) {
                        contactStore.setCachedName(ev.destinationHashHex, ev.appData)
                    }
                    // MSGR-PROFILE: persist the peer's status from the announce (profile-v1).
                    // Blank (the peer set none / legacy announce) → setCachedStatus clears the
                    // key. It is read to show under the peer's name.
                    contactStore.setCachedStatus(ev.destinationHashHex, ev.statusText)
                }
                nearbyRoster.onAnnounce(ev, name, System.currentTimeMillis(), isContact)
                // TASK-410: a stranger heard only through the network gets no
                // row anywhere, the chat list included (decision, "a");
                // TASK-593: nor does one heard next to the phone.
                if (isContact && nearbyRoster.isHeard(ev.destinationHashHex)) {
                    chatMap.putIfAbsent(
                        ev.destinationHashHex,
                        ChatPreview(ev.destinationHashHex, name, "", 0L, 0),
                    )
                }
                publish()
                // SCRSEC-2 A (robustness, advisor#4): policy = persistent intent,
                // not a volatile typing state — a single send on chat open could be dropped
                // by a path miss. Re-send once the path to the ACTIVE chat peer resolves
                // (announce). Otherwise: "A is on, but the counterpart still screenshots".
                // TASK-346: once per chat open, not on every announce.
                signals.onPeerAnnounced(ev.destinationHashHex)
                ev.endpoint?.let { transport.onEndpointHint(it) }
            }
            is NodeEvent.LxmfReceived -> {
                // MSGR-BLOCK: an incoming message from a blocked peer — decryption has
                // already happened (core level), but it is not passed to the UI (msgMap/
                // chatMap are not changed; AnnounceReceived is not blocked,
                // since nearby visibility is separate from the chat).
                if (_state.value.blocked.contains(ev.sourceHashHex)) return
                val now = System.currentTimeMillis()
                val list = msgMap.getOrPut(ev.sourceHashHex) { mutableListOf() }
                // TASK-291: a parked event whose row the history already brought.
                if (NodeStateReducer.holdsReceived(list, ev.timestampUnix)) return
                val msg = NodeStateReducer.receivedMessage(ev, now, list.size)
                list.add(msg)
                chatMap[ev.sourceHashHex] = NodeStateReducer.receivedPreview(
                    prev = chatMap[ev.sourceHashHex],
                    msg = msg,
                    peerHashHex = ev.sourceHashHex,
                    name = nameFor(ev.sourceHashHex),
                    // TASK-700: the line of the bubble just built, so a
                    // message this version cannot show says so here too.
                    lastText = msg.previewText(getApplication<Application>().previewLabels()),
                    // FT-net4 bug-4: a message into the OPEN chat is already read —
                    // do not accumulate unread (markRead only ran on entering the
                    // chat, and the counter in Chats hung until the chat was reopened).
                    open = signals.readsOnArrival(ev.sourceHashHex),
                )
                publish()
                // TASK-418: read in the chat on screen ⇒ acknowledged now, not on the next open.
                signals.onMessageReceived(ev.sourceHashHex)
            }
            is NodeEvent.SendReceipt -> {
                // TASK-711: a failed send keeps the node's reason for its bubble.
                msgMap.values.forEach { list ->
                    val i = list.indexOfFirst { it.sendId == ev.sendId }
                    if (i >= 0) list[i] = NodeStateReducer.applyReceipt(list[i], ev.status)
                }
                // MSGR-ATTACH-progress: remove the progress on the final
                // Delivered/Failed (Sending → progress keeps going
                // via ResourceSendProgress events).
                _state.update { NodeStateReducer.applySendReceiptProgress(it, ev) }
                _state.update { NodeStateReducer.applyGroupSendReceipt(it, ev) }
                val status = ev.status
                if (status is SendStatus.Failed && ev.sendId in state.value.rosterInviteSends) {
                    Timber.w("roster invite not sent: %s", status.reason)
                }
                _state.update { NodeStateReducer.applyRosterInviteReceipt(it, ev) }
                publish()
            }
            is NodeEvent.ResourceSendProgress -> {
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.ResourceReceiveProgress -> {
                // MSGR-ATTACH-progress-rx: progress >= 1.0 → the next
                // LxmfReceived event brings the payload, so the placeholder is
                // no longer needed. Clear the same entry (mirrors Delivered
                // for the sender side). Otherwise update the progress.
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.OutboxLxmfTimestampSet -> {
                // MSGR-REACT fresh-outbox-ts fix: Rust reports the exact
                // wire-ts of the freshly sent outbox row → patch
                // ChatMsg.lxmfTimestampF64 by send_id. After this, React
                // on a fresh outbox (peer→mine AND self-react) works
                // live, without an app restart + loadHistory.
                var patched = false
                msgMap.entries.forEach { entry ->
                    val updated = NodeStateReducer.applyOutboxTimestamp(entry.value, ev.sendId, ev.tsF64)
                    if (updated !== entry.value) {
                        entry.setValue(updated.toMutableList())
                        patched = true
                    }
                }
                if (patched) publish()
            }
            is NodeEvent.ReactionApplied -> {
                // MSGR-REACT: lookup msg by exact lxmf_timestamp_f64 ==
                // target_ts (sender-set wire-ts identical on both
                // ends). The side determines the slot: Mine = the current
                // device, Theirs = the peer. emoji="" ⇒ clear slot.
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyReaction(list, ev.targetTsF64, ev.side, ev.emoji)
                if (updated === list) return // target not found (legacy/pre-v8 or not in msgMap)
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
            }
            is NodeEvent.ReadReceiptApplied -> {
                // MSGR-READ: the peer has read our messages. TASK-513: mark by
                // the cursor ev.readToF64 (lxmf_ts <= cursor), the boundary the
                // store used; the list's order is not the stamps' order, and a
                // bubble with no stamp yet is not read. ev.count == 0 ⇒ the store
                // marked nothing. loadHistory on restart reads the store
                // truth (read_at_ms persisted, v8) — final reconciliation.
                val target = ev.count.toInt()
                if (target == 0) return
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyReadReceipt(list, target, ev.readToF64, System.currentTimeMillis())
                if (updated === list) return
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
            }
            is NodeEvent.HeardReceiptApplied -> {
                // TASK-426: the peer started our voice notes named by their
                // stamps; their dots go. loadHistory reads the store's
                // heard_at_ms on restart.
                if (ev.count == 0UL) return
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyHeardReceipt(list, ev.heard, System.currentTimeMillis())
                if (updated === list) return
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
            }
            is NodeEvent.SecureSessionEstablished -> {
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
                // TASK-574: the peer is on a live Link — "online" in its header.
                if (nearbyRoster.onSession(ev.destHex, up = true)) publish()
            }
            is NodeEvent.SecureSessionDetached -> {
                if (nearbyRoster.onSession(ev.destHex, up = false)) publish()
            }
            is NodeEvent.PqBundleBound -> {
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.ContactCardTaken -> {
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.SecureSessionFailed -> {
                Timber.w("secure session with %s failed: %s", ev.destHex.take(8), ev.reason)
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.EditApplied -> {
                // MSGR-EDITDEL: the peer edits a message it sent earlier → we find the
                // ChatMsg by lxmf_timestamp_f64 == target_ts (the same primitive
                // as REACT), and copy editContent + editAtMs.
                // TASK-436: count 0 = not applied (an earlier edit by its stamp,
                // or held until its message comes): the chat keeps its text.
                if (ev.count == 0uL) return
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyEdit(list, ev.targetTsF64, ev.newContent, ev.editAtMs)
                if (updated === list) return
                msgMap[ev.peerHashHex] = updated.toMutableList()
                // TASK-515 (2): the chat list shows the edit of its last message.
                updated.indices.firstOrNull { updated[it] !== list[it] }
                    ?.let { messaging.previewEdit(ev.peerHashHex, updated[it].id) }
                publish()
            }
            is NodeEvent.DeleteApplied -> {
                // TASK-417: the peer erased a message of this chat; its bubble goes.
                val list = msgMap[ev.peerHashHex] ?: return
                messaging.dropFromChat(
                    ev.peerHashHex,
                    NodeStateReducer.applyDelete(list, ev.targetTsF64, ev.mine),
                )
            }
            is NodeEvent.MessageExpired -> {
                // TASK-526: the disappearing timer erased an incoming message in the
                // core (TASK-520); its bubble and chat-list line go as on a deletion.
                // The model keeps no timer: `LxmfReceived` carries no TTL.
                val list = msgMap[ev.peerHashHex] ?: return
                messaging.dropFromChat(
                    ev.peerHashHex,
                    NodeStateReducer.applyDelete(list, ev.targetTsF64, mine = false),
                )
            }
            is NodeEvent.TypingReceived -> {
                // MSGR-TYPING: show "X is typing…" for 8 seconds; a new
                // event extends the timer. State: typingPeers Set<String>.
                _state.update { st ->
                    st.copy(typingPeers = st.typingPeers + ev.peerHashHex)
                }
                val peer = ev.peerHashHex
                val expireAt = System.currentTimeMillis() + TYPING_VISIBLE_MS
                typingExpiresAtMs[peer] = expireAt
                viewModelScope.launch {
                    kotlinx.coroutines.delay(TYPING_VISIBLE_MS)
                    // If no new typing marker arrived during the delay — hide it.
                    if ((typingExpiresAtMs[peer] ?: 0) <= System.currentTimeMillis()) {
                        _state.update { st -> st.copy(typingPeers = st.typingPeers - peer) }
                        typingExpiresAtMs.remove(peer)
                    }
                }
            }
            is NodeEvent.ScreenPolicyReceived -> {
                // SCRSEC-2 A: the peer sent its policy. Persist (sealed) +
                // update the set ⇒ ChatScreen with this peer will recompute
                // FLAG_SECURE (DisposableEffect keyed on membership in the set).
                val peer = ev.peerHashHex
                contactStore.setPeerNoScreenshot(peer, ev.noScreenshot)
                // FWD-POLICY: the second flag of the same packet. Clearing it must
                // arrive just like setting it (revocation).
                contactStore.setPeerNoForward(peer, ev.noForward)
                _state.update { st ->
                    st.copy(
                        noScreenshotPeers = if (ev.noScreenshot) {
                            st.noScreenshotPeers + peer
                        } else {
                            st.noScreenshotPeers - peer
                        },
                        noForwardPeers = if (ev.noForward) {
                            st.noForwardPeers + peer
                        } else {
                            st.noForwardPeers - peer
                        },
                    )
                }
            }
            is NodeEvent.ProfileReceived -> {
                // TASK-619: a contact's name and status over the pair (the
                // service keeps them in the background too; the later wins).
                // TASK-873: the service mostly keeps it first, and nothing is
                // new here then: the rows take the name known now either way.
                val peer = ev.peerHashHex
                keepPeerProfile(contactStore, ev)
                chatMap[peer]?.let { chatMap[peer] = it.copy(name = nameFor(peer)) }
                contacts.refreshContacts()
                publish()
            }
            is NodeEvent.AvatarReceived -> {
                // MSGR-PROFILE: the contact's photo lives in their card, not in
                // the conversation — persist (sealed) + a reactive map for the UI.
                val peer = ev.peerHashHex
                contactStore.setPeerAvatar(peer, ev.avatar)
                _state.update { st -> st.copy(peerAvatars = st.peerAvatars + (peer to ev.avatar)) }
            }
            is NodeEvent.ScreenshotTaken -> {
                // SCRSEC-2 M3: the peer took a screenshot of our chat. We insert a
                // service row into the feed (verified-only is guaranteed by SEC-5).
                // Fires only when the screen was NOT locked (A=OFF).
                val peer = ev.peerHashHex
                if (_state.value.blocked.contains(peer)) return
                val now = System.currentTimeMillis()
                val text = getApplication<MinApp>()
                    .getString(R.string.chat_screenshot_taken, nameFor(peer))
                val list = msgMap.getOrPut(peer) { mutableListOf() }
                list.add(ChatMsg(id = "ss-$now-${list.size}", mine = false, text = text, timeMs = now, system = true))
                publish()
            }
            is NodeEvent.GroupCreated -> {
                // F11-S4: owner after createGroup OR welcomed after kp_resp.
                // The discriminator is `members.len()==1 && me`. See the GroupReducer doc.
                val me = myDestHashHex
                if (me == null) {
                    Timber.w("GroupCreated arrived before myDestHashHex loaded; skipping")
                    return
                }
                val isRejoin = GroupReducer.onGroupCreated(
                    store = groupStore,
                    groupIdHex = ev.groupIdHex,
                    memberHashesHex = ev.membersHex,
                    myDestHashHex = me,
                    pendingNames = pendingCreateNames,
                    previousMembership = ev.previousMembership,
                )
                // UX-bug-2: owner-path consumed (or left untouched) the queue;
                // mirror the new in-memory state to sealed prefs so the next
                // process restart hydrates the right names.
                syncPendingCreateNamesToPrefs()
                // TASK-565: the group just created opens at once.
                if (GroupReducer.createdByMe(ev.membersHex, me)) {
                    val gid = ev.groupIdHex.lowercase()
                    _state.update { it.copy(createdGroup = gid to (groupStore.nameFor(gid) ?: gid.take(8))) }
                }
                if (isRejoin) {
                    val gid = ev.groupIdHex.lowercase()
                    val now = System.currentTimeMillis()
                    _state.update { st ->
                        // Idempotent: the first Welcome sets the ts; a repeat (epoch
                        // resync via one more Welcome) does NOT overwrite it — the banner
                        // must point to the moment of return, not to the last Welcome.
                        if (st.groupRejoinAt.containsKey(gid)) {
                            st
                        } else {
                            st.copy(groupRejoinAt = st.groupRejoinAt + (gid to now))
                        }
                    }
                }
                groups.refreshGroups()
            }
            is NodeEvent.DiagPairRequested -> {
                // TASK-361: a blocked peer is not heard; otherwise the last
                // request takes the single slot, as the desync prompt does.
                if (ev.peerHashHex !in _state.value.blocked) {
                    val ask = DiagPairAsk(ev.peerHashHex, nameFor(ev.peerHashHex), ev.code)
                    _state.update { it.copy(diagPairAsk = ask) }
                }
            }
            // TASK-835: our request found no path and waits, then went; the
            // person who asked is told both, not left with silence.
            is NodeEvent.DiagPairWaiting -> MinNotices.say(
                getApplication<Application>().getString(R.string.diag_pair_waiting, nameFor(ev.peerHashHex)),
            )
            is NodeEvent.DiagPairSent -> MinNotices.say(
                getApplication<Application>().getString(R.string.diag_pair_sent, nameFor(ev.peerHashHex)),
            )
            is NodeEvent.SessionDesyncDetected -> {
                // A-S1-S4b: the responder detected MLS epoch drift via a restore-LR.
                // We raise the global prompt; the user decides Reset (resetRatchet)
                // or cancel. We overwrite the single slot — the last
                // detected one matters more (one dialog at a time, not a queue).
                _state.update {
                    it.copy(
                        desyncPrompt = DesyncInfo(
                            peerCredentialPkHex = ev.peerCredentialPkHex,
                            peerName = nameFor(ev.peerHashHex),
                            ownEpoch = ev.ownEpoch.toLong(),
                            peerEpoch = ev.peerEpoch.toLong(),
                        ),
                    )
                }
            }
            is NodeEvent.PropagationNodeAnnounced -> {
                val info = PropagationNodeInfo(
                    destinationHashHex = ev.destinationHashHex,
                    name = ev.name,
                    stampCost = ev.stampCost.toInt(),
                    enabled = ev.enabled,
                    lastSeenMs = System.currentTimeMillis(),
                )
                propagationNodeStore.record(
                    info.destinationHashHex,
                    info.name,
                    info.stampCost,
                    info.enabled,
                    info.lastSeenMs,
                )
                propagationNodes[info.destinationHashHex] = info
                _state.update { it.copy(propagationNodes = propagationNodes.values.toList()) }
            }
            is NodeEvent.CommandRefused -> onCommandRefused(ev)
            else -> groups.onEvent(ev) || channels.onEvent(ev) || rosters.onEvent(ev) || files.onEvent(ev)
        }
    }

    /**
     * TASK-274: a command this model waits on failed in the node. Undo the
     * wait the command names; the core's reason goes to the log only.
     */
    private fun onCommandRefused(ev: NodeEvent.CommandRefused) {
        // TASK-464: the command's kind is code; the reason is free text and stays out.
        Timber.w("CommandRefused ${ev.command.javaClass.simpleName}")
        when (val c = ev.command) {
            is RefusedCommand.CreateGroup -> {
                // The name would otherwise label the next group created.
                pendingCreateNames.remove(c.name)
                syncPendingCreateNamesToPrefs()
                _state.update { it.copy(groupCreateError = R.string.groups_create_err) }
            }
            is RefusedCommand.LeaveGroup ->
                _state.update { it.copy(error = R.string.err_group_leave) }
            is RefusedCommand.GenerateInviteToken -> {
                val gid = c.groupIdHex.lowercase()
                _state.update { it.copy(groupInviteFailed = it.groupInviteFailed + gid) }
            }
            is RefusedCommand.ChangeGroupRole,
            is RefusedCommand.SetGroupMemberBlock,
            is RefusedCommand.AnswerGroupInvite ->
                _state.update { it.copy(error = R.string.err_group_action) }
            is RefusedCommand.ForgetContact ->
                _state.update { it.copy(error = R.string.err_forget_contact) }
        }
    }

    fun clearError() = _state.update { it.copy(error = null) }

    /**
     * TASK-657: open a visible window of [minutes]; the core answers with
     * `VisibleWindow`, which shows the code. A refusal (the node is not
     * running) says so through the notice host.
     */
    fun beVisible(minutes: Int = VISIBLE_DEFAULT_MINUTES) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { getApplication<MinApp>().nodeRepository.beVisible(minutes.toUInt()) }
                .onFailure { e ->
                    Timber.w(e, "beVisible failed")
                    _state.update { it.copy(error = R.string.visible_failed) }
                }
        }
    }

    /** TASK-657: close the visible window now («Выключить раньше»). */
    fun stopVisible() {
        _state.update { it.copy(visible = null) }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { getApplication<MinApp>().nodeRepository.stopVisible() }
                .onFailure { e -> Timber.w(e, "stopVisible failed") }
        }
    }

    /**
     * TASK-857: whether the node listens over Wi-Fi now — its AutoInterface
     * hears its own multicast (`NodeApi.wifiCarrier`). `true` when the core
     * cannot be asked, so a failed read does not take Wi-Fi off the line.
     */
    suspend fun wifiCarrier(): Boolean =
        runCatching { getApplication<MinApp>().nodeRepository.wifiCarrier() }
            .onFailure { e -> Timber.w(e, "wifiCarrier failed") }
            .getOrDefault(true)

    /** TASK-554: show [error] through the notice host, like a failed action. */
    fun showError(@StringRes error: Int) = _state.update { it.copy(error = error) }

    private companion object {
        /** TASK-657: the window «Быть видимым» opens by default (decided 2026-12-16). */
        const val VISIBLE_DEFAULT_MINUTES = 10

        /**
         * How many last messages of each chat the start reads; older ones come
         * as the reader scrolls up ([MessageActions.loadOlder], TASK-537).
         */
        const val HISTORY_LIMIT = 100u

        /** The same for a group or channel, which has no reading further back yet. */
        const val GROUP_HISTORY_LIMIT = 500u

        // MSGR-TYPING:
        // - Receive-side visibility: the "X is typing…" indicator is visible for 8 s
        //   after the last marker (>5 s send interval ⇒ 3 s margin for
        //   network latency, so it does not flicker).
        const val TYPING_VISIBLE_MS = 8_000L

        // UX-bug-2: TTL for the persisted pendingCreateNames. After a restart,
        // entries older than the cutoff are removed — the Rust side does not remember
        // the pending create request after its own restart, so a saved name
        // could wrongly stick to a future unrelated owner event.
        // 5 minutes = a balance: enough for a normal process-restart cycle,
        // too little for a random misalignment.
        const val PENDING_NAME_MAX_AGE_MS = 5 * 60 * 1000L
    }
}

/**
 * TASK-548: the unlocks of the device key, as the readers of a model see
 * them. [unlocked] counts each finished `MinApp.unlockNodeDekAsync`;
 * [reset] (logout, restore) starts a new epoch, and a reader of the old
 * one gives up instead of reading the next identity's store into its model.
 */
internal class DekUnlocks {
    /** A reader's look at the unlocks before its read. */
    internal data class Mark(val epoch: Long, val unlocks: Long)

    private val state = MutableStateFlow(Mark(epoch = 0, unlocks = 0))

    fun mark(): Mark = state.value

    fun unlocked() = state.update { it.copy(unlocks = it.unlocks + 1) }

    fun reset() = state.update { it.copy(epoch = it.epoch + 1) }

    /**
     * Suspends until an unlock or a reset lands after [seen], however long
     * that takes; `true` for an unlock in the same epoch. Cancellable.
     */
    suspend fun awaitUnlockSince(seen: Mark): Boolean = state.first { it != seen }.epoch == seen.epoch
}

/** TASK-548: the key is locked, so the read may succeed after the next unlock. */
internal fun isDekLocked(e: Exception): Boolean = e is FfiException.DekLocked

/**
 * TASK-503 (2), TASK-548: a store read of a model built while the key is
 * locked. A recreated Activity builds its model while the unlock is in
 * flight, and a model built behind the app lock (`MainActivity.onResume`
 * reaches it before the PIN) reads while the gate still waits. A read that
 * fails [isLocked] waits for the next real unlock — no budget a slow PIN
 * can outrun — and reads again; the look at [unlocks] is taken before each
 * read, so an unlock that lands during the read is not missed. A reset of
 * the node while waiting, or any other failure — `null`, logged under
 * [label]. Each retry needs an unlock of its own, so a key that stays
 * locked costs one read per unlock, not a loop.
 */
internal suspend fun <T> loadOnceUnlocked(
    unlocks: DekUnlocks,
    label: String = "history",
    isLocked: (Exception) -> Boolean = ::isDekLocked,
    load: suspend () -> T,
): T? {
    while (true) {
        val seen = unlocks.mark()
        try {
            return load()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (!isLocked(e)) {
                Timber.w(e, "%s load failed", label)
                return null
            }
            Timber.i("%s load waits for the key to unlock", label)
            if (!unlocks.awaitUnlockSince(seen)) {
                Timber.i("%s load dropped: the node was reset while it waited", label)
                return null
            }
        }
    }
}

/**
 * TASK-536: the parking of the service lost an event about content between
 * the model's last look at the count ([seen]) and now ([lost]). The first
 * look only takes the count: a new model reads the history at init. A
 * different count (a new service starts again from zero) is a loss too.
 */
internal fun contentLostSince(seen: Int?, lost: Int): Boolean = seen != null && lost != seen

/**
 * TASK-536: the model's looks at [MinBinder.contentLost]; a count that moved
 * since the last look reads the history again ([reread]).
 *
 * TASK-544: the first look has nothing to compare with, and the losses it
 * sees happened while no binder listened — some may be newer than the
 * history read of init. A count above zero there rereads once, but only
 * after the full read in flight ([historyLoad], read when the reread is
 * due) is applied: its older rows merged after the reread would bring back
 * what the reread removed and count unread again. A loss older than the
 * init read costs one needless read; the reread rebuilds, so nothing doubles.
 */
internal class ContentLossLooks(
    private val scope: CoroutineScope,
    private val historyLoad: () -> Job?,
    private val reread: () -> Unit,
) {
    private var seen: Int? = null

    fun look(lost: Int) {
        val prior = seen
        seen = lost
        when {
            prior != null -> if (contentLostSince(prior, lost)) reread()
            lost > 0 -> scope.launch {
                historyLoad()?.join()
                reread()
            }
        }
    }
}

/**
 * TASK-528: the group history read of a fresh VM, in the same window as
 * [loadOnceUnlocked]: every group read `DekLocked`, was skipped, and the
 * groups stayed empty. A `DekLocked` on any group waits for the next unlock
 * and reads all groups again (TASK-548: with no budget); any other failure
 * skips its group only. Groups with no rows are left out.
 */
internal suspend fun <T> loadGroupsOnceUnlocked(
    gids: List<String>,
    unlocks: DekUnlocks,
    load: suspend (gid: String) -> List<T>,
): Map<String, List<T>> = loadOnceUnlocked(unlocks, label = "groupHistory") {
    gids.associateWith { gid ->
        try {
            load(gid)
        } catch (e: FfiException.DekLocked) {
            throw e
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // An argument, not a string template: `DiagTree` hides it (TASK-361).
            Timber.w(e, "groupHistory load failed for gid=%s", gid.take(8))
            emptyList()
        }
    }.filterValues { it.isNotEmpty() }
}.orEmpty()

/**
 * FFI [uniffi.min_ffi.MsgStatus] → UI [MsgStatus]. Top-level `internal` (not
 * a method) — a pure function, testable without constructing the VM (M5 seam, zero behavior).
 */
internal fun mapStatus(s: uniffi.min_ffi.MsgStatus): MsgStatus = when (s) {
    uniffi.min_ffi.MsgStatus.SENDING -> MsgStatus.SENDING
    // PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF: the envelope sits on a
    // propagation node, and the addressee has not received it yet ⇒ NOT DELIVERED.
    // UI-STORED-ON-NODE-GLYPH: and not SENDING — the state now has its own glyph.
    // Mapping it to "in transit" would hide from the user exactly the
    // difference that Rust honestly reported: the letter is no longer with us.
    uniffi.min_ffi.MsgStatus.STORED_ON_NODE -> MsgStatus.STORED_ON_NODE
    uniffi.min_ffi.MsgStatus.DELIVERED -> MsgStatus.DELIVERED
    uniffi.min_ffi.MsgStatus.FAILED -> MsgStatus.FAILED
    // Unit 12: a "Favorites" note. Its own value, not DELIVERED —
    // there was no delivery, and the bubble must stay silent (see Bubble).
    uniffi.min_ffi.MsgStatus.LOCAL -> MsgStatus.LOCAL
    // SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: written while the transports were off,
    // waiting for them to be enabled. The row's status in the DB, not a live event.
    uniffi.min_ffi.MsgStatus.AWAITING_TRANSPORT -> MsgStatus.AWAITING_TRANSPORT
    // OFFLINE-WAIT-NOT-DURABLE: the addressee is unreachable, no one to hand the letter to.
    // The same value as the live SendStatus.WaitingForPeer above, and this is
    // deliberate: it is drawn identically, and the only difference was that a
    // live event did not survive a restart. Now it does — the caveat
    // the caveat "unlike WAITING" stood here until this edit and was true exactly
    // until then.
    uniffi.min_ffi.MsgStatus.WAITING_FOR_PEER -> MsgStatus.WAITING
}

/**
 * TASK-190: what to tell the user when `createGroup` fails. A stopped node
 * (every transport off) is the common case and has a remedy the user can
 * act on; anything else is a plain "not created".
 */
@StringRes
internal fun groupCreateErrorFor(cause: Throwable): Int =
    if (cause is FfiException.NotRunning) {
        R.string.groups_create_err_offline
    } else {
        newerAppNotice(cause, R.string.groups_create_err)
    }
