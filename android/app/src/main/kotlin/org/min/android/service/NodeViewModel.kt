// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.content.Context
import android.content.Intent
import androidx.annotation.StringRes
import androidx.compose.runtime.Immutable
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.ChannelFeed
import org.min.android.ChannelHideStore
import org.min.android.ChannelJoinState
import org.min.android.ChannelPostView
import org.min.android.ChannelUri
import org.min.android.ChatMuteStore
import org.min.android.ChatPinStore
import org.min.android.ContactPrefs
import org.min.android.ContactStore
import org.min.android.FoundChannel
import org.min.android.GroupReducer
import org.min.android.GroupRole
import org.min.android.GroupStore
import org.min.android.HostedChannel
import org.min.android.InviteUri
import org.min.android.MinApp
import org.min.android.nodeKeyOf
import org.min.android.nodeMovedTo
import org.min.android.nodePinOf
import org.min.android.nodeSniOf
import org.min.android.nodeWrapperOf
import org.min.android.pickWifiInterface
import org.min.android.PendingCreateName
import org.min.android.PrefSealer
import org.min.android.PropagationNodeInfo
import org.min.android.PropagationNodeStore
import org.min.android.sealedContactPrefs
import org.min.android.coroutine.launchFfi
import org.min.android.di.AppContainer
import org.min.android.R
import org.min.android.typingMarkerLeaves
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.chats.orderedForFeed
import timber.log.Timber
import uniffi.min_ffi.Attachment
import uniffi.min_ffi.ChannelCursorEntry
import uniffi.min_ffi.PulledChannelPost
import uniffi.min_ffi.AttachmentBlob
import uniffi.min_ffi.ConfigFallback
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.EndpointHint
import uniffi.min_ffi.TcpPeer
import uniffi.min_ffi.probeNode
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo
import uniffi.min_ffi.SendStatus

@Immutable
data class NearbyPeer(val hashHex: String, val name: String)

/**
 * MSGR-SEARCH: one match of the global search over message bodies of 1:1 chats.
 * `peerName` — the already resolved chat name (for display), `peerHashHex` — the key
 * to open the chat, `mine` — direction, `text` — decrypted body, `timeMs`
 * — message time.
 */
data class MsgSearchResult(
    val peerHashHex: String,
    val peerName: String,
    val mine: Boolean,
    val text: String,
    val timeMs: Long,
)

/**
 * GROUP-FS F11-S5: one application message of an MLS group (live-only,
 * not persisted — mirrors [ChannelPost]). `senderHex` — LXMF dest_hash
 * of the author (or of us, for local echo). `timeMs` — wallclock time of receipt or sending.
 */
@Immutable
data class GroupMsg(
    val id: String,
    val mine: Boolean,
    val senderHex: String,
    val text: String,
    val timeMs: Long,
    /** TASK-190: our send of this message failed; the bubble offers a retry. */
    val failed: Boolean = false,
    /**
     * TASK-286: the send id of our latest attempt, so the core's asynchronous
     * `SendReceipt(Failed)` finds the bubble. `null` on received messages.
     */
    val sendId: String? = null,
)

/**
 * GROUP-FS F11-S3: device-local snapshot of one MLS group for the UI list.
 * `groupIdHex` — `Session::group_id_bytes` in hex (lowercase). `name` —
 * UI label from `GroupStore` (mirrors ContactStore); if the user has not
 * set it yet, falls back to `Group <prefix>`. `memberCount` —
 * length of `GroupStore.knownMembers` + 1 (we do not store ourselves in the
 * member list). `role` — Owner/Admin/Member from GroupStore.
 */
@Immutable
data class GroupSummary(
    val groupIdHex: String,
    val name: String,
    val memberCount: Int,
    val role: GroupRole,
)

/**
 * MSGR-CHANNEL C-S2 / UI-3: one received channel post. Live-only
 * (cross-restart persistence = carry UI-4 / R-S4). `sourceHashHex` —
 * dest_hash of the owner (verified on the Rust side — sender == roster.owner
 * via `emit_lxmf_or_apply_receipt`). `timeMs` — wallclock time of receipt
 * (System.currentTimeMillis), `timestampUnix` — the sender's wire timestamp.
 */
data class ChannelPost(
    val id: String,
    val rosterIdHex: String,
    val sourceHashHex: String,
    val timestampUnix: Double,
    val content: String,
    val timeMs: Long,
    /// MSGR-GROUP G-S1: hex Ed25519 pubkey of the original author if the
    /// post arrived via owner relay (group policy). The UI draws "Bob:".
    /// `null` for direct owner posts / channels.
    val relayedFromHex: String? = null,
    /// HUNT-C5-residual: total fan-out failure (node overloaded, nobody got it).
    /// There is no per-participant "not delivered" signal
    /// (CHANNEL-POST-UNDELIVERED-MEANS-NOT-QUEUED: decision 2026-09-14 —
    /// in a channel with a live audience it is almost always on).
    val sendFailed: Boolean = false,
)

data class NodeUiState(
    /**
     * `FFI-CONFIG-ERRORS-SWALLOWED`: the node IS RUNNING, but not with the settings
     * the user asked for (`config.toml` failed to parse, defaults were substituted).
     * `null` means applied. Decision 2026-09-01, option 3:
     * fail-closed was rejected, so the only way not to lie by silence is
     * to say so on screen.
     */
    val configFallback: ConfigFallback? = null,
    val running: Boolean = false,
    val peers: Set<String> = emptySet(),
    val nearby: List<NearbyPeer> = emptyList(),
    val chats: List<ChatPreview> = emptyList(),
    val messages: Map<String, List<ChatMsg>> = emptyMap(),
    // FT-net bug-2: independent transport toggles. Any combination
    // (off/wifi/ble/both) is mapped by MinService.applyTransport to one
    // FFI call (stop or start_combined with the tcp/wifi/ble flags) —
    // the node keeps one node_loop at a time.
    val wifiOn: Boolean = false,
    val bleOn: Boolean = false,
    // ANDROID-TCP-CLIENT: the outgoing persistent TCP client is active
    // (to every node in [activeNodes]). Drives Connect/Disconnect
    // in the nodes section (not the shared nodeRunning, true under wifi/ble too).
    val tcpOn: Boolean = false,
    // Saved node entries (link or host:port) the client holds now.
    val activeNodes: List<String> = emptyList(),
    // FFI node loop is running (≠ "a connected peer exists"). Drives
    // Connect/Disconnect: a peer can drop while the loop is alive (B4).
    val nodeRunning: Boolean = false,
    /** TASK-190: a string resource; the technical cause goes to the log. */
    @StringRes val error: Int? = null,
    /**
     * TASK-190: why the last "create group" did not happen. The dialog has
     * already closed by then, so without this the failure was a log line.
     */
    @StringRes val groupCreateError: Int? = null,
    /**
     * A-S4d: dest_hex values of peers with a currently Established PQXDH→MLS
     * secure session. The UI draws a green shield for them; a tap on a grey shield
     * of a peer NOT in this set starts a session. Carry: `secureFailures`
     * (toast "MITM-reject" / "timeout") currently sits in the `error` field of the shared state.
     */
    val secureSessions: Set<String> = emptySet(),
    /**
     * A-S4d: dest_hex values with an active Pending session (between EstablishSecureSession
     * and SecureSessionEstablished/Failed). The UI shows "establishing…".
     */
    val securePending: Set<String> = emptySet(),
    /**
     * MSGR-ATTACH-progress: sendId → progress [0.0..1.0] for large
     * attachments sent via Resource-over-Link. The sender's bubble
     * shows a LinearProgressIndicator while the entry is present.
     * Removed on SendReceipt.Delivered (final) or on Failed.
     */
    val sendProgress: Map<String, Float> = emptyMap(),
    /**
     * MSGR-ATTACH-progress-rx: rhash_hex → progress [0.0..1.0] for large
     * INCOMING attachments (Resource-over-Link, receiver side).
     * The receiver has no sender send_id — the key is hex(resource_hash).
     * The reducer appends on ResourceReceiveProgress and clears the same entry
     * on the next LxmfReceived (when the payload is assembled and parsed).
     * The live indicator (footer pill in ChatList / status line when a chat is open)
     * is opt-in: data is available, UI binding = carry if needed.
     */
    val receiveProgress: Map<String, Float> = emptyMap(),
    /**
     * MSGR-BLOCK: dest_hex values of blocked contacts. The UI ChatList
     * filters previews, and the LxmfReceived reducer drops incoming messages
     * (decryption still happens — the protocol level is not bypassed).
     * Persisted in sealed prefs ([ContactStore.isBlocked]).
     */
    val blocked: Set<String> = emptySet(),
    /**
     * Unit 11: `FeedItem.stableKey` values of pinned chats — kept
     * as a block at the top of the feed. Lives in state (not read from prefs directly
     * in the aggregator), because `unifiedFeed` is recomputed ONLY on a change to
     * `_state`: otherwise tapping "Pin" would not move anything until
     * the next incoming event. Persisted in sealed prefs
     * ([org.min.android.ChatPinStore]).
     */
    val pinnedChats: Set<String> = emptySet(),
    /**
     * Unit 12: the address of the "Favorites" chat = our own LXMF delivery address
     * (`NodeApi.savedChatHash`). Lives in state rather than in a VM field, for the same
     * reason as [pinnedChats]: `unifiedFeed` is recomputed ONLY on a change to
     * `_state`, and the address arrives asynchronously — the "Favorites" header
     * would otherwise appear only on the next event. `null` = not loaded yet.
     */
    val savedChatHash: String? = null,
    /**
     * MSGR-CHANNEL UI-3: map roster_id_hex → posts (oldest-first).
     * Reducer ChannelPostReceived appends; live-only (no persistence
     * until R-S4 carry). The channel-view screen reads by rosterIdHex.
     */
    val channelPosts: Map<String, List<ChannelPost>> = emptyMap(),
    /**
     * MSGR-TYPING: peer_hash_hex values of peers whose typing indicator is currently
     * visible. Reducer TypingReceived adds + schedules a remove via
     * [TYPING_VISIBLE_MS]. ChatScreen shows "X is typing…" if the
     * peer is in this set.
     */
    val typingPeers: Set<String> = emptySet(),
    /**
     * SCRSEC-2 A: peer_hash_hex values of counterparts who asked not to screenshot our
     * chat (their toggle A, `min:noss`). ChatScreen sets FLAG_SECURE on the screen of
     * the chat with a peer from this set. Hydrated from [ContactStore.peerNoScreenshot]
     * on loading history; the `ScreenPolicyReceived` reducer updates it.
     */
    val noScreenshotPeers: Set<String> = emptySet(),
    /**
     * FWD-POLICY (unit 15): peer_hash_hex values of counterparts who asked not to
     * take their messages out of the chat (`min:nofwd`, same policy packet).
     * A chat with a peer from this set hides actions that copy that peer's message
     * outward — today this is "Save to favorites". Hydrated from
     * [ContactStore.peerNoForward]; the `ScreenPolicyReceived` reducer updates it.
     */
    val noForwardPeers: Set<String> = emptySet(),
    /**
     * MSGR-PROFILE (unit 16): micro-avatars of counterparts (WebP bytes from
     * `min:avatar`). Key — peer_hash_hex. Hydrated from
     * [ContactStore.peerAvatar]; the `AvatarReceived` reducer updates it.
     */
    val peerAvatars: Map<String, ByteArray> = emptyMap(),
    /**
     * GROUP-leave-wire/GROUP-remove-wire S3: monotonic counter of increments
     * on any incoming roster-membership-change event. RosterViewScreen /
     * MembersDialog subscribe to this tick to re-read
     * `rosterList` / `rosterMembers` (cheap re-read store).
     */
    val rostersChangedTick: Int = 0,
    /**
     * GROUP-remove-wire S3: roster_id_hex values from which I was removed
     * (RosterRemovedSelf). RosterViewScreen pops itself if it is open
     * with a rosterIdHex ∈ this set; the rosters list itself is rebuilt by the
     * UI on rostersChangedTick.
     */
    val rostersRemovedSelf: Set<String> = emptySet(),
    /**
     * GROUP-FS F11-S3: MLS groups for the main screen. Source of truth =
     * GroupStore (sealed prefs); the field is recomputed at start and after
     * each NodeEvent::GroupCreated / GroupMemberAdded / GroupMemberInviteFailed.
     */
    val groups: List<GroupSummary> = emptyList(),
    /**
     * GROUP-FS F11-S4 (advisor honest-progress): per group — a set of
     * dest_hash values of invitees whose `min:kp_req` expired by TTL=1h
     * (NodeEvent.GroupMemberInviteFailed). The UI draws a "Bob — invite failed" chip;
     * live-only (not persisted). The size is self-limited
     * by TTL=1h on the Rust side.
     */
    val groupMemberInviteFailed: Map<String, Set<String>> = emptyMap(),
    /**
     * GROUP-FS F11-S5: group-id-hex → list of messages (mirrors
     * channelPosts). Cross-restart persistence exists — hydrated by the `groupHistory`
     * FFI on top of `group_inbox`. The GroupMessageReceived reducer
     * appends incoming ones; the send side adds local echo synchronously.
     */
    val groupMessages: Map<String, List<GroupMsg>> = emptyMap(),
    /**
     * GROUP-FS F11-S2: group-id-hex → welcome-arrival timestamp (ms) for the
     * rejoin case (Rust GroupCreated with `previousMembership=true`).
     * The UI draws a banner "You are in group X again, new messages since [time]".
     * The owner path and the first fresh-join Welcome do NOT write here (no banner
     * is shown). Live-only (like `groupMessages`).
     */
    val groupRejoinAt: Map<String, Long> = emptyMap(),
    /**
     * GROUP-FS F11-S3: group-id-hex → set of blocked dest_hash values (lowercase
     * hex). Accumulated incrementally from `GroupMemberBlocked`/`Unblocked`
     * events. The UI marks blocked members in the RemoveMember/AddMember dialogs
     * and shows a chip toast "X — blocked" on `BlockedReject`.
     * Empty at process start; [NodeViewModel.loadGroupBlocklist] hydrates it
     * from the node (`GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`).
     */
    val groupBlocked: Map<String, Set<String>> = emptyMap(),
    /**
     * GROUP-FS F10 S4b: group-id-hex → the last freshly generated
     * `min://invite?gid=…&inviter=<me>&token=<hex>` URL. The UI shows a
     * QR with this content. Token = one-shot: each press of "Show QR" generates
     * a new one; the old one is kept only until the next replacement
     * (single slot per group). Live-only.
     */
    val groupInviteUrls: Map<String, String> = emptyMap(),
    /**
     * UX-unified: list of owned+joined rosters (channels and roster groups)
     * for the unified feed of the main screen. Source of truth — Rust DB via
     * `nodeApi.rosterList(activeIdentity)`. Re-read in `init` and on
     * any roster-membership event (`rostersChangedTick`).
     */
    val rosters: List<RosterInfo> = emptyList(),
    /**
     * GROUP-ROLES S7: group-id-hex → (member dest_hash-hex → role) from the
     * authoritative signed RoleTable (Rust). Hydrated by `GroupRolesSnapshot`
     * (the reply to `loadGroupRoles`), incrementally updated by `GroupRoleChanged`.
     * Live-only; the UI draws per-member badges and affordances via [GroupPerms].
     */
    val groupMemberRoles: Map<String, Map<String, GroupRole>> = emptyMap(),
    /**
     * GROUP-ROLES S7: group-id-hex → openness (a Member may invite ⇔ true).
     * From the same `GroupRolesSnapshot`. Default false (closed) until loaded.
     */
    val groupOpen: Map<String, Boolean> = emptyMap(),
    /**
     * group-id-hex → only the inviter has confirmed the epoch we
     * joined at. From `GroupRolesSnapshot`; `GroupLivenessConfirmed` drops
     * it for good. The group chat shows a banner while it holds.
     */
    val groupOnlyInviterVouches: Map<String, Boolean> = emptyMap(),
    /**
     * A-S1-S4b: the active prompt about an MLS session desync (from
     * `NodeEvent.SessionDesyncDetected`). The UI shows a global dialog
     * "Session is out of sync — reset?"; on Reset [NodeViewModel.resetRatchet] is called,
     * on cancel — [NodeViewModel.dismissDesync].
     * `null` = no open prompt. Live-only (not persisted).
     */
    val desyncPrompt: DesyncInfo? = null,
    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: invites a roster owner pushed to
     * us (`NodeEvent.RosterInviteReceived`) that are not answered yet, at most
     * one per roster. The core does not mutate the store on receipt:
     * membership appears only through [NodeViewModel.rosterAccept] with the
     * `inviteBytes` kept here, the same path as a QR invite. Live-only.
     */
    val pendingRosterInvites: List<PendingRosterInvite> = emptyList(),
    /**
     * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: group invitations nobody pinned
     * (`NodeEvent.GroupInviteOffered`), waiting for an answer — at most one per
     * sender, and the core holds at most 16 of them. The node has joined
     * nothing: the group appears only after [NodeViewModel.answerGroupInvite]
     * with `accept = true`. **No notification is raised for these** — they are
     * a row in the list and a counter, and that is deliberate.
     */
    val pendingGroupInvites: List<PendingGroupInvite> = emptyList(),
    /**
     * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: distinct senders whose
     * invitations were not shown at all because the queue had no room
     * (`NodeEvent.GroupInvitesRefused`). One aggregate line under the list;
     * `0` = nothing to say.
     */
    val refusedGroupInvites: Long = 0L,
    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: our own invite sends still waiting
     * for their `SendReceipt`, `sendId → rosterIdHex`. Filled before the FFI
     * call, so a receipt that arrives before the call returns still matches.
     */
    val rosterInviteSends: Map<String, String> = emptyMap(),
    /** Outcome of the last invite we sent, shown on its roster screen; `null` = none. */
    val rosterInviteNotice: RosterInviteNotice? = null,
    /**
     * `PROP-ACK-MVP`: propagation nodes heard via announce
     * (`NodeEvent.PropagationNodeAnnounced`), hydrated at VM init from
     * [PropagationNodeStore] so the list is not empty right after a restart.
     * UI builds a discoverable list from this — no auto-selection of the
     * first entry.
     */
    val propagationNodes: List<PropagationNodeInfo> = emptyList(),
    /** `CHANNEL-S4`: every found channel; the screen filters strangers. */
    val foundChannels: List<FoundChannel> = emptyList(),
    /** Found channels hidden on this device. */
    val hiddenChannels: Set<String> = emptySet(),
    /**
     * `CHANNEL-S4`: why the last link, card or catalog fetch failed; `null` =
     * none. TASK-190: a string resource; the core's reason goes to the log.
     */
    @StringRes val channelDiscoveryError: Int? = null,
    /**
     * Card and catalog fetches waiting for their answer: channel hex for a
     * card, node hex for a catalog. TASK-190: the buttons gave no sign that
     * anything was asked. Discovery answers carry no request, so any answer
     * clears the set.
     */
    val channelDiscoveryFetching: Set<String> = emptySet(),
    /** Channels this node hosts, as the Rust store holds them. */
    val hostedChannels: List<HostedChannel> = emptyList(),
    /** Pulled posts per channel address, merged across pulls. */
    val channelFeeds: Map<String, List<ChannelPostView>> = emptyMap(),
    /** Why the last channel action failed, and on which channel; `null` = none. */
    val channelError: ChannelError? = null,
    /** Channels whose pull has not been answered yet (TASK-190: loading, not "no posts"). */
    val channelsPulling: Set<String> = emptySet(),
    /** TASK-246: joins by invite this session asked for, per channel address. */
    val channelJoins: Map<String, ChannelJoinState> = emptyMap(),
)

/**
 * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: one unanswered group invitation.
 *
 * [senderHex] is who actually delivered it — verified by the LXMF signature,
 * unlike [ownerDestHex], which is only what the group's binding claims. That
 * is why [ownerUnverified] is shown and never dropped: a group entered this
 * way has an owner nobody checked.
 */
data class PendingGroupInvite(
    val senderHex: String,
    val groupIdHex: String,
    val ownerDestHex: String,
    val ownerUnverified: Boolean,
    val superseded: UInt,
)

/**
 * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: one unanswered pushed invite.
 * `inviteBytes` is the same self-verifying blob a QR invite carries; the UI
 * hands it to [NodeViewModel.rosterAccept] unchanged.
 */
data class PendingRosterInvite(
    val rosterIdHex: String,
    val name: String,
    val policy: FfiRosterPolicy,
    val inviteBytes: ByteArray,
)

/**
 * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: how our invite into [rosterIdHex]
 * ended. `failedReason == null` means it left on the secure link; otherwise
 * the core's refusal text (not the owner, no secure session yet, link down).
 */
data class RosterInviteNotice(
    val rosterIdHex: String,
    val failedReason: String?,
)

/**
 * A-S1-S4b: data of the desync prompt. `peerCredentialPkHex` = the same
 * key that [NodeViewModel.resetRatchet] needs (= the peer's MLS credential,
 * arrived in `NodeEvent.SessionDesyncDetected`). Epochs are for diagnostics
 * ("N vs M" in the dialog).
 */
data class DesyncInfo(
    val peerCredentialPkHex: String,
    val ownEpoch: Long,
    val peerEpoch: Long,
)

/**
 * Activity-scoped event hub. The only consumer of `binder.events` (MinService
 * — fan-out). Folds Peer events / AnnounceReceived / LxmfReceived /
 * SendReceipt into [NodeUiState]: peers, nearby, chats, messages (per-peer).
 * Messages are in-memory — not persisted across app launches (Phase 4e limit).
 */
class NodeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NodeUiState())
    val state: StateFlow<NodeUiState> = _state.asStateFlow()

    // MSGR-VERIFY: reactive tick — the verified flag lives in sealed prefs
    // (not in NodeUiState); screens re-read `isContactVerified` on change.
    private val _verifyRev = MutableStateFlow(0)
    val verifyRev: StateFlow<Int> = _verifyRev.asStateFlow()

    private val nearbyMap = linkedMapOf<String, NearbyPeer>()
    private val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
    private val chatMap = linkedMapOf<String, ChatPreview>()
    // `PROP-ACK-MVP`: in-memory mirror of `propagationNodeStore`, hydrated at
    // VM init and updated on each `PropagationNodeAnnounced`.
    private val propagationNodes = linkedMapOf<String, PropagationNodeInfo>()
    // MSGR-TYPING: per-peer absolute deadline for hiding the indicator.
    // If a new TypingReceived arrives — extend it; the scheduled lambda
    // removes the peer from typingPeers only if the deadline did not move.
    private val typingExpiresAtMs = mutableMapOf<String, Long>()
    // MSGR-TYPING: per-peer last-send time for send-side debounce.
    private val lastTypingSentMs = mutableMapOf<String, Long>()
    // Endpoint hints already probed, as `key@host:port`.
    private val triedHints = mutableSetOf<String>()
    // SCRSEC-2 A: dest-hash of the currently open 1:1 chat (set from ChatScreen).
    // Used to re-send the screen policy on AnnounceReceived if the
    // first send on chat open was dropped by a path miss (advisor#4 robustness).
    private var activeChatPeer: String? = null

    // UX-B: persistent address book (alias by dest-hash). The same
    // prefs file as MinApp (keys namespaced "contact." — no collisions).
    // SEC-1c: values are sealed at rest via [SealingContactPrefs]
    // (Keystore AES-256-GCM, [PrefSealer]); legacy plaintext migrates
    // transparently on first read.
    private val contactStore = ContactStore(sealedPrefs())

    /**
     * GROUP-FS F11-S2: UI metadata of MLS groups (name/role/members) on top of
     * the same sealed prefs. Namespace "group.*" — does not overlap with "contact.*".
     */
    private val groupStore = GroupStore(sealedPrefs())

    /**
     * Unit 11: pinned chats. Namespace `chats.pinned` — does not
     * overlap with `contact.*` or `group.*`.
     */
    private val chatPinStore = ChatPinStore(sealedPrefs())

    /** TASK-182 item 13: muted groups and channels. Namespace `chats.muted`. */
    private val chatMuteStore = ChatMuteStore(sealedPrefs())

    /** Hidden channels. Namespace `channels.hidden`. */
    private val channelHideStore = ChannelHideStore(sealedPrefs())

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
        // Unit 11: pins are read as ONE value before the first
        // frame of the feed — otherwise after a restart the chat would drop down and jump
        // up once hydration arrives.
        chatPinStore.pinned().takeIf { it.isNotEmpty() }?.let { pins ->
            _state.update { it.copy(pinnedChats = pins) }
        }
        _state.update { it.copy(hiddenChannels = channelHideStore.hidden()) }
        // RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART: we remember whether an
        // identity was present at init. If it was not, ALL guarded
        // loaders came back empty, and the chat history restored from a backup would
        // stay invisible until the app restarts.
        val identityAtInit = getApplication<MinApp>().activeIdentity != null
        loadHistory()
        refreshGroups()
        hydratePropagationNodes()
        loadGroupHistory()
        loadMyDestHash()
        restorePendingCreateNames()
        refreshRosters()
        refreshConfigFallback()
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
                    refreshRosters()
                }
                // `FFI-CONFIG-ERRORS-SWALLOWED`: the moment the binder appears =
                // the service started the node, so `start_*` has already re-read the config.
                // The value from `init` was taken before that and could lag by one
                // file edit.
                refreshConfigFallback()
                binder.events.collect { ev -> reduce(ev) }
            }
        }
        // NET-RENDEZVOUS item 3: a separate coroutine — `binder.events.collect`
        // above does not return while the current binder is alive, and a second subscription in
        // the same coroutine could not be placed there. `MinService` cannot pass the
        // fail-closed refusal of `start_combined` through `NodeEvent` (the event channel is
        // created only once the node has ALREADY started — and here it has not started),
        // so it has a separate transport error channel.
        viewModelScope.launch {
            AppContainer.binder.collectLatest { binder ->
                if (binder == null) return@collectLatest
                binder.transportError.collect { msg ->
                    Timber.w("transport start refused: %s", msg)
                    _state.update { it.copy(error = R.string.err_node_connect) }
                }
            }
        }
    }

    /**
     * One-shot flag for the catch-up load after a binder appears
     * (RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART). `collectLatest`
     * restarts on every new binder — without the flag, the reload would repeat
     * on every reconnection to the service and would cost
     * extra requests for no reason.
     */
    private var postBindReloadDone = false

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
                subtitle = last?.content.orEmpty(),
                lastActivityMs = last?.timeMs ?: r.joinedAtMs,
                unread = 0,
                pinned = FeedItem.channelKey(r.rosterIdHex) in st.pinnedChats,
            )
        }
        return (direct + groups + channels).toList().orderedForFeed()
    }

    /**
     * UX-unified: re-read the roster list from the Rust DB. Call on init and
     * after roster-membership events. Idempotent. On a fresh device,
     * before onboarding completes `activeIdentity == null` — silently skip.
     */
    fun refreshRosters() {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                nodeApi.rosterList(identity)
            }.onSuccess { list ->
                _state.update { it.copy(rosters = list) }
            }.onFailure { Timber.w(it, "refreshRosters failed") }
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
        withContext(Dispatchers.IO) { getApplication<MinApp>().nodeRepository.rosterList(identity) }

    suspend fun rosterAccept(identity: String, inviteBytes: ByteArray): RosterInfo =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterAccept(identity, inviteBytes)
        }

    suspend fun rosterMembers(identity: String, rosterIdHex: String): List<RosterMemberInfo> =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterMembers(identity, rosterIdHex)
        }

    suspend fun rosterBlockedAuthors(identity: String, rosterIdHex: String): List<String> =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterBlockedAuthors(identity, rosterIdHex)
        }

    suspend fun rosterBlockAuthor(identity: String, rosterIdHex: String, authorEd25519Hex: String) =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterBlockAuthor(identity, rosterIdHex, authorEd25519Hex)
        }

    suspend fun rosterUnblockAuthor(identity: String, rosterIdHex: String, authorEd25519Hex: String) =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterUnblockAuthor(identity, rosterIdHex, authorEd25519Hex)
        }

    suspend fun rosterRemoveMember(identity: String, rosterIdHex: String, memberIdentityHex: String) =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterRemoveMember(identity, rosterIdHex, memberIdentityHex)
        }

    suspend fun rosterShare(identity: String, rosterIdHex: String): ByteArray =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterShare(identity, rosterIdHex)
        }

    suspend fun rosterDelete(identity: String, rosterIdHex: String) =
        withContext(Dispatchers.IO) {
            getApplication<MinApp>().nodeRepository.rosterDelete(identity, rosterIdHex)
        }

    private fun loadMyDestHash() {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        viewModelScope.launchFfi("loadMyDestHash") {
            val hex = getApplication<MinApp>().nodeRepository
                .identityLoad(identity).destinationHashHex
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

    private var configFallbackJob: Job? = null

    /** F11-S3: recompute `state.groups` from `GroupStore`. Cheap O(N) read. */
    private fun refreshGroups() {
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
        _state.update { it.copy(groups = list) }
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

    /** Hide [channelHex] from the found list on this device, or show it again. */
    fun setChannelHidden(channelHex: String, hidden: Boolean) {
        channelHideStore.setHidden(channelHex, hidden)
        _state.update { it.copy(hiddenChannels = channelHideStore.hidden()) }
    }

    /** Show every hidden channel again. */
    fun unhideAllChannels() {
        _state.value.hiddenChannels.forEach { channelHideStore.setHidden(it, false) }
        _state.update { it.copy(hiddenChannels = emptySet()) }
    }

    /** `CHANNEL-S4`: reread the found channels from the Rust store. */
    fun refreshFoundChannels() {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launch(Dispatchers.IO) {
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
                    _state.update { it.copy(foundChannels = found) }
                }
                .onFailure { Timber.w(it, "refreshFoundChannels failed") }
        }
    }

    /** `CHANNEL-S4`: a channel owner the user has as a contact. */
    fun isContact(lxmfHex: String): Boolean = contactStore.nameFor(lxmfHex) != null

    /**
     * `CHANNEL-S4`: add a channel from a `min://channel` link.
     * @return `false` when the text is not a channel link.
     */
    fun introduceChannel(link: String): Boolean {
        val parsed = ChannelUri.parse(link) ?: return false
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return false
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { it.copy(channelDiscoveryError = null) }
        parsed.inviteHex?.let { invite ->
            pendingChannelJoins[parsed.channelHex] = invite
            setChannelJoin(parsed.channelHex, ChannelJoinState.JOINING)
        }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelIntroduce(identity, parsed.channelHex, parsed.cardHashHex) }
                .onFailure { e ->
                    Timber.w(e, "channelIntroduce failed")
                    _state.update { it.copy(channelDiscoveryError = R.string.channel_err_link) }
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

    private fun setChannelJoin(channelHex: String, joinState: ChannelJoinState) {
        _state.update { it.copy(channelJoins = it.channelJoins + (channelHex to joinState)) }
    }

    /**
     * TASK-246: send the pending joins whose card is here now. An invite
     * admits once, so each one is taken out of the map before it is sent;
     * one refused for a missing card goes back to wait.
     */
    private fun joinPendingChannels() {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launch(Dispatchers.IO) {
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
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val hosted = _state.value.hostedChannels.firstOrNull { it.channelHex == channelHex } ?: return
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { it.copy(channelError = null) }
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    nodeApi.channelInvite(identity, channelHex, peerHashHex, CHANNEL_INVITE_VALID_SECS)
                }
            }
                .onSuccess { invite ->
                    send(peerHashHex, ChannelUri(channelHex, hosted.cardHashHex, invite).format())
                }
                .onFailure { e ->
                    Timber.w(e, "channelInvite failed")
                    _state.update { it.copy(channelError = ChannelError(channelHex, R.string.channel_err_invite)) }
                }
        }
    }

    /** `CHANNEL-S4`: fetch the card a found channel points at. */
    fun fetchChannelCard(channel: FoundChannel) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update {
            it.copy(
                channelDiscoveryError = null,
                channelDiscoveryFetching = it.channelDiscoveryFetching + channel.channelHex,
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelFetchCard(channel.channelHex, channel.cardHashHex) }
                .onFailure { e ->
                    Timber.w(e, "channelFetchCard failed")
                    _state.update {
                        it.copy(
                            channelDiscoveryError = R.string.channel_err_card,
                            channelDiscoveryFetching = it.channelDiscoveryFetching - channel.channelHex,
                        )
                    }
                }
        }
    }

    /** Reread the channels this node hosts. */
    fun refreshHostedChannels() {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launch(Dispatchers.IO) {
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
                    _state.update { it.copy(hostedChannels = hosted) }
                }
                .onFailure { Timber.w(it, "refreshHostedChannels failed") }
        }
    }

    /**
     * Create and host a channel owned by this identity. The card
     * stamp takes seconds on a phone; the list is reread on `ChannelHosted`.
     */
    fun createChannel(name: String, description: String, isPrivate: Boolean) {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { it.copy(channelError = null) }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelCreate(identity, name, description, isPrivate, true) }
                .onFailure { e ->
                    Timber.w(e, "channelCreate failed")
                    _state.update { it.copy(channelError = ChannelError(null, R.string.channel_err_create)) }
                }
        }
    }

    /** Publish [body] to a channel hosted here. */
    fun publishToChannel(channelHex: String, body: String) {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { it.copy(channelError = null) }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelPublish(identity, channelHex, body) }
                .onFailure { e ->
                    Timber.w(e, "channelPublish failed")
                    _state.update {
                        it.copy(channelError = ChannelError(channelHex, R.string.channel_err_publish))
                    }
                }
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
        val identity = getApplication<MinApp>().activeIdentity
        if (identity.isNullOrBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { it.copy(channelError = null, channelsPulling = it.channelsPulling + channelHex) }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val hostedHere = nodeApi.channelsHosted(identity).any { it.channelHex == channelHex }
                if (hostedHere) {
                    mergeChannelPosts(channelHex, nodeApi.channelHostedPosts(identity, channelHex), more = false)
                } else {
                    val held = _state.value.channelFeeds[channelHex].orEmpty()
                    val cursor = ChannelFeed.cursor(held).map { (publisher, seq) ->
                        ChannelCursorEntry(publisher, seq.toULong())
                    }
                    nodeApi.channelPull(identity, channelHex, cursor, null)
                }
            }.onFailure { e ->
                Timber.w(e, "channel pull failed")
                _state.update {
                    it.copy(
                        channelError = ChannelError(channelHex, R.string.channel_err_pull),
                        channelsPulling = it.channelsPulling - channelHex,
                    )
                }
            }
        }
    }

    /** Merge posts into a channel's feed; pull again while the source holds [more]. */
    private fun mergeChannelPosts(channelHex: String, posts: List<PulledChannelPost>, more: Boolean) {
        val pulled = posts.map {
            ChannelPostView(
                publisherHex = it.publisherHex,
                seq = it.seq.toLong(),
                createdAtS = it.createdAtS.toLong(),
                body = it.body,
            )
        }
        _state.update { st ->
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update {
            it.copy(channelDiscoveryError = null, channelDiscoveryFetching = it.channelDiscoveryFetching + nodeHex)
        }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.channelFetchCatalog(nodeHex) }
                .onFailure { e ->
                    Timber.w(e, "channelFetchCatalog failed")
                    _state.update {
                        it.copy(
                            channelDiscoveryError = R.string.channel_err_catalog,
                            channelDiscoveryFetching = it.channelDiscoveryFetching - nodeHex,
                        )
                    }
                }
        }
    }

    // F11-S3 getters/setters for GroupsScreen / CreateGroupDialog (S4).
    fun groupName(gid: String): String? = groupStore.nameFor(gid)
    fun setGroupName(gid: String, name: String?) {
        groupStore.setName(gid, name)
        refreshGroups()
    }
    fun groupKnownMembers(gid: String): List<String> = groupStore.knownMembers(gid)
    fun groupRole(gid: String): GroupRole = groupStore.roleFor(gid)

    /** GROUP-ROLES S7: our LXMF dest_hash-hex (for the self row in the members UI). */
    fun selfDestHashHex(): String? = myDestHashHex

    /**
     * F11-S4: FIFO queue of names PENDING for the matching GroupCreated event.
     * The owner pushes here after `createGroup(name)`; the reducer on GroupCreated with
     * `members=[me]` takes the first one. Race-safe for several createGroup calls in a row
     * (submission order = event order; gids differ).
     */
    private val pendingCreateNames = ArrayDeque<String>()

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

    /** F11-S4: add a member to an existing group (admin/owner action). */
    fun addGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("addGroupMember") {
            nodeApi.addGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F8 S4: remove a member from a group (owner-only action). */
    fun removeGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("removeGroupMember") {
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
        val me = myDestHashHex?.lowercase()
        val dests = (groupStore.knownMembers(gid) + listOfNotNull(me)).distinct()
        if (dests.isEmpty()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("loadGroupRoles") {
            nodeApi.requestGroupRoles(gid, dests)
        }
    }

    /**
     * GROUP-ROLES S7: admin action promote/demote of a member. Rust authorizes it
     * against the role registry (fail-closed) and commits the new registry to the group;
     * the self-view comes back as `GroupRoleChanged`. Rejection is silent (no event).
     */
    fun changeGroupRole(groupIdHex: String, targetDestHashHex: String, newRole: GroupRole) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("changeGroupRole") {
            nodeApi.changeGroupRole(groupIdHex, targetDestHashHex, newRole.toU8())
        }
    }

    /**
     * F8 S4: voluntarily leave the group. Local drop on the self side; best-effort
     * `min:mls_left` hint to the remaining members (Rust). The caller (UI) must nav back
     * after the GroupLeft event.
     */
    fun leaveGroup(groupIdHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("leaveGroup") {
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("loadGroupBlocklist") {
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("blockGroupMember") {
            nodeApi.blockGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F10 S2: lift the block on `member_dest_hash`; AddGroupMember is allowed again. */
    fun unblockGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("unblockGroupMember") {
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
        _state.update { it.copy(groupInviteUrls = it.groupInviteUrls - gid) }
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("generateInviteToken") {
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("acceptInviteByQr") {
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        _state.update { st ->
            st.copy(pendingGroupInvites = st.pendingGroupInvites.filterNot { it.senderHex == senderHex })
        }
        viewModelScope.launchFfi("answerGroupInvite") {
            nodeApi.answerGroupInvite(senderHex, accept)
        }
    }

    /** Clears the aggregate "invitations not shown" line. */
    fun clearRefusedGroupInvites() {
        _state.update { it.copy(refusedGroupInvites = 0L) }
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
        val me = myDestHashHex?.lowercase() ?: "me"
        val now = System.currentTimeMillis()
        val msg = GroupMsg(
            id = "gtx-$now-${java.util.UUID.randomUUID()}",
            mine = true,
            senderHex = me,
            text = text,
            timeMs = now,
        )
        _state.update { st ->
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
        _state.update { NodeStateReducer.applyGroupSendFailed(it, gid, msg.id, failed = false) }
        launchGroupSend(gid, msg)
    }

    /**
     * TASK-190: the message is already on screen, so a failure must mark it
     * rather than only reach the log (`launchFfi` is log-only by contract).
     */
    private fun launchGroupSend(gid: String, msg: GroupMsg) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        // TASK-286: each attempt names itself, so a late Failed of an earlier
        // attempt cannot mark a retry that is still under way.
        val sendId = "gsnd-${System.currentTimeMillis()}-${(0 until 0xFFFFFF).random().toString(16)}"
        _state.update { NodeStateReducer.applyGroupSendId(it, gid, msg.id, sendId) }
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { nodeApi.sendGroupMessage(sendId, gid, msg.text) }
            }.onFailure { e ->
                Timber.w(e, "sendGroupMessage failed")
                _state.update { NodeStateReducer.applyGroupSendFailed(it, gid, msg.id, failed = true) }
            }
        }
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
            val per: MutableMap<String, List<GroupMsg>> = mutableMapOf()
            for (gid in gids) {
                val items = runCatching {
                    nodeApi.groupHistory(identity, gid, HISTORY_LIMIT)
                }.onFailure {
                    Timber.w(it, "groupHistory load failed for gid=${gid.take(8)}")
                }.getOrNull() ?: continue
                if (items.isEmpty()) continue
                per[gid] = items.mapIndexed { idx, it ->
                    GroupMsg(
                        id = if (it.mine) "gtx-hist-${it.tsMs}-$idx"
                             else "grx-hist-${it.tsMs}-$idx",
                        mine = it.mine,
                        senderHex = it.senderHex,
                        text = it.text,
                        timeMs = it.tsMs,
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
        viewModelScope.launch(Dispatchers.IO) {
            val items = runCatching {
                getApplication<MinApp>().nodeRepository.history(identity, HISTORY_LIMIT)
            }.onFailure { Timber.w(it, "history load failed") }
                .getOrNull() ?: return@launch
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
            // items are already sorted by timestamp ASC (FFI).
            // PROD-ANDROID-CONC: mutations of msgMap/chatMap/nearbyMap (and reads of them
            // in nameFor) must run on Main — otherwise a race with reduce(), which
            // lives on Main (viewModelScope default). The FFI history() stays on
            // IO above; we arrive here already with the ready `items`.
            withContext(Dispatchers.Main) {
            mergeHistory(items, msgMap, chatMap, blockedPeers, ::nameFor, only)
            publish()
            }
        }
    }

    /**
     * PROD-ANDROID-ATTACH-RAM: lazily load the attachment bytes of one history row
     * by `(peerHashHex, mine, lxmfTs)`. The bubble calls this when an image is rendered /
     * the ▶voice button is pressed. A blocking FFI (decrypt of the sealed blob) +
     * off-Main (Dispatchers.IO, PROD-ANDROID-CONC). `null` if the row is absent
     * (pre-v17 / NULL lxmf_ts) or on an FFI error.
     */
    suspend fun loadAttachment(
        peerHashHex: String,
        mine: Boolean,
        lxmfTs: Double,
    ): AttachmentBlob? {
        val identity = getApplication<MinApp>().activeIdentity ?: return null
        return withContext(Dispatchers.IO) {
            runCatching {
                getApplication<MinApp>().nodeRepository.attachmentFor(identity, peerHashHex, mine, lxmfTs)
            }.onFailure { Timber.w(it, "attachment load failed") }.getOrNull()
        }
    }

    /**
     * MSGR-SEARCH: global substring search over the message bodies of ALL
     * 1:1 chats (decode-on-query over Tier-2 sealed data in the Rust layer). Returns
     * matches with the resolved chat name, freshest first; an empty/blank
     * query → an empty list. Off-Main (Dispatchers.IO): the FFI opens the Store
     * and decrypts the bodies. Before onboarding (`activeIdentity == null`) → empty.
     */
    suspend fun searchMessages(query: String): List<MsgSearchResult> {
        if (query.isBlank()) return emptyList()
        val identity = getApplication<MinApp>().activeIdentity ?: return emptyList()
        val hits = withContext(Dispatchers.IO) {
            runCatching {
                getApplication<MinApp>().nodeRepository.searchMessages(identity, query, SEARCH_LIMIT)
            }.onFailure { Timber.w(it, "search failed") }.getOrNull()
        } ?: return emptyList()
        return hits.map {
            MsgSearchResult(
                peerHashHex = it.peerHashHex,
                peerName = nameFor(it.peerHashHex),
                mine = it.mine,
                text = it.text,
                timeMs = it.timestampMs,
            )
        }
    }

    /**
     * Unit 13: search WITHIN one chat. The narrowing is done by the Rust layer, not by a
     * filter over the results of [searchMessages]: `SEARCH_LIMIT` cuts the global
     * results by time across all chats, so filtering from outside loses the match of the
     * target chat when a neighbour fills the limit with fresh hits (measured by
     * `arm_before_narrowing_outside_loses_the_chat` in min-store). The rest is
     * the same as global search: off-Main, read-only, freshest first.
     */
    suspend fun searchInChat(peerHashHex: String, query: String): List<MsgSearchResult> {
        if (query.isBlank()) return emptyList()
        val identity = getApplication<MinApp>().activeIdentity ?: return emptyList()
        val hits = withContext(Dispatchers.IO) {
            runCatching {
                getApplication<MinApp>().nodeRepository
                    .searchMessagesInChat(identity, peerHashHex, query, SEARCH_LIMIT)
            }.onFailure { Timber.w(it, "in-chat search failed") }.getOrNull()
        } ?: return emptyList()
        return hits.map {
            MsgSearchResult(
                peerHashHex = it.peerHashHex,
                peerName = nameFor(it.peerHashHex),
                mine = it.mine,
                text = it.text,
                timeMs = it.timestampMs,
            )
        }
    }

    // Priority (advisor): live nearby announce > saved alias >
    // name from the session chat > hex placeholder.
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
            nearbyMap[hash]?.name
                ?: contactStore.nameFor(hash)
                ?: contactStore.cachedName(hash) // FT-net3 bug-3a: survives a restart
                ?: chatMap[hash]?.name
                ?: hash.take(8)
        }

    /** UX-B: the saved alias of the contact (for the NewChatDialog confirm). */
    fun contactName(hash: String): String? = contactStore.nameFor(hash)

    /**
     * UX-B: set/clear the alias (blank/null — remove). Updates the name in the
     * already visible chat immediately + republish, so the UI does not wait for a restart.
     */
    fun setContactName(hash: String, name: String?) {
        contactStore.setName(hash, name)
        chatMap[hash]?.let { chatMap[hash] = it.copy(name = nameFor(hash)) }
        publish()
    }

    /** MSGR-VERIFY: out-of-band verified flag of the contact (per dest-hash). */
    fun isContactVerified(hash: String): Boolean = contactStore.isVerified(hash)

    /** MSGR-PROFILE: the peer's status from the last announce (`null` if none). */
    fun peerStatus(hash: String): String? = contactStore.cachedStatus(hash)

    /**
     * ONBOARD-PQ-BOUND-NOT-IN-UI: whether the peer's post-quantum key has been fetched.
     *
     * Reads the store directly (`NodeApi.pqBinding`, synchronous read-only) —
     * a live node is not needed, same as for `history()`. Returns `null` if the
     * identity does not exist yet (onboarding not finished) or the read failed: the header
     * then shows the link as before. Silence is more honest here than a guess —
     * "could not read" and "key not fetched" are different things, and the second
     * would make a person wait for something that will not come.
     */
    suspend fun pqBinding(hash: String): uniffi.min_ffi.PqBinding? {
        val identity = getApplication<MinApp>().activeIdentity ?: return null
        // TASK-213: a store read through FFI — not on the caller's thread.
        return withContext(Dispatchers.IO) {
            runCatching {
                getApplication<MinApp>().nodeRepository.pqBinding(identity, hash)
            }.getOrNull()
        }
    }

    /**
     * SEC-15 TOFU: whether confirmation is needed before sending to this contact.
     * `true` = the contact is NOT QR-verified AND the user has not yet confirmed
     * sending to them (one-time ack). A verified contact → `false` (no dialog).
     */
    fun needsUnverifiedConfirm(hash: String): Boolean =
        !contactStore.isVerified(hash) && !contactStore.unverifiedAck(hash)

    /** SEC-15: the user confirmed sending to an unverified contact. */
    fun ackUnverified(hash: String) = contactStore.setUnverifiedAck(hash, true)

    /**
     * SEC-15 TOFU: possible impersonation by name — another KNOWN contact
     * (different dest-hash) carries the same display name as [hash]. Since dest-hash
     * commits to the key (S8c), a key change = a new address ⇒ impersonation
     * looks like a twin contact with the same name. Detection is in-memory over the
     * session maps (without enumerating prefs). A hex placeholder (a contact without a
     * name) is not counted as a collision.
     */
    fun nameCollision(hash: String): Boolean {
        val target = nameFor(hash)
        if (target == hash.take(8)) return false // unnamed contact
        val others = (chatMap.keys + nearbyMap.keys + msgMap.keys).toSet() - hash
        return others.any { nameFor(it).equals(target, ignoreCase = true) }
    }

    /** MSGR-VERIFY: mark/unmark verified (sealed at rest, SEC-1c). */
    fun setContactVerified(hash: String, verified: Boolean) {
        contactStore.setVerified(hash, verified)
        _verifyRev.value++ // wake the observers (chat-header badge)
    }

    /** MSGR-EPHEMERAL E1b: per-chat TTL of "disappearing" messages in seconds (null=off). */
    fun contactTtlSeconds(hash: String): Int? = contactStore.ttlSeconds(hash)

    /** Set/clear the per-chat TTL (sealed at rest, SEC-1c; null/≤0 — off). */
    fun setContactTtlSeconds(hash: String, secs: Int?) {
        contactStore.setTtlSeconds(hash, secs)
    }

    /**
     * Unit 11: pin/unpin a feed chat by its `stableKey`
     * (1:1, group or channel — one mechanism). Writes to sealed prefs and
     * moves `state.pinnedChats`, from which the feed is recomputed.
     * Nothing goes to the network: the counterpart does not learn they were pinned.
     */
    fun setChatPinned(stableKey: String, pinned: Boolean) {
        chatPinStore.setPinned(stableKey, pinned)
        _state.update {
            it.copy(
                pinnedChats = if (pinned) it.pinnedChats + stableKey
                else it.pinnedChats - stableKey,
            )
        }
    }

    /**
     * TASK-182 item 13: the "Mute notifications" setting for a group or channel, by its feed
     * key (`FeedItem.groupKey` / `FeedItem.channelKey`). Messages still
     * arrive; `MinService` skips only the missed-message notification.
     */
    fun isChatMuted(stableKey: String): Boolean = chatMuteStore.isMuted(stableKey)

    fun setChatMuted(stableKey: String, muted: Boolean) {
        chatMuteStore.setMuted(stableKey, muted)
    }

    /** MSGR-BLOCK (mute-only): whether the contact's missed-message notifications are muted. */
    fun isContactMuted(hash: String): Boolean = contactStore.isMuted(hash)

    /** Set/clear mute (sealed at rest, SEC-1c). Mute ≠ block: */
    fun setContactMuted(hash: String, muted: Boolean) {
        contactStore.setMuted(hash, muted)
    }

    /** MSGR-BLOCK: full block — ChatList hides the preview, new
     *  incoming messages are skipped in the UI (decryption still happens). */
    fun isContactBlocked(hash: String): Boolean = contactStore.isBlocked(hash)

    /** Set/clear block (sealed at rest, SEC-1c). On block — drop the
     *  existing chat from view (msgMap+chatMap) + republish.
     *  On unblock — re-load history from the store (FFI history). */
    fun setContactBlocked(hash: String, blocked: Boolean) {
        contactStore.setBlocked(hash, blocked)
        if (blocked) {
            msgMap.remove(hash)
            chatMap.remove(hash)
            _state.update { it.copy(blocked = it.blocked + hash) }
            publish()
        } else {
            _state.update { it.copy(blocked = it.blocked - hash) }
            loadHistory(only = hash) // back from the store (async, on IO)
        }
    }

    /**
     * UX-D-slice3: fully forget a contact. The Rust side
     * ([NodeApi.forgetContact]) wipes inbox/outbox/known_destinations/
     * path_table/ratchet by dest-hash; the Android side ([ContactStore.forget])
     * — all device-local labels (alias/verified/ttl/mute/block/noss).
     * The chat disappears from the feed immediately (msgMap/chatMap/nearbyMap + blocked set).
     * Idempotent; FFI fire-and-forget (log-only) — the UI is not blocked.
     */
    fun forgetContact(hash: String) {
        viewModelScope.launchFfi("forgetContact") {
            getApplication<MinApp>().nodeRepository.forgetContact(hash)
        }
        contactStore.forget(hash)
        // Unit 11: pinning lives in its own store (the feed key, not the
        // dest-hash) — `ContactStore.forget` does not see it. Without this line a
        // re-added contact would come back already pinned.
        setChatPinned(FeedItem.directKey(hash), false)
        msgMap.remove(hash)
        chatMap.remove(hash)
        nearbyMap.remove(hash)
        _state.update { it.copy(blocked = it.blocked - hash) }
        publish()
    }

    /**
     * A-S1-S4b: reset a desynchronized MLS session with the peer (by Reset
     * in the desync dialog). The FFI [NodeApi.resetRatchet] deletes the persisted
     * `mls_state` by credential key; a new handshake is started
     * automatically on the next send (`establishSecureSession`).
     * Closes the prompt at once (fire-and-forget, log-only).
     */
    fun resetRatchet(peerCredentialPkHex: String) {
        viewModelScope.launchFfi("resetRatchet") {
            getApplication<MinApp>().nodeRepository.resetRatchet(peerCredentialPkHex)
        }
        dismissDesync()
    }

    /** A-S1-S4b: close the desync prompt without resetting the session. */
    fun dismissDesync() {
        _state.update { it.copy(desyncPrompt = null) }
    }

    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: drop a pushed-invite prompt from
     * the queue, after accept (done by a separate [rosterAccept] call) or after
     * decline (the invite is simply forgotten; the owner is not told).
     */
    fun dismissRosterInvite(rosterIdHex: String) {
        _state.update { st ->
            st.copy(
                pendingRosterInvites = st.pendingRosterInvites.filterNot { it.rosterIdHex == rosterIdHex },
            )
        }
    }

    private fun publish() {
        _state.update {
            it.copy(
                nearby = nearbyMap.values.toList(),
                chats = chatMap.values.sortedByDescending { c -> c.lastMs },
                messages = msgMap.mapValues { e -> e.value.toList() },
            )
        }
    }

    private fun reduce(ev: NodeEvent) {
        when (ev) {
            is NodeEvent.PeerConnected ->
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            is NodeEvent.PeerDisconnected ->
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            is NodeEvent.AnnounceReceived -> {
                val name = ev.appData.ifBlank { ev.destinationHashHex.take(8) }
                // FT-net3 bug-3a: persist the real announce name (not the hex
                // placeholder), so the chat does not fall back to the hash after a restart.
                if (ev.appData.isNotBlank()) {
                    contactStore.setCachedName(ev.destinationHashHex, ev.appData)
                }
                // MSGR-PROFILE: persist the peer's status from the announce (profile-v1).
                // Blank (the peer set none / legacy announce) → setCachedStatus clears the
                // key. It is read to show under the peer's name.
                contactStore.setCachedStatus(ev.destinationHashHex, ev.statusText)
                nearbyMap[ev.destinationHashHex] = NearbyPeer(ev.destinationHashHex, name)
                chatMap.putIfAbsent(
                    ev.destinationHashHex,
                    ChatPreview(ev.destinationHashHex, name, "", 0L, 0),
                )
                publish()
                // SCRSEC-2 A (robustness, advisor#4): policy = persistent intent,
                // not a volatile typing state — a single send on chat open could be dropped
                // by a path miss. Re-send once the path to the ACTIVE chat peer resolves
                // (announce). Otherwise: "A is on, but the counterpart still screenshots".
                if (ev.destinationHashHex == activeChatPeer) {
                    sendScreenPolicyTo(ev.destinationHashHex)
                }
                ev.endpoint?.let { onEndpointHint(it) }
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
                list.add(
                    ChatMsg(
                        id = "rx-$now-${list.size}",
                        mine = false,
                        text = ev.content,
                        timeMs = now,
                        verified = ev.verified,
                        // R3: quote from wire fields[0xFD]["min:reply"]
                        // (R2 decode → FFI). Already ≤120 chars (Rust cap).
                        replyQuote = ev.replyQuote,
                        // R4c: image from wire fields[0x06]
                        // (R4b decode → FFI Attachment). name = type.
                        imageBytes = ev.image?.bytes,
                        imageType = ev.image?.name,
                        // R4d: file from wire fields[0x05] (we take the first one;
                        // the wire list is supported, UX — one file).
                        fileName = ev.files.firstOrNull()?.name,
                        fileBytes = ev.files.firstOrNull()?.bytes,
                        // MSGR-REACT (v9): sender-set wire-timestamp — UI
                        // is needed as target_ts for react(). Identical to the
                        // store.inbox.lxmf_timestamp_f64 (handlers write the
                        // same ev.timestampUnix).
                        lxmfTimestampF64 = ev.timestampUnix,
                        // MSGR-ATTACH-progress receiver bar: the rhash is fetched
                        // only for the Resource path (a large attachment). The UI
                        // matches against `ui.receiveProgress[rhashHex]` to
                        // draw the progress bar on a non-mine bubble.
                        rhashHex = ev.resourceRhashHex,
                        // UX-D-3: relayed path — the Bubble draws a
                        // "↔↔" icon. Source = `DataPacket.hops > 0` on the
                        // receive-side (opportunistic path).
                        viaRelay = ev.viaRelay,
                    ),
                )
                val prev = chatMap[ev.sourceHashHex]
                chatMap[ev.sourceHashHex] = ChatPreview(
                    peerHashHex = ev.sourceHashHex,
                    name = nameFor(ev.sourceHashHex),
                    lastText = ev.content,
                    lastMs = now,
                    // FT-net4 bug-4: a message into the OPEN chat is already read —
                    // do not accumulate unread (markRead only ran on entering the
                    // chat, and the counter in Chats hung until the chat was reopened).
                    unread = if (ev.sourceHashHex == activeChatPeer) {
                        0
                    } else {
                        (prev?.unread ?: 0) + 1
                    },
                )
                publish()
            }
            is NodeEvent.SendReceipt -> {
                val st = when (ev.status) {
                    is SendStatus.Delivered -> MsgStatus.DELIVERED
                    is SendStatus.Failed -> MsgStatus.FAILED
                    is SendStatus.WaitingForPeer -> MsgStatus.WAITING
                    else -> MsgStatus.SENDING
                }
                msgMap.values.forEach { list ->
                    val i = list.indexOfFirst { it.sendId == ev.sendId }
                    if (i >= 0) list[i] = list[i].copy(status = st)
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
                msgMap.values.forEach { list ->
                    val i = list.indexOfFirst { it.sendId == ev.sendId }
                    if (i >= 0) {
                        list[i] = list[i].copy(lxmfTimestampF64 = ev.tsF64)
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
                // MSGR-READ: the peer has read our messages. We have no exact cmp by
                // lxmf_timestamp_f64 in the UI — but msgMap is sorted
                // chronologically-ascending (as the store orders by
                // lxmf_timestamp), and the store marks oldest-first
                // (lxmf_ts <= cursor). We walk the same ordering and
                // stop at ev.count → exactly the same boundary
                // as in the store (no over-marking of later in-flight messages,
                // advisor-catch). loadHistory on restart reads the store
                // truth (read_at_ms persisted, v8) — final reconciliation.
                val target = ev.count.toInt()
                if (target == 0) return
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyReadReceipt(list, target, System.currentTimeMillis())
                if (updated === list) return
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
            }
            is NodeEvent.SecureSessionEstablished -> {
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
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyEdit(list, ev.targetTsF64, ev.newContent, ev.editAtMs)
                if (updated === list) return
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
            }
            is NodeEvent.DeleteApplied -> {
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyDelete(list, ev.targetTsF64, ev.deletedAtMs)
                if (updated === list) return
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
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
            is NodeEvent.ChannelPostReceived -> {
                // UI-3: append to posts for this roster. Sender verification is
                // already done on the Rust side (forging is blocked). live-only;
                // R-S4 carry — schema v11 roster_posts.
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.RosterMemberLeft -> {
                // GROUP-leave-wire S3: the owner received a notice that a member left.
                // Rust has already run roster_remove_member; the UI just bumps the
                // tick to re-read rosterMembers if it is open.
                _state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterMemberJoined -> {
                // ONBOARD-3: the owner checked the join request via the link; Rust has already
                // run roster_add_member. The UI bumps the tick, as for Left.
                _state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterMemberRemoved -> {
                // GROUP-remove-wire S3: I am another member, the owner removed someone.
                // Rust ran roster_remove_member. The UI bumps the tick.
                _state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterRemovedSelf -> {
                // GROUP-remove-wire S3: I was removed from the roster. Rust ran
                // roster_delete locally. The UI must pop the screen if it is open
                // with this rosterIdHex; the rosters list is redrawn
                // on the tick.
                _state.update { st ->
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
                _state.update { NodeStateReducer.applyRosterInviteReceived(it, ev) }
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
                refreshGroups()
            }
            is NodeEvent.GroupInviteOffered -> {
                // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: nothing was joined
                // and nothing is notified. One row per sender: a newer
                // invitation from the same sender replaced the older one in
                // the core, so it replaces it here too.
                _state.update { NodeStateReducer.applyGroupInviteOffered(it, ev) }
            }
            is NodeEvent.GroupInvitesRefused -> {
                _state.update { it.copy(refusedGroupInvites = ev.count.toLong()) }
            }
            is NodeEvent.GroupMemberAdded -> {
                val me = myDestHashHex ?: return
                // Self-filter at the caller level: F6 emits GroupMemberAdded ONLY
                // for newly joined members, ≠ us. If Rust ever breaks this
                // invariant, GroupReducer hard-fails, which is better than a silent
                // double-count.
                if (ev.memberDestHashHex.lowercase() == me.lowercase()) return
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
                _state.update { st ->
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
                    senderHex = ev.senderHex.lowercase(),
                    text = text,
                    timeMs = ev.tsMs,
                )
                _state.update { NodeStateReducer.appendGroupMessage(it, gid, msg) }
            }
            is NodeEvent.GroupMemberRemoved -> {
                // F8 S4: owner-side emit — someone was removed from the group. Drop
                // them from knownMembers + refresh.
                val me = myDestHashHex ?: return
                if (ev.memberDestHashHex.lowercase() == me.lowercase()) return
                GroupReducer.onGroupMemberRemoved(
                    store = groupStore,
                    groupIdHex = ev.groupIdHex,
                    memberDestHashHex = ev.memberDestHashHex,
                    myDestHashHex = me,
                )
                refreshGroups()
            }
            is NodeEvent.GroupLeft -> {
                // F8 S4: self-leave confirmed by Rust. Clean up the store
                // + state.groupMessages + groupRejoinAt for the gid. The UI
                // (GroupChatScreen) navigates back via its own
                // LaunchedEffect(groups).
                val gid = ev.groupIdHex.lowercase()
                GroupReducer.onGroupLeft(groupStore, gid)
                _state.update { st ->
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
                _state.update { st ->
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
                _state.update { st ->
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
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.GroupMemberUnblocked -> {
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.GroupMemberBlockedReject -> {
                // F10 S2: AddGroupMember was rejected by the admin-block check on the send
                // side. UI effect: a log + (carry) a chip "Y is blocked, cannot
                // invite" — added to groupMemberInviteFailed (the same
                // chip channel) for visual feedback. The member was NOT added.
                val gid = ev.groupIdHex.lowercase()
                val member = ev.memberDestHashHex.lowercase()
                Timber.d("GroupMemberBlockedReject gid=%s member=%s", gid, member)
                _state.update { st ->
                    val updated = st.groupMemberInviteFailed.toMutableMap()
                    updated[gid] = (updated[gid] ?: emptySet()) + member
                    st.copy(groupMemberInviteFailed = updated)
                }
            }
            is NodeEvent.InviteTokenGenerated -> {
                // F10 S4b: Rust generated the token; we assemble the min://invite URL for the QR.
                val gid = ev.groupIdHex.lowercase()
                val me = myDestHashHex
                if (me == null) {
                    Timber.w("InviteTokenGenerated arrived before myDestHashHex loaded")
                    return
                }
                val url = InviteUri.build(
                    groupIdHex = gid,
                    inviterHashHex = me,
                    // `GROUP-FABRICATED-IN-OWNERS-NAME`: the signing key arrives in an
                    // event. It cannot be derived from the address — the address is its hash.
                    inviterKeyHex = ev.inviterKeyHex,
                    tokenHex = ev.tokenHex,
                )
                _state.update { st ->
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
                _state.update { st ->
                    st.copy(
                        groupMemberRoles = st.groupMemberRoles + (gid to roleMap),
                        groupOpen = st.groupOpen + (gid to ev.open),
                        groupOnlyInviterVouches =
                            st.groupOnlyInviterVouches + (gid to ev.onlyInviterVouches),
                    )
                }
                val me = myDestHashHex?.lowercase()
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
                _state.update { st ->
                    val cur = st.groupMemberRoles[gid] ?: emptyMap()
                    st.copy(groupMemberRoles = st.groupMemberRoles + (gid to (cur + (target to role))))
                }
                val me = myDestHashHex?.lowercase()
                if (me != null && target == me) {
                    groupStore.setRole(gid, role)
                    refreshGroups()
                }
            }
            is NodeEvent.SessionDesyncDetected -> {
                // A-S1-S4b: the responder detected MLS epoch drift via a restore-LR.
                // We raise the global prompt; the user decides Reset (resetRatchet)
                // or cancel. We overwrite the single slot — the last
                // detected one matters more (one dialog at a time, not a queue).
                _state.update {
                    it.copy(
                        desyncPrompt = DesyncInfo(
                            peerCredentialPkHex = ev.peerCredentialPkHex,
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
            is NodeEvent.ChannelDiscoveryChanged -> {
                _state.update { it.copy(channelDiscoveryFetching = emptySet()) }
                refreshFoundChannels()
                joinPendingChannels()
            }
            is NodeEvent.ChannelDiscoveryFailed -> {
                Timber.w("channel discovery failed: %s", ev.reason)
                _state.update {
                    it.copy(
                        channelDiscoveryError = R.string.channel_err_discovery,
                        channelDiscoveryFetching = emptySet(),
                    )
                }
                // Discovery answers carry no request: a join still waiting
                // for its card is told the fetch failed and can be asked again.
                for (channelHex in pendingChannelJoins.keys.toList()) {
                    if (pendingChannelJoins.remove(channelHex) != null) {
                        setChannelJoin(channelHex, ChannelJoinState.FAILED)
                    }
                }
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
                _state.update { it.copy(channelError = ChannelError(null, R.string.channel_err_create)) }
            }
            is NodeEvent.ChannelPostRefused -> {
                Timber.w("channel post refused: %s", ev.reason)
                _state.update {
                    it.copy(channelError = ChannelError(ev.channelHex, R.string.channel_err_publish))
                }
            }
            is NodeEvent.ChannelPullFailed -> {
                Timber.w("channel pull failed: %s", ev.reason)
                _state.update {
                    it.copy(
                        channelError = ChannelError(ev.channelHex, R.string.channel_err_pull),
                        channelsPulling = it.channelsPulling - ev.channelHex,
                    )
                }
            }
            else -> {}
        }
    }

    /**
     * MSGR-EDITDEL B5: request an edit of our outgoing message.
     * Local echo applies editContent/editAtMs to msgMap IMMEDIATELY (like Telegram —
     * an instant visual response); Rust self-applies the outbox in the background
     * + fans out a meta message to the peer. `lxmfTimestampF64` — the identifier from
     * ChatMsg; null ⇒ a legacy/pre-v8 row, nothing is done.
     */
    fun sendEdit(peerHashHex: String, lxmfTimestampF64: Double?, newContent: String) {
        if (lxmfTimestampF64 == null || newContent.isBlank()) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        val list = msgMap[peerHashHex] ?: return
        val now = System.currentTimeMillis()
        val i = list.indexOfFirst { m ->
            m.lxmfTimestampF64 != null
                && kotlin.math.abs(m.lxmfTimestampF64 - lxmfTimestampF64) < 1e-9
        }
        if (i >= 0) {
            list[i] = list[i].copy(editContent = newContent, editAtMs = now)
            publish()
        }
        viewModelScope.launchFfi("sendEdit") {
            nodeApi.sendEdit(peerHashHex, lxmfTimestampF64, newContent)
        }
    }

    /**
     * MSGR-TYPING: ping the peer with a typing marker, with a send-side debounce.
     * Called from ChatScreen on every onValueChange(draft); sends a
     * marker no more often than [TYPING_SEND_DEBOUNCE_MS]. Fire-and-forget; a failure is
     * silently dropped (NotRunning / no path = typing is invisible).
     */
    fun sendTyping(peerHashHex: String) {
        val now = System.currentTimeMillis()
        val last = lastTypingSentMs[peerHashHex] ?: 0L
        // Unit 14: the "don't show typing" toggle. The gate sits here, not in core —
        // like read receipts: not sending is more reliable than sending and
        // asking the recipient not to show it. The decision is a pure function, so that
        // both arms of the measurement count as a test, not as eyeballing on a device.
        if (!typingMarkerLeaves(
                enabled = getApplication<MinApp>().sendTypingMarkers,
                nowMs = now,
                lastSentMs = last,
                debounceMs = TYPING_SEND_DEBOUNCE_MS,
            )
        ) {
            return
        }
        lastTypingSentMs[peerHashHex] = now
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendTyping") { nodeApi.sendTyping(peerHashHex) }
    }

    /**
     * SCRSEC-2 A: ChatScreen opened. We remember the active peer (for the
     * announce-resend) and immediately send it the current state of toggle A. If there is no path
     * — silent drop in node.rs; the resend arrives on AnnounceReceived.
     */
    fun onChatOpened(peerHashHex: String) {
        activeChatPeer = peerHashHex
        // SCRSEC-2 fail-secure (advisor#1): pull the PERSISTENT policy of the peer
        // into the reactive set. History may not contain the peer (the policy
        // arrives on chat open, before any message exchange), or be cut by
        // HISTORY_LIMIT ⇒ history hydration would skip it, and the screen would open
        // UNPROTECTED until the live re-send. The set is the source for revocation (live
        // min:noss=false removes it from both the set and the persisted store), so this is correct.
        if (contactStore.peerNoScreenshot(peerHashHex)) {
            _state.update { it.copy(noScreenshotPeers = it.noScreenshotPeers + peerHashHex) }
        }
        // FWD-POLICY: the same reasoning as above — until a live packet the decision
        // is made from the persisted flag.
        if (contactStore.peerNoForward(peerHashHex)) {
            _state.update { it.copy(noForwardPeers = it.noForwardPeers + peerHashHex) }
        }
        sendScreenPolicyTo(peerHashHex)
        sendMyAvatarTo(peerHashHex)
    }

    /** SCRSEC-2 A: ChatScreen closed — clear the active peer. */
    fun onChatClosed(peerHashHex: String) {
        if (activeChatPeer == peerHashHex) activeChatPeer = null
    }

    /**
     * SCRSEC-2 A: send the peer the current state of toggle A ([MinApp.askNoScreenshot]).
     * `true` ⇒ we ask its Min to set FLAG_SECURE on the screen of our chat;
     * `false` ⇒ clear it. HIT-only opportunistic; failure silently dropped.
     */
    private fun sendScreenPolicyTo(peerHashHex: String) {
        val app = getApplication<MinApp>()
        val ask = app.askNoScreenshot
        // FWD-POLICY (unit 15): the second flag travels in the SAME packet — the policy
        // of the chat is one, and two packets on every chat open would cost twice
        // as much for nothing.
        val askNoFwd = app.askNoForward
        val nodeApi = app.nodeRepository
        viewModelScope.launchFfi("sendScreenPolicy") {
            nodeApi.sendScreenPolicy(peerHashHex, ask, askNoFwd)
        }
    }

    /**
     * MSGR-PROFILE (unit 16): send the peer our own micro-avatar when the chat opens
     * (the same point as the chat policy). If there is no photo, we send nothing:
     * an empty avatar and no avatar are one state, and there is no reason to build
     * a packet for it. The node itself drops an over-limit payload (a loud warn),
     * but the bytes arrive here already compressed under the same limit.
     */
    private fun sendMyAvatarTo(peerHashHex: String) {
        val bytes = getApplication<MinApp>().myAvatarBytes() ?: return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendAvatar") { nodeApi.sendAvatar(peerHashHex, bytes) }
    }

    /**
     * SCRSEC-2 M3: notify the peer that I took a screenshot of our chat
     * (`min:ss_taken`). Called from ChatScreen via ScreenCaptureCallback.
     * HIT-only opportunistic; failure silently dropped.
     */
    fun sendScreenshotTaken(peerHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendScreenshotTaken") {
            nodeApi.sendScreenshotTaken(peerHashHex)
        }
    }

    /**
     * GROUP-leave-wire S3: send the owner of roster R a "I am leaving" signal
     * BEFORE the local roster_delete. Fire-and-forget; a failure is silently
     * dropped (HIT-only opportunistic — the owner may miss it, but this is
     * volatile membership sync, not a critical path).
     */
    fun sendRosterLeave(ownerHashHex: String, rosterIdHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendRosterLeave") {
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendRosterRemove") {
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
        val nodeApi = getApplication<MinApp>().nodeRepository
        val sendId = "inv-${System.currentTimeMillis()}-${(0 until 0xFFFFFF).random().toString(16)}"
        _state.update { it.copy(rosterInviteSends = it.rosterInviteSends + (sendId to rosterIdHex)) }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.rosterInviteMember(sendId, targetDestHashHex, rosterIdHex) }
                .onFailure { e ->
                    Timber.w(e, "rosterInviteMember failed")
                    _state.update {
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
        _state.update { it.copy(rosterInviteNotice = null) }
    }

    /** MSGR-EDITDEL B5: request deletion of our outgoing message. */
    fun sendDeleteMessage(peerHashHex: String, lxmfTimestampF64: Double?) {
        if (lxmfTimestampF64 == null) return
        val nodeApi = getApplication<MinApp>().nodeRepository
        val list = msgMap[peerHashHex] ?: return
        val now = System.currentTimeMillis()
        val i = list.indexOfFirst { m ->
            m.lxmfTimestampF64 != null
                && kotlin.math.abs(m.lxmfTimestampF64 - lxmfTimestampF64) < 1e-9
        }
        if (i >= 0) {
            list[i] = list[i].copy(deletedAtMs = now)
            publish()
        }
        viewModelScope.launchFfi("sendDelete") {
            nodeApi.sendDelete(peerHashHex, lxmfTimestampF64)
        }
    }

    /**
     * UI-4 / R-S4: hydrate channel posts from the `roster_posts` DB when the
     * RosterViewScreen opens. Idempotent: a repeat call overwrites the
     * map entry (does not duplicate) — the ASC order is already sorted by the Rust side.
     * Live posts keep being appended via `reduce(ChannelPostReceived)`.
     */
    fun loadRosterPosts(rosterIdHex: String) {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launch(Dispatchers.IO) {
            val items = runCatching {
                nodeApi.rosterPosts(identity, rosterIdHex, ROSTER_POSTS_LIMIT.toUInt())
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
            _state.update { st ->
                st.copy(channelPosts = st.channelPosts + (rosterIdHex to mapped))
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
        val identity = getApplication<MinApp>().activeIdentity ?: return
        val nodeApi = getApplication<MinApp>().nodeRepository
        val now = System.currentTimeMillis()
        // Local echo: we use a placeholder for sourceHash until the real
        // event arrives (it will NOT go through fan-out to ourselves — the owner is NOT
        // in the recipient list). Simple UX: show it immediately.
        val postId = "cp-mine-$now-${_state.value.channelPosts[rosterIdHex]?.size ?: 0}"
        _state.update { st ->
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
        viewModelScope.launch(Dispatchers.IO) {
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
        _state.update { st ->
            val cur = st.channelPosts[rosterIdHex] ?: return@update st
            st.copy(
                channelPosts = st.channelPosts +
                    (rosterIdHex to cur.map { if (it.id == postId) transform(it) else it }),
            )
        }
    }

    fun send(
        peerHashHex: String,
        content: String,
        reply: String? = null,
        // MSGR-ATTACH R4c (P1): image `(type, bytes)`. A small one
        // goes opportunistically (R4b); a large one → an honest FAILED
        // (Resource-over-Link = R4b-integ carry). Sending with an empty
        // text is allowed if there is an attachment.
        image: Pair<String, ByteArray>? = null,
        // MSGR-FILE R4d (P2): file `(name, bytes)` → FIELD_0x05.
        file: Pair<String, ByteArray>? = null,
    ) {
        if (content.isBlank() && image == null && file == null) return
        // The single truncation point for the quote (R3): the local bubble == wire
        // == the recipient's decode. Truncation by code points (NOT UTF-16
        // Char) — otherwise a mid-surrogate split → UniFFI replaces the unpaired
        // surrogate with U+FFFD → a sender↔wire mismatch of 1 character.
        val quote = reply?.takeCodePoints(MAX_REPLY_CHARS)?.takeIf { it.isNotBlank() }
        val now = System.currentTimeMillis()
        // The local send_id is passed to the FFI as sendIdHint: Rust takes it
        // canonically (lib.rs: send_id = send_id_hint.unwrap_or_else(...)),
        // so SendReceipt(Queued/Sending) correlates even if it arrives
        // before the suspend sendLxmf call returns. id == sendId → a stable Compose
        // key (no re-mount of the bubble on reconcile).
        val sendId = "snd-$now-${(0 until 0xFFFFFF).random().toString(16)}"
        val list = msgMap.getOrPut(peerHashHex) { mutableListOf() }
        list.add(
            ChatMsg(
                id = sendId,
                mine = true,
                text = content,
                timeMs = now,
                sendId = sendId,
                status = MsgStatus.SENDING,
                replyQuote = quote,
                imageBytes = image?.second,
                imageType = image?.first,
                fileName = file?.first,
                fileBytes = file?.second,
            ),
        )
        val previewText = content.ifBlank {
            when {
                image != null -> "📷 Image"
                file != null -> "📎 ${file.first}"
                else -> ""
            }
        }
        chatMap[peerHashHex] = ChatPreview(
            peerHashHex, nameFor(peerHashHex), previewText, now,
            chatMap[peerHashHex]?.unread ?: 0,
        )
        publish()

        val binder = AppContainer.binder.value
        if (binder == null) {
            markFailed(peerHashHex, sendId)
            _state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        // E1b-UI: per-chat TTL from sealed prefs (contact.<hash>.ttl_s).
        // null = off → the message does not expire (as before). >0 → min-node
        // sets outbox.expires_at_ms = created_at + ttl (E1b-node-2),
        // the node_loop sweep deletes it (E1b-node-1). Scope E1: our own copy
        // (from-send); the recipient's copy — E2 (LXMF-wire fields[0xFD]).
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        viewModelScope.launch {
            // R3: the quote (if any) goes into the wire fields[0xFD]["min:reply"]
            // via the R2 wiring; already truncated to MAX_REPLY_CHARS.
            val img = image?.let { (type, bytes) -> Attachment(type, bytes) }
            val fls = file?.let { (name, bytes) -> listOf(Attachment(name, bytes)) }
                ?: emptyList()
            // PROD-ANDROID-CONC: a blocking UniFFI call — on IO; onFailure
            // (markFailed mutates msgMap) stays on Main (launch without a dispatcher).
            runCatching {
                withContext(Dispatchers.IO) {
                    binder.nodeRepository.sendLxmf(
                        sendId, peerHashHex, "", content, ttlSecs, quote, img, fls,
                    )
                }
            }
                .onFailure { e ->
                    // SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: `NotRunning` = no
                    // transport is enabled, there is no node, and the command path
                    // refuses BEFORE the write to the DB. Previously what was written
                    // was lost for good, although the bubble promised "will go later".
                    // We put it into the wait queue for store-direct with the same `sendId`
                    // and say so honestly — the bubble is not "in transit".
                    if (e is FfiException.NotRunning) {
                        queueOffline(peerHashHex, sendId, content, ttlSecs, quote, img, fls)
                    } else {
                        Timber.w(e, "sendLxmf failed")
                        markFailed(peerHashHex, sendId)
                        _state.update { it.copy(error = R.string.err_send_failed) }
                    }
                }
        }
    }

    /**
     * SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: put the message into the
     * "waiting for transport" queue.
     *
     * Not via the service: there is no node, and `nodeApi` is app-scoped and writes to
     * `messages.db` directly (like `savedAdd`). The node drains the queue itself on the
     * next start, so the `sendId` is the same — the bubble does not split in two, and
     * future `SendReceipt`s land on it.
     */
    private suspend fun queueOffline(
        peerHashHex: String,
        sendId: String,
        content: String,
        ttlSecs: UInt?,
        quote: String?,
        image: Attachment?,
        files: List<Attachment>,
    ) {
        val identity = getApplication<MinApp>().activeIdentity
        if (identity == null) {
            markFailed(peerHashHex, sendId)
            return
        }
        runCatching {
            withContext(Dispatchers.IO) {
                getApplication<MinApp>().nodeRepository.queueLxmfOffline(
                    identity, sendId, peerHashHex, "", content, ttlSecs, quote, image, files,
                )
            }
        }
            .onSuccess { markAwaitingTransport(peerHashHex, sendId) }
            .onFailure { e ->
                Timber.w(e, "queueLxmfOffline failed")
                markFailed(peerHashHex, sendId)
                _state.update { it.copy(error = R.string.err_send_failed) }
            }
    }

    /**
     * Unit 12 ("Favorites"): save a note to yourself.
     *
     * Not via [send]: the note is addressed to nobody and does not travel over the wire, and
     * — crucially — it must be saved with transport disabled, when the node is not running
     * and a command write never reaches the DB at all
     * (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`). Hence a store-direct
     * `savedAdd`, and afterwards re-read the history so the note appears in the
     * feed by the same path as everything else.
     */
    fun saveNote(text: String) {
        if (text.isBlank()) return
        val identity = getApplication<MinApp>().activeIdentity ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val api = getApplication<MinApp>().nodeRepository
                    // We take the address from Rust, not from [myDestHashHex]: it
                    // arrives asynchronously and can be empty on the first note, and
                    // a wrong address = diverting the note into a chat that is not
                    // on the screen.
                    api.savedAdd(identity, text) to api.savedChatHash(identity)
                }
            }
                .onSuccess { (sendId, me) ->
                    // We append to the feed by hand — as [send] does. A repeat
                    // `loadHistory()` is not allowed here: it does not clear `msgMap` but
                    // appends, which would double the whole conversation.
                    val now = System.currentTimeMillis()
                    msgMap.getOrPut(me) { mutableListOf() }.add(
                        ChatMsg(
                            id = sendId,
                            mine = true,
                            text = text,
                            timeMs = now,
                            sendId = sendId,
                            status = MsgStatus.LOCAL,
                        ),
                    )
                    chatMap[me] = ChatPreview(
                        me,
                        getApplication<Application>().getString(R.string.saved_title),
                        text,
                        now,
                        0,
                    )
                    publish()
                }
                .onFailure { e ->
                    Timber.w(e, "savedAdd failed")
                    _state.update { it.copy(error = R.string.err_saved_failed) }
                }
        }
    }

    /** Unit 12: delete a "Favorites" note by its `sendId`. */
    fun deleteNote(sendId: String) {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    getApplication<MinApp>().nodeRepository.savedDelete(identity, sendId)
                }
            }
                .onSuccess { removed ->
                    if (!removed) return@onSuccess
                    val me = myDestHashHex ?: return@onSuccess
                    msgMap[me]?.removeAll { it.sendId == sendId }
                    val left = msgMap[me]
                    if (left.isNullOrEmpty()) {
                        msgMap.remove(me)
                        chatMap.remove(me)
                    } else {
                        val last = left.last()
                        chatMap[me] = chatMap[me]?.copy(
                            lastText = last.text,
                            lastMs = last.timeMs,
                        ) ?: return@onSuccess
                    }
                    publish()
                }
                .onFailure { e -> Timber.w(e, "savedDelete failed") }
        }
    }

    /**
     * MSGR-READ: the user opened a chat with a peer → send a read receipt.
     * The FFI fetches the cursor itself (MAX lxmf_timestamp_f64 from the inbox for the peer)
     * and sends an opportunistic empty-content LXMF. NotRunning / empty inbox
     * ⇒ silent no-op (the UX does not lose anything).
     */
    fun markChatRead(peerHashHex: String) {
        val binder = AppContainer.binder.value ?: return
        val identity = getApplication<MinApp>().activeIdentity ?: return
        // MSGR-DELIVERY: the "Read receipts" toggle (default ON). The gate sits
        // here, not in core: not sending is more reliable than sending and asking
        // the recipient not to show it.
        //
        // Incoming receipts are still ALWAYS accepted — only their display is suppressed, in
        // `ChatScreen` (READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS). The difference is
        // significant: having accepted them, we keep the fact in the history and can show
        // it if the person turns the toggle back on; refusing to accept would lose it
        // irrevocably. The toggle's label promises "you won't see", not "we won't
        // save", and exactly what is promised is what is done.
        if (!getApplication<MinApp>().sendReadReceipts) return
        // PROD-ANDROID-CONC: metadata fire-and-forget UniFFI call → IO.
        viewModelScope.launchFfi("markChatRead") {
            binder.nodeRepository.markChatRead(identity, peerHashHex)
        }
    }

    /**
     * MSGR-REACT: send an emoji reaction to the peer's message `targetTs`.
     * `emoji=""` ⇒ unreact (clear). Local echo is done in node_loop
     * synchronously (the UI gets `ReactionApplied{side=Mine}` instantly),
     * while the wire goes opportunistically. `targetTs` is taken from `ChatMsg.
     * lxmfTimestampF64` — null ⇒ legacy/pre-v8, cannot react
     * (the caller must check before the call; the UI greys out the menu item).
     */
    fun react(peerHashHex: String, targetTs: Double, emoji: String) {
        val binder = AppContainer.binder.value ?: return
        // PROD-ANDROID-CONC: fire-and-forget UniFFI call → IO.
        viewModelScope.launchFfi("react") {
            binder.nodeRepository.sendReaction(peerHashHex, targetTs, emoji)
        }
    }

    /**
     * A-S4d: initiate a PQXDH→MLS secure session with the peer. Idempotent
     * (a repeat call when already Established or Pending = no-op in core).
     * Completion arrives via `SecureSessionEstablished` (green shield)
     * or `SecureSessionFailed` (toast via `state.error`).
     */
    fun establishSecure(peerHashHex: String) {
        val binder = AppContainer.binder.value
        if (binder == null) {
            _state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        if (state.value.secureSessions.contains(peerHashHex)) return
        if (state.value.securePending.contains(peerHashHex)) return
        _state.update { it.copy(securePending = it.securePending + peerHashHex) }
        // PROD-ANDROID-CONC: UniFFI on IO; onFailure touches only _state (atomically).
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { binder.nodeRepository.establishSecureSession(peerHashHex) }
                .onFailure { e ->
                    Timber.w(e, "establishSecureSession failed")
                    _state.update {
                        it.copy(
                            securePending = it.securePending - peerHashHex,
                            error = R.string.err_secure_session,
                        )
                    }
                }
        }
    }

    /**
     * FT-1: identity-exchange bootstrap when adding a contact via QR.
     * The QR carries only dest_hash (no pub key), so core does a
     * self-announce (the peer learns our pub key → can verify our
     * incoming messages) + a PathRequest (we learn the peer's path/identity). Without this
     * the first message to a QR contact is parked as a MISS until the periodic
     * announce tick. Fire-and-forget: errors are not fatal (the next tick/
     * PathRequest from the send path resolves things anyway); a silent no-op if the
     * service is still connecting.
     */
    fun resolveContact(peerHashHex: String) {
        val binder = AppContainer.binder.value ?: return
        // PROD-ANDROID-CONC: fire-and-forget UniFFI call → IO.
        viewModelScope.launchFfi("resolveContact") {
            binder.nodeRepository.resolveContact(peerHashHex)
        }
    }

    /**
     * A-S4d: send LXMF over an Established secure session (MLS-encrypt).
     * If the session is not Established ⇒ core emits SendReceipt.Failed
     * (the caller sees it as an ordinary failure via reduce). UX invariant: call
     * only when state.secureSessions contains peerHashHex.
     */
    fun sendSecure(peerHashHex: String, content: String, reply: String? = null) {
        if (content.isBlank()) return
        // PQ-BODY-1 P1a: parity of the secure path with the opportunistic `send` for
        // reply/ttl (core builds the same LXMF wire). UI attachments are not routed into the
        // secure path — they stay on the opportunistic `send`.
        val quote = reply?.takeCodePoints(MAX_REPLY_CHARS)?.takeIf { it.isNotBlank() }
        val now = System.currentTimeMillis()
        val sendId = "snd-$now-${(0 until 0xFFFFFF).random().toString(16)}"
        val list = msgMap.getOrPut(peerHashHex) { mutableListOf() }
        list.add(
            ChatMsg(
                id = sendId,
                mine = true,
                text = content,
                timeMs = now,
                sendId = sendId,
                status = MsgStatus.SENDING,
                replyQuote = quote,
            ),
        )
        chatMap[peerHashHex] = ChatPreview(
            peerHashHex, nameFor(peerHashHex), content, now,
            chatMap[peerHashHex]?.unread ?: 0,
        )
        publish()
        val binder = AppContainer.binder.value
        if (binder == null) {
            markFailed(peerHashHex, sendId)
            _state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        // E1b-UI: per-chat TTL from sealed prefs (mirrors `send`); the secure path
        // builds an identical own-copy expiry (SendLxmfSecure.ttl_secs).
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        viewModelScope.launch {
            // PROD-ANDROID-CONC: blocking UniFFI — on IO; onFailure (markFailed
            // mutates msgMap) stays on Main (launch without a dispatcher).
            runCatching {
                withContext(Dispatchers.IO) {
                    binder.nodeRepository.sendLxmfSecure(
                        sendId, peerHashHex, "", content, ttlSecs, quote, null, emptyList(),
                    )
                }
            }
                .onFailure { e ->
                    Timber.w(e, "send failed")
                    markFailed(peerHashHex, sendId)
                    _state.update { it.copy(error = R.string.err_send_failed) }
                }
        }
    }

    private fun markFailed(peerHashHex: String, sendId: String) {
        val list = msgMap[peerHashHex] ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.FAILED)
        publish()
    }

    /** SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: the bubble "waiting for the network". */
    private fun markAwaitingTransport(peerHashHex: String, sendId: String) {
        val list = msgMap[peerHashHex] ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.AWAITING_TRANSPORT)
        publish()
    }

    /**
     * MSGR-DELIVERY: retry an undelivered message.
     *
     * Revives the existing queue row in core (the same `send_id`) instead of
     * sending a copy. Previously `send()` was called here — so a retry of a secure-
     * message silently went out via the opportunistic path, lowering the transport; the bubble
     * was deleted and recreated, losing its place in the history. Attachments no longer
     * get lost either: their bytes sit in the row, so the UI need not rebuild them.
     */
    fun retry(peerHashHex: String, msg: ChatMsg) {
        val list = msgMap[peerHashHex] ?: return
        val sendId = msg.sendId ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.SENDING)
        publish()
        val binder = AppContainer.binder.value
        if (binder == null) {
            markFailed(peerHashHex, sendId)
            _state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { binder.nodeRepository.outboxResend(sendId) }
            }
                .onFailure { e ->
                    Timber.w(e, "send failed")
                    markFailed(peerHashHex, sendId)
                    _state.update { it.copy(error = R.string.err_send_failed) }
                }
        }
    }

    fun markRead(peerHashHex: String) {
        val c = chatMap[peerHashHex] ?: return
        if (c.unread == 0) return
        chatMap[peerHashHex] = c.copy(unread = 0)
        publish()
    }

    fun clearError() = _state.update { it.copy(error = null) }

    /**
     * ANDROID-TCP-CLIENT: connect to a node at host:port via an outgoing
     * persistent TCP client. Previously `startClient` was called directly via the
     * binder — it worked, but the TCP mode was not persisted: the START_STICKY
     * service restart did not re-arm it (only wifi/ble), and it was lost on the next
     * wifi/ble flip (a bare node stop). Now it goes the same path as
     * [setTransport]: ACTION_SET_TRANSPORT with EXTRA_TCP_NODES → [MinService]
     * persists tcpOn + activeNodes and applies the mode in the FGS (together
     * with wifi/ble, surviving a restart). Liveness/error — via events/log
     * (mirrors the toggles); the optimistic state is set at once.
     */
    fun connect(entry: String) {
        // ANDROID-TCP-CLIENT (additive): TCP connects ON TOP of the current
        // wifi/ble (one node_loop via start_combined) — it does not turn off the mesh.
        // The node joins the active set, the others stay; `entry`
        // is the saved link or host:port, its `id` goes along with it.
        val s = _state.value
        if (entry in s.activeNodes) return
        applyTransportIntent(wifi = s.wifiOn, ble = s.bleOn, tcpNodes = s.activeNodes + entry)
    }

    /**
     * ANDROID-TCP-CLIENT (additive): the single point of sending the target SET
     * of transports to [MinService]. The VM sends the FULL combination (wifi/ble/tcp);
     * the service is a stateless mirror (persists the set + start_combined in one
     * node_loop). `device` (the Wi-Fi interface name) is derived on IO (NetworkInterface
     * — a potentially blocking syscall, otherwise an ANR). Optimistic state is set
     * right away; liveness/error will arrive via events/log.
     *
     * `tcpNodes` — the saved entries the TCP client holds at once;
     * each carries its own `id` (NET-RENDEZVOUS item 3), [MinService] persists
     * the set as [MinApp.activeNodes].
     */
    private fun applyTransportIntent(
        wifi: Boolean,
        ble: Boolean,
        tcpNodes: List<String>,
    ) {
        val app = getApplication<MinApp>()
        val identity = app.activeIdentity
        if (AppContainer.binder.value == null || identity == null) {
            _state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        viewModelScope.launch {
            val device: String? =
                if (wifi) withContext(Dispatchers.IO) { pickWifiInterface() } else null
            if (wifi && device == null) {
                _state.update { it.copy(error = R.string.err_wifi_iface_missing) }
                return@launch
            }
            // MulticastLock is held by MinService (FGS), not by this VM (FT-net2).
            app.startService(
                Intent(app, MinService::class.java)
                    .setAction(MinService.ACTION_SET_TRANSPORT)
                    .putExtra(MinService.EXTRA_WIFI, wifi)
                    .putExtra(MinService.EXTRA_BLE, ble)
                    .putExtra(MinService.EXTRA_DEVICE, device)
                    .putExtra(MinService.EXTRA_TCP_NODES, tcpNodes.toTypedArray()),
            )
            _state.update {
                it.copy(
                    wifiOn = wifi,
                    bleOn = ble,
                    tcpOn = tcpNodes.isNotEmpty(),
                    activeNodes = tcpNodes,
                    nodeRunning = wifi || ble || tcpNodes.isNotEmpty(),
                    error = null,
                )
            }
        }
    }

    /**
     * FT-net bug-2: independent on/off of the Wi-Fi and BLE transports. Any
     * combination (off/wifi/ble/both) goes to [MinService] via
     * [MinService.ACTION_SET_TRANSPORT]; the service (the owner of [BleRadioManager],
     * lives in the FGS) does a bare stop of the current mode and starts the target one —
     * one FFI node_loop at a time (start_combined with the tcp/wifi/ble flags).
     *
     * We hold the multicast lock here (process-global; otherwise Wi-Fi link-local
     * multicast is hardware-filtered by the Wi-Fi chip without a held
     * [WifiManager.MulticastLock]): we take it when wifi is in the target set,
     * and release it when wifi leaves it. Liveness will arrive via events;
     * we set the optimistic state.
     */
    fun setTransport(wifi: Boolean, ble: Boolean) {
        // FT-net bug-2 / ANDROID-TCP-CLIENT (additive): the Wi-Fi/BLE toggle KEEPS the
        // current TCP mode (all three in one node_loop). All active
        // nodes stay, each with its own `id`, so the fail-closed check of a
        // node survives the restart of node_loop.
        applyTransportIntent(wifi = wifi, ble = ble, tcpNodes = _state.value.activeNodes)
    }

    /**
     * A node announced where it listens now. The saved link
     * with that key moves there only after [probeNode] shows the key answers
     * at the new address, so a forged hint costs one probe, not the node.
     * Each key@address is tried once per process: announces repeat.
     */
    private fun onEndpointHint(hint: EndpointHint) {
        val app = getApplication<MinApp>()
        val saved = app.nodeAddresses.firstOrNull { nodeKeyOf(it) == hint.nodeKeyHex } ?: return
        val moved = nodeMovedTo(saved, hint.addr) ?: return
        if (!triedHints.add("${hint.nodeKeyHex}@${hint.addr}")) return
        viewModelScope.launch {
            val peer = TcpPeer(
                addr = hint.addr,
                expectIdHex = null,
                wrapper = nodeWrapperOf(saved),
                pin = nodePinOf(saved),
                sni = nodeSniOf(saved),
            )
            if (!probeNode(peer)) {
                Timber.i("endpoint hint not confirmed by the node key")
                return@launch
            }
            val nodes = app.nodeAddresses
            if (saved !in nodes) return@launch
            app.nodeAddresses = nodes.map { if (it == saved) moved else it }
            Timber.i("saved node moved to its hinted endpoint")
            val s = _state.value
            if (saved in s.activeNodes) {
                applyTransportIntent(
                    wifi = s.wifiOn,
                    ble = s.bleOn,
                    tcpNodes = s.activeNodes.map { if (it == saved) moved else it },
                )
            }
        }
    }

    fun disconnect(entry: String) {
        // ANDROID-TCP-CLIENT (additive): "disconnect node" removes ONLY this
        // TCP node (the other active nodes stay); wifi/ble (if
        // enabled) keep working in the same node_loop. The full combination is
        // re-applied via [applyTransportIntent] through a bare stop+restart of the service
        // (the owner of BleRadioManager/MulticastLock).
        val s = _state.value
        val left = s.activeNodes - entry
        applyTransportIntent(wifi = s.wifiOn, ble = s.bleOn, tcpNodes = left)
        // If no transport remains after the removal, the node stops and the
        // announce list becomes stale: we clear it (as the former full teardown did).
        // chatMap/msgMap are NOT touched — the conversation is persistent.
        if (!s.wifiOn && !s.bleOn && left.isEmpty()) {
            nearbyMap.clear()
            _state.update {
                it.copy(running = false, peers = emptySet(), nearby = emptyList())
            }
        }
    }

    private companion object {
        const val HISTORY_LIMIT = 500u
        // MSGR-SEARCH: cap on the number of global search matches (freshest first).
        const val SEARCH_LIMIT = 200u
        // UI-4 / R-S4: cap on the single-roster history hydrate (zip with the RAM
        // ChannelPost buffer; beyond that the user scrolls down).
        const val ROSTER_POSTS_LIMIT = 200

        // MSGR-REPLY R3: mirror of Rust `MAX_REPLY_CHARS` (min-lxmf
        // encode_payload — `s.chars().take(120)`, char-safe). Truncation
        // at one point (send) → the local bubble == wire == the recipient's bubble
        // (an honest symmetry, like E3 honest-boundary).
        const val MAX_REPLY_CHARS = 120

        // MSGR-TYPING:
        // - Send-side debounce: at most one marker per 5 seconds per peer
        //   (the user types = many keystrokes; the wire — few).
        // - Receive-side visibility: the "X is typing…" indicator is visible for 8 s
        //   after the last marker (>5 s send interval ⇒ 3 s margin for
        //   network latency, so it does not flicker).
        const val TYPING_SEND_DEBOUNCE_MS = 5_000L
        const val TYPING_VISIBLE_MS = 8_000L

        // UX-bug-2: TTL for the persisted pendingCreateNames. After a restart,
        // entries older than the cutoff are removed — the Rust side does not remember
        // the pending create request after its own restart, so a saved name
        // could wrongly stick to a future unrelated owner event.
        // 5 minutes = a balance: enough for a normal process-restart cycle,
        // too little for a random misalignment.
        const val PENDING_NAME_MAX_AGE_MS = 5 * 60 * 1000L

        // TASK-246: how long an invite to a private channel admits.
        const val CHANNEL_INVITE_VALID_SECS: ULong = 604_800uL // seven days
    }
}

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
 * Truncation to `n` Unicode code points — mirrors Rust
 * `s.chars().take(n)` (min-lxmf encode). NOT `String.take` (that cuts the
 * UTF-16 `Char` units): on a surrogate pair `take` would leave an unpaired
 * surrogate, and UniFFI Kotlin→Rust would replace it with U+FFFD → the quote
 * in the local bubble would diverge from the wire/recipient by 1 character.
 * So the cap symmetry sender==wire==receiver holds by construction.
 */
private fun String.takeCodePoints(n: Int): String {
    if (n <= 0) return ""
    val sb = StringBuilder()
    var i = 0
    var taken = 0
    while (i < length && taken < n) {
        val cp = codePointAt(i)
        sb.appendCodePoint(cp)
        i += Character.charCount(cp)
        taken++
    }
    return sb.toString()
}

/**
 * TASK-190: what to tell the user when `createGroup` fails. A stopped node
 * (every transport off) is the common case and has a remedy the user can
 * act on; anything else is a plain "not created".
 */
@StringRes
internal fun groupCreateErrorFor(cause: Throwable): Int =
    if (cause is FfiException.NotRunning) R.string.groups_create_err_offline else R.string.groups_create_err
