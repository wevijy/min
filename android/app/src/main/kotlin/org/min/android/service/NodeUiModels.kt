// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes
import androidx.compose.runtime.Immutable
import org.min.android.channel.ChannelJoinState
import org.min.android.channel.ChannelPostView
import org.min.android.store.ChatPinStore
import org.min.android.store.ContactStore
import org.min.android.channel.FoundChannel
import org.min.android.store.GroupRole
import org.min.android.channel.HostedChannel
import org.min.android.store.PropagationNodeInfo
import org.min.android.store.PropagationNodeStore
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import uniffi.min_ffi.ConfigFallback
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.PeerLink
import uniffi.min_ffi.RosterInfo

/**
 * TASK-581: one request for a conversation as Contacts shows it: who asks
 * ([name] — an alias or the short address; the card it took names this
 * phone, not the asker) and the first thing it wrote.
 */
@Immutable
data class RequestRow(val hash: String, val name: String, val firstText: String)

@Immutable
data class NearbyPeer(
    val hashHex: String,
    val name: String,
    val links: List<PeerLink> = emptyList(),
    /** TASK-593: the neighbours' links this peer is on, as [peerLinkKey] keys. */
    val linkKeys: Set<String> = emptySet(),
)

/**
 * MSGR-SEARCH: one match of the global search over message bodies of 1:1 chats.
 * `peerName` — the already resolved chat name (for display), `peerHashHex` — the key
 * to open the chat, `mine` — direction, `text` — decrypted body, `timeMs`
 * — message time. TASK-668: `lxmfTimestampF64` — the wire stamp that names
 * the message in its chat, for the jump to it; `null` for a note.
 */
data class MsgSearchResult(
    val peerHashHex: String,
    val peerName: String,
    val mine: Boolean,
    val text: String,
    val timeMs: Long,
    val lxmfTimestampF64: Double? = null,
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
    /** TASK-317: `null` while the core cannot name the author; never the carrier. */
    val senderHex: String?,
    val text: String,
    val timeMs: Long,
    /** TASK-190: our send of this message failed; the bubble offers a retry. */
    val failed: Boolean = false,
    /**
     * TASK-286: the send id of our latest attempt, so the core's asynchronous
     * `SendReceipt(Failed)` finds the bubble. `null` on received messages.
     */
    val sendId: String? = null,
    /**
     * TASK-317: the MLS sender's key, hex, on received messages. A later
     * message of the same key that names its author names this one too.
     */
    val senderKeyHex: String? = null,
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

/**
 * TASK-700 (2): a received post with nothing to show — the core keeps the
 * channel of a post this version does not understand and empties the rest
 * (TASK-686). Our own post is never blank: the composer sends none.
 */
fun ChannelPost.needsNewerApp(): Boolean = content.isBlank()

/** TASK-700 (2): the channel's chat-list line for its last [post]; [stub] for one [needsNewerApp]. */
internal fun channelPostLine(post: ChannelPost, stub: String): String =
    if (post.needsNewerApp()) stub else post.content

/** TASK-657: this phone's visible window: the [code] its neighbours see, until [untilMs]. */
data class VisibleWindowUi(val code: String, val untilMs: Long)

/** TASK-657: a direct neighbour at [addr] that is visible under [code] until [untilMs]. */
data class VisibleNeighbour(val addr: String, val code: String, val untilMs: Long)

/** TASK-657: [this] neighbour list with the one at [addr] put in, or refreshed, at [nowMs]. */
internal fun List<VisibleNeighbour>.withVisible(addr: String, code: String, minutesLeft: Int, nowMs: Long) =
    filterNot { it.addr == addr } + VisibleNeighbour(addr, code, nowMs + minutesLeft * MINUTE_MS)

/** One minute in milliseconds. */
internal const val MINUTE_MS = 60_000L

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
    /** TASK-410: contacts heard only through the network ([NearbyRoster.farKeys]). */
    val farContacts: Set<String> = emptySet(),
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
    /** TASK-565: the group this node just created, as (id, name), to open; consumed by the screen. */
    val createdGroup: Pair<String, String>? = null,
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
     * TASK-334: file id hex → the live state of its download, from
     * `NodeEvent.FileTransfer`. A bubble without an entry shows what
     * `fileInfo` says of the store's row.
     */
    val fileTransfers: Map<String, FileLive> = emptyMap(),
    /**
     * TASK-334: file id hex → bytes the recipient of a file this device sent
     * holds, from `NodeEvent.FilePeerProgress`. Live only.
     */
    val filePeerProgress: Map<String, Long> = emptyMap(),
    /**
     * TASK-338: file ids hex of files this device sent whose recipient said
     * "downloaded", from `NodeEvent.FileDownloadedByPeer`. A bubble drawn
     * from history reads the same from `FileMeta.peerHasIt`.
     */
    val filesPeerHas: Set<String> = emptySet(),
    /**
     * TASK-336: file id hex → the live state of the upload of a file this
     * device sent to the propagation node, from `NodeEvent.FileUpload`. A
     * bubble without an entry shows what `FileMeta.upload` says.
     */
    val fileUploads: Map<String, uniffi.min_ffi.FileUploadStatus> = emptyMap(),
    /**
     * TASK-338: bumped by every clear, so the file bubbles read the store
     * again: a clear does not say which files it took.
     */
    val filesEpoch: Int = 0,
    /**
     * MSGR-BLOCK: dest_hex values of blocked contacts. The UI ChatList
     * filters previews, and the LxmfReceived reducer drops incoming messages
     * (decryption still happens — the protocol level is not bypassed).
     * Persisted in sealed prefs ([ContactStore.isBlocked]).
     */
    val blocked: Set<String> = emptySet(),
    /**
     * TASK-396: dest_hex values of the user's contacts — the durable list of
     * [org.min.android.store.ContactStore.contacts]. The "Contacts" pane on
     * Nearby and its "Not in contacts" split read it.
     */
    val contacts: Set<String> = emptySet(),
    /**
     * Unit 11: `FeedItem.stableKey` values of pinned chats — kept
     * as a block at the top of the feed. Lives in state (not read from prefs directly
     * in the aggregator), because `unifiedFeed` is recomputed ONLY on a change to
     * `_state`: otherwise tapping "Pin" would not move anything until
     * the next incoming event. Persisted in sealed prefs
     * ([org.min.android.store.ChatPinStore]).
     */
    val pinnedChats: Set<String> = emptySet(),
    /**
     * TASK-572: the draft text of each 1:1 chat that has one, by lower-case
     * peer address ([org.min.android.ui.draft.DirectDrafts]); in state for
     * the reason [pinnedChats] is — the feed is recomputed on a state change.
     */
    val drafts: Map<String, String> = emptyMap(),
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
     * TASK-386: dest_hex values of peers whose PQ bundle was bound during this run
     * (`PqBundleBound`). ChatScreen keys its re-read of the binding on membership,
     * so an open chat drops "key still arriving" without being reopened.
     */
    val pqBoundPeers: Set<String> = emptySet(),
    /** TASK-595: peers that said their contact card was used by somebody else; a chat re-reads its binding on it. */
    val cardTakenPeers: Set<String> = emptySet(),
    /** TASK-581: the open requests for a conversation, oldest first; their chats are not in [chats]. */
    val requests: List<RequestRow> = emptyList(),
    /** TASK-657: this phone's open visible window, or `null`. */
    val visible: VisibleWindowUi? = null,
    /** TASK-657: direct neighbours that are visible now, by their transport address. */
    val visibleNearby: List<VisibleNeighbour> = emptyList(),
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
     * TASK-402: contacts' full profile photos (JPEG or WebP), pulled by the
     * node over the pair. Key — peer_hash_hex. Drawn over the micro-avatar
     * ([photoOf]); hydrated from [org.min.android.store.ContactPhotoStore],
     * updated by the `ContactPhoto` reducer.
     */
    val peerPhotos: Map<String, ByteArray> = emptyMap(),
    /**
     * TASK-830: contacts' large photos, the ones opened full screen, of the
     * version in [peerPhotos]. Only those opened in this run: read from
     * [org.min.android.store.ContactPhotoStore] or pulled when a person taps
     * the avatar ([NodeViewModel.openContactPhoto]).
     */
    val peerLargePhotos: Map<String, ByteArray> = emptyMap(),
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
     * Empty at process start; [GroupActions.loadGroupBlocklist] hydrates it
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
    /** TASK-274: groups whose last invite token the node refused; the QR dialog says so. */
    val groupInviteFailed: Set<String> = emptySet(),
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
     * "Session is out of sync — reset?"; on Reset [PeerSignals.resetRatchet] is called,
     * on cancel — [PeerSignals.dismissDesync].
     * `null` = no open prompt. Live-only (not persisted).
     */
    val desyncPrompt: DesyncInfo? = null,
    /**
     * TASK-361: a peer asks for a pair bug report (`NodeEvent.DiagPairRequested`).
     * A global prompt offers the report under the request's code; the last
     * request wins (one dialog at a time). `null` = none. Live-only.
     */
    val diagPairAsk: DiagPairAsk? = null,
    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: invites a roster owner pushed to
     * us (`NodeEvent.RosterInviteReceived`) that are not answered yet, at most
     * one per roster. The core does not mutate the store on receipt:
     * membership appears only through [RosterActions.rosterAccept] with the
     * `inviteBytes` kept here, the same path as a QR invite. Live-only.
     */
    val pendingRosterInvites: List<PendingRosterInvite> = emptyList(),
    /**
     * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: group invitations nobody pinned
     * (`NodeEvent.GroupInviteOffered`), waiting for an answer — at most one per
     * sender, and the core holds at most 16 of them. The node has joined
     * nothing: the group appears only after [GroupActions.answerGroupInvite]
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
 * hands it to [RosterActions.rosterAccept] unchanged.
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
 * the core's named refusal (not the owner, no secure session yet, link down)
 * or the call's error.
 */
data class RosterInviteNotice(
    val rosterIdHex: String,
    val failedReason: String?,
)

/**
 * A-S1-S4b: data of the desync prompt. `peerCredentialPkHex` = the same
 * key that [PeerSignals.resetRatchet] needs (= the peer's MLS credential,
 * arrived in `NodeEvent.SessionDesyncDetected`). Epochs are for diagnostics
 * ("N vs M" in the dialog).
 */
/** TASK-361: who asks for a pair bug report, and the code to export it under. */
class DiagPairAsk(
    val peerHashHex: String,
    val peerName: String,
    val code: ByteArray,
)

data class DesyncInfo(
    val peerCredentialPkHex: String,
    /** The contact's name, so the prompt says whom it means (TASK-556). */
    val peerName: String,
    val ownEpoch: Long,
    val peerEpoch: Long,
)

/**
 * TASK-402: the picture of [peer]'s avatar: the full photo once it arrived,
 * else the micro-avatar, else none.
 */
fun NodeUiState.photoOf(peer: String): ByteArray? = peerPhotos[peer] ?: peerAvatars[peer]
