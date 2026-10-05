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
 * MSGR-SEARCH: одно совпадение глобального поиска по телам сообщений 1:1-чатов.
 * `peerName` — уже разрешённое имя чата (для отображения), `peerHashHex` — ключ
 * для открытия чата, `mine` — направление, `text` — расшифрованное тело, `timeMs`
 * — время сообщения.
 */
data class MsgSearchResult(
    val peerHashHex: String,
    val peerName: String,
    val mine: Boolean,
    val text: String,
    val timeMs: Long,
)

/**
 * GROUP-FS F11-S5: одно application-сообщение MLS-группы (live-only,
 * без persist'а — mirror [ChannelPost]). `senderHex` — LXMF dest_hash
 * автора (или нас, при local-echo). `timeMs` — wallclock приёма/отправки.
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
)

/**
 * GROUP-FS F11-S3: device-local snapshot одной MLS-группы для UI-списка.
 * `groupIdHex` — `Session::group_id_bytes` в hex (lowercase). `name` —
 * UI-метка из `GroupStore` (mirror ContactStore); если пользователь
 * её ещё не задал — fallback на `Group <prefix>`. `memberCount` —
 * длина `GroupStore.knownMembers` + 1 (мы сами не сохраняем себя в
 * member-листе). `role` — Owner/Admin/Member из GroupStore.
 */
@Immutable
data class GroupSummary(
    val groupIdHex: String,
    val name: String,
    val memberCount: Int,
    val role: GroupRole,
)

/**
 * MSGR-CHANNEL C-S2 / UI-3: один полученный channel-post. Live-only
 * (cross-restart persistence = carry UI-4 / R-S4). `sourceHashHex` —
 * dest_hash owner'а (verified Rust-стороной — sender == roster.owner
 * через `emit_lxmf_or_apply_receipt`). `timeMs` — wallclock приёма
 * (System.currentTimeMillis), `timestampUnix` — wire-ts отправителя.
 */
data class ChannelPost(
    val id: String,
    val rosterIdHex: String,
    val sourceHashHex: String,
    val timestampUnix: Double,
    val content: String,
    val timeMs: Long,
    /// MSGR-GROUP G-S1: hex Ed25519 pubkey оригинального автора если
    /// post пришёл через owner-relay (group-policy). UI рисует «Bob:».
    /// `null` для прямых owner-постов / каналов.
    val relayedFromHex: String? = null,
    /// HUNT-C5-residual: тотальный провал fan-out'а (узел перегружен, никому
    /// не поставилось). Точечного «не доставлено конкретному участнику» нет
    /// (CHANNEL-POST-UNDELIVERED-MEANS-NOT-QUEUED: решение автора
    /// 2026-09-14 — в канале при живой аудитории он почти всегда включён).
    val sendFailed: Boolean = false,
)

data class NodeUiState(
    /**
     * `FFI-CONFIG-ERRORS-SWALLOWED`: узел РАБОТАЕТ, но не на тех настройках,
     * которые просил пользователь (`config.toml` не разобрался, подставлены
     * дефолты). `null` — применились. Решение автора 2026-09-01, вариант 3:
     * fail-closed отвергнут, поэтому единственный способ не соврать молчанием
     * — сказать это на экране.
     */
    val configFallback: ConfigFallback? = null,
    val running: Boolean = false,
    val peers: Set<String> = emptySet(),
    val nearby: List<NearbyPeer> = emptyList(),
    val chats: List<ChatPreview> = emptyList(),
    val messages: Map<String, List<ChatMsg>> = emptyMap(),
    // FT-net bug-2: независимые тогглы транспортов. Любая комбинация
    // (off/wifi/ble/both) маппится MinService.applyTransport в один
    // FFI-вызов (stop либо start_combined с флагами tcp/wifi/ble) —
    // узел держит один node_loop за раз.
    val wifiOn: Boolean = false,
    val bleOn: Boolean = false,
    // ANDROID-TCP-CLIENT: активен исходящий персистентный TCP-клиент
    // (to every node in [activeNodes]). Драйвит Connect/Disconnect
    // в секции узлов (а не общий nodeRunning, который true и под wifi/ble).
    val tcpOn: Boolean = false,
    // Saved node entries (link or host:port) the client holds now.
    val activeNodes: List<String> = emptyList(),
    // FFI node-loop запущен (≠ «есть подключённый пир»). Драйвит
    // Connect/Disconnect: пир может отвалиться при живом loop'е (B4).
    val nodeRunning: Boolean = false,
    /** TASK-190: a string resource; the technical cause goes to the log. */
    @StringRes val error: Int? = null,
    /**
     * TASK-190: why the last "create group" did not happen. The dialog has
     * already closed by then, so without this the failure was a log line.
     */
    @StringRes val groupCreateError: Int? = null,
    /**
     * A-S4d: dest_hex'и пиров, с которыми сейчас Established PQXDH→MLS
     * secure session. UI рисует green shield для них; tap по серому shield
     * у пира НЕ из этого set'а инициирует session. Carry: `secureFailures`
     * (toast «MITM-reject» / «timeout») сейчас в `error`-поле общего state.
     */
    val secureSessions: Set<String> = emptySet(),
    /**
     * A-S4d: dest_hex'и с активной Pending-сессией (между EstablishSecureSession
     * и SecureSessionEstablished/Failed). UI рисует «устанавливается…».
     */
    val securePending: Set<String> = emptySet(),
    /**
     * MSGR-ATTACH-progress: sendId → прогресс [0.0..1.0] для крупных
     * вложений, идущих через Resource-over-Link. Bubble отправителя
     * показывает LinearProgressIndicator пока запись присутствует.
     * Удаляется на SendReceipt.Delivered (финал) или на Failed.
     */
    val sendProgress: Map<String, Float> = emptyMap(),
    /**
     * MSGR-ATTACH-progress-rx: rhash_hex → прогресс [0.0..1.0] для
     * крупных ВХОДЯЩИХ вложений (Resource-over-Link, receiver-side).
     * У получателя нет send_id отправителя — ключ = hex(resource_hash).
     * Reducer аппендит на ResourceReceiveProgress; очищает ту же запись
     * на следующем LxmfReceived (когда payload собрался и распарсился).
     * Live indicator (footer-pill в ChatList / status-line при открытом
     * чате) opt-in: данные доступны, UI-binding = carry если потребуется.
     */
    val receiveProgress: Map<String, Float> = emptyMap(),
    /**
     * MSGR-BLOCK: dest_hex'и заблокированных контактов. UI ChatList
     * фильтрует превью + reducer LxmfReceived пропускает входящие
     * (decrypt всё ещё произошёл — protocol-level не обходим).
     * Persisted в sealed-prefs ([ContactStore.isBlocked]).
     */
    val blocked: Set<String> = emptySet(),
    /**
     * Единица 11: `FeedItem.stableKey`'и закреплённых чатов — держатся
     * блоком вверху ленты. Живёт в state (а не читается из prefs прямо
     * в агрегаторе), потому что `unifiedFeed` пересчитывается ТОЛЬКО на
     * изменение `_state`: иначе тап «Закрепить» ничего бы не сдвинул до
     * следующего входящего события. Persisted в sealed-prefs
     * ([org.min.android.ChatPinStore]).
     */
    val pinnedChats: Set<String> = emptySet(),
    /**
     * Единица 12: адрес чата «Избранное» = собственный LXMF-адрес доставки
     * (`NodeApi.savedChatHash`). Живёт в состоянии, а не в поле VM, по той же
     * причине, что и [pinnedChats]: `unifiedFeed` пересчитывается ТОЛЬКО на
     * изменение `_state`, а адрес приезжает асинхронно — заголовок «Избранное»
     * иначе появился бы лишь при следующем событии. `null` = ещё не загружен.
     */
    val savedChatHash: String? = null,
    /**
     * MSGR-CHANNEL UI-3: map roster_id_hex → posts (oldest-first).
     * Reducer ChannelPostReceived аппендит; live-only (нет persistence
     * до R-S4 carry). Channel-view экран читает по rosterIdHex.
     */
    val channelPosts: Map<String, List<ChannelPost>> = emptyMap(),
    /**
     * MSGR-TYPING: peer_hash_hex'и пиров, чей typing-индикатор сейчас
     * виден. Reducer TypingReceived добавляет + scheduled remove через
     * [TYPING_VISIBLE_MS]. ChatScreen показывает «X печатает…» если
     * peer в этом set'е.
     */
    val typingPeers: Set<String> = emptySet(),
    /**
     * SCRSEC-2 A: peer_hash_hex'и собеседников, попросивших не скринить наш
     * чат (их тоггл A, `min:noss`). ChatScreen ставит FLAG_SECURE на экран
     * чата с пиром из этого set'а. Hydrate из [ContactStore.peerNoScreenshot]
     * при загрузке истории; reducer `ScreenPolicyReceived` обновляет.
     */
    val noScreenshotPeers: Set<String> = emptySet(),
    /**
     * FWD-POLICY (единица 15): peer_hash_hex'и собеседников, попросивших не
     * выносить их сообщения из чата (`min:nofwd`, тот же пакет политики).
     * Чат с пиром из этого set'а прячет действия, копирующие ЕГО сообщение
     * наружу — сегодня это «Сохранить в избранное». Hydrate из
     * [ContactStore.peerNoForward]; reducer `ScreenPolicyReceived` обновляет.
     */
    val noForwardPeers: Set<String> = emptySet(),
    /**
     * MSGR-PROFILE (единица 16): микро-аватары собеседников (WebP-байты из
     * `min:avatar`). Ключ — peer_hash_hex. Hydrate из
     * [ContactStore.peerAvatar]; reducer `AvatarReceived` обновляет.
     */
    val peerAvatars: Map<String, ByteArray> = emptyMap(),
    /**
     * GROUP-leave-wire/GROUP-remove-wire S3: монотонный счётчик инкрементов
     * на любое incoming roster-membership-change событие. RosterViewScreen /
     * MembersDialog подписываются на этот tick для повторного
     * `rosterList` / `rosterMembers` (cheap re-read store).
     */
    val rostersChangedTick: Int = 0,
    /**
     * GROUP-remove-wire S3: roster_id_hex'и из которых меня удалили
     * (RosterRemovedSelf). RosterViewScreen pop'ит self если открыт
     * с rosterIdHex ∈ этого set'а; список самих rosters перестраивается
     * UI по rostersChangedTick.
     */
    val rostersRemovedSelf: Set<String> = emptySet(),
    /**
     * GROUP-FS F11-S3: MLS-группы для главного экрана. Source-of-truth =
     * GroupStore (sealed prefs); поле пересчитывается на старте и после
     * каждого NodeEvent::GroupCreated / GroupMemberAdded / GroupMemberInviteFailed.
     */
    val groups: List<GroupSummary> = emptyList(),
    /**
     * GROUP-FS F11-S4 (advisor honest-progress): на каждую группу — set
     * dest_hash'ей приглашённых, чьи `min:kp_req` истекли по TTL=1h
     * (NodeEvent.GroupMemberInviteFailed). UI рисует «Bob — не удалось
     * пригласить»-chip; live-only (не персистится). Размер — самоограничивается
     * через TTL=1h на Rust-стороне.
     */
    val groupMemberInviteFailed: Map<String, Set<String>> = emptyMap(),
    /**
     * GROUP-FS F11-S5: group-id-hex → список сообщений (mirror
     * channelPosts). Cross-restart persist есть — гидрируется `groupHistory`
     * FFI поверх `group_inbox`. Reducer GroupMessageReceived
     * аппендит входящие; send-side добавляет local-echo синхронно.
     */
    val groupMessages: Map<String, List<GroupMsg>> = emptyMap(),
    /**
     * GROUP-FS F11-S2: group-id-hex → welcome-arrival timestamp (ms) для
     * rejoin случая (Rust GroupCreated с `previousMembership=true`).
     * UI рисует banner «Вы снова в группе X, новые сообщения с [время]».
     * Owner-path и первый fresh-join Welcome НЕ пишут сюда (banner не
     * показывается). Live-only (как `groupMessages`).
     */
    val groupRejoinAt: Map<String, Long> = emptyMap(),
    /**
     * GROUP-FS F11-S3: group-id-hex → set заблокированных dest_hash (lowercase
     * hex). Накапливается incrementально из `GroupMemberBlocked`/`Unblocked`
     * событий. UI окрашивает заблокированных в RemoveMember/AddMember-диалогах
     * и показывает chip-toast «X — заблокирован» при `BlockedReject`.
     * Empty at process start; [NodeViewModel.loadGroupBlocklist] hydrates it
     * from the node (`GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`).
     */
    val groupBlocked: Map<String, Set<String>> = emptyMap(),
    /**
     * GROUP-FS F10 S4b: group-id-hex → последний свежесгенерированный
     * `min://invite?gid=…&inviter=<me>&token=<hex>` URL. UI показывает
     * QR с этим контентом. Token = one-shot: каждый клик «Показать QR»
     * генерит новый, старый сохраняется только до следующей замены
     * (single-slot per group). Live-only.
     */
    val groupInviteUrls: Map<String, String> = emptyMap(),
    /**
     * UX-unified: список owned+joined roster'ов (каналы и roster-группы)
     * для unified-feed главного экрана. Source-of-truth — Rust БД через
     * `nodeApi.rosterList(activeIdentity)`. Перечитывается в `init` и при
     * любых roster-membership событиях (`rostersChangedTick`).
     */
    val rosters: List<RosterInfo> = emptyList(),
    /**
     * GROUP-ROLES S7: group-id-hex → (member dest_hash-hex → роль) из
     * авторитетного signed RoleTable (Rust). Гидрируется `GroupRolesSnapshot`
     * (ответ на `loadGroupRoles`), инкрементально обновляется `GroupRoleChanged`.
     * Live-only; UI рисует per-member бейджи + affordances через [GroupPerms].
     */
    val groupMemberRoles: Map<String, Map<String, GroupRole>> = emptyMap(),
    /**
     * GROUP-ROLES S7: group-id-hex → openness (Member вправе инвайтить ⇔ true).
     * Из того же `GroupRolesSnapshot`. Default false (closed) до загрузки.
     */
    val groupOpen: Map<String, Boolean> = emptyMap(),
    /**
     * group-id-hex → only the inviter has confirmed the epoch we
     * joined at. From `GroupRolesSnapshot`; `GroupLivenessConfirmed` drops
     * it for good. The group chat shows a banner while it holds.
     */
    val groupOnlyInviterVouches: Map<String, Boolean> = emptyMap(),
    /**
     * A-S1-S4b: активный prompt о рассинхронизации MLS-сессии (из
     * `NodeEvent.SessionDesyncDetected`). UI показывает глобальный диалог
     * «Сессия рассинхронизирована — сбросить?»; по Reset зовётся
     * [NodeViewModel.resetRatchet], по отмене — [NodeViewModel.dismissDesync].
     * `null` = нет открытого prompt'а. Live-only (не персистится).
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
 * A-S1-S4b: данные desync-prompt'а. `peerCredentialPkHex` = тот же
 * ключ, что нужен [NodeViewModel.resetRatchet] (= MLS-credential пира,
 * пришёл в `NodeEvent.SessionDesyncDetected`). Эпохи — для диагностики
 * («N vs M» в диалоге).
 */
data class DesyncInfo(
    val peerCredentialPkHex: String,
    val ownEpoch: Long,
    val peerEpoch: Long,
)

/**
 * Активити-scoped event-hub. Единственный consumer `binder.events` (MinService
 * — fan-out). Сводит Peer-события / AnnounceReceived / LxmfReceived /
 * SendReceipt в [NodeUiState]: peers, nearby, chats, messages(per-peer).
 * Сообщения in-memory — не персистятся между запусками app (Phase 4e limit).
 */
class NodeViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(NodeUiState())
    val state: StateFlow<NodeUiState> = _state.asStateFlow()

    // MSGR-VERIFY: реактивный tick — verified-флаг живёт в sealed-prefs
    // (не в NodeUiState); экраны re-читают `isContactVerified` при смене.
    private val _verifyRev = MutableStateFlow(0)
    val verifyRev: StateFlow<Int> = _verifyRev.asStateFlow()

    private val nearbyMap = linkedMapOf<String, NearbyPeer>()
    private val msgMap = linkedMapOf<String, MutableList<ChatMsg>>()
    private val chatMap = linkedMapOf<String, ChatPreview>()
    // `PROP-ACK-MVP`: in-memory mirror of `propagationNodeStore`, hydrated at
    // VM init and updated on each `PropagationNodeAnnounced`.
    private val propagationNodes = linkedMapOf<String, PropagationNodeInfo>()
    // MSGR-TYPING: per-peer absolute deadline для скрытия индикатора.
    // Если поступает новый TypingReceived — продлеваем; scheduled lambda
    // снимает peer из typingPeers только если deadline не сдвинулся.
    private val typingExpiresAtMs = mutableMapOf<String, Long>()
    // MSGR-TYPING: per-peer last-send-time для send-side debounce.
    private val lastTypingSentMs = mutableMapOf<String, Long>()
    // Endpoint hints already probed, as `key@host:port`.
    private val triedHints = mutableSetOf<String>()
    // SCRSEC-2 A: dest-hash открытого сейчас 1:1-чата (set из ChatScreen).
    // Используется для ре-отправки screen-policy на AnnounceReceived, если
    // первый send на chat-open уронился по path-miss (advisor#4 robustness).
    private var activeChatPeer: String? = null

    // UX-B: персистентная адресная книга (alias по dest-hash). Тот же
    // prefs-файл, что MinApp (ключи namespaced "contact." — без коллизий).
    // SEC-1c: значения запечатаны at-rest через [SealingContactPrefs]
    // (Keystore AES-256-GCM, [PrefSealer]); legacy plaintext мигрирует
    // прозрачно при первом чтении.
    private val contactStore = ContactStore(sealedPrefs())

    /**
     * GROUP-FS F11-S2: UI-метаданные MLS-групп (имя/role/members) поверх
     * тех же sealed prefs. Namespace "group.*" — не пересекается с "contact.*".
     */
    private val groupStore = GroupStore(sealedPrefs())

    /**
     * Единица 11: закреплённые чаты. Namespace `chats.pinned` — не
     * пересекается ни с `contact.*`, ни с `group.*`.
     */
    private val chatPinStore = ChatPinStore(sealedPrefs())

    /** TASK-182 п. 13: muted groups and channels. Namespace `chats.muted`. */
    private val chatMuteStore = ChatMuteStore(sealedPrefs())

    /** Hidden channels. Namespace `channels.hidden`. */
    private val channelHideStore = ChannelHideStore(sealedPrefs())

    /**
     * `PROP-ACK-MVP`: device-local index of propagation nodes heard via
     * announce. Namespace `pn.*` — не пересекается с `contact.*`/`group.*`.
     */
    private val propagationNodeStore = PropagationNodeStore(sealedPrefs())

    /**
     * SEC-1c: общий backing device-local меток — тот же prefs-файл, что у
     * [MinApp] (ключи namespaced, коллизий нет), значения запечатаны
     * Keystore-ключом ([PrefSealer]), legacy plaintext мигрирует прозрачно
     * при первом чтении. Единица 11 свела сюда две дословные копии этого
     * анонимного объекта: дописывать рядом третью было уже нечестно.
     */
    private fun sealedPrefs(): ContactPrefs = sealedContactPrefs(
        getApplication<Application>().getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE),
    )

    /**
     * F11-S4: own LXMF dest_hash (hex). Нужен для self-фильтра в group-event
     * reducer (см. [GroupReducer]). Лениво загружается из identityLoad при
     * старте VM. `null` до подгрузки — group-events skipping'ются с warning.
     */
    @Volatile
    private var myDestHashHex: String? = null

    init {
        // FT-net4 bug-3: гидрация тогглов транспорта из prefs — иначе reopen
        // после process-restart показал бы OFF, и первый же флип одного тогла
        // затёр бы второй (setTransport шлёт ОБА значения).
        getApplication<MinApp>().let { app ->
            val wifi = app.wifiOn
            val ble = app.bleOn
            // ANDROID-TCP-CLIENT: TCP-режим тоже гидрируем в nodeRunning — иначе
            // после process-restart сервис пере-армировал бы TCP-клиент (FGS),
            // а UI показал бы кнопку «Подключиться» вместо «Отключить» (running
            // = nodeRunning), и пользователь не смог бы остановить живой узел.
            // wifiOn/bleOn остаются false (взаимоисключающий режим).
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
        // Единица 11: закрепления читаются ОДНИМ значением до первого
        // кадра ленты — иначе после рестарта чат уезжал бы вниз и прыгал
        // вверх, когда гидрация доедет.
        chatPinStore.pinned().takeIf { it.isNotEmpty() }?.let { pins ->
            _state.update { it.copy(pinnedChats = pins) }
        }
        _state.update { it.copy(hiddenChannels = channelHideStore.hidden()) }
        // RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART: запоминаем, была ли
        // identity в момент init. Если её не было, ВСЕ гардированные
        // загрузчики вышли пустыми, и восстановленная из бэкапа переписка
        // осталась бы невидимой до перезапуска приложения.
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
                // Единица 12: на СВЕЖЕМ онбординге init отработал раньше, чем
                // появилась identity, и `loadMyDestHash` вышел по своему гарду
                // — кнопка «Избранное» была невидима до перезапуска (поймано
                // смоком). Появление binder'а = момент `bindNode()` после
                // онбординга, повторяем ровно один раз.
                if (_state.value.savedChatHash == null) loadMyDestHash()
                // RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART: та же причина, что
                // у «Единицы 12», но она была вылечена ТОЧЕЧНО — для одного
                // загрузчика из четырёх. Гард `activeIdentity == null` стоит
                // ещё в `loadHistory`, `loadGroupHistory` и `refreshRosters`
                // (перечислено грепом, `refreshGroups` не в счёт — он читает
                // локальный `groupStore` и identity не требует). После
                // восстановления из бэкапа init отрабатывает раньше, чем
                // появляется identity, поэтому переписка, ростеры и групповая
                // история оставались пустыми до перезапуска.
                //
                // Чиним классом, а не сайтом: точечная правка на один
                // загрузчик — это ровно то, из-за чего дефект дожил досюда.
                if (!identityAtInit && !postBindReloadDone) {
                    postBindReloadDone = true
                    loadHistory()
                    loadGroupHistory()
                    refreshRosters()
                }
                // `FFI-CONFIG-ERRORS-SWALLOWED`: момент появления binder'а =
                // сервис поднял узел, то есть `start_*` уже перечитал конфиг.
                // Значение из `init` снято до этого и могло отстать на одну
                // правку файла.
                refreshConfigFallback()
                binder.events.collect { ev -> reduce(ev) }
            }
        }
        // NET-RENDEZVOUS item 3: отдельная coroutine — `binder.events.collect`
        // выше не возвращается, пока жив текущий binder, вторую подписку в ту
        // же coroutine было бы не пристроить. `MinService` не может провести
        // fail-closed отказ `start_combined` через `NodeEvent` (канал событий
        // создаётся, только когда узел УЖЕ стартовал — а тут он как раз не
        // стартовал), поэтому у него отдельный канал ошибок транспорта.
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
     * Однократный флаг догрузки после появления binder'а
     * (RESTORE-HISTORY-NOT-LOADED-UNTIL-RESTART). `collectLatest`
     * перезапускается на каждом новом binder'е — без флага перезагрузка
     * повторялась бы при каждом переподключении к сервису и стоила бы
     * лишних запросов на ровном месте.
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
     * UX-unified: Telegram-style единая лента — 1:1 чаты + MLS-группы +
     * каналы/roster-группы. Производное от `_state` поле (никаких
     * собственных источников) — пересчёт O(N) на каждый emit `_state`.
     * Sorted по `lastActivityMs` desc. Direct items фильтруются по
     * `state.blocked` (mirror старого ChatListScreen). Channel/group
     * unread = 0 (read-state для них не трекаем — honest scope-cut).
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
                    // Единица 12: чат с собственным адресом — «Избранное».
                    // Подмена именно здесь, а не в `nameFor`: адрес приезжает
                    // асинхронно, и лента обязана перерисоваться, когда он
                    // приехал (см. `NodeUiState.savedChatHash`).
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
     * UX-unified: перечитать список roster'ов из Rust БД. Звать на init и
     * после roster-membership-событий. Идемпотент. На свежем устройстве
     * до завершения onboarding `activeIdentity == null` — silently skip.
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
     * `FFI-CALLS-SCATTERED-INTO-UI`: ростерные экраны (`RostersScreen`,
     * `RosterViewScreen`) не имели ViewModel'и вовсе и звали `app.nodeRepository`
     * напрямую из composable-тела (11 из 19 composable-встроенных FFI-сайтов,
     * находка 4). Эти suspend-обёртки — единственная точка, через которую
     * ростерные экраны теперь достают ядро; каждая сама уходит на
     * `Dispatchers.IO`, где исходный call-site уже это делал.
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
            // Единица 12: тот же адрес — ключ чата «Избранное».
            _state.update { it.copy(savedChatHash = hex) }
        }
    }

    /**
     * `FFI-CONFIG-ERRORS-SWALLOWED`: перечитать вердикт узла о `config.toml`.
     *
     * Дёшево (Rust отдаёт запомненное значение под sync-mutex'ом, файл не
     * трогает), identity не требует и до старта узла работает: `NodeApi::new`
     * читает конфиг сразу, а каждый `start_*` обновляет. Поэтому зовётся из
     * `init` (приложение открылось) и на появление binder'а (сервис поднял
     * узел с, возможно, только что переписанным файлом).
     *
     * Отказ FFI глотается в `null` намеренно: плашка — диагностика, и падать
     * из-за неё экран не должен.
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

    /** F11-S3: пересчитать `state.groups` из `GroupStore`. Cheap O(N) read. */
    private fun refreshGroups() {
        val list = groupStore.allGroupIds().map { gid ->
            val name = groupStore.nameFor(gid)?.takeIf { it.isNotBlank() }
                ?: "Group ${gid.take(8)}"
            // +1 для нас самих: store хранит ТОЛЬКО других известных членов
            // (mirror ContactStore.nameFor — про себя у себя имя не пишем).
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

    // F11-S3 getters/setters для GroupsScreen / CreateGroupDialog (S4).
    fun groupName(gid: String): String? = groupStore.nameFor(gid)
    fun setGroupName(gid: String, name: String?) {
        groupStore.setName(gid, name)
        refreshGroups()
    }
    fun groupKnownMembers(gid: String): List<String> = groupStore.knownMembers(gid)
    fun groupRole(gid: String): GroupRole = groupStore.roleFor(gid)

    /** GROUP-ROLES S7: наш LXMF dest_hash-hex (для self-строки в members-UI). */
    fun selfDestHashHex(): String? = myDestHashHex

    /**
     * F11-S4: FIFO очередь имён ОЖИДАЮЩИХ соответствующего GroupCreated event'a.
     * Owner после `createGroup(name)` пушит сюда; reducer на GroupCreated с
     * `members=[me]` забирает первое. Race-safe для нескольких createGroup
     * подряд (порядок submission = порядок событий, gid'ы разные).
     */
    private val pendingCreateNames = ArrayDeque<String>()

    /**
     * F11-S4: создать MLS-группу. `name` сохраняется в FIFO, затем
     * команда уходит в node_loop; имя применится при ближайшем
     * NodeEvent::GroupCreated с `members=[me]`. `initialMembersHex` —
     * dest_hash 16-байт hex без нашего.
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
        // C8: launch на Main, в IO уводим ТОЛЬКО FFI-вызов. onFailure-откат
        // мутирует pendingCreateNames (ArrayDeque, не thread-safe), который
        // так же мутируется из reduce(GroupCreated) на Main — прежний
        // launch(IO){...onFailure} правил дек с IO-потока = гонка (misname
        // группы либо AIOOBE/NoSuchElement-краш в коллекторе событий).
        // Зеркалит паттерн send()/sendSecure().
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    nodeApi.createGroup(trimmed, initialMembersHex)
                }
            }.onFailure {
                Timber.w(it, "createGroup failed")
                // Откатить имя на случай отказа FFI (не было события)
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

    /** F11-S4: добавить участника в существующую группу (admin/owner action). */
    fun addGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("addGroupMember") {
            nodeApi.addGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F8 S4: удалить участника из группы (owner-only действие). */
    fun removeGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("removeGroupMember") {
            nodeApi.removeGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /**
     * GROUP-ROLES S7: запросить snapshot ролей членов группы (вкл. себя) для
     * UI-гидрации. Ответ — событие `GroupRolesSnapshot`, апдейтит
     * `state.groupMemberRoles`/`groupOpen`. Вызывается при открытии members-
     * sheet. Пустой member-set ⇒ no-op.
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
     * GROUP-ROLES S7: admin-действие promote/demote участника. Rust авторизует
     * по реестру ролей (fail-closed) и коммитит новый реестр в группу;
     * self-view придёт обратно `GroupRoleChanged`. Reject — silent (no event).
     */
    fun changeGroupRole(groupIdHex: String, targetDestHashHex: String, newRole: GroupRole) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("changeGroupRole") {
            nodeApi.changeGroupRole(groupIdHex, targetDestHashHex, newRole.toU8())
        }
    }

    /**
     * F8 S4: добровольно покинуть группу. Local-drop self-side; best-effort
     * `min:mls_left` hint оставшимся (Rust). Caller (UI) должен nav-back
     * после GroupLeft event'а.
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
     * F10 S2: занести `member_dest_hash` в admin-block-set группы. Любой
     * последующий `addGroupMember(gid, member)` отбрасывается на send-side
     * (GroupMemberBlockedReject) + входящий kp_req от member силент-drop'нут.
     * Блок НЕ per-node-local: GROUP-ROLES S6c рассылает действие signed
     * `min:member_block`'ом и сводит копии per-target LWW-регистром.
     */
    fun blockGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("blockGroupMember") {
            nodeApi.blockGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /** F10 S2: снять блокировку с `member_dest_hash`; AddGroupMember снова разрешён. */
    fun unblockGroupMember(groupIdHex: String, memberDestHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("unblockGroupMember") {
            nodeApi.unblockGroupMember(groupIdHex, memberDestHashHex)
        }
    }

    /**
     * F10 S4: попросить Rust сгенерировать новый QR-invite token для group.
     * Ответ приходит асинхронно через `NodeEvent.InviteTokenGenerated`;
     * хендлер сохраняет URL в [NodeUiState.groupInviteUrls] для UI-рендера.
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
     * F10 S4: scanner-side. Отправить inviter'у `min:qr_invite` с token.
     * UI вызывает после успешного `InviteUri.parse(QR-bytes)`. Ответ —
     * `NodeEvent.GroupCreated` (welcomed-path) либо тишина (token expired/
     * already-used). MVP без negative-feedback события (carry).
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
     * F11-S5: отправить group app-message. Local-echo синхронный
     * (mine=true), плюс async FFI call (Rust fan-out'ит по other-members,
     * нам обратно не шлёт — двойного echo не будет). send_id корреляции —
     * carry; статус доставки = honest-boundary (нет per-member ack-event'а).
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
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { nodeApi.sendGroupMessage(null, gid, msg.text) }
            }.onFailure { e ->
                Timber.w(e, "sendGroupMessage failed")
                _state.update { NodeStateReducer.applyGroupSendFailed(it, gid, msg.id, failed = true) }
            }
        }
    }

    /**
     * F5-group-history-ffi: backfill group-сообщений из on-device
     * `messages.db` (FFI `groupHistory`, source-of-truth — `group_inbox`
     * sealed под device-DEK). Грузится один раз при создании VM; live
     * `GroupMessageReceived` reducer append'ит новое, дубли исключаются
     * приёмом «после backfill, before live» (init: refreshGroups →
     * loadGroupHistory → события через select). Mirror loadHistory()
     * паттерна для 1:1 чатов.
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
                    // Merge: backfill добавляется ДО live, поэтому если уже
                    // что-то есть в state.groupMessages[gid] (event пришёл
                    // раньше backfill из-за race), prepend backfill ПЕРЕД
                    // существующим — это order-by-ts корректно только если
                    // backfill < live, что обычно true (live эмитится
                    // сейчас, backfill — старые ts).
                    val merged = st.groupMessages.toMutableMap()
                    for ((gid, hist) in per) {
                        val live = merged[gid] ?: emptyList()
                        merged[gid] = hist + live
                    }
                    st.copy(groupMessages = merged)
                }
            }
        }
    }

    /**
     * Backfill чатов/сообщений из on-device `messages.db` (FFI `history`,
     * source-of-truth). Грузится один раз при создании VM; live `recvEvent`
     * не реплеит старый inbox → дублей нет. Outbox-item.id = sendId, чтобы
     * поздний SendReceipt коррелировал с восстановленным пузырём.
     * [only] — reload just that peer (unblock); a full reload would double every chat.
     */
    private fun loadHistory(only: String? = null) {
        val identity = getApplication<MinApp>().activeIdentity ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val items = runCatching {
                getApplication<MinApp>().nodeRepository.history(identity, HISTORY_LIMIT)
            }.onFailure { Timber.w(it, "history load failed") }
                .getOrNull() ?: return@launch
            // MSGR-BLOCK: hydrate state.blocked из персистентного pref +
            // фильтруем сразу — заблокированный peer не попадает в
            // msgMap/chatMap (consistent с reduce LxmfReceived path).
            val blockedPeers = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .filter { contactStore.isBlocked(it) }
                .toSet()
            if (blockedPeers.isNotEmpty()) {
                _state.update { it.copy(blocked = it.blocked + blockedPeers) }
            }
            // SCRSEC-2 A: hydrate noScreenshotPeers из sealed-prefs — чат с
            // ранее-попросившим пиром сразу FLAG_SECURE при открытии.
            val nossPeers = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .filter { contactStore.peerNoScreenshot(it) }
                .toSet()
            if (nossPeers.isNotEmpty()) {
                _state.update { it.copy(noScreenshotPeers = it.noScreenshotPeers + nossPeers) }
            }
            // FWD-POLICY: то же для запрета выноса — иначе чат открылся бы с
            // доступным «Сохранить в избранное» до первого live-пакета.
            val nofwdPeers = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .filter { contactStore.peerNoForward(it) }
                .toSet()
            if (nofwdPeers.isNotEmpty()) {
                _state.update { it.copy(noForwardPeers = it.noForwardPeers + nofwdPeers) }
            }
            // MSGR-PROFILE: аватары собеседников из sealed-prefs — список
            // чатов обязан открыться с фото, а не с инициалами до первого
            // live-пакета.
            val avatars = items.asSequence()
                .map { it.peerHashHex }
                .distinct()
                .mapNotNull { h -> contactStore.peerAvatar(h)?.let { h to it } }
                .toMap()
            if (avatars.isNotEmpty()) {
                _state.update { it.copy(peerAvatars = it.peerAvatars + avatars) }
            }
            // items уже отсортированы по timestamp ASC (FFI).
            // PROD-ANDROID-CONC: мутации msgMap/chatMap/nearbyMap (и чтение их
            // в nameFor) обязаны идти на Main — иначе гонка с reduce(), который
            // живёт на Main (viewModelScope default). FFI history() остаётся на
            // IO выше; сюда приходим уже с готовым `items`.
            withContext(Dispatchers.Main) {
            mergeHistory(items, msgMap, chatMap, blockedPeers, ::nameFor, only)
            publish()
            }
        }
    }

    /**
     * PROD-ANDROID-ATTACH-RAM: лениво загрузить байты вложения одной строки
     * истории по `(peerHashHex, mine, lxmfTs)`. Bubble зовёт при рендере
     * картинки / нажатии ▶voice. Блокирующий FFI (decrypt sealed-blob) +
     * off-Main (Dispatchers.IO, PROD-ANDROID-CONC). `null` если строки нет
     * (pre-v17 / NULL lxmf_ts) или FFI-ошибка.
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
     * MSGR-SEARCH: глобальный подстроковый поиск по телам сообщений ВСЕХ
     * 1:1-чатов (decode-on-query над Tier-2 sealed в Rust-слое). Возвращает
     * совпадения с разрешённым именем чата, свежие-первыми; пустой/blank
     * запрос → пустой список. Off-Main (Dispatchers.IO): FFI открывает Store
     * и расшифровывает тела. До onboarding (`activeIdentity == null`) → пусто.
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
     * Единица 13: поиск ВНУТРИ одного чата. Сужение делает Rust-слой, а не
     * фильтр над выдачей [searchMessages]: `SEARCH_LIMIT` отсекает глобальную
     * выдачу по времени поверх всех чатов, поэтому фильтрация снаружи теряет
     * совпадение нужного чата, стоит соседнему набрать лимит свежих (замер
     * `arm_before_narrowing_outside_loses_the_chat` в min-store). Остальное —
     * как у глобального поиска: off-Main, read-only, свежие-первыми.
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

    // Приоритет (advisor): live nearby-announce > сохранённый alias >
    // имя из сессионного чата > hex-заглушка.
    private fun nameFor(hash: String): String =
        // Единица 12: собственный адрес — это «Избранное», и имя обязано быть
        // одним во ВСЕХ местах, а не только в ленте: результаты поиска и
        // превью чата берут имя отсюда, и без этой строки заметка находилась
        // в чате с восемью hex-символами вместо названия (поймано смоком).
        // Подмена в ленте (`computeUnifiedFeed`) при этом остаётся: адрес
        // приезжает асинхронно, и превью, построенные до него, иначе так и
        // остались бы с hex'ом до перезапуска.
        if (hash.equals(myDestHashHex, ignoreCase = true)) {
            getApplication<Application>().getString(R.string.saved_title)
        } else {
            nearbyMap[hash]?.name
                ?: contactStore.nameFor(hash)
                ?: contactStore.cachedName(hash) // FT-net3 bug-3a: переживает рестарт
                ?: chatMap[hash]?.name
                ?: hash.take(8)
        }

    /** UX-B: сохранённый alias контакта (для NewChatDialog confirm). */
    fun contactName(hash: String): String? = contactStore.nameFor(hash)

    /**
     * UX-B: задать/очистить alias (blank/null — удалить). Обновляет имя в
     * уже видимом чате немедленно + republish, чтобы UI не ждал рестарта.
     */
    fun setContactName(hash: String, name: String?) {
        contactStore.setName(hash, name)
        chatMap[hash]?.let { chatMap[hash] = it.copy(name = nameFor(hash)) }
        publish()
    }

    /** MSGR-VERIFY: out-of-band verified-флаг контакта (per-dest-hash). */
    fun isContactVerified(hash: String): Boolean = contactStore.isVerified(hash)

    /** MSGR-PROFILE: статус пира из последнего announce (`null` если нет). */
    fun peerStatus(hash: String): String? = contactStore.cachedStatus(hash)

    /**
     * ONBOARD-PQ-BOUND-NOT-IN-UI: подтянут ли постквантовый ключ пира.
     *
     * Читает store напрямую (`NodeApi.pqBinding`, синхронный read-only) —
     * живой узел не нужен, как и для `history()`. Возвращает `null`, если
     * identity ещё нет (онбординг не завершён) или чтение отказало: шапка
     * тогда показывает связь, как и раньше. Молчание здесь честнее догадки —
     * «не смогли прочитать» и «ключ не подтянут» это разные вещи, и вторая
     * заставила бы человека ждать того, чего не будет.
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
     * SEC-15 TOFU: нужно ли подтверждение перед отправкой этому контакту.
     * `true` = контакт НЕ QR-верифицирован И пользователь ещё не подтверждал
     * отправку ему (одноразовый ack). Verified-контакт → `false` (диалога нет).
     */
    fun needsUnverifiedConfirm(hash: String): Boolean =
        !contactStore.isVerified(hash) && !contactStore.unverifiedAck(hash)

    /** SEC-15: пользователь подтвердил отправку неверифицированному контакту. */
    fun ackUnverified(hash: String) = contactStore.setUnverifiedAck(hash, true)

    /**
     * SEC-15 TOFU: возможная подмена по имени — другой ИЗВЕСТНЫЙ контакт
     * (иной dest-hash) носит то же отображаемое имя, что [hash]. Т.к. dest-hash
     * коммитит к ключу (S8c), смена ключа = новый адрес ⇒ impersonation
     * выглядит как контакт-двойник с тем же именем. Детект in-memory над
     * сессионными картами (без перечисления prefs). Hex-заглушка (контакт без
     * имени) коллизией не считается.
     */
    fun nameCollision(hash: String): Boolean {
        val target = nameFor(hash)
        if (target == hash.take(8)) return false // безымянный контакт
        val others = (chatMap.keys + nearbyMap.keys + msgMap.keys).toSet() - hash
        return others.any { nameFor(it).equals(target, ignoreCase = true) }
    }

    /** MSGR-VERIFY: пометить/снять verified (sealed at-rest, SEC-1c). */
    fun setContactVerified(hash: String, verified: Boolean) {
        contactStore.setVerified(hash, verified)
        _verifyRev.value++ // разбудить наблюдателей (chat-header бейдж)
    }

    /** MSGR-EPHEMERAL E1b: per-chat TTL «исчезающих» в секундах (null=выкл). */
    fun contactTtlSeconds(hash: String): Int? = contactStore.ttlSeconds(hash)

    /** Задать/снять per-chat TTL (sealed at-rest, SEC-1c; null/≤0 — выкл). */
    fun setContactTtlSeconds(hash: String, secs: Int?) {
        contactStore.setTtlSeconds(hash, secs)
    }

    /**
     * Единица 11: закрепить/открепить чат ленты по его `stableKey`
     * (1:1, группа или канал — механизм один). Пишет в sealed prefs и
     * двигает `state.pinnedChats`, от которого пересчитывается лента.
     * Ничего не уходит в сеть: собеседник не узнаёт, что его закрепили.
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
     * TASK-182 п. 13: «Без уведомлений» for a group or channel, by its feed
     * key (`FeedItem.groupKey` / `FeedItem.channelKey`). Messages still
     * arrive; `MinService` skips only the missed-message notification.
     */
    fun isChatMuted(stableKey: String): Boolean = chatMuteStore.isMuted(stableKey)

    fun setChatMuted(stableKey: String, muted: Boolean) {
        chatMuteStore.setMuted(stableKey, muted)
    }

    /** MSGR-BLOCK (mute-only): заглушены ли missed-нотификации контакта. */
    fun isContactMuted(hash: String): Boolean = contactStore.isMuted(hash)

    /** Пометить/снять mute (sealed at-rest, SEC-1c). Mute ≠ block: */
    fun setContactMuted(hash: String, muted: Boolean) {
        contactStore.setMuted(hash, muted)
    }

    /** MSGR-BLOCK: полный block — ChatList скрывает превью, новые
     *  входящие пропускаются в UI (decrypt всё ещё происходит). */
    fun isContactBlocked(hash: String): Boolean = contactStore.isBlocked(hash)

    /** Пометить/снять block (sealed at-rest, SEC-1c). При block — drop
     *  существующий чат из видимости (msgMap+chatMap) + republish.
     *  При unblock — re-load history из store (FFI history). */
    fun setContactBlocked(hash: String, blocked: Boolean) {
        contactStore.setBlocked(hash, blocked)
        if (blocked) {
            msgMap.remove(hash)
            chatMap.remove(hash)
            _state.update { it.copy(blocked = it.blocked + hash) }
            publish()
        } else {
            _state.update { it.copy(blocked = it.blocked - hash) }
            loadHistory(only = hash) // обратно из store (асинхронно, на IO)
        }
    }

    /**
     * UX-D-slice3: полностью забыть контакт. Rust-сторона
     * ([NodeApi.forgetContact]) сносит inbox/outbox/known_destinations/
     * path_table/ratchet по dest-hash; Android-сторона ([ContactStore.forget])
     * — все device-local метки (alias/verified/ttl/mute/block/noss).
     * Чат немедленно исчезает из ленты (msgMap/chatMap/nearbyMap + blocked-set).
     * Idempotent; FFI fire-and-forget (log-only) — UI не блокируем.
     */
    fun forgetContact(hash: String) {
        viewModelScope.launchFfi("forgetContact") {
            getApplication<MinApp>().nodeRepository.forgetContact(hash)
        }
        contactStore.forget(hash)
        // Единица 11: закрепление живёт в своём хранилище (ключ ленты, а не
        // dest-hash) — `ContactStore.forget` его не видит. Без этой строки
        // заново добавленный контакт воскресал бы уже закреплённым.
        setChatPinned(FeedItem.directKey(hash), false)
        msgMap.remove(hash)
        chatMap.remove(hash)
        nearbyMap.remove(hash)
        _state.update { it.copy(blocked = it.blocked - hash) }
        publish()
    }

    /**
     * A-S1-S4b: сбросить рассинхронизованную MLS-сессию с пиром (по Reset
     * в desync-диалоге). FFI [NodeApi.resetRatchet] удаляет persisted
     * `mls_state` по credential-ключу; новый handshake поднимется
     * автоматически при следующей отправке (`establishSecureSession`).
     * Закрывает prompt сразу (fire-and-forget, log-only).
     */
    fun resetRatchet(peerCredentialPkHex: String) {
        viewModelScope.launchFfi("resetRatchet") {
            getApplication<MinApp>().nodeRepository.resetRatchet(peerCredentialPkHex)
        }
        dismissDesync()
    }

    /** A-S1-S4b: закрыть desync-prompt без сброса сессии. */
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
                // FT-net3 bug-3a: персистим реальное announce-имя (не hex-
                // заглушку), чтобы чат не сбрасывался на hash после рестарта.
                if (ev.appData.isNotBlank()) {
                    contactStore.setCachedName(ev.destinationHashHex, ev.appData)
                }
                // MSGR-PROFILE: персистим статус пира из announce (profile-v1).
                // Blank (пир не задал / legacy announce) → setCachedStatus снимет
                // ключ. Читается для показа под именем пира.
                contactStore.setCachedStatus(ev.destinationHashHex, ev.statusText)
                nearbyMap[ev.destinationHashHex] = NearbyPeer(ev.destinationHashHex, name)
                chatMap.putIfAbsent(
                    ev.destinationHashHex,
                    ChatPreview(ev.destinationHashHex, name, "", 0L, 0),
                )
                publish()
                // SCRSEC-2 A (robustness, advisor#4): policy = persistent intent,
                // не volatile typing — единичный send на chat-open мог урониться
                // по path-miss. Ре-шлём, когда путь к АКТИВНОМУ чат-пиру разрешился
                // (announce). Иначе «включил A, собеседник всё равно скринит».
                if (ev.destinationHashHex == activeChatPeer) {
                    sendScreenPolicyTo(ev.destinationHashHex)
                }
                ev.endpoint?.let { onEndpointHint(it) }
            }
            is NodeEvent.LxmfReceived -> {
                // MSGR-BLOCK: входящий от заблокированного — decrypt уже
                // произошёл (core-level), но в UI не пробрасываем (msgMap/
                // chatMap не меняем; AnnounceReceived не блокируется,
                // т.к. nearby-видимость отдельно от чата).
                if (_state.value.blocked.contains(ev.sourceHashHex)) return
                val now = System.currentTimeMillis()
                val list = msgMap.getOrPut(ev.sourceHashHex) { mutableListOf() }
                list.add(
                    ChatMsg(
                        id = "rx-$now-${list.size}",
                        mine = false,
                        text = ev.content,
                        timeMs = now,
                        verified = ev.verified,
                        // R3: цитата из wire fields[0xFD]["min:reply"]
                        // (R2 decode → FFI). Уже ≤120 char (Rust cap).
                        replyQuote = ev.replyQuote,
                        // R4c: изображение из wire fields[0x06]
                        // (R4b decode → FFI Attachment). name = тип.
                        imageBytes = ev.image?.bytes,
                        imageType = ev.image?.name,
                        // R4d: файл из wire fields[0x05] (берём первый;
                        // wire-список поддержан, UX — один файл).
                        fileName = ev.files.firstOrNull()?.name,
                        fileBytes = ev.files.firstOrNull()?.bytes,
                        // MSGR-REACT (v9): sender-set wire-timestamp — UI
                        // нужен как target_ts для react(). Identical с
                        // store.inbox.lxmf_timestamp_f64 (handlers пишут
                        // тот же ev.timestampUnix).
                        lxmfTimestampF64 = ev.timestampUnix,
                        // MSGR-ATTACH-progress receiver-bar: rhash тянем
                        // только для Resource-path (крупное вложение). UI
                        // матчит против `ui.receiveProgress[rhashHex]` для
                        // отрисовки прогресс-бара на не-mine bubble.
                        rhashHex = ev.resourceRhashHex,
                        // UX-D-3: ретранслированный путь — Bubble рисует
                        // «↔↔» иконку. Источник = `DataPacket.hops > 0` на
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
                    // FT-net4 bug-4: сообщение в ОТКРЫТЫЙ чат уже прочитано —
                    // не копим unread (markRead отрабатывал только на входе
                    // в чат, и счётчик в Chats висел до повторного открытия).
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
                // MSGR-ATTACH-progress: убираем progress на финальный
                // Delivered/Failed (Sending → progress продолжает
                // прогрессировать через ResourceSendProgress events).
                _state.update { NodeStateReducer.applySendReceiptProgress(it, ev) }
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
                // MSGR-ATTACH-progress-rx: progress >= 1.0 → следующее
                // событие LxmfReceived принесёт payload, placeholder уже
                // больше не нужен. Clear ту же запись (mirror Delivered
                // для sender-side). Иначе апдейт прогресса.
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.OutboxLxmfTimestampSet -> {
                // MSGR-REACT fresh-outbox-ts fix: Rust сообщает exact
                // wire-ts свежеотправленной outbox-строки → патчим
                // ChatMsg.lxmfTimestampF64 по send_id. После этого React
                // на свежее outbox (peer→моё И self-react) работает
                // live, без рестарта app + loadHistory.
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
                // MSGR-REACT: lookup msg по точному lxmf_timestamp_f64 ==
                // target_ts (sender-set wire-ts identical на обоих
                // концах). Side определяет slot: Mine = текущее
                // устройство, Theirs = peer. emoji="" ⇒ clear slot.
                val list = msgMap[ev.peerHashHex] ?: return
                val updated = NodeStateReducer.applyReaction(list, ev.targetTsF64, ev.side, ev.emoji)
                if (updated === list) return // target не найден (legacy/pre-v8 либо ещё не в msgMap)
                msgMap[ev.peerHashHex] = updated.toMutableList()
                publish()
            }
            is NodeEvent.ReadReceiptApplied -> {
                // MSGR-READ: пир прочитал наши сообщения. Точное cmp по
                // lxmf_timestamp_f64 у нас нет в UI — но msgMap отсортирован
                // chronologically-ascending (как и store оrders по
                // lxmf_timestamp), а store маркирует oldest-first
                // (lxmf_ts <= cursor). Идём по тому же ordering и
                // останавливаемся на ev.count → ровно та же граница,
                // что в store (без over-mark последующих in-flight,
                // advisor-catch). loadHistory на рестарте читает store-
                // truth (read_at_ms persisted, v8) — финальная сверка.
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
                // MSGR-EDITDEL: peer редактирует своё ранее присланное → находим
                // ChatMsg по lxmf_timestamp_f64 == target_ts (тот же primitive
                // что REACT), копируем editContent + editAtMs.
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
                // MSGR-TYPING: показываем «X печатает…» 8 секунд; новый
                // event продлевает таймер. State: typingPeers Set<String>.
                _state.update { st ->
                    st.copy(typingPeers = st.typingPeers + ev.peerHashHex)
                }
                val peer = ev.peerHashHex
                val expireAt = System.currentTimeMillis() + TYPING_VISIBLE_MS
                typingExpiresAtMs[peer] = expireAt
                viewModelScope.launch {
                    kotlinx.coroutines.delay(TYPING_VISIBLE_MS)
                    // Если за время delay не пришёл новый typing-marker — скрыть.
                    if ((typingExpiresAtMs[peer] ?: 0) <= System.currentTimeMillis()) {
                        _state.update { st -> st.copy(typingPeers = st.typingPeers - peer) }
                        typingExpiresAtMs.remove(peer)
                    }
                }
            }
            is NodeEvent.ScreenPolicyReceived -> {
                // SCRSEC-2 A: peer прислал свою политику. Persist (sealed) +
                // обновляем set ⇒ ChatScreen с этим пиром пере-вычислит
                // FLAG_SECURE (DisposableEffect keyed на membership в set'е).
                val peer = ev.peerHashHex
                contactStore.setPeerNoScreenshot(peer, ev.noScreenshot)
                // FWD-POLICY: второй флаг того же пакета. Снятие так же
                // обязано доезжать, как и установка (revocation).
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
                // MSGR-PROFILE: фото контакта живёт в его карточке, а не в
                // переписке — persist (sealed) + реактивная карта для UI.
                val peer = ev.peerHashHex
                contactStore.setPeerAvatar(peer, ev.avatar)
                _state.update { st -> st.copy(peerAvatars = st.peerAvatars + (peer to ev.avatar)) }
            }
            is NodeEvent.ScreenshotTaken -> {
                // SCRSEC-2 M3: peer сделал скриншот нашего чата. Вставляем
                // сервис-строку в ленту (verified-only гарантирован SEC-5).
                // Срабатывает лишь когда экран НЕ был заблокирован (A=OFF).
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
                // UI-3: append к posts для этого roster'а. Sender-verify
                // уже сделан Rust-стороной (forge защищён). live-only;
                // R-S4 carry — schema v11 roster_posts.
                _state.update { NodeStateReducer.reduce(it, ev, System.currentTimeMillis()) }
            }
            is NodeEvent.RosterMemberLeft -> {
                // GROUP-leave-wire S3: owner получил уведомление member ушёл.
                // Rust уже выполнил roster_remove_member; UI просто bumps
                // tick'ом чтобы пере-прочитать rosterMembers если открыт.
                _state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterMemberJoined -> {
                // ONBOARD-3: owner проверил join-request по ссылке, Rust уже
                // выполнил roster_add_member. UI bumps tick, как у Left.
                _state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterMemberRemoved -> {
                // GROUP-remove-wire S3: я-другой-member, owner удалил кого-то.
                // Rust выполнил roster_remove_member. UI bumps tick.
                _state.update { st -> st.copy(rostersChangedTick = st.rostersChangedTick + 1) }
                refreshRosters()
            }
            is NodeEvent.RosterRemovedSelf -> {
                // GROUP-remove-wire S3: меня удалили из roster. Rust выполнил
                // roster_delete локально. UI должен pop'ить экран если он
                // открыт с этим rosterIdHex; список rosters перерисуется
                // по tick'у.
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
                // F11-S4: owner после createGroup ИЛИ welcomed после kp_resp.
                // Дискриминатор — `members.len()==1 && me`. См. GroupReducer doc.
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
                        // Idempotent: первый Welcome выставляет ts; повторный (epoch-
                        // resync через ещё один Welcome) НЕ перезаписывает — banner
                        // должен указывать на момент возврата, не на последний Welcome.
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
                // Self-фильтр на caller-уровне: F6 эмит GroupMemberAdded ТОЛЬКО
                // для новоприсоединившихся, ≠ нас. Если Rust когда-то нарушит
                // инвариант — GroupReducer hard-fail'ит, что лучше silent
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
                // Pending kp_req TTL=1h истёк (offline / path-miss / refusal).
                // store не трогаем (member никогда не был в knownMembers);
                // выставляем UI-chip "не удалось пригласить" через state.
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
                // receiver-side подтверждение продвижения к новой epoch.
                // UI-эффекта пока нет (member-diff = F9 carry); event служит
                // для diagnostics/logging.
                Timber.d(
                    "GroupCommitApplied gid=%s epoch=%d",
                    ev.groupIdHex, ev.newEpoch.toLong(),
                )
            }
            is NodeEvent.GroupMessageReceived -> {
                // F11-S5: append входящее сообщение в groupMessages.
                // Plaintext UTF-8; gid lowercase для совместимости с UI-ключами.
                val gid = ev.groupIdHex.lowercase()
                val text = ev.plaintext.toString(Charsets.UTF_8)
                val msg = GroupMsg(
                    id = "grx-${System.currentTimeMillis()}-${java.util.UUID.randomUUID()}",
                    mine = false,
                    senderHex = ev.senderHex.lowercase(),
                    text = text,
                    timeMs = System.currentTimeMillis(),
                )
                _state.update { st ->
                    val current = st.groupMessages[gid] ?: emptyList()
                    val updated = st.groupMessages.toMutableMap()
                    updated[gid] = current + msg
                    st.copy(groupMessages = updated)
                }
            }
            is NodeEvent.GroupMemberRemoved -> {
                // F8 S4: owner-side эмит — кто-то удалён из группы. Сбрасываем
                // его из knownMembers + refresh.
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
                // F8 S4: self-leave подтверждение от Rust. Чистим store
                // + state.groupMessages + groupRejoinAt для gid. UI
                // (GroupChatScreen) делает nav-back через свой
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
                // F8 S4: hint от уходящего члена (member_identity_hash —
                // identity hash, не LXMF dest_hash). MVP: лог + ничего
                // store не трогаем (epoch остальных НЕ продвинут авто-
                // матически; нужен owner-driven Remove). Carry: UI prompt
                // для owner'а на ручной remove.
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
                // F9 S3: нас выкинули из группы (min:mls_kicked от owner'а).
                // Rust уже сделал leave_group tombstone (blob=&[], prev=true);
                // UI чистит GroupStore + groupMessages + rejoin-ts + blocked-set.
                // GroupChatScreen pop'ается через LaunchedEffect(state.groups).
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
                // F10 S2: AddGroupMember был отбит admin-block check'ом на send-
                // side. UI-эффект: лог + (carry) chip «Y заблокирован, нельзя
                // пригласить» — добавляется в groupMemberInviteFailed (тот же
                // chip-канал) для visual feedback. Член НЕ был добавлен.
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
                // F10 S4b: Rust сгенерил token; собираем min://invite URL для QR.
                val gid = ev.groupIdHex.lowercase()
                val me = myDestHashHex
                if (me == null) {
                    Timber.w("InviteTokenGenerated arrived before myDestHashHex loaded")
                    return
                }
                val url = InviteUri.build(
                    groupIdHex = gid,
                    inviterHashHex = me,
                    // `GROUP-FABRICATED-IN-OWNERS-NAME`: ключ подписи приходит
                    // событием. Вывести его из адреса нельзя — адрес его хеш.
                    inviterKeyHex = ev.inviterKeyHex,
                    tokenHex = ev.tokenHex,
                )
                _state.update { st ->
                    st.copy(groupInviteUrls = st.groupInviteUrls + (gid to url))
                }
            }
            is NodeEvent.QrInviteAccepted -> {
                // F10 S4b: owner-side notification. UI rarely shows этот хинт;
                // member-list пополнится через обычный GroupMemberAdded.
                Timber.d(
                    "QrInviteAccepted gid=%s scanner=%s",
                    ev.groupIdHex,
                    ev.scannerDestHashHex,
                )
            }
            is NodeEvent.GroupRolesSnapshot -> {
                // GROUP-ROLES S7: snapshot авторитетных ролей (ответ на
                // loadGroupRoles). Перезаписываем per-group карту целиком +
                // openness. Self-роль синхронизируем в GroupStore (snapshot
                // включает наш dest), чтобы groupRole() оставался авторитетным.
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
                // GROUP-ROLES S3/S4: инкрементальная дельта роли участника
                // (применённый коммит реестра ролей). Обновляем карту; если
                // сменилась НАША роль — пишем в GroupStore + refreshGroups
                // (главный экран показывает свою роль на group-чипе).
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
                // A-S1-S4b: responder обнаружил drift MLS-эпох через restore-LR.
                // Поднимаем глобальный prompt; user решает Reset (resetRatchet)
                // или отмену. Перезаписываем единственный slot — последний
                // detected важнее (один диалог за раз, не очередь).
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
     * MSGR-EDITDEL B5: запросить edit нашего исходящего сообщения.
     * Local-echo apply'ит editContent/editAtMs в msgMap СРАЗУ (как Telegram —
     * мгновенный визуальный отклик), Rust фоном делает self-apply outbox
     * + fan-out meta-msg peer'у. `lxmfTimestampF64` — identifier из
     * ChatMsg; null ⇒ legacy/pre-v8 строка, ничего не делаем.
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
     * MSGR-TYPING: пнуть пиру typing-marker с send-side debounce.
     * Вызывается из ChatScreen на каждый onValueChange(draft); отправит
     * marker не чаще [TYPING_SEND_DEBOUNCE_MS]. fire-and-forget; failure
     * silently dropped (NotRunning / no-path = typing невидим).
     */
    fun sendTyping(peerHashHex: String) {
        val now = System.currentTimeMillis()
        val last = lastTypingSentMs[peerHashHex] ?: 0L
        // Единица 14: тумблер «неписалка». Гейт стоит здесь, а не в core —
        // как у отметок о прочтении: не отправить надёжнее, чем отправить и
        // просить получателя не показывать. Решение — чистая функция, чтобы
        // обе руки замера считались тестом, а не глазами на устройстве.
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
     * SCRSEC-2 A: ChatScreen открыт. Запоминаем активного пира (для
     * announce-resend) и сразу шлём ему текущее состояние тогла A. Если пути
     * нет — silent drop в node.rs; resend придёт на AnnounceReceived.
     */
    fun onChatOpened(peerHashHex: String) {
        activeChatPeer = peerHashHex
        // SCRSEC-2 fail-secure (advisor#1): подтянуть ПЕРСИСТЕНТНУЮ политику
        // пира в реактивный set. История могла не содержать пира (policy
        // приходит на chat-open, до обмена сообщениями) или быть обрезана
        // HISTORY_LIMIT ⇒ history-гидрация его пропустит, и экран открылся бы
        // НЕзащищённым до live re-send. Set — источник для revocation (live
        // min:noss=false удаляет и из set, и из persisted), поэтому корректно.
        if (contactStore.peerNoScreenshot(peerHashHex)) {
            _state.update { it.copy(noScreenshotPeers = it.noScreenshotPeers + peerHashHex) }
        }
        // FWD-POLICY: тот же довод, что выше — до live-пакета решение
        // принимается по persisted-метке.
        if (contactStore.peerNoForward(peerHashHex)) {
            _state.update { it.copy(noForwardPeers = it.noForwardPeers + peerHashHex) }
        }
        sendScreenPolicyTo(peerHashHex)
        sendMyAvatarTo(peerHashHex)
    }

    /** SCRSEC-2 A: ChatScreen закрыт — снять активного пира. */
    fun onChatClosed(peerHashHex: String) {
        if (activeChatPeer == peerHashHex) activeChatPeer = null
    }

    /**
     * SCRSEC-2 A: послать пиру текущее состояние тогла A ([MinApp.askNoScreenshot]).
     * `true` ⇒ просим его Min поставить FLAG_SECURE на экран нашего чата;
     * `false` ⇒ снять. HIT-only opportunistic; failure silently dropped.
     */
    private fun sendScreenPolicyTo(peerHashHex: String) {
        val app = getApplication<MinApp>()
        val ask = app.askNoScreenshot
        // FWD-POLICY (единица 15): второй флаг едет ТЕМ ЖЕ пакетом — политика
        // чата одна, а два пакета на каждое открытие чата стоили бы вдвое
        // дороже ни за что.
        val askNoFwd = app.askNoForward
        val nodeApi = app.nodeRepository
        viewModelScope.launchFfi("sendScreenPolicy") {
            nodeApi.sendScreenPolicy(peerHashHex, ask, askNoFwd)
        }
    }

    /**
     * MSGR-PROFILE (единица 16): послать пиру свой микро-аватар на открытии
     * чата (та же точка, что политика чата). Фото нет — не шлём ничего:
     * пустой аватар и отсутствие аватара это одно состояние, и заводить для
     * него пакет незачем. Узел сам отбросит перебор потолка (громкий warn),
     * но сюда байты приходят уже сжатыми под тот же потолок.
     */
    private fun sendMyAvatarTo(peerHashHex: String) {
        val bytes = getApplication<MinApp>().myAvatarBytes() ?: return
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendAvatar") { nodeApi.sendAvatar(peerHashHex, bytes) }
    }

    /**
     * SCRSEC-2 M3: уведомить пира, что я сделал скриншот нашего чата
     * (`min:ss_taken`). Вызывается из ChatScreen по ScreenCaptureCallback.
     * HIT-only opportunistic; failure silently dropped.
     */
    fun sendScreenshotTaken(peerHashHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendScreenshotTaken") {
            nodeApi.sendScreenshotTaken(peerHashHex)
        }
    }

    /**
     * GROUP-leave-wire S3: послать owner'у roster'а R сигнал «я выхожу»
     * ПЕРЕД локальным roster_delete. fire-and-forget; failure silently
     * dropped (HIT-only opportunistic — owner может пропустить, но это
     * volatile membership-sync, не critical-path).
     */
    fun sendRosterLeave(ownerHashHex: String, rosterIdHex: String) {
        val nodeApi = getApplication<MinApp>().nodeRepository
        viewModelScope.launchFfi("sendRosterLeave") {
            nodeApi.sendRosterLeave(ownerHashHex, rosterIdHex)
        }
    }

    /**
     * GROUP-remove-wire S3: owner посылает сигнал «member M удалён из
     * roster R» ПОСЛЕ локального roster_remove_member. Ядро шлёт две
     * нотификации: исключённому (HIT-only) и fan-out'ом остальным членам
     * по roster'у (`ROSTER-REMOVE-NO-FANOUT` закрыт).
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

    /** MSGR-EDITDEL B5: запросить delete нашего исходящего сообщения. */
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
     * UI-4 / R-S4: hydrate channel-posts из `roster_posts` БД при открытии
     * экрана RosterViewScreen. Идемпотент: повторный вызов перезаписывает
     * map-entry (не дублирует) — порядок ASC уже отсортирован Rust-стороной.
     * Live posts продолжают аппендиться через `reduce(ChannelPostReceived)`.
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
                    // G-S1 carry: rel_from attribution в БД не persist'нут
                    // (отдельная колонка roster_posts.rel_from_hex = TODO).
                    relayedFromHex = null,
                )
            }
            _state.update { st ->
                st.copy(channelPosts = st.channelPosts + (rosterIdHex to mapped))
            }
        }
    }

    /**
     * UI-3: запостить в канал/группу (owner-only — Rust перепроверит).
     * Live-эхо: оптимистичный append в channelPosts ДО ответа Rust
     * (owner-flow: успешный fan-out обычно через 100мс; пользователь
     * видит свой пост мгновенно, как Telegram).
     */
    fun postChannel(rosterIdHex: String, content: String) {
        if (content.isBlank()) return
        val identity = getApplication<MinApp>().activeIdentity ?: return
        val nodeApi = getApplication<MinApp>().nodeRepository
        val now = System.currentTimeMillis()
        // Local-echo: используем плейсхолдер для sourceHash до получения
        // реального события (которое НЕ пройдёт fan-out себе — owner НЕ
        // в recipient-list). Простая UX: показать сразу.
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
        // HUNT-C5-residual: НЕ fire-and-forget — ловим outcome fan-out'а.
        // Точечный `skippedMembers` больше не помечаем на посте
        // (CHANNEL-POST-UNDELIVERED-MEANS-NOT-QUEUED, решение автора
        // 2026-09-14). Тотальный провал = FfiException → `sendFailed`
        // (узел перегружен, повтор).
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nodeApi.rosterPost(identity, rosterIdHex, content) }
                .onFailure { e ->
                    Timber.w(e, "rosterPost failed")
                    updateChannelPost(rosterIdHex, postId) { it.copy(sendFailed = true) }
                }
        }
    }

    /** HUNT-C5-residual: точечно обновить свой channel-post по id (delivery-статус). */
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
        // MSGR-ATTACH R4c (P1): изображение `(тип, байты)`. Малое
        // едет opportunistic (R4b); большое → честный FAILED
        // (Resource-over-Link = R4b-integ carry). Отправка с пустым
        // text разрешена если есть вложение.
        image: Pair<String, ByteArray>? = null,
        // MSGR-FILE R4d (P2): файл `(имя, байты)` → FIELD_0x05.
        file: Pair<String, ByteArray>? = null,
    ) {
        if (content.isBlank() && image == null && file == null) return
        // Единая точка усечения цитаты (R3): локальный пузырь == wire
        // == декод получателя. Усечение по code points (НЕ UTF-16
        // Char) — иначе mid-surrogate split → UniFFI заменит непарный
        // surrogate на U+FFFD → расхождение sender↔wire на 1 символ.
        val quote = reply?.takeCodePoints(MAX_REPLY_CHARS)?.takeIf { it.isNotBlank() }
        val now = System.currentTimeMillis()
        // Локальный send_id отдаём в FFI как sendIdHint: Rust берёт его
        // канонически (lib.rs: send_id = send_id_hint.unwrap_or_else(...)),
        // поэтому SendReceipt(Queued/Sending) коррелирует даже если придёт
        // раньше возврата suspend sendLxmf. id == sendId → стабильный Compose
        // key (без re-mount пузыря при reconcile).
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
        // E1b-UI: per-chat TTL из sealed-prefs (contact.<hash>.ttl_s).
        // null = выкл → сообщение не истекает (как было). >0 → min-node
        // ставит outbox.expires_at_ms = created_at + ttl (E1b-node-2),
        // node_loop sweep удалит (E1b-node-1). Scope E1: своя копия
        // (from-send); копия получателя — E2 (LXMF-wire fields[0xFD]).
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        viewModelScope.launch {
            // R3: цитата (если есть) уходит в wire fields[0xFD]["min:reply"]
            // через R2-проводку; уже усечена до MAX_REPLY_CHARS.
            val img = image?.let { (type, bytes) -> Attachment(type, bytes) }
            val fls = file?.let { (name, bytes) -> listOf(Attachment(name, bytes)) }
                ?: emptyList()
            // PROD-ANDROID-CONC: блокирующий UniFFI-вызов — на IO; onFailure
            // (markFailed мутирует msgMap) остаётся на Main (launch без диспетчера).
            runCatching {
                withContext(Dispatchers.IO) {
                    binder.nodeRepository.sendLxmf(
                        sendId, peerHashHex, "", content, ttlSecs, quote, img, fls,
                    )
                }
            }
                .onFailure { e ->
                    // SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: `NotRunning` = не
                    // включён ни один транспорт, узла нет, и командный путь
                    // отказывает ДО записи в БД. Раньше на этом написанное
                    // пропадало насовсем, хотя пузырь обещал «уйдёт позже».
                    // Кладём в очередь ожидания store-direct тем же `sendId`
                    // и говорим об этом честно — пузырь не «в пути».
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
     * SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: положить сообщение в очередь
     * «ждёт транспорта».
     *
     * Путь НЕ через сервис: узла нет, а `nodeApi` — app-scoped и пишет в
     * `messages.db` напрямую (как `savedAdd`). Узел разберёт очередь сам на
     * ближайшем старте, поэтому `sendId` тот же — пузырь не раздваивается, а
     * будущие `SendReceipt` попадут в него же.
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
     * Единица 12 («Избранное»): сохранить заметку себе.
     *
     * Путь НЕ через [send]: заметка не адресована никому и по проводу не
     * едет, а главное — она обязана сохраняться при выключенном транспорте,
     * когда узел не запущен и командная запись до БД не доходит вовсе
     * (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`). Поэтому store-direct
     * `savedAdd`, а после — перечитать историю, чтобы заметка появилась в
     * ленте тем же путём, что и всё остальное.
     */
    fun saveNote(text: String) {
        if (text.isBlank()) return
        val identity = getApplication<MinApp>().activeIdentity ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val api = getApplication<MinApp>().nodeRepository
                    // Адрес берём у Rust'а, а не из [myDestHashHex]: он
                    // приезжает асинхронно и на первой заметке может быть
                    // пуст, а промахнуться адресом = увести заметку в чат,
                    // которого на экране нет.
                    api.savedAdd(identity, text) to api.savedChatHash(identity)
                }
            }
                .onSuccess { (sendId, me) ->
                    // Дописываем в ленту руками — как [send]. Повторный
                    // `loadHistory()` тут нельзя: он не чистит `msgMap`, а
                    // дописывает, то есть удвоил бы всю переписку.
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

    /** Единица 12: удалить заметку «Избранного» по её `sendId`. */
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
     * MSGR-READ: пользователь открыл чат с peer'ом → послать read-receipt.
     * FFI сам достанет cursor (MAX lxmf_timestamp_f64 из inbox по peer'у)
     * и пошлёт opportunistic empty-content LXMF. NotRunning / inbox пуст
     * ⇒ silent no-op (UX не теряет).
     */
    fun markChatRead(peerHashHex: String) {
        val binder = AppContainer.binder.value ?: return
        val identity = getApplication<MinApp>().activeIdentity ?: return
        // MSGR-DELIVERY: тумблер «Отметки о прочтении» (default ON). Гейт стоит
        // здесь, а не в core: не отправить — надёжнее, чем отправить и просить
        // получателя не показывать.
        //
        // Входящие отметки по-прежнему ПРИНИМАЮТСЯ всегда — гасится только их
        // показ, в `ChatScreen` (READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS). Разница
        // существенная: приняв, мы сохраняем факт в истории и можем показать
        // его, если человек вернёт тумблер; отказавшись принимать, потеряли бы
        // безвозвратно. Подпись тумблера обещает «не увидите», а не «не
        // сохраним», и обещано ровно то, что делается.
        if (!getApplication<MinApp>().sendReadReceipts) return
        // PROD-ANDROID-CONC: метаданный fire-and-forget UniFFI-вызов → IO.
        viewModelScope.launchFfi("markChatRead") {
            binder.nodeRepository.markChatRead(identity, peerHashHex)
        }
    }

    /**
     * MSGR-REACT: отправить emoji-реакцию на сообщение `targetTs` пира.
     * `emoji=""` ⇒ unreact (clear). Local-echo делается в node_loop
     * синхронно (UI получит `ReactionApplied{side=Mine}` мгновенно),
     * wire идёт opportunistic. `targetTs` берётся из `ChatMsg.
     * lxmfTimestampF64` — null ⇒ legacy/pre-v8, реагировать нельзя
     * (caller обязан проверить до вызова, UI заглушит menu-item).
     */
    fun react(peerHashHex: String, targetTs: Double, emoji: String) {
        val binder = AppContainer.binder.value ?: return
        // PROD-ANDROID-CONC: fire-and-forget UniFFI-вызов → IO.
        viewModelScope.launchFfi("react") {
            binder.nodeRepository.sendReaction(peerHashHex, targetTs, emoji)
        }
    }

    /**
     * A-S4d: инициировать PQXDH→MLS secure session к пиру. Идемпотентно
     * (повторный вызов при уже Established или Pending = no-op в core).
     * Завершение приходит через `SecureSessionEstablished` (зелёный shield)
     * или `SecureSessionFailed` (toast через `state.error`).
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
        // PROD-ANDROID-CONC: UniFFI на IO; onFailure трогает только _state (атомарно).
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
     * FT-1: bootstrap identity-обмена при добавлении контакта через QR.
     * QR несёт только dest_hash (без pub-ключа), поэтому core делает
     * self-announce (peer выучит наш pub-key → сможет верифицировать наши
     * входящие) + PathRequest (мы выучим path/identity peer'а). Без этого
     * первое сообщение QR-контакту парк'ится в MISS до периодического
     * announce-тика. Fire-and-forget: ошибки — не fatal (повторный тик/
     * PathRequest из send-пути всё равно резолвят); silent no-op если
     * сервис ещё подключается.
     */
    fun resolveContact(peerHashHex: String) {
        val binder = AppContainer.binder.value ?: return
        // PROD-ANDROID-CONC: fire-and-forget UniFFI-вызов → IO.
        viewModelScope.launchFfi("resolveContact") {
            binder.nodeRepository.resolveContact(peerHashHex)
        }
    }

    /**
     * A-S4d: отправить LXMF поверх Established secure session (MLS-encrypt).
     * Если session не Established ⇒ core эмитит SendReceipt.Failed
     * (caller увидит как обычный fail через reduce). UX-инвариант: вызывать
     * только когда state.secureSessions contains peerHashHex.
     */
    fun sendSecure(peerHashHex: String, content: String, reply: String? = null) {
        if (content.isBlank()) return
        // PQ-BODY-1 P1a: паритет secure-пути с opportunistic `send` по
        // reply/ttl (core строит тот же LXMF-wire). Вложения UI в secure-
        // путь не маршрутизирует — они остаются на opportunistic `send`.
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
        // E1b-UI: per-chat TTL из sealed-prefs (mirror `send`); secure-путь
        // строит идентичный own-copy expiry (SendLxmfSecure.ttl_secs).
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        viewModelScope.launch {
            // PROD-ANDROID-CONC: блокирующий UniFFI — на IO; onFailure (markFailed
            // мутирует msgMap) остаётся на Main (launch без диспетчера).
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

    /** SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: пузырь «ждёт сети». */
    private fun markAwaitingTransport(peerHashHex: String, sendId: String) {
        val list = msgMap[peerHashHex] ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.AWAITING_TRANSPORT)
        publish()
    }

    /**
     * MSGR-DELIVERY: повтор недоставленного сообщения.
     *
     * Воскрешает существующую строку очереди в core (тот же `send_id`), а не
     * шлёт копию. Раньше здесь звался `send()` — то есть повтор secure-
     * сообщения молча уходил opportunistic-путём, понижая транспорт; а пузырь
     * удалялся и пересоздавался, теряя место в истории. Вложения тоже больше
     * не теряются: их байты лежат в строке, пересобирать их из UI не нужно.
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
     * ANDROID-TCP-CLIENT: подключиться к узлу по host:port исходящим
     * персистентным TCP-клиентом. Раньше звали `startClient` напрямую через
     * binder — это работало, но TCP-режим не персистился: его не пере-армировал
     * START_STICKY-рестарт сервиса (only wifi/ble), и он терялся при следующем
     * флипе wifi/ble (bare-stop узла). Теперь идём тем же путём, что
     * [setTransport]: ACTION_SET_TRANSPORT с EXTRA_TCP_NODES → [MinService]
     * персистит tcpOn + activeNodes и применяет режим в FGS (вместе
     * с wifi/ble, переживает рестарт). Liveness/ошибка — через events/лог
     * (mirror тогглов); optimistic-state ставим сразу.
     */
    fun connect(entry: String) {
        // ANDROID-TCP-CLIENT (additive): TCP подключается ПОВЕРХ текущих
        // wifi/ble (один node_loop через start_combined) — не гасит mesh.
        // The node joins the active set, the others stay; `entry`
        // is the saved link or host:port, its `id` goes along with it.
        val s = _state.value
        if (entry in s.activeNodes) return
        applyTransportIntent(wifi = s.wifiOn, ble = s.bleOn, tcpNodes = s.activeNodes + entry)
    }

    /**
     * ANDROID-TCP-CLIENT (additive): единая точка отправки целевого НАБОРА
     * транспортов в [MinService]. VM шлёт ПОЛНУЮ комбинацию (wifi/ble/tcp),
     * сервис — stateless-зеркало (персистит набор + start_combined в одном
     * node_loop). `device` (имя Wi-Fi-интерфейса) деривим на IO (NetworkInterface
     * — потенциально блокирующий syscall, иначе ANR). Optimistic-state ставим
     * сразу; liveness/ошибка прилетит через events/лог.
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
            // MulticastLock держит MinService (FGS), не эта VM (FT-net2).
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
     * FT-net bug-2: независимое вкл/выкл транспортов Wi-Fi и BLE. Любая
     * комбинация (off/wifi/ble/both) уходит в [MinService] через
     * [MinService.ACTION_SET_TRANSPORT]; сервис (владелец [BleRadioManager],
     * живёт в FGS) делает bare-stop текущего режима и старт целевого —
     * один FFI node_loop за раз (start_combined с флагами tcp/wifi/ble).
     *
     * Multicast-lock держим здесь (process-global; Wi-Fi link-local
     * multicast иначе аппаратно фильтруется Wi-Fi чипом без удержанного
     * [WifiManager.MulticastLock]): берём когда wifi в целевом наборе,
     * отпускаем когда wifi из него уходит. Liveness придёт через events;
     * ставим optimistic-state.
     */
    fun setTransport(wifi: Boolean, ble: Boolean) {
        // FT-net bug-2 / ANDROID-TCP-CLIENT (additive): тоггл Wi-Fi/BLE СОХРАНЯЕТ
        // текущий TCP-режим (все три в одном node_loop). All active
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
        // ANDROID-TCP-CLIENT (additive): «отключить узел» = снять ТОЛЬКО этот
        // TCP-узел (the other active nodes stay); wifi/ble (если
        // включены) продолжают работать в том же node_loop. Полную комбинацию
        // пере-применяет [applyTransportIntent] через bare-stop+restart сервиса
        // (владелец BleRadioManager/MulticastLock).
        val s = _state.value
        val left = s.activeNodes - entry
        applyTransportIntent(wifi = s.wifiOn, ble = s.bleOn, tcpNodes = left)
        // Если после снятия не осталось ни одного транспорта — узел встаёт,
        // announce-список устаревает: чистим (как прежний полный teardown).
        // chatMap/msgMap НЕ трогаем — переписка персистентна.
        if (!s.wifiOn && !s.bleOn && left.isEmpty()) {
            nearbyMap.clear()
            _state.update {
                it.copy(running = false, peers = emptySet(), nearby = emptyList())
            }
        }
    }

    private companion object {
        const val HISTORY_LIMIT = 500u
        // MSGR-SEARCH: кап на число совпадений глобального поиска (свежие-первыми).
        const val SEARCH_LIMIT = 200u
        // UI-4 / R-S4: cap на single-roster history hydrate (zip с RAM
        // буфером ChannelPost; больше — пользователь scroll'ит вниз).
        const val ROSTER_POSTS_LIMIT = 200

        // MSGR-REPLY R3: зеркало Rust `MAX_REPLY_CHARS` (min-lxmf
        // encode_payload — `s.chars().take(120)`, char-safe). Усечение
        // в одной точке (send) → локальный пузырь == wire == пузырь
        // получателя (честная симметрия, как E3 honest-boundary).
        const val MAX_REPLY_CHARS = 120

        // MSGR-TYPING:
        // - Send-side debounce: не чаще одного marker'а в 5 секунд per peer
        //   (пользователь печатает = много keystrokes; wire — мало).
        // - Receive-side visibility: индикатор «X печатает…» виден 8 сек
        //   после последнего marker'а (>5s send-interval ⇒ запас 3s на
        //   сетевую задержку, чтобы не моргать).
        const val TYPING_SEND_DEBOUNCE_MS = 5_000L
        const val TYPING_VISIBLE_MS = 8_000L

        // UX-bug-2: TTL для persisted pendingCreateNames. После рестарта
        // entries старше cutoff удаляются — Rust-сторона после своего
        // рестарта не помнит pending create-request, и сохранённое имя
        // может ошибочно прилипнуть к будущему unrelated owner-эвенту.
        // 5 минут = balance: достаточно для обычного process-restart cycle,
        // мало для случайного misalignment'а.
        const val PENDING_NAME_MAX_AGE_MS = 5 * 60 * 1000L

        // TASK-246: how long an invite to a private channel admits.
        const val CHANNEL_INVITE_VALID_SECS: ULong = 604_800uL // seven days
    }
}

/**
 * FFI [uniffi.min_ffi.MsgStatus] → UI [MsgStatus]. Top-level `internal` (не
 * метод) — чистая, тестируется без конструирования VM (M5 seam, zero-behavior).
 */
internal fun mapStatus(s: uniffi.min_ffi.MsgStatus): MsgStatus = when (s) {
    uniffi.min_ffi.MsgStatus.SENDING -> MsgStatus.SENDING
    // PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF: конверт лежит на
    // propagation-ноде, адресат его ещё не получал ⇒ НЕ DELIVERED.
    // UI-STORED-ON-NODE-GLYPH: и не SENDING — у состояния теперь свой глиф.
    // Сводить его к «в пути» значило скрывать от пользователя ровно ту
    // разницу, которую Rust честно доносил: письмо уже не у нас.
    uniffi.min_ffi.MsgStatus.STORED_ON_NODE -> MsgStatus.STORED_ON_NODE
    uniffi.min_ffi.MsgStatus.DELIVERED -> MsgStatus.DELIVERED
    uniffi.min_ffi.MsgStatus.FAILED -> MsgStatus.FAILED
    // Единица 12: заметка «Избранного». Своё значение, а не DELIVERED —
    // доставки не было, и пузырь обязан промолчать (см. Bubble).
    uniffi.min_ffi.MsgStatus.LOCAL -> MsgStatus.LOCAL
    // SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: написано при выключенных
    // транспортах, ждёт их включения. Статус строки в БД, а не живое событие.
    uniffi.min_ffi.MsgStatus.AWAITING_TRANSPORT -> MsgStatus.AWAITING_TRANSPORT
    // OFFLINE-WAIT-NOT-DURABLE: адресат недостижим, сдать письмо некому.
    // То же значение, что у живого SendStatus.WaitingForPeer выше, и это
    // намеренно: рисуется оно одинаково, а разница была только в том, что
    // живое событие рестарт не переживало. Теперь переживает — оговорка
    // «в отличие от WAITING» стояла здесь до этой правки и была верна ровно
    // до неё.
    uniffi.min_ffi.MsgStatus.WAITING_FOR_PEER -> MsgStatus.WAITING
}

/**
 * Усечение до `n` Unicode code points — зеркалит Rust
 * `s.chars().take(n)` (min-lxmf encode). НЕ `String.take` (тот режет
 * UTF-16 `Char`-юниты): на surrogate-паре `take` оставил бы непарный
 * surrogate, и UniFFI Kotlin→Rust заменил бы его на U+FFFD → цитата
 * в локальном пузыре разошлась бы с wire/получателем на 1 символ.
 * Так cap-симметрия sender==wire==receiver истинна by construction.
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
