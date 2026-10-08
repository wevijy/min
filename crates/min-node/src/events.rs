// SPDX-License-Identifier: Apache-2.0
//! События, эмитируемые `node_loop` наверх caller'у (CLI или FFI), плюс команды
//! в обратную сторону (`NodeCommand`).
//!
//! `NodeEvent` несёт сырые байты (`Vec<u8>`) — UTF-8 lossy decode делает caller
//! (FFI слой при сериализации в Kotlin `String`).

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use min_lxmf::{EditRef, ReactionRef, RosterRemoveRef};
use min_packet::ProofKind;
use min_store::roster::RosterPolicy;
use min_store::ReactionSide;
use min_transport::TransportAddr;

/// Адресная информация peer'а, привязанная к транспорту (TCP socket, UDP fe80::*).
pub type PeerAddr = TransportAddr;

/// Сторона Link-сессии. Тип один на весь крейт и живёт в [`crate::link_state`]:
/// направленный AAD (WIRE-CRYPTO-2 S4, anti-reflection) обязан считаться по
/// ОДНОЙ роли на обоих слоях — вторая копия разъезжается с первой молча, а
/// цена расхождения — не открывшийся у пира пакет.
pub use crate::link_state::LinkRole;

/// TASK-245: the status of one member's copy of a group message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupCopy {
    /// Went out under the member's pair or in a carrying envelope.
    Sent,
    /// Waits for the member's prekey bundle.
    WaitingForBundle,
    /// The member showed no life; the copy went to a storage node.
    OnNode,
    /// The member proved it.
    Proven,
    /// No queue and no storage node took it.
    Lost,
}

/// Высокоуровневое событие узла.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// Полученный verified announce.
    AnnounceReceived {
        destination_hash: [u8; ADDRESS_LEN],
        /// ANNOUNCE-A5: `Some` только у пира с подтянутым PQ-бандлом — см.
        /// [`AnnounceOutcome::identity_hash`]. Идентификатор пира —
        /// `destination_hash`.
        identity_hash: Option<[u8; ADDRESS_LEN]>,
        /// Reference RNS app_data — обычно имя узла в UTF-8.
        app_data: Vec<u8>,
    },
    /// Полученный LXMF-message (для нас). `verified=true` означает подтверждённую
    /// Ed25519 подпись отправителя через known PathTable.
    LxmfReceived {
        source_hash: [u8; ADDRESS_LEN],
        timestamp: f64,
        title: Vec<u8>,
        content: Vec<u8>,
        verified: bool,
        /// MSGR-REPLY R2: цитата-сниппет из `fields[0xFD]["min:reply"]`
        /// (`None` если нет/не-Min/малформ). Персистится: колонка
        /// `reply_quote` в `inbox` (sealed at rest), пишется на приёме
        /// (`handlers.rs`) ⇒ цитата переживает рестарт.
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: изображение из `fields[0x06]`
        /// `(type, bytes)` (LXMF reserved FIELD_IMAGE). `None` нет.
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE R4b: вложения `fields[0x05]`
        /// `[(filename, bytes), …]` (LXMF FIELD_FILE_ATTACHMENTS).
        files: Vec<(String, Vec<u8>)>,
        /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ сообщение
        /// пришло через Resource-over-Link (крупное вложение); UI матчит
        /// rhash против `NodeEvent::ResourceReceiveProgress.rhash_hex` для
        /// отрисовки прогресс-бара на receiver-side Bubble. `None` ⇒
        /// opportunistic single-packet путь (мелкое/текст).
        resource_rhash_hex: Option<String>,
        /// UX-D-3: пакет шёл через ретрансляторы (transport-level hops > 0).
        /// UI рисует «↔↔» иконку на bubble (Bubble.viaRelay), показывая
        /// что сообщение не direct. Источник = `DataPacket.hops` на
        /// receive-side (opportunistic path). Resource-over-Link сейчас
        /// всегда `false` — задача `UX-D-3-resource-via-relay`
        /// (требует plumb'инга hops через 4 слоя resource-completion).
        via_relay: bool,
    },
    /// MSGR-CHANNEL C-S2: принят channel-post (`fields[0xFD]["min:channel"]`
    /// присутствовал И прошёл sender-verification: `source_hash ==
    /// hash(roster.owner_identity)`). UI рисует post в roster-view
    /// (НЕ в DM-thread). Unverified channel-метки отвергаются (SEC-5
    /// ripple через `LxmfOutcome::from_parsed`). Forge-protection:
    /// атакер не может выдать DM с `min:channel=<id>` за owner-post —
    /// его sig не пройдёт Ed25519-проверку через owner_identity.
    ChannelPostReceived {
        roster_id_hex: String,
        source_hash: [u8; ADDRESS_LEN],
        timestamp: f64,
        content: Vec<u8>,
        /// MSGR-GROUP G-S1: hex Ed25519 pubkey оригинального автора если
        /// post пришёл через owner-relay (member → owner → re-fan). UI
        /// рисует «Bob: hello». `None` для прямых owner-постов / channels.
        relayed_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B3: incoming edit применён к inbox-row (peer
    /// редактирует своё ранее присланное сообщение). UI обновляет text
    /// в Bubble + рисует «(ред.)» лейбл. `count` = число обновлённых
    /// строк (0 = target_ts не нашли / LWW отсёк / deleted-state).
    /// Unverified edit отвергнут на уровне `LxmfOutcome::from_parsed`
    /// (этот event эмитится только после sender-verify).
    EditApplied {
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        new_content: Vec<u8>,
        edit_at_ms: i64,
        count: u64,
    },
    /// MSGR-EDITDEL B3: incoming delete применён к inbox-row. UI заменяет
    /// Bubble на placeholder «(удалено)». `count` 0 = LWW/missing.
    DeleteApplied {
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        deleted_at_ms: i64,
        count: u64,
    },
    /// Peer подключился к транспорту.
    PeerConnected { addr: PeerAddr },
    /// Peer отвалился.
    PeerDisconnected { addr: PeerAddr },
    /// Link-сессия установлена. Emit'ится после `link_registry.insert`,
    /// даже если LP send_to упал — local state считает link активным.
    LinkEstablished { link_id: [u8; 16], role: LinkRole },
    /// G7: initiator успешно идентифицировался через `LINK_IDENTIFY` proof
    /// (signature Ed25519 над `link_id ‖ pubkey64` валидна). Mirror python-rns
    /// `Link.set_remote_identity()`. UI/app может lock'нуть TOFU-binding для
    /// этого link_id (carry — UI-consumer не wired, scope v1 = только emit).
    LinkIdentified {
        link_id: [u8; 16],
        /// X25519_pub(32) ‖ Ed25519_pub(32) инициатора (mirror
        /// `Identity.get_public_key()`).
        pubkey64: [u8; 64],
    },
    /// `LINK-PQ-UPGRADE` (§9): the Link's key is now `base'`, and `peer` —
    /// `dest_R` at I, the initiator's address at R — is proved by Ed25519 and
    /// ML-DSA-65 over the transcript.
    LinkPqUpgraded {
        link_id: [u8; 16],
        peer: [u8; ADDRESS_LEN],
    },
    /// `LINK-PQ-UPGRADE` (§9): an upgrade this node started failed, and the
    /// Link, if there was one, is closed. `link_id` is `None` when the attempt
    /// ended before a Link (`PeerUnknown`, no `LinkProof`).
    LinkPqUpgradeFailed {
        dest_hash: [u8; ADDRESS_LEN],
        link_id: Option<[u8; 16]>,
        reason: crate::link_pq::LinkPqFailure,
    },
    /// `LINK-PQ-UPGRADE` (§9): an upgrade a peer started on a Link to us
    /// failed, and the Link is closed.
    LinkPqInboundUpgradeFailed {
        link_id: [u8; 16],
        reason: crate::link_pq::LinkPqFailure,
    },
    /// A-S4c2: PQXDH→MLS secure session с пиром установлен (1:1). UI рисует
    /// shield-индикатор (A-S4d). `dest_hash` = LXMF dest пира. `role`
    /// Initiator/Responder — кто кому отправил BUNDLE_REQUEST.
    SecureSessionEstablished {
        dest_hash: [u8; ADDRESS_LEN],
        role: LinkRole,
    },
    /// A-S4c2: secure session НЕ установлен (timeout / identity-binding /
    /// MLS-join-error / LP rejected). UI должен снять «устанавливается…»
    /// и оставить shield серым. `reason` — короткая диагностика.
    SecureSessionFailed {
        dest_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// A-S1 S3: responder обнаружил MLS-state drift через restore-LR пира.
    /// Эпохи совпадают, но `state_fingerprint` расходится — типично из-за
    /// orphan Commit'а у одной из сторон. **Silent на wire** (LP НЕ
    /// отправляется); UI должен предложить автору `ResetRatchet` (S4
    /// dialog). `peer_credential_pk` = ключ в `mls_state` пира на нашей
    /// стороне (для адресации reset-команды).
    SessionDesyncDetected {
        peer_credential_pk: Vec<u8>,
        own_epoch: u64,
        peer_epoch: u64,
    },
    /// ANNOUNCE-A3b: PQ-бандл пира получен, проверен против его адреса (S8c)
    /// и привязан к записи о нём — пир перестал быть core-only. Внутреннее
    /// протокольное событие (FFI-зеркала нет): UI про подтяжку ключей знать
    /// не обязан, а A4 по нему поймёт, что отложенную отправку можно двигать.
    PqBundleBound { dest_hash: [u8; ADDRESS_LEN] },
    /// `SIM-FIND-13-S4`: приехала и привязана **часть Б** — статический ML-KEM
    /// пре-ключ. С этого момента пиру можно писать в офлайн (PQ-конверт на
    /// propagation-ноду), а до этого — только пока он на связи.
    ///
    /// Отдельное событие, а не поле в [`NodeEvent::PqBundleBound`], потому что
    /// после деления бандла «знакомство завершено» стало **двухступенчатым**:
    /// часть А делает адрес проверяемым (можно поднимать сессию и писать
    /// присутствующему), часть Б добирается в фоне. Склеить их в один сигнал
    /// значило бы соврать про то, какая половина уже есть.
    PqPrekeyBound { dest_hash: [u8; ADDRESS_LEN] },
    /// ANNOUNCE-A3b: подтяжка бандла не удалась (нет пути/Link не поднялся/
    /// таймаут/бандл отвергнут проверкой). Честный отказ вместо молчания:
    /// без него A4 не смог бы отличить «ключей ещё нет» от «ключей не будет».
    PqBundleFailed {
        dest_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// Прогресс/итог отправки LXMF-сообщения (Stage-4 Phase 3a).
    /// `send_id` совпадает с тем, что вернул `NodeApi::send_lxmf` caller'у.
    /// `Delivered` эмитится **дважды** — отдельно для Packet и Lxmf PROOF,
    /// caller может игнорировать промежуточный Packet-вариант.
    SendReceipt { send_id: String, status: SendStatus },
    /// MSGR-ATTACH-progress: прогресс отправки крупного вложения через
    /// Resource-over-Link (sender-side). `progress ∈ [0.0..1.0]`. Эмитится
    /// после каждого REQ-батча (~30+ part'ов = 1 событие). UI показывает
    /// `LinearProgressIndicator` в Bubble отправителя. **Sender-side only;**
    /// recipient-side progress — `ResourceReceiveProgress` ниже.
    ResourceSendProgress { send_id: String, progress: f32 },
    /// MSGR-ATTACH-progress-rx: прогресс ПРИЁМА крупного вложения через
    /// Resource-over-Link (recipient-side). `progress ∈ [0.0..1.0]`.
    /// Эмитится после каждого продвигающего part'а. У receiver'а нет
    /// send_id (его присвоил отправитель), ключ = `rhash_hex`
    /// (32 байта hex). UI рисует placeholder при первом событии,
    /// удаляет когда LxmfReceived с completed payload приходит.
    ResourceReceiveProgress { rhash_hex: String, progress: f32 },
    /// MSGR-READ: incoming read-receipt применён — UI должен пометить
    /// outbox-сообщения к `peer_hash` с `lxmf_timestamp_f64 <= read_to_f64`
    /// как прочитанные (✓✓ blue). `count` = число помеченных строк
    /// (0 = idempotent re-mark / нет совпадений).
    ReadReceiptApplied {
        peer_hash: [u8; ADDRESS_LEN],
        read_to_f64: f64,
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): emitted right after
    /// `outbox_set_lxmf_timestamp` setter — сообщает UI Rust-exact wire-
    /// timestamp свежеотправленной outbox-строки (UI сам не знает, у
    /// него System.currentTimeMillis() ≠ Rust SystemTime::now() на
    /// миллисекунды). UI патчит `ChatMsg.lxmfTimestampF64` по send_id —
    /// после этого React (mine self-react И peer→моё) работает live
    /// без рестарта. Эмитится из 4 сайтов: HIT send-path (2), MISS-
    /// resume (2); send_id всегда в scope.
    OutboxLxmfTimestampSet { send_id: String, ts_f64: f64 },
    /// MSGR-REACT: реакция применена к outbox/inbox-строке (моей при
    /// local-echo SendReaction OR peer'овой при incoming wire). UI
    /// обновляет реакцию у targeted-msg. `side` = Mine (наша реакция)
    /// либо Theirs (другой стороны). `emoji=""` = unreact (slot
    /// очищен). `count`=0 ⇒ target_ts не найден (legacy NULL ts) —
    /// UI обычно показывает оптимистично, store-side это no-op.
    ReactionApplied {
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        emoji: String,
        side: ReactionSide,
        count: u64,
    },
    /// MSGR-TYPING (meta-LXMF): peer прислал typing-marker. UI должен
    /// показать «X печатает…» на 8 секунд (debounce); каждый новый
    /// TypingReceived продлевает таймер. Verified-only (SEC-5 strip).
    TypingReceived { peer_hash: [u8; ADDRESS_LEN] },
    /// SCRSEC-2 A (screen-policy): peer прислал `min:noss`. `no_screenshot`
    /// = текущее состояние тогла A пира. UI персистит per-conversation и
    /// FLAG_SECURE'ит экран чата с этим пиром. Verified-only (SEC-5 strip).
    ScreenPolicyReceived {
        peer_hash: [u8; ADDRESS_LEN],
        no_screenshot: bool,
        /// FWD-POLICY (единица 15): второй флаг того же policy-сообщения —
        /// «не выноси мои сообщения из чата». Старый клиент ключа не шлёт ⇒
        /// `false` («не просил»), поэтому поле не `Option`.
        no_forward: bool,
    },
    /// SCRSEC-2 уведомление: peer сделал скриншот нашего чата (`min:ss_taken`).
    /// UI показывает строку «N сделал скриншот». Verified-only (SEC-5 strip).
    ScreenshotTaken { peer_hash: [u8; ADDRESS_LEN] },
    /// MSGR-PROFILE (единица 16): peer прислал свой микро-аватар
    /// (`min:avatar`, WebP ≤ `min_lxmf::MAX_AVATAR_BYTES`). UI кладёт его в
    /// карточку контакта и рисует вместо инициала. Verified-only (SEC-5
    /// strip): иначе чужой мог бы подменить фото контакта.
    AvatarReceived {
        peer_hash: [u8; ADDRESS_LEN],
        avatar: Vec<u8>,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool, M4): входящее DM пришло, пока
    /// DEK залочен (приложение свёрнуто), и ушло в sealed spool. Контент НЕ
    /// несём (он доедет в чат на drain после unlock) — только `source_hash`
    /// для нотификации «новое сообщение [от X]». FGS (`MinService`) ловит
    /// это в фоне и постит контент-less уведомление через тот же missed-ID,
    /// что снимается на возврат в foreground. Реальная вставка в inbox +
    /// `LxmfReceived` — на `drain_inbound_spool` (unlock).
    BackgroundMessageSpooled { source_hash: [u8; ADDRESS_LEN] },
    /// GROUP-leave-wire: owner получил от member'а сигнал «я выхожу из
    /// roster R». Sender верифицирован: `member_source_hash` совпадает с
    /// `hash(member_identity)` одного из `roster_list_members(R)`. node.rs
    /// уже выполнил `roster_remove_member`. UI обновляет список members.
    RosterMemberLeft {
        roster_id_hex: String,
        member_source_hash: [u8; ADDRESS_LEN],
    },
    /// `ONBOARD-3` join-wire: owner получил от вступившего по ссылке
    /// join-request с подписью инвайта, проверил её и завёл отправителя
    /// членом (`roster_join::apply_incoming_roster_join` уже выполнил
    /// `roster_add_member`). Подделка / чужой roster / не-owner события не
    /// дают — silent drop, как у `RosterMemberLeft`. UI обновляет список.
    RosterMemberJoined {
        roster_id_hex: String,
        member_source_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-remove-wire: owner roster'а R удалил member M. Этот event
    /// эмитится у member'а **который НЕ был удалён** (другой участник
    /// группы). Sender верифицирован как owner. node.rs уже выполнил
    /// `roster_remove_member`. UI обновляет список. Ветка достижима с
    /// `ROSTER-REMOVE-NO-FANOUT`: owner шлёт нотификацию не только
    /// исключённому, но и остальным членам по `roster_list_members`
    /// (см. `SendRosterRemove`, e2e `roster_remove_fanout_3node.rs`).
    RosterMemberRemoved {
        roster_id_hex: String,
        member_identity_hex: String,
    },
    /// GROUP-remove-wire: меня удалили из roster R. node.rs выполнил
    /// `roster_delete(R)` локально. UI закрывает RosterViewScreen и
    /// скрывает roster из списка. Sender верифицирован как owner.
    RosterRemovedSelf { roster_id_hex: String },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: a roster owner pushed us an
    /// invite (`min:rost_inv`) instead of a QR code or share link. Emitted
    /// only when the LXMF sender is verified (SEC-5), the owner signature
    /// inside the blob checks out (`min_store::roster_invite::parse_invite`),
    /// the sender is the owner named in the blob, and the roster is not held
    /// yet. The store is NOT mutated: membership appears only after an
    /// explicit `NodeApi::roster_accept(invite_bytes)` from the UI, the same
    /// path as a QR invite (`ONBOARD-3`), including the `SendRosterJoin`
    /// round-trip to the owner.
    RosterInviteReceived {
        roster_id_hex: String,
        name: String,
        policy: RosterPolicy,
        invite_bytes: Vec<u8>,
    },
    /// GROUP-FS F4: MLS-группа создана локально (либо через
    /// `NodeCommand::CreateGroup`, либо после успешного
    /// `handle_welcome` от owner'а). `group_id` — `Session::group_id_bytes`
    /// (16-32 байта); `members` — известные на этот момент LXMF dest-хеши
    /// членов (включая нас). На owner'е после create_group `members=[me]`
    /// (без приглашённых); по мере прихода Welcome-ов через kp_resp
    /// дополнительные участники будут отражены в F11 UI через отдельные
    /// member-update event'ы (carry).
    ///
    /// F11-S1: `previous_membership` — sticky-флаг из `mls_groups`.
    /// `true` ⇒ rejoin (мы ранее покидали эту группу, F9 tombstone
    /// сохранил флаг); `false` ⇒ fresh-join. Owner-path всегда `false`
    /// (create_group эмит свежую entry). UI рисует разделитель
    /// «новые сообщения с [welcome arrival ts]» при `true`.
    GroupCreated {
        group_id: Vec<u8>,
        members: Vec<[u8; ADDRESS_LEN]>,
        previous_membership: bool,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a Welcome arrived from someone
    /// no QR pin names, so the node did **not** join. The user is asked, and
    /// this event is the question: it says who actually delivered the
    /// invitation, which group it leads to and whose name it carries.
    ///
    /// `sender` is the SEC-5 verified `source_hash` — `from_parsed` zeroes
    /// `mls_welcome` when the signature does not check out, so an unverified
    /// packet never reaches this path.
    ///
    /// **No notification is raised for this event**, deliberately: the
    /// invitation appears as a row and in a counter, and the notification
    /// stays with invitations accepted by QR. Otherwise a stranger would own
    /// the victim's notification shade for the price of one message.
    ///
    /// Answered by [`NodeCommand::AnswerGroupInvite`]; `GroupCreated` follows
    /// only after a "yes".
    GroupInviteOffered {
        sender: [u8; ADDRESS_LEN],
        group_id: Vec<u8>,
        /// The owner the Welcome's binding claims.
        owner_dest: [u8; ADDRESS_LEN],
        /// Always `true` here: no pin means nothing ties the address in the
        /// binding to the key beside it, so the UI marks the owner as
        /// unverified and keeps the mark for the life of the group.
        owner_unverified: bool,
        /// How many earlier Welcomes from this sender this question replaced
        /// (`UNPINNED_INVITE_PROMPTS_PER_SENDER` = 1).
        superseded: u32,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: invitations from senders the
    /// queue has no room for are not shown at all, and this is the one
    /// aggregate line that says so — `count` distinct senders turned away
    /// inside the current window. The senders themselves are told nothing: a
    /// refusal that answered would confirm the address is live.
    GroupInvitesRefused { count: u64 },
    /// GROUP-FS F4: pending-invite истёк по TTL (1h). Owner отправил
    /// kp_req к будущему члену; KP-ответ за час не пришёл (offline /
    /// path-miss / refusal). UI рисует «не удалось пригласить X».
    GroupMemberInviteFailed {
        group_id: Vec<u8>,
        member_source_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// GROUP-FS F5: входящее application-сообщение группы расшифровано.
    /// `group_id` определяет чат в UI; `sender` = LXMF source_hash
    /// (transport-уровень) — MLS-внутренний sender-verify уже выполнен в
    /// `Session::decrypt`. `plaintext` — UTF-8 байты сообщения. UI рисует
    /// в чате `group_id` от `sender` (member-роль резолвится через roster
    /// в F11).
    GroupMessageReceived {
        group_id: Vec<u8>,
        sender: [u8; ADDRESS_LEN],
        plaintext: Vec<u8>,
    },
    /// GROUP-FS F6 S2: новый член добавлен в существующую группу
    /// (owner-side эмит после успешного `add_member` + fan-out). UI
    /// рисует «X добавил Y». `new_epoch` — текущая epoch после Commit
    /// (для диагностики/F9 rejoin distinction).
    GroupMemberAdded {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
        new_epoch: u64,
    },
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `member_dest_hash` confirmed (via
    /// `min:group_ack`) that it decrypted and applied the Welcome/Commit we
    /// sent it, at `epoch`. This is the second and last of the two UI
    /// states decided 2026-09-14 — "Приглашён" (`GroupMemberAdded`, queued)
    /// → "В группе" (this event), no intermediate state. Subsumes
    /// `GROUP-ADD-MEANS-QUEUED-NOT-JOINED`: `GroupMemberAdded` alone used to
    /// be the only signal and UI read it as "joined", when it only meant
    /// "queued" — this event is the actual join confirmation that was
    /// missing.
    GroupMemberJoinConfirmed {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
        epoch: u64,
    },
    /// GROUP-FS F6 S2: receiver-side эмит после `apply_commit` (existing
    /// member продвинулся к новой epoch). UI рисует «состав группы
    /// обновлён». В F11 разрешается в конкретное событие add/remove
    /// через diff с предыдущим snapshot'ом (F9 carry).
    GroupCommitApplied { group_id: Vec<u8>, new_epoch: u64 },
    /// GROUP-FS F8 S1: член удалён из группы (owner-side эмит после
    /// успешного `remove_member` + Commit fan-out). UI рисует «X удалил
    /// Y». `new_epoch` — текущая epoch после Remove-Commit (mirror
    /// `GroupMemberAdded`). Удалённый сам узнаёт через `apply_commit`
    /// (его MLS-сессия станет inactive — forward-secrecy).
    GroupMemberRemoved {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
        new_epoch: u64,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: `RemoveGroupMember` отказан, состав
    /// группы не изменился.
    ///
    /// До этого события отказ существовал только строчкой `warn!` в логе:
    /// администратор жал «удалить», не происходило ничего, и UI об этом не
    /// узнавал — ни ошибки, ни отката кнопки. Успех уходит наверх
    /// `GroupMemberRemoved`'ом, значит и отказ обязан уходить, иначе UI не
    /// умеет отличить «удаляю» от «не буду».
    ///
    /// `reason` — текст `GroupRegistryError` (человеку), а не код: решения по
    /// нему принимать нельзя, различать случаи следует по варианту ошибки на
    /// Rust-стороне. Практически он один из трёх: credential цели неизвестен
    /// (мы её не приглашали), цель — владелец, цель — мы сами (для себя есть
    /// `LeaveGroup`).
    GroupMemberRemoveFailed {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// GROUP-FS F8 S2: self leaving-эмит после `NodeCommand::LeaveGroup`.
    /// Локальный state группы дропнут (`GroupRegistry.groups.remove` +
    /// `mls_groups.delete`); UI должен убрать чат из списка. После эмита
    /// группа уже unrecoverable локально.
    GroupLeft { group_id: Vec<u8> },
    /// GROUP-FS F8 S2: receiver-side эмит после incoming `min:mls_left`
    /// hint от уходящего члена. UI рисует «X покинул(а) группу».
    /// **НЕ Commit-обработка** — owner может вручную сделать
    /// `RemoveGroupMember` чтобы продвинуть MLS-epoch (carry: либо
    /// auto-Commit в будущем, либо UI prompt'ит на это).
    ///
    /// `member_identity_hash` = LXMF `source_hash` (identity-уровень,
    /// не LXMF delivery dest_hash; зеркало `GroupMessageReceived.sender`).
    /// UI может либо сматчить через path_table identity-side, либо
    /// показать hex-prefix как fallback (carry `[GROUP-id-hash-vs-dest-
    /// hash-naming]` для общего refactor mapping'а).
    GroupMemberLeft {
        group_id: Vec<u8>,
        member_identity_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F9 S3: kicked-side эмит после incoming `min:mls_kicked`
    /// hint от owner'а. Receiver уже mark'нул `previous_membership=true`
    /// и drop'нул local entry. UI рисует «вас удалили из X» и убирает чат
    /// из списка активных. После эмита группа локально tombstone'нута
    /// (mirror `GroupLeft` self-action, но инициированная owner'ом).
    GroupKicked { group_id: Vec<u8> },
    /// A member other than the inviter confirmed the group we
    /// joined — a group message or a commit from another leaf. Emitted once;
    /// the UI drops the "only the inviter has confirmed" banner for good.
    GroupLivenessConfirmed { group_id: Vec<u8> },
    /// TASK-245: what became of one member's copy of a group message. The
    /// message is named by its group and stamp (`msg_ts_ms`, set once at
    /// the first send and carried by every copy); one copy reports more
    /// than once over time — sent, then proven or parked on a node.
    GroupCopyStatus {
        group_id: Vec<u8>,
        msg_ts_ms: i64,
        member_dest_hash: [u8; ADDRESS_LEN],
        status: GroupCopy,
    },
    /// Эмит на каждый dest, чью роль `F` читает иначе после
    /// применённого (своего или чужого) commit'а — смены реестра ролей,
    /// удаления с каскадом или размотанной им очереди. UI обновляет
    /// roster-бейдж участника. `new_role` — стабильный wire-байт
    /// ([`crate::roles::Role::to_u8`]): 0=Owner/1=Admin/2=Member. Drop'нутые
    /// (форж/недостаточные права/reserved-байт) события сюда НЕ доходят.
    GroupRoleChanged {
        group_id: Vec<u8>,
        target_dest_hash: [u8; ADDRESS_LEN],
        new_role: u8,
    },
    /// GROUP-ROLES S7: snapshot-ответ на [`NodeCommand::RequestGroupRoles`] —
    /// авторитетные роли запрошенных членов (`F` над состоянием группы) +
    /// openness группы. UI (Android) гидрирует per-member бейджи и считает
    /// affordances через [`crate::roles::can`]. `members`: пары
    /// (dest_hash, role-wire-байт 0=Owner/1=Admin/2=Member). Unknown
    /// group ⇒ пустой `members` + `open=false`. Live-дельты приходят
    /// отдельным [`Self::GroupRoleChanged`].
    GroupRolesSnapshot {
        group_id: Vec<u8>,
        members: Vec<([u8; ADDRESS_LEN], u8)>,
        open: bool,
        /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5: our own invite-
        /// authorized role right now (wire byte, [`crate::group_session::GroupRegistry::own_invite_role`]).
        /// An admin by record whose certificate has not landed yet reads as
        /// `Member` — UI greys the invite affordance instead of offering one
        /// the node will refuse.
        my_invite_role: u8,
        /// Only the inviter has confirmed the epoch we joined at
        /// ([`GroupRegistry::only_inviter_vouches`]). `false` for an unknown
        /// group.
        ///
        /// [`GroupRegistry::only_inviter_vouches`]: crate::group_session::GroupRegistry::only_inviter_vouches
        only_inviter_vouches: bool,
    },
    /// GROUP-FS F10 S1: ack-эмит после успешного `BlockGroupMember`.
    /// UI добавляет dest_hash в local blocklist. После рестарта приложения
    /// список пуст; гидрирует его [`NodeCommand::RequestGroupBlocklist`]
    /// (FFI `request_group_blocklist`, `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`),
    /// отвечая этим же событием.
    /// `inserted=false` ⇒ состояние здесь не менялось: idempotent-повтор или
    /// гидрация. UI добавляет адрес в обоих случаях (Set-семантика).
    GroupMemberBlocked {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
        inserted: bool,
    },
    /// GROUP-FS F10 S1: ack-эмит после `UnblockGroupMember`. Зеркало
    /// [`Self::GroupMemberBlocked`]. `removed=false` ⇒ idempotent (был
    /// уже unblocked).
    GroupMemberUnblocked {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
        removed: bool,
    },
    /// GROUP-FS F10 S2: `AddGroupMember` отвергнут потому что
    /// `member_dest_hash` находится в admin-block list группы. UI:
    /// «нельзя пригласить — пользователь заблокирован в этой группе».
    /// Эмит ВМЕСТО `GroupMemberAdded`-цепочки (kp_req не отправляется).
    GroupMemberBlockedReject {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S4: ack после успешного `GenerateInviteToken`. UI
    /// строит QR-URL
    /// `min://invite?gid=<group_id_hex>&inviter=<self_hex>&key=<inviter_key_hex>&token=<token_hex>`
    /// и показывает QR-код для off-band передачи.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key` — Ed25519-ключ подписи
    /// ЭТОГО узла, он же подписант GroupInfo его Welcome'ов. Едет событием, а
    /// не вычисляется в UI: у Android своего доступа к этим 32 байтам нет, а
    /// вывести их из адреса нельзя — адрес их хеш.
    InviteTokenGenerated {
        group_id: Vec<u8>,
        inviter_key: [u8; ED25519_PUB_LEN],
        token: [u8; 32],
    },
    /// GROUP-FS F10 S4: incoming `min:qr_invite` от scanner'а validated.
    /// Owner-side эмит ДО обычного AddGroupMember flow (kp_req будет
    /// отправлен следом). UI: «X принял ваш invite» logging-only.
    /// Эмитится ТОЛЬКО если token valid + не expired + group known
    /// (invalid token = silent drop без event'а).
    QrInviteAccepted {
        group_id: Vec<u8>,
        scanner_dest_hash: [u8; ADDRESS_LEN],
    },
    /// `PKT-F10d` **G1**: ход подтяжки почты с propagation-ноды
    /// (`NodeCommand::SyncPropagation`). Порт `propagation_transfer_state`
    /// (`LXMRouter.PR_*`) в объёме, который у нас реально наблюдаем.
    PropagationSyncState { status: PropagationSyncStatus },
    /// `PROP-ACK-MVP`: announce propagation-ноды (визитка `pn_announce`) —
    /// отдельно от обычного `AnnounceReceived`, чтобы UI мог построить список
    /// БЕЗ авто-выбора: событие только сообщает "нода объявилась", решение,
    /// сделать ли её активной, — за пользователем.
    PropagationNodeAnnounced {
        destination_hash: [u8; ADDRESS_LEN],
        enabled: bool,
        stamp_cost: u32,
        name: String,
    },
    /// `CHANNEL-S1`: a channel announced itself with a pointer to its card.
    /// Nothing in it is checked yet: [`NodeCommand::FetchChannelCard`] with
    /// this `card_hash` fetches the card that proves it. Emitted instead of
    /// [`NodeEvent::AnnounceReceived`], a channel is not a contact.
    ChannelAnnounced {
        destination_hash: [u8; ADDRESS_LEN],
        kind: crate::channel_card::ChannelKind,
        card_hash: [u8; 32],
        name: String,
    },
    /// `CHANNEL-S1`: the card of `destination_hash` fetched and verified
    /// ([`crate::channel_card::accept_fetched`]); `card` is its bytes.
    ChannelCardFetched {
        destination_hash: [u8; ADDRESS_LEN],
        card: Vec<u8>,
    },
    /// `CHANNEL-S1`: a card fetch ended without a verified card.
    ChannelCardFailed {
        destination_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S1`: [`NodeCommand::HostChannel`] took the channel; it is
    /// announced from now on.
    ChannelHosted { destination_hash: [u8; ADDRESS_LEN] },
    /// `CHANNEL-S1`: [`NodeCommand::HostChannel`] refused the card.
    ChannelHostRefused { reason: String },
    /// `CHANNEL-S2`: [`NodeCommand::PublishChannelPost`] stored the post on
    /// the host; `post` is its envelope, the bytes every reader pulls.
    ChannelPostPublished {
        destination_hash: [u8; ADDRESS_LEN],
        publisher: [u8; ADDRESS_LEN],
        seq: u64,
        post: Vec<u8>,
    },
    /// `CHANNEL-S2`: [`NodeCommand::PublishChannelPost`] refused.
    ChannelPostRefused {
        destination_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S2`: the answer to [`NodeCommand::PullChannelPosts`]. `posts`
    /// verified against the reader's card; `rejected` names why the rest did
    /// not; `more` means the host holds posts past this bundle.
    ChannelPostsPulled {
        destination_hash: [u8; ADDRESS_LEN],
        posts: Vec<PulledPost>,
        rejected: Vec<String>,
        more: bool,
    },
    /// `CHANNEL-S2`: a pull ended without a bundle.
    ChannelPullFailed {
        destination_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S3`: the propagation node `node` took the post
    /// [`NodeCommand::ArchiveChannelPost`] uploaded (or held it already).
    ChannelPostArchived {
        destination_hash: [u8; ADDRESS_LEN],
        node: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S3`: the upload did not reach the archive, or the node
    /// refused it; `reason` says which.
    ChannelArchiveFailed {
        destination_hash: [u8; ADDRESS_LEN],
        node: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S4`: the catalog of the propagation node `node`
    /// arrived; `channels` are the ones whose cards verified, each recorded
    /// as found. `rejected` counts the cards that did not.
    ChannelCatalogFetched {
        node: [u8; ADDRESS_LEN],
        channels: Vec<[u8; ADDRESS_LEN]>,
        rejected: usize,
    },
    /// `CHANNEL-S4`: a catalog fetch ended without a catalog.
    ChannelCatalogFailed {
        node: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S5`: [`NodeCommand::JoinChannel`] got `keys`
    /// content keys of the private channel; later pulls open its posts.
    ChannelJoined {
        destination_hash: [u8; ADDRESS_LEN],
        keys: usize,
    },
    /// `CHANNEL-S5`: the join ended without keys — the host refused, or the
    /// answer did not come or did not open.
    ChannelJoinFailed {
        destination_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S5`: a private channel hosted here started a new key, after
    /// a removal or on schedule; `members` remain.
    ChannelKeyRotated {
        destination_hash: [u8; ADDRESS_LEN],
        members: usize,
    },
    /// `CHANNEL-S5`: [`NodeCommand::RemoveChannelMember`] changed nothing.
    ChannelMemberRemoveFailed {
        destination_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// `CHANNEL-S8`: distinct readers of a hosted channel in
    /// `week`, over the union of this node's sketch and every sketch fetched
    /// from an archive. Answers [`NodeCommand::CountChannelReaders`].
    ChannelReadersCounted {
        destination_hash: [u8; ADDRESS_LEN],
        week: u32,
        estimate: u64,
    },
    /// `CHANNEL-S8`: an archive's sketch did not come or did not parse.
    ChannelReadersFailed {
        destination_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
}

/// `CHANNEL-S2`: a pulled post that verified, with the envelope it came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledPost {
    pub post: crate::channel_post::ChannelPost,
    pub envelope: Vec<u8>,
}

/// `PKT-F10d` **G1**: состояние клиентского синка с propagation-нодой.
///
/// **Терминального «синк завершён» здесь нет намеренно.** Тела конвертов едут
/// отдельными Resource'ами и появляются у пользователя обычными
/// [`NodeEvent::LxmfReceived`]; «всё приехало» узла-клиента никто не сообщает,
/// и выдумывать такое событие значило бы обещать точность, которой нет.
/// Наблюдаемо ровно то, что перечислено.
#[derive(Debug, Clone, PartialEq)]
pub enum PropagationSyncStatus {
    /// Забирать неоткуда: нода не настроена (`propagation.node_dest_hex`),
    /// либо путь к ней неизвестен, либо она объявила, что почту не хранит.
    NoNode { reason: String },
    /// Поднимаем Link к ноде.
    Linking,
    /// Список запрошен (`/get`, LXMF `PR_REQUEST_SENT`).
    Requested,
    /// Нода ответила: сколько предложено в ЭТОЙ странице и сколько из них мы
    /// попросили прислать.
    ///
    /// `PKT-F10d-G1-SYNC-CAP`: событие про страницу, а не про весь синк.
    /// Потолок [`crate::propagation_sync::MAX_SYNC_IDS`] — ограничение одного
    /// ответа ноды; полная страница означает, что очередь на этом не кончилась,
    /// и клиент **сам** просит следующую (`Requested` → `Offered` ещё раз),
    /// пока страница не придёт неполной. Глубина очереди наблюдаема суммой
    /// `wanted` по страницам; отдельного поля «сколько осталось» на проводе
    /// нет намеренно (см. [`crate::propagation_sync::MAX_SYNC_ROUNDS`]).
    ///
    /// `available > wanted` означает ровно одно: часть предложенного мы в
    /// этом синке уже просили (так выглядит нода, не сдвигающая страницу).
    /// Признаком конца это НЕ является — страницы могут идти дальше. Конец
    /// гарантирует `wanted = 0`: просить больше нечего, и синк снят.
    Offered { available: u32, wanted: u32 },
    /// Нода отказала или Link не поднялся.
    Failed { reason: String },
}

/// Статусы отправки. Транзитивно: `Queued → Sending → Delivered{Packet} →
/// Delivered{Lxmf}` (счастливый путь). `Resolving` — pathfinder в работе,
/// появится в Phase 3b. `Failed` — терминальная ветка.
#[derive(Debug, Clone, PartialEq)]
pub enum SendStatus {
    /// Команда поставлена в очередь (`outbox` инсёрт сделан).
    Queued,
    /// Pathfinder резолвит путь (Phase 3b). В 3a не эмитится.
    Resolving,
    /// Wire-байты отправлены в transport. Ждём PROOF.
    Sending,
    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: propagation-нода приняла
    /// конверт на хранение (вердикт `UploadVerdict::Accepted`).
    ///
    /// **Не `Delivered` и не ступень к нему.** Адресат заберёт конверт своим
    /// синком, нода удалит запись delete-on-proof'ом, а до заливающего этот
    /// факт не доезжает по построению — обратного канала нет. Раньше эта
    /// строка книжилась `Delivered { Lxmf }` по Resource-proof'у САМОЙ ноды,
    /// то есть транспортное «байты у меня» выдавалось за вручение адресату.
    StoredOnNode,
    /// `PREKEY-NO-USER-SURFACE`: прямой путь уже не сложился, а офлайн-плечо
    /// собраться не смогло — письмо ждёт возвращения адресата.
    ///
    /// **Не терминален и не ошибка.** Строка остаётся в очереди и уедет, как
    /// только адресат появится либо офлайн-плечо соберётся
    /// (`queue_ttl_secs` = 7 суток). Статус существует затем, что снаружи это
    /// состояние было НЕОТЛИЧИМО от «отправляем прямо сейчас»: последним
    /// событием строки оставался `Queued`, а `outbox.status` — `in_flight`,
    /// то есть UI рисовал часы «в пути» те же семь суток.
    ///
    /// **Причина сюда намеренно не кладётся.** Пять отказов офлайн-плеча
    /// (`OfflineDecline`) различают НАС, а не пользователя: и «ноды нет», и
    /// «пре-ключа нет» означают ему одно — адресата сейчас не достать.
    /// Замер: рука без ноды (дефолт свежей установки) и рука без пре-ключа
    /// дают снаружи побайтно одно и то же. Ровно поэтому ротация ключей
    /// (`PREKEY-ROTATION` S3) добавит к этому состоянию ШЕСТУЮ причину, а не
    /// второй статус.
    WaitingForPeer,
    /// PROOF получен — Packet (Layer-3) или Lxmf (application).
    Delivered { kind: ProofKind },
    /// Терминальная ошибка (NoPath, exhausted retries, и т.п.).
    Failed { reason: String },
}

/// The store key as the app hands it to the node: zeroized on drop and
/// kept out of `Debug`, since [`NodeCommand`] derives it.
#[derive(Clone)]
pub struct Dek(zeroize::Zeroizing<[u8; 32]>);

impl Dek {
    /// The key bytes, for the store that opens with them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Dek {
    fn from(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dek(<redacted>)")
    }
}

/// Команды, поступающие в `node_loop` от FFI caller'а через `mpsc` канал.
/// Зеркалит `NodeEvent` в обратную сторону. В CLI-режиме receiver = `None`.
#[derive(Debug, Clone)]
pub enum NodeCommand {
    /// Отправить LXMF-сообщение. `send_id` уникален в рамках одного inst'а
    /// `NodeApi` и используется для корреляции `SendReceipt`.
    SendLxmf {
        send_id: String,
        recipient_hash: [u8; ADDRESS_LEN],
        title: Vec<u8>,
        content: Vec<u8>,
        /// MSGR-EPHEMERAL (E1b): TTL в секундах. `None` = не истекает;
        /// `Some(s)` → `outbox.expires_at_ms = created_at_ms + s*1000`
        /// (from-send, своя копия). Задаётся per-chat UI (E1b-UI).
        ttl_secs: Option<u32>,
        /// MSGR-REPLY R2: цитата-сниппет → LXMF wire `fields[0xFD]
        /// ["min:reply"]` (capped в codec). `None` = обычное сообщение.
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: изображение `(type, bytes)` →
        /// `fields[0x06]`. Малое (укладывается в MDU) едет
        /// opportunistic; большое → Resource-over-Link (R4b-integ).
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE R4b: файлы `[(filename, bytes), …]` →
        /// `fields[0x05]`.
        files: Vec<(String, Vec<u8>)>,
        /// MSGR-CHANNEL C-S1: `Some(roster_id_hex)` — этот SendLxmf
        /// есть один fan-out копии channel-post'а (одна на member).
        /// Едет в LXMF `fields[0xFD]["min:channel"]` = roster_id_hex.
        /// Получатель смотрит roster_id, валидирует sender == owner и
        /// эмитит `ChannelPostReceived` вместо `LxmfReceived` (C-S2).
        /// `None` = обычный direct-LXMF.
        channel_id_hex: Option<String>,
        /// MSGR-GROUP G-S1: `Some(hex)` — group-policy member→owner relay
        /// (member отправляет свой post owner'у с rel_from=me; owner
        /// re-fans остальным). Парный с `channel_id_hex` (без `min:channel`
        /// rel_from игнорируется на приёме). `None` для direct-постов.
        rel_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B4: отправить edit-meta-msg peer'у (`target_ts` ⇒ wire-ts
    /// нашего outbox-row; recipient apply'ит к своему inbox через B3
    /// dispatcher). Параллельно ставим edit_content+edit_at_ms на наш
    /// outbox (свою копию). `send_id` коррелирует с SendReceipt.
    SendEdit {
        send_id: String,
        recipient_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        new_content: String,
    },
    /// MSGR-EDITDEL B4: отправить delete-meta-msg peer'у. Параллельно
    /// ставим deleted_at_ms на наш outbox-row.
    SendDelete {
        send_id: String,
        recipient_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
    },
    /// SEC-9: APPLOCK lock → обнулить `Store.dek` в живом `node_loop`'е.
    /// Reactive путь (`handle_incoming_data → inbox_insert`) после этого
    /// получит `Err(Locked)` и warn+drop — higher-layer LXMF stamps /
    /// propagation re-pull восстанавливают.
    DekLock,
    /// SEC-9: APPLOCK unlock → восстановить `Store.dek` после успешного
    /// PIN/биометрии. Caller (Kotlin `AppContainer.unlock`) передаёт DEK
    /// re-unsealed из Keystore.
    DekUnlock { dek: Dek },
    /// FT-net4 bug-2/7 (sealed inbound spool): Privacy-тоггл «Доставка в
    /// фоне». `true` ⇒ входящее при locked-DEK копится в sealed spool и
    /// доезжает на unlock; `false` ⇒ прежний hard-lock (warn+drop, ноль
    /// in-flight буфера на диске). Источник истины — Android prefs
    /// (`KEY_BACKGROUND_DELIVERY`), re-push на каждом старте узла + при
    /// смене тогла. Дефолт node_loop'а = ON; реальный read-side эффект
    /// только при locked-DEK (фон), к этому моменту Android уже передал
    /// значение. Перехватывается в `node_loop` (мутирует loop-local
    /// `background_delivery`), НЕ в `handle_command`. См.
    /// `crate::spool` (module doc).
    SetBackgroundDelivery { enabled: bool },
    /// MSGR-DELIVERY (SIM-FIND-8): зеркало [`Self::SetBackgroundDelivery`] для
    /// ИСХОДЯЩИХ. `true` ⇒ delivery-тик досылает очередь и при свёрнутом
    /// приложении: он пересылает сохранённый MLS-шифротекст, device-DEK ему не
    /// нужен. `false` ⇒ повторы ждут возвращения в приложение (сообщение
    /// остаётся «в пути», TTL очереди не тикает впустую — истечение тоже
    /// откладывается, чтобы не объявить «не доставлено» без последней попытки).
    /// Источник истины — Android prefs, re-push на старте узла + при смене.
    /// Перехватывается в `node_loop`, НЕ в `handle_command`.
    SetBackgroundResend { enabled: bool },
    /// MSGR-DELIVERY (SIM-FIND-8): ручной повтор из UI («Повторить» на пузыре
    /// «не доставлено»). Воскрешает СУЩЕСТВУЮЩУЮ строку очереди по `send_id`
    /// вместо новой отправки — раньше кнопка звала обычный `send`, из-за чего
    /// сообщение уходило opportunistic-путём, молча теряя secure-транспорт.
    /// Перехватывается в `node_loop` (нужен owned Store), НЕ в `handle_command`.
    ResendOutbox { send_id: String },
    /// MSGR-PROFILE: обновить self-статус в live announce `app_data`.
    /// Перехватывается в `node_loop` (mirror [`Self::SetBackgroundDelivery`]) —
    /// мутирует loop-local `profile_status` и пересобирает `announce_app_data`
    /// (`profile::encode(name, status)`), следующий announce-тик несёт новый
    /// статус. НЕ в `handle_command`. Источник истины — Android `ProfileStore`;
    /// push после старта узла + при редактировании статуса.
    SetProfileStatus { status: String },
    /// `TRANSPORT-BATTERY-AWARE`: push a fresh Android battery + connectivity
    /// reading into the gentle-relay gate (`min_node::power::PowerState`).
    /// Source: `BatteryManager` + `ConnectivityManager`. Android re-pushes
    /// periodically (see the FFI/Kotlin call site) — a silent channel is what
    /// makes the reading go stale, per `min_node::power`'s fail-closed
    /// design; this command carries no "unknown" variant, only fresh
    /// readings. Intercepted in `node_loop` (mirror `SetBackgroundDelivery`):
    /// mutates loop-local `state.power_state`.
    SetPowerState {
        charging: bool,
        /// 0..=100.
        battery_percent: u8,
        on_wifi: bool,
    },
    /// A-S4c2: явно инициировать PQXDH→MLS handshake к пиру. Отдельная
    /// команда, а не единственный вход: тело 1-1 поднимает сессию само
    /// (PQ-BODY-1 P1b), здесь — ручной/служебный триггер.
    /// HIT (path известен) → direct-Link initiator → BUNDLE_REQUEST поверх
    /// Link. Идемпотентна в обе стороны: повтор при Pending — no-op, при
    /// Established — тоже no-op (ранний `return`, без rekey и без события).
    /// Rotate открывается только ВХОДЯЩИМ BUNDLE_REQUEST'ом на Established
    /// entry, этой командой его не вызвать; чтобы принудительно пересобрать
    /// сессию, нужен `ResetRatchet` и затем повторный вызов.
    /// MISS (path неизвестен) → PathRequest + `pending_secure_establish`,
    /// возобновление по `AnnounceReceived` (не `Failed{no path}`).
    EstablishSecureSession { dest_hash: [u8; ADDRESS_LEN] },
    /// S6-A4c: инициировать pre-Link **PQ transport-handshake** к пиру
    /// (X25519 + ML-KEM-1024 hybrid Link session-key, фрагментируется на
    /// wire). Ортогонален [`NodeCommand::EstablishSecureSession`] (тот —
    /// in-tunnel PQXDH→MLS; advisor P1-B: защищают РАЗНОЕ). `responder_pub64`
    /// = long-term `x25519‖ed25519` пира (resolved из path-table/announce);
    /// нужен для verify Ed25519 LinkProof-подписи. Hard-cutover suite-tag `0x02`.
    /// `responder_mldsa_pub` (S8c-6) = bound ML-DSA-65 pub пира (1952B), вшитый
    /// в его dest_hash через S8c; `Some(_)` ⇒ инициатор verify'ит ML-DSA подпись
    /// LP против него (anti-PQ-театр).
    ///
    /// **`LINK-PQ-UPGRADE` §10 (Q2):** the responder side of this handshake is
    /// disabled in the node (`PqDispatch::ResponderDisabled`, counted as
    /// `pq_link_responder_disabled`), so the command no longer establishes a
    /// Link; the code is kept for tests until its removal.
    ///
    /// **`PKT-F4` (решение 2026-07-31): production-вызовов у этой команды нет
    /// и не планируется в v1.** Единственный отправитель — `tests/
    /// pq_link_2node_e2e.rs`; в FFI и Android команды нет, автопуть строит
    /// классический Link. Оставлена как opt-in путь для измерений и как
    /// единственный производитель поля `responder_mldsa_sig` в wire-формате
    /// LinkProof. Прежде чем звать её из продукта, прочитать
    /// `docs/memo-pq-link-unwired.md` §3(а): нужен ещё релей pre-auth
    /// фрагментов (смена wire-формата), обратный путь по `hs_id`, связка с
    /// `ratchet_registry` и политика деградации.
    InitiatePqLink {
        dest_hash: [u8; ADDRESS_LEN],
        responder_pub64: [u8; 64],
        responder_mldsa_pub: Option<Box<[u8; min_identity::ML_DSA_65_PUB_LEN]>>,
    },
    /// `LINK-PQ-UPGRADE` §9: raise a classical Link to the `lxmf.propagation`
    /// destination `dest_hash` and upgrade it in place. The outcome is
    /// `LinkPqUpgraded` (with `LinkEstablished`) or `LinkPqUpgradeFailed`;
    /// what the Link then carries is the caller's (commit 3). `leg` names the
    /// destination this node acts for, and with it whether M1 carries a peer
    /// claim.
    OpenPqLink {
        dest_hash: [u8; ADDRESS_LEN],
        leg: crate::link_pq::PqLeg,
    },
    /// `PROP-PEER-PQ-CHANNEL`: hand `body` to the peer at `dest_hash` over a
    /// post-quantum session, establishing one if there is none
    /// (design `PROP-PEER-SYNC`). Fail-closed: the bytes leave this
    /// node only over an upgraded Link, and a failed upgrade drops them.
    ///
    /// The body is opaque here — what the Link carries is the caller's. The
    /// sync driver (`PROP-PEER-SYNC-DRIVER`) will call the boundary from
    /// inside the loop; this command is the same call from outside it, and
    /// today its only sender is `tests/link_pq_upgrade.rs`.
    SendToPeer {
        dest_hash: [u8; ADDRESS_LEN],
        body: Vec<u8>,
    },
    /// ANNOUNCE-A3b: подтянуть PQ-бандл пира — поднять классический Link к
    /// `dest_hash`, запросить бандл и, если он сойдётся с адресом, привязать
    /// PQ-ключи к записи о пире (`min_node::pq_bundle_session`).
    ///
    /// Явная команда, а не авто-триггер: ленивая подтяжка «нет PQ-ключа ⇒
    /// запроси при отправке» — это A4. До неё единственный вызывающий —
    /// тесты, и это осознанно (A3b проверяет механизм; проводка отдельным
    /// слайсом). Повторный вызов при уже идущей подтяжке — no-op.
    /// Пир без известных core-ключей ⇒ `PqBundleFailed{reason}`.
    RequestPqBundle { dest_hash: [u8; ADDRESS_LEN] },
    /// FT-1: проактивный bootstrap identity-обмена при добавлении контакта
    /// через QR (QR несёт только dest_hash, без pub-ключа). Делает две вещи:
    /// (1) immediate self-announce — чтобы peer (владелец QR) узнал наш
    /// pub-identity и мог нас верифицировать на входящем (SEC-5 verify);
    /// (2) PathRequest к `dest_hash` — чтобы мы узнали path/identity peer'а
    /// (peer ответит self-announce'ом, см. own-dest PathRequest-handler).
    /// Без bootstrap'а первое сообщение QR-контакту парк'ится в MISS до
    /// следующего периодического announce-тика (или навсегда, если тик
    /// разошёлся по времени). Idempotent; light-weight (НЕ поднимает Link).
    ResolveContact { dest_hash: [u8; ADDRESS_LEN] },
    /// Contact-delete S2: hard-wipe всех per-peer-1:1 состояний.
    /// node_loop оркеструет: `store.forget_contact(peer_hash)` (inbox/
    /// outbox/known_destinations + proof_index cascade) + `path_table.
    /// remove(peer_hash)` (in-memory path metadata) + `ratchet_registry.
    /// remove(peer_hash)` (running Pending/Established session + link
    /// mapping). `mls_state` НЕ трогается (separate ResetRatchet action).
    /// `nonce_journal` НЕ трогается (global replay protection). Idempotent.
    /// Android `ContactStore` (alias/QR/verified) wiped UI-стороной.
    ForgetContact { peer_hash: [u8; ADDRESS_LEN] },
    /// A-S1 S4a: сбросить persisted MLS-state для пира — удаляет строку
    /// `mls_state` по `peer_credential_pk` (= ключ из `SessionDesyncDetected`).
    /// Idempotent: нет строки → silent ok. **Не инициирует** новый handshake
    /// автоматически (advisor-санкц. simplicity-rule); UI вызовет
    /// `EstablishSecureSession` отдельно если нужен fresh BUNDLE_REQUEST.
    /// `locked` Store → silent log + drop (mirror DekLock семантики).
    ResetRatchet { peer_credential_pk: Vec<u8> },
    /// A-S4c2 strict-explicit: отправить LXMF поверх Established secure
    /// session (MLS app-message). Если нет Established session к
    /// `recipient_hash` ⇒ `SendStatus::Failed{reason="no secure session"}`
    /// (НЕ молчаливый fallback на clear SendLxmf — fail-closed). Авто-роутинг
    /// живёт не здесь, а на `SendLxmf`: PQ-BODY-1 P1b перехватывает 1-1 тело
    /// в `node_loop` и само поднимает сессию; эта команда — путь поверх УЖЕ
    /// Established сессии.
    /// **PQ-BODY-1 P1a:** полный паритет 1-1 тела с `SendLxmf` (title/ttl/
    /// reply/image/files) — secure-путь строит тот же LXMF-wire и шлёт
    /// `encrypt_app` поверх Link. **`PKT-F12-mtu-policy`:** тело, не влезшее
    /// в single Link-packet, уезжает Resource'ом поверх ТОГО ЖЕ
    /// secure-Link'а — тем же MLS-шифротекстом, без понижения криптокласса и
    /// БЕЗ тихого opportunistic-fallback'а (fail-closed цел). Честный `Failed`
    /// остался за потолком Resource'а (`MAX_EFFICIENT_SIZE`). `channel_id_hex`/
    /// `rel_from_hex` НЕ поддерживаются здесь — каналы = отдельный namespace,
    /// остаются opportunistic (`SendLxmf`).
    SendLxmfSecure {
        send_id: String,
        recipient_hash: [u8; ADDRESS_LEN],
        title: Vec<u8>,
        content: Vec<u8>,
        /// MSGR-EPHEMERAL: TTL секунд (own-copy expiry), mirror `SendLxmf`.
        ttl_secs: Option<u32>,
        /// MSGR-REPLY: цитата-сниппет → LXMF `fields[0xFD]["min:reply"]`.
        reply_quote: Option<String>,
        /// MSGR-ATTACH: изображение `(type, bytes)`. Малое → single
        /// Link-packet; крупное → `Failed` (carry).
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE: файлы `[(filename, bytes), …]`.
        files: Vec<(String, Vec<u8>)>,
    },
    /// MSGR-READ: отправить empty-content LXMF read-receipt пиру.
    /// `read_to_f64` = MAX(lxmf_timestamp_f64) входящих от `peer_hash`
    /// (UI-driven через `inbox_max_lxmf_timestamp`). HIT-only — если
    /// пути нет, receipt тихо дропается (не запихиваем в propagation:
    /// volatile cursor устаревает быстрее доставки).
    SendReadReceipt {
        peer_hash: [u8; ADDRESS_LEN],
        read_to_f64: f64,
    },
    /// MSGR-REACT: отправить emoji-реакцию пиру (empty-content LXMF
    /// meta-msg c `fields[0xFD]={"min:react_t": ts, "min:react_e":
    /// emoji}`). `target_ts_f64` идентифицирует сообщение по
    /// lxmf_timestamp_f64. `emoji=""` ⇒ wire-unreact (clear). HIT-only
    /// как SendReadReceipt — реакция волатильна, в propagation не
    /// сваливаем. **Local-echo** (advisor #2): перед wire-отправкой
    /// dispatcher применяет реакцию к локальному store (side=Mine) —
    /// UX обновляется немедленно, не ждёт delivery-loop.
    SendReaction {
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        emoji: String,
    },
    /// MSGR-TYPING (meta-LXMF): пнуть пиру typing-marker. Send-side debounce
    /// (≥5s между отправками) делается на Android-стороне; здесь fire-and-
    /// forget HIT-only — typing волатильный, в propagation не сваливаем.
    /// Receiver видит → 8s indicator.
    SendTyping { peer_hash: [u8; ADDRESS_LEN] },
    /// SCRSEC-2 A (screen-policy): послать пиру текущую политику A
    /// (`min:noss=<no_screenshot>`). HIT-only opportunistic (volatile sync,
    /// в propagation не сваливаем; path-miss → silent drop). Шлётся на
    /// открытии чата + при флипе тогла A.
    SendScreenPolicy {
        peer_hash: [u8; ADDRESS_LEN],
        no_screenshot: bool,
        /// FWD-POLICY (единица 15): едет тем же пакетом, что `no_screenshot`
        /// — политика чата одна, а два пакета на каждое открытие чата были бы
        /// платой ни за что.
        no_forward: bool,
    },
    /// SCRSEC-2 уведомление: сообщить пиру «я сделал скриншот»
    /// (`min:ss_taken=true`). HIT-only opportunistic (mirror SendTyping).
    SendScreenshotTaken { peer_hash: [u8; ADDRESS_LEN] },
    /// MSGR-PROFILE (единица 16): послать пиру свой микро-аватар
    /// (`min:avatar`). HIT-only opportunistic, как и вся мета: аватар
    /// волатилен (пришлём снова на следующем открытии чата), в propagation
    /// его сваливать незачем. Длиннее `min_lxmf::MAX_AVATAR_BYTES` — не наш
    /// случай: отправляющая сторона обязана уложиться сама.
    SendAvatar {
        peer_hash: [u8; ADDRESS_LEN],
        avatar: Vec<u8>,
    },
    /// GROUP-leave-wire: послать owner'у сигнал «я выхожу из roster R».
    /// Caller (Android) уже выполнил локально `roster_delete(R)` — node.rs
    /// здесь ТОЛЬКО строит meta-LXMF и broadcast'ит, без self-mutation.
    /// HIT-only (mirror SendReadReceipt) — volatile membership-sync, в
    /// propagation не сваливаем; path-miss → silent drop.
    SendRosterLeave {
        owner_hash: [u8; ADDRESS_LEN],
        roster_id_hex: String,
    },
    /// `ONBOARD-3` join-wire: вступивший по ссылке просит владельца завести
    /// его в roster R. Caller (`NodeApi::roster_accept`) уже выполнил
    /// локально `roster_join(R)`; здесь только wire.
    ///
    /// Адрес владельца и его публичный ключ узел берёт из СВОЕЙ строки
    /// roster'а, а не из `path_table`: ключ владельца приехал вместе со
    /// ссылкой, и гейт по пути отнял бы единственный шанс вступить у того,
    /// кто ссылку только что отсканировал (`broadcast` пути не требует).
    /// Тем же рассуждением живёт fan-out `SendRosterRemove`.
    SendRosterJoin {
        roster_id_hex: String,
        /// Подпись владельца из invite-blob, [`min_lxmf::ROSTER_JOIN_SIG_LEN`]
        /// байт. `Vec`, а не массив: команда переезжает границу FFI.
        invite_sig: Vec<u8>,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: owner pushes the signed
    /// invite blob of roster `roster_id_hex` straight to a known contact
    /// `target_dest_hash`, bypassing the out-of-band QR/share. The caller's
    /// store is NOT mutated: membership appears only after the target accepts
    /// and its `SendRosterJoin` round-trips back (the same path as joining
    /// via a link).
    ///
    /// Owner-only, enforced by the node handler. The blob carries the roster
    /// name and policy, so it travels ONLY inside an established secure-MLS
    /// session (`PQ-BODY-1`), never over the opportunistic envelope. Outcome
    /// is reported as [`NodeEvent::SendReceipt`] under `send_id`: `Sending`
    /// once the frame is on the Link, `Failed` when the caller is not the
    /// owner, no secure session is up yet (session establishment is started
    /// then, so a retry can succeed), or the session's Link is down.
    SendRosterInvite {
        send_id: String,
        target_dest_hash: [u8; ADDRESS_LEN],
        roster_id_hex: String,
    },
    /// GROUP-remove-wire: owner посылает сигнал «member M исключён из
    /// roster R». Caller (Android) уже выполнил `roster_remove_member`
    /// локально. Нотификаций две и они независимы: исключённому (HIT-only,
    /// по `path_table`) и fan-out остальным членам по `roster_list_members`
    /// (`ROSTER-REMOVE-NO-FANOUT` закрыт).
    SendRosterRemove {
        member_hash: [u8; ADDRESS_LEN],
        roster_id_hex: String,
        member_identity_hex: String,
    },
    /// GROUP-FS F4: создать MLS-группу с собой как owner'ом. `name` —
    /// UI-метка (НЕ wire-поле; пока хранится только в UI/roster-слое
    /// через F11). `initial_members` — LXMF dest-хеши приглашаемых;
    /// node_loop генерирует pending-invite TTL=1h на каждого и шлёт
    /// `min:kp_req` opportunistic HIT-only. Без `name`-validate — UI
    /// заботится о non-empty. CAS-persist в `mls_groups`. На success
    /// эмит `GroupCreated{group_id, members=[me]}`.
    CreateGroup {
        name: String,
        initial_members: Vec<[u8; ADDRESS_LEN]>,
    },
    /// GROUP-FS F5: отправить application-сообщение в группу. Node_loop
    /// делает MLS encrypt → fan-out по одному LXMF на каждого known
    /// member'а кроме себя (HIT-only opportunistic, mirror SendTyping).
    /// Path-miss к конкретному члену = silent drop (рассинхронизация
    /// epoch'и не страдает; member, увидев следующий Commit, дернёт
    /// pathfinder сам). `send_id` коррелирует с SendReceipt для UI-
    /// прогресса (Sending → Delivered на первое успешное wire-out;
    /// per-member ack — F6).
    SendGroupMessage {
        send_id: String,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
    },
    /// GROUP-FS F6 S2: добавить нового члена в существующую MLS-группу.
    /// Caller (UI) уже проверил policy (owner/admin role); node_loop
    /// регистрирует pending-invite (TTL 1h) и шлёт `min:kp_req` к
    /// `member_dest_hash` opportunistic HIT-only (mirror F4 CreateGroup
    /// invite path). На приходящий kp_resp — `add_member` + Welcome к
    /// новому + Commit fan-out существующим членам (HIT-only). UI
    /// прогресс через `GroupMemberAdded` / `GroupMemberInviteFailed`.
    AddGroupMember {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F8 S1: удалить члена из существующей MLS-группы.
    /// Цель задаётся `dest_hash`'ем, MLS удаляет по credential'у ⇒ операция
    /// упирается в `GroupRegistry.dest_hash_map`, которую наполняет тот, кто
    /// приглашал (плюс пара владельца — на вступлении, из owner binding'а).
    /// Node_loop делает `remove_member_by_identity` → Commit fan-out HIT-only
    /// к оставшимся членам (mirror F6 S2 add path) → save_cas нового
    /// epoch'а. Удалённый сам узнаёт об уходе через `apply_commit`.
    /// UI прогресс через `GroupMemberRemoved`, отказ — через
    /// [`NodeEvent::GroupMemberRemoveFailed`] (неизвестный credential цели /
    /// цель = владелец / цель = мы сами).
    RemoveGroupMember {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F8 S2: добровольно покинуть группу. Node_loop делает
    /// best-effort fan-out `min:mls_left` каждому known оставшемуся члену
    /// через path_table (HIT-only opportunistic, mirror F5), потом local
    /// drop из `GroupRegistry` + delete row в `mls_groups`, потом emit
    /// `NodeEvent::GroupLeft{group_id}`.
    ///
    /// Honest-boundary: нативного MLS SelfRemove мы не шлём —
    /// задача `GROUP-SELF-REMOVE-NO-PROPOSAL` (блокер НЕ в openmls:
    /// `leave_group`/`leave_group_via_self_remove` там публичны, а в
    /// `min-ratchet` нет обработки Proposal'ов вообще). Fan-out = UI
    /// hint, не wire-Commit. Оставшиеся видят leave через UI hint, но
    /// MLS-epoch продвигает только последующий `RemoveGroupMember` от
    /// owner'а.
    LeaveGroup { group_id: Vec<u8> },
    /// GROUP-FS F10 S1: добавить `member_dest_hash` в admin-block list
    /// группы. НЕ per-node-local: GROUP-ROLES S6c рассылает действие
    /// signed `min:member_block`'ом и сводит копии LWW-регистром. Эффект:
    /// последующие `min:kp_req` от этого dest_hash silent-drop'аются,
    /// `AddGroupMember` с этим dest_hash → `GroupMemberBlockedReject`.
    /// node_loop signs and sends it (`node/command.rs`, `dispatch_member_block`)
    /// → emit `GroupMemberBlocked`. На unknown group ⇒
    /// silent log (MVP без BlockFailed-event).
    BlockGroupMember {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S1: убрать `member_dest_hash` из admin-block list.
    /// Зеркало [`Self::BlockGroupMember`], idempotent. node_loop emit
    /// `GroupMemberUnblocked`.
    UnblockGroupMember {
        group_id: Vec<u8>,
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S4: сгенерить 32-байт QR-invite token для существующей
    /// группы. node_loop вызывает [`crate::group_session::GroupRegistry::generate_invite_token`]
    /// → emit `InviteTokenGenerated{group_id, token}`. UI собирает QR-URL
    /// `min://invite?gid=<gid_hex>&inviter=<self_dest_hex>&token=<token_hex>`.
    /// Unknown group ⇒ silent log.
    GenerateInviteToken { group_id: Vec<u8> },
    /// GROUP-FS F10 S4: scanner-side accept. Отправляет к `inviter_dest`
    /// LXMF с `min:qr_invite=token`. Inviter handler валидирует token →
    /// triggers AddGroupMember(scanner). Scanner НЕ хранит state — событие
    /// `GroupCreated` (welcomed-path) сигнализирует успех.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key` и `group_id` — те же
    /// поля QR. Ключ сверяется со слотом `path_table` ДО отправки token'а
    /// (иначе token уехал бы тому, кто подложил визитку) и взводится в пин,
    /// который `join_welcome` сверяет с подписантом GroupInfo. `group_id`
    /// пустым не бывает: его отвергает FFI.
    AcceptInviteByQr {
        inviter_dest_hash: [u8; ADDRESS_LEN],
        inviter_key: [u8; ED25519_PUB_LEN],
        group_id: Vec<u8>,
        token: [u8; 32],
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the user's answer to a
    /// `GroupInviteOffered` question. `accept = true` joins from the Welcome
    /// held for that sender and emits `GroupCreated`; `accept = false` drops
    /// it and releases the KeyPackage it would have spent, so that a refusal
    /// frees a pool slot exactly as joining does. Either way the sender is
    /// told nothing. No row for `sender` (expired, or already answered) ⇒
    /// silent no-op.
    AnswerGroupInvite {
        sender: [u8; ADDRESS_LEN],
        accept: bool,
    },
    /// GROUP-ROLES S4: admin-действие смены роли участника (promote/demote).
    /// node_loop вызывает
    /// [`crate::group_session::GroupRegistry::change_role`] — GroupContextExtensions
    /// commit с новым реестром ролей, — эмитит `GroupRoleChanged` на каждую
    /// сменившуюся роль (снятый со-владелец уводит выданных им админов) и
    /// рассылает commit оставшимся членам с очередью повторов, как любой
    /// другой. Отказ — warn без события; no-op (target уже в роли) — без
    /// рассылки. `new_role` = `Role::to_u8` (0=Owner/1=Admin/2=Member).
    ChangeGroupRole {
        group_id: Vec<u8>,
        target_dest_hash: [u8; ADDRESS_LEN],
        new_role: u8,
    },
    /// GROUP-ROLES S7: запрос снимка ролей членов группы для UI-гидрации.
    /// node_loop читает `role_of` для каждого `dests`-элемента + `openness_of`
    /// и эмитит [`NodeEvent::GroupRolesSnapshot`]. Command→event (без oneshot:
    /// `NodeCommand` = `Clone`, а `oneshot::Sender` не `Clone`). `dests` —
    /// UI-known member dest_hashes; неизвестная Rust'у группа ⇒ пустой snapshot.
    RequestGroupRoles {
        group_id: Vec<u8>,
        dests: Vec<[u8; ADDRESS_LEN]>,
    },
    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: запрос снимка admin-blocklist'а
    /// группы для UI-гидрации. Карта блокировок в UI live-only и на старте
    /// процесса пуста, поэтому после рестарта пункт «Разблокировать» был
    /// скрыт, тогда как Rust продолжал блокировать.
    ///
    /// Ответ — по одному [`NodeEvent::GroupMemberBlocked`] на каждого
    /// заблокированного (`inserted = false`: состояние не менялось, это
    /// гидрация), а НЕ отдельным snapshot-событием. Причина названа прямо:
    /// новый вариант `NodeEvent` ломает исчерпывающий `match` в `min-ffi`
    /// и `min-sim`, а обработчик `GroupMemberBlocked` на стороне UI уже есть
    /// и идемпотентен (Set-семантика). Снимок отдельным событием — законное
    /// улучшение того же захода, что и проводка через FFI.
    ///
    /// Неизвестная группа ⇒ ни одного события.
    RequestGroupBlocklist { group_id: Vec<u8> },
    /// `PKT-F10d` **G1**: «забери мою почту» — команда, которой у клиента не
    /// было вовсе. До неё хранимое на ноде уезжало **только пушем** по
    /// announce получателя, то есть доставка требовала, чтобы нода САМА
    /// дотянулась до него, — ровно того совпадения, ради снятия которого
    /// нода и нужна.
    ///
    /// Аргументов нет: куда идти, знает `propagation.node_dest_hex`, а чью
    /// почту забирать — собственный `my_lxmf_dest`. Ход синка приходит
    /// [`NodeEvent::PropagationSyncState`], тела — обычными
    /// [`NodeEvent::LxmfReceived`].
    SyncPropagation,
    /// `CHANNEL-S1`: host a channel — announce its `min.channel`
    /// address under `key` and serve `card` (a [`crate::channel_card::sign_card`]
    /// result of the same key) over Links to it. Answered by
    /// [`NodeEvent::ChannelHosted`] or [`NodeEvent::ChannelHostRefused`];
    /// hosting lasts until the node stops.
    HostChannel {
        key: std::sync::Arc<min_identity::PrivateIdentity>,
        card: Vec<u8>,
    },
    /// `CHANNEL-S1`: fetch and verify the card a [`NodeEvent::ChannelAnnounced`]
    /// pointed at. Answered by [`NodeEvent::ChannelCardFetched`] or
    /// [`NodeEvent::ChannelCardFailed`].
    FetchChannelCard {
        destination_hash: [u8; ADDRESS_LEN],
        card_hash: [u8; 32],
    },
    /// `CHANNEL-S2`: add a post signed by `publisher` to a channel
    /// hosted here. It is sent to nobody: readers pull it. Answered by
    /// [`NodeEvent::ChannelPostPublished`] or [`NodeEvent::ChannelPostRefused`].
    PublishChannelPost {
        destination_hash: [u8; ADDRESS_LEN],
        publisher: std::sync::Arc<min_identity::PrivateIdentity>,
        body: Vec<u8>,
    },
    /// `CHANNEL-S2`: pull the posts of the channel of `card` (bytes of a
    /// verified card) past `cursor`. Answered by
    /// [`NodeEvent::ChannelPostsPulled`] or [`NodeEvent::ChannelPullFailed`].
    ///
    /// `from`: `CHANNEL-S3` — the `lxmf.propagation` address of a node that
    /// archives the channel; `None` pulls from the host.
    PullChannelPosts {
        destination_hash: [u8; ADDRESS_LEN],
        card: Vec<u8>,
        cursor: crate::channel_post::Cursor,
        from: Option<[u8; ADDRESS_LEN]>,
    },
    /// `CHANNEL-S3`: upload `post` of a channel hosted here to the
    /// archive of the propagation node `node` (its `lxmf.propagation`
    /// address), paying the stamp price the node announced. Answered by
    /// [`NodeEvent::ChannelPostArchived`] or
    /// [`NodeEvent::ChannelArchiveFailed`].
    ArchiveChannelPost {
        destination_hash: [u8; ADDRESS_LEN],
        node: [u8; ADDRESS_LEN],
        post: Vec<u8>,
    },
    /// `CHANNEL-S4`: ask the propagation node `node` (its
    /// `lxmf.propagation` address) for the cards of the channels it archives.
    /// Answered by [`NodeEvent::ChannelCatalogFetched`] or
    /// [`NodeEvent::ChannelCatalogFailed`].
    FetchChannelCatalog { node: [u8; ADDRESS_LEN] },
    /// `CHANNEL-S5`: ask the host of `card`'s private channel for
    /// its content keys as `me`, redeeming `invite` (none: a member asks
    /// again after a rotation). Answered by [`NodeEvent::ChannelJoined`] or
    /// [`NodeEvent::ChannelJoinFailed`].
    JoinChannel {
        destination_hash: [u8; ADDRESS_LEN],
        card: Vec<u8>,
        invite: Option<Vec<u8>>,
    },
    /// `CHANNEL-S5`: remove the member whose `lxmf.delivery` address is
    /// `member` from a private channel hosted here, and rotate its key.
    /// Answered by [`NodeEvent::ChannelKeyRotated`] or
    /// [`NodeEvent::ChannelMemberRemoveFailed`].
    RemoveChannelMember {
        destination_hash: [u8; ADDRESS_LEN],
        member: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S8`: count the readers of a hosted channel this
    /// week. `from`: first fetch the sketch of that archive node (its
    /// `lxmf.propagation` address) and keep it in place of the last one.
    /// Answered by [`NodeEvent::ChannelReadersCounted`] or
    /// [`NodeEvent::ChannelReadersFailed`].
    CountChannelReaders {
        destination_hash: [u8; ADDRESS_LEN],
        from: Option<[u8; ADDRESS_LEN]>,
    },
}

/// Результат обработки входящего PROOF-пакета. `None` означает: PROOF был
/// проигнорирован (неизвестный packet_hash, verify-fail, и т.п.).
#[derive(Debug, Clone)]
pub struct ProofOutcome {
    /// `send_id` исходящей outbox-строки, к которой относится PROOF.
    /// `None` для legacy-строк, добавленных до schema v2.
    pub send_id: Option<String>,
    pub kind: ProofKind,
}

/// Результат `handle_incoming_announce`. `Some` — announce прошёл verify и
/// записан в `PathTable`/store; `None` — announce отвергнут.
#[derive(Debug, Clone)]
pub struct AnnounceOutcome {
    pub destination_hash: [u8; ADDRESS_LEN],
    /// ANNOUNCE-A5: хеш **проверенной** identity пира — `Some` только если его
    /// PQ-бандл уже подтянут (A3b/A4). Слим-визитка ML-DSA-ключа не несёт, а
    /// без него адрес не пересчитывается: у core-only identity `hash()` даёт
    /// хеш core-ключей той же ширины — не-адрес, который компилятор не отличит
    /// (класс A1). Идентификатор пира здесь один и всегда есть —
    /// `destination_hash`.
    pub identity_hash: Option<[u8; ADDRESS_LEN]>,
    pub app_data: Vec<u8>,
}

/// Результат `handle_incoming_data`. Содержит PROOF-байты для отправки обратно
/// + опциональный LXMF outcome (если payload оказался LXMF-сообщением).
#[derive(Debug, Default)]
pub struct DataOutcome {
    pub proofs: Vec<Vec<u8>>,
    pub lxmf: Option<LxmfOutcome>,
    /// FT-net4 bug-2/7 (M4): входящее ушло в sealed spool (locked-DEK, фон) —
    /// `Some(source_hash)`. `lxmf` тогда подавлен (доезжает на drain), но
    /// node.rs эмитит контент-less `BackgroundMessageSpooled` ⇒ FGS-нотиф
    /// «новое сообщение» пока приложение свёрнуто. `None` ⇒ не спулилось.
    pub spooled_sender: Option<[u8; ADDRESS_LEN]>,
    /// ANNOUNCE-A5: отправитель известен только core-only ⇒ его подпись
    /// проверить нечем, и сообщение НЕ принято (ни proof'а, ни inbox'а).
    /// `Some((source_hash, lxmf_wire))` — чей PQ-бандл надо подтянуть и сам
    /// расшифрованный LXMF, чтобы разобрать его ЗАНОВО после привязки.
    ///
    /// Wire придержан намеренно: у большинства оппортунистических потоков
    /// (групповая мета, app-сообщения группы, квитанции, реакции) повтора нет
    /// вообще — они отправляются один раз. Полагаться на повтор значило бы
    /// терять ровно первое сообщение от каждого нового собеседника, а это как
    /// раз приглашение в группу.
    pub needs_bundle: Option<([u8; ADDRESS_LEN], Vec<u8>)>,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: пакет погашен адресным гейтом —
    /// адресован не нашему delivery- и не нашему propagation-destination'у.
    ///
    /// Флаг, а не счёт в самом обработчике: `handle_incoming_data` не видит
    /// `EventSink` по сигнатуре, а протаскивать его туда значило бы менять
    /// `pub`-сигнатуру и все её тестовые вызовы. Гейт остаётся ровно там же,
    /// наружу выносится только факт срабатывания.
    ///
    /// НЕ покрывает ранний выход «пакет адресован линку» — тот не гейт, а
    /// разделение приёмников (`handle_incoming_link_data`).
    pub not_our_destination: bool,
    /// `PROP-PEER-SYNC-INSTRUMENT`: одиночный пакет нёс конверт, и нода его
    /// разобрала — исход приёма. Флаг наружу по той же причине, что у
    /// [`Self::not_our_destination`]: `EventSink` обработчику не виден.
    pub propagation_ingest: Option<crate::propagation::IngestOutcome>,
    /// TASK-170 §3.3: the packet carried a pair ack (`CONTEXT_PAIR_ACK`).
    /// The node loop matches it against the outbound pairs; no proof went.
    pub pair_ack: Option<Vec<u8>>,
    /// TASK-170 §5: what became of a packet under an inbound pair — opened,
    /// its pair unknown, or its source not the pair's sender.
    pub(crate) pair_envelope: Option<crate::pair_intake::PairCounter>,
}

#[derive(Debug, Clone)]
pub struct LxmfOutcome {
    pub source_hash: [u8; ADDRESS_LEN],
    /// TASK-170 §5 step 1: the dest the sender signed the message for. Kept
    /// in both branches of `from_parsed`: a catch-up is taken only when it
    /// names this node, so a member cannot hand one on to another.
    pub destination_hash: [u8; ADDRESS_LEN],
    pub timestamp: f64,
    pub title: Vec<u8>,
    pub content: Vec<u8>,
    pub verified: bool,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: отправителя нечем проверить (не знаем
    /// вовсе либо знаем только по core-ключам) ⇒ сообщение НЕ принято, его
    /// надо придержать до привязки бандла и разобрать заново.
    ///
    /// Пара к [`DataOutcome::needs_bundle`], но без байтов: у Resource-плеча
    /// исходный wire остаётся у вызывающего, и второй копии тела здесь не
    /// нужно. `true` ⇒ наверх этот исход отдавать НЕЛЬЗЯ: тело у него срезано
    /// SEC-5, и пользователь увидел бы пустой пузырь вместо письма.
    pub needs_bundle: bool,
    /// MSGR-REPLY R2: декодированная цитата (`lxmf.reply_quote`).
    pub reply_quote: Option<String>,
    /// MSGR-ATTACH R4b: `lxmf.image` (`fields[0x06]`).
    pub image: Option<(String, Vec<u8>)>,
    /// MSGR-FILE R4b: `lxmf.files` (`fields[0x05]`).
    pub files: Vec<(String, Vec<u8>)>,
    /// MSGR-READ: cursor read-receipt'а (`lxmf.read_to`). `Some(ts)`+
    /// пустой content+title ⇒ meta-сообщение: node.rs применит
    /// `outbox_mark_read_to`, НЕ эмитит `LxmfReceived`. Unverified
    /// read-receipt'ы отвергаются (`from_parsed` обнуляет).
    pub read_to: Option<f64>,
    /// MSGR-DELIVERY: подтверждение доставки (`lxmf.delivery_ack`).
    /// `Some(msg_hash)` + пустой content+title ⇒ meta-сообщение: node.rs
    /// помечает строку очереди доставленной, НЕ эмитит `LxmfReceived` и НЕ
    /// отвечает своим ACK'ом (иначе петля). Unverified ACK'и отвергаются
    /// (`from_parsed` обнуляет — иначе чужой подписью можно было бы
    /// остановить повторы, то есть заглушить доставку).
    /// `msg_hash` подтверждаемого сообщения — не адрес, 16 байт.
    pub delivery_ack: Option<[u8; min_lxmf::DELIVERY_ACK_LEN]>,
    /// MSGR-REACT: реакция-ссылка (`lxmf.reaction`). `Some(ReactionRef)`+
    /// пустой content+title ⇒ meta-сообщение: node.rs применит к
    /// outbox/inbox через `*_set_reaction(Theirs)`, НЕ эмитит
    /// `LxmfReceived`. Unverified реакции отвергаются (`from_parsed`
    /// обнуляет — защита от спуфа, SEC-5 ripple).
    pub reaction: Option<ReactionRef>,
    /// MSGR-CHANNEL C-S2: `Some(roster_id_hex)` ⇒ это fan-out копия
    /// channel-post'а. node.rs резолвит roster в store, валидирует
    /// `source_hash == hash(roster.owner_identity)` и эмитит
    /// `ChannelPostReceived` вместо `LxmfReceived`. Unverified
    /// channel-меткa отвергается (`from_parsed` обнуляет — SEC-5
    /// ripple: forge-protection).
    pub channel_id: Option<String>,
    /// MSGR-EDITDEL B3: edit-meta-msg pair (target_ts, new_content).
    /// `Some(EditRef)` + пустой content+title ⇒ author редактирует свой
    /// target. node.rs apply'ит через `inbox_set_edit` + эмитит
    /// `EditApplied`. Unverified отвергается (`from_parsed` обнуляет —
    /// SEC-5: атакер не может подменить text peer'а в нашем inbox).
    pub edit_ref: Option<EditRef>,
    /// MSGR-EDITDEL B3: delete-meta-msg (target_ts). `Some(ts)` + пустой
    /// content+title ⇒ author удаляет свой target. node.rs apply'ит
    /// `inbox_set_deleted` + эмитит `DeleteApplied`. Unverified отверг.
    pub delete_target_ts: Option<f64>,
    /// MSGR-GROUP G-S1: оригинальный автор group-поста (если был
    /// owner-relay). SEC-5: обнуляется на !verified.
    pub relayed_from: Option<String>,
    /// MSGR-TYPING (meta-LXMF): `true` ⇒ это typing-marker (sender печатает).
    /// node.rs эмитит `TypingReceived` event, НЕ inbox_insert. SEC-5:
    /// обнуляется на !verified (атакующий не может подделать typing-индикацию
    /// от контакта).
    pub typing: bool,
    /// GROUP-leave-wire: roster_id_hex (`min:rost_leave`), member выходит из
    /// roster R. node.rs резолвит R локально, проверяет я-owner, проверяет
    /// sender_hash matches один из member-identities, мутирует
    /// `roster_remove_member`, эмитит `RosterMemberLeft`. SEC-5: обнуляется
    /// на !verified (атакующий не может выгнать member'а из чужой группы).
    pub roster_leave: Option<String>,
    /// GROUP-remove-wire: пара `(roster_id_hex, member_identity_hex)`
    /// (`min:rost_rem_r/_m`), owner R исключает member M. node.rs резолвит
    /// R, проверяет sender_hash == hash(owner_identity), и либо
    /// `roster_delete(R)` (если M == me, эмитит RosterRemovedSelf), либо
    /// `roster_remove_member` (эмитит RosterMemberRemoved). SEC-5 strip.
    pub roster_remove: Option<RosterRemoveRef>,
    /// `ONBOARD-3` join-wire: `Some(sig)` (`min:rost_join`) ⇒ отправитель
    /// вступил по ссылке и просит владельца завести его в roster, названный
    /// парным `channel_id`. Применяет [`crate::roster_join`]. SEC-5 strip.
    pub roster_join_sig: Option<[u8; min_lxmf::ROSTER_JOIN_SIG_LEN]>,
    /// GROUP-FS F3/F4: `true` ⇒ peer запросил у нас KeyPackage
    /// (`min:kp_req`). node.rs резолвит через singleton-Identity в
    /// GroupRegistry → `Identity::keypackage()` → `build_kp_response`
    /// обратно. SEC-5 strip: unverified ⇒ false (atтакер не может
    /// форс'ить нас выдать KP).
    pub kp_request: bool,
    /// GROUP-FS F3/F4: `Some(kp_bytes)` ⇒ peer ответил нам своим
    /// KeyPackage (`min:kp_resp`). node.rs lookup pending-invite state
    /// по source_hash → `Session::add_member(kp_bytes)` → Welcome+merge
    /// commit → отправка `build_mls_welcome`. SEC-5 strip: unverified ⇒
    /// None (форж от non-Bob → group compromise).
    pub kp_response: Option<Vec<u8>>,
    /// GROUP-FS F4: `Some(welcome_bytes)` ⇒ owner шлёт нам MLS Welcome
    /// (`min:mls_welcome`). node.rs `Session::join_from_welcome` →
    /// `mls_group_save` → `NodeEvent::GroupCreated`. SEC-5 strip.
    pub mls_welcome: Option<Vec<u8>>,
    /// GROUP-FS F6: `Some(commit_bytes)` ⇒ owner/admin шлёт нам MLS Commit
    /// (`min:mls_commit`). node.rs `Session::apply_commit` → продвинуть
    /// epoch локальной группы. SEC-5 strip: unverified ⇒ `None` (атакер
    /// не может форс'ить apply_commit от чужой подписью; OpenMLS
    /// внутренне валидирует epoch+sender, но wire-layer должен НЕ
    /// допускать unverified-payload до OpenMLS).
    pub mls_commit: Option<Vec<u8>>,
    /// GROUP-FS F5: `Some(GroupMessageRef{group_id, ciphertext})` ⇒
    /// application-сообщение группы (`min:mls_app_msg`). node.rs lookup
    /// сессии в `GroupRegistry` → `Session::decrypt` → эмит
    /// `GroupMessageReceived`. SEC-5 strip: unverified ⇒ `None`.
    /// MLS-внутренняя sender-authentication (PrivateMessage) даёт
    /// independent verify; LXMF transport-verify здесь защищает только
    /// от подмены указателя на сессию (group_id) — снять группу и
    /// прицепить чужой ciphertext под отсутствующей подписью атакер
    /// не сможет.
    pub group_msg: Option<min_lxmf::GroupMessageRef>,
    /// GROUP-FS F6 S4: `Some(WelcomeRelayRef{target, welcome})` ⇒
    /// owner просит нас (current member) форварднуть `welcome` к
    /// `target`. SEC-5 strip: unverified ⇒ `None` (forge-protection 1-й
    /// уровень — атакер не должен мочь форс'ить нас распакурочивать
    /// нашу адресную книгу через relay). 2-й уровень — relay-receiver
    /// проверяет own group-membership через peek_group_id внутри
    /// welcome_bytes (`apply_commit_for_group` не падает только если
    /// мы тот же group_id знаем).
    pub welcome_relay: Option<min_lxmf::WelcomeRelayRef>,
    /// GROUP-FS F8 S2: `Some(group_id_bytes)` ⇒ peer прислал нам hint
    /// «X (sender_hash) покинул(а) группу» (`min:mls_left`). UI hint
    /// только — receiver НЕ делает auto-Commit (Proposal'ы в `min-ratchet`
    /// не обрабатываются, см. `GROUP-SELF-REMOVE-NO-PROPOSAL`).
    /// node.rs lookup `group_id` → если current member → emit
    /// `GroupMemberLeft`. SEC-5 strip: unverified ⇒ `None` (форж от
    /// non-member недопустим как auto-trigger UI hint'ов).
    pub mls_left: Option<Vec<u8>>,
    /// GROUP-FS F9 S3: `Some(group_id_bytes)` ⇒ кто-то отправил
    /// `min:mls_kicked` (owner шлёт удалённому участнику). Receiver
    /// (kicked-side) mark'ает `previous_membership=true` + drop'ает
    /// local entry. SEC-5 strip: unverified ⇒ `None` (защита от форжа
    /// «вас исключили» от non-member).
    pub mls_kicked: Option<Vec<u8>>,
    /// GROUP-FS F10 S4: `Some(32-byte token)` ⇒ scanner отправил
    /// `min:qr_invite` приняв QR-invite. Inviter-handler валидирует token
    /// против `GroupRegistry::pending_qr_tokens`; при match — consume
    /// (one-shot) + trigger AddGroupMember(source_hash). SEC-5 strip:
    /// unverified ⇒ `None` (защита от форжа «я принял ваш invite»).
    pub qr_invite_token: Option<Vec<u8>>,
    /// SCRSEC-2 A: `Some(true/false)` ⇒ peer прислал screen-policy (`min:noss`).
    /// node.rs эмитит `ScreenPolicyReceived`, НЕ inbox_insert. SEC-5 strip:
    /// unverified ⇒ `None` (нельзя форжем навязать чужой клиент FLAG_SECURE).
    pub noss: Option<bool>,
    /// FWD-POLICY (единица 15): `Some(true/false)` ⇒ peer прислал политику
    /// «не выноси мои сообщения из чата» (`min:nofwd`, тот же пакет, что
    /// `noss`). SEC-5 strip: unverified ⇒ `None`.
    pub nofwd: Option<bool>,
    /// MSGR-PROFILE: `Some(bytes)` ⇒ peer прислал микро-аватар (`min:avatar`).
    /// node.rs эмитит `AvatarReceived`, НЕ inbox_insert. SEC-5 strip:
    /// unverified ⇒ `None` (нельзя форжем подменить фото контакта).
    pub avatar: Option<Vec<u8>>,
    /// SCRSEC-2 уведомление: `true` ⇒ peer сделал скриншот (`min:ss_taken`).
    /// node.rs эмитит `ScreenshotTaken`, НЕ inbox_insert. SEC-5 strip:
    /// unverified ⇒ `false` (нельзя форжем приписать пиру скриншот).
    pub ss_taken: bool,
    /// GROUP-ROLES S6c: `Some(MemberBlockRef)` ⇒ verified signed
    /// `min:member_block` (admin-block/unblock, синк между узлами).
    /// node.rs проверяет `can(actor, Kick, target)`+иерархию против ролей,
    /// которые даёт `F`, LWW по подписанному ts; при успехе apply+persist+emit
    /// `GroupMemberBlocked`/`GroupMemberUnblocked`, иначе fail-closed drop.
    /// SEC-5 strip: unverified ⇒ `None`.
    pub member_block: Option<min_lxmf::MemberBlockRef>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `Some(GroupMetaFragRef)` ⇒
    /// verified `min:group_meta_frag` — один фрагмент опаковой нарезки
    /// более крупного group-meta сообщения (Welcome/Commit/burst). node.rs
    /// (`handle_incoming_group_meta`) буферизует по `(source, blob_id)` и,
    /// собрав все `total` штук, восстанавливает исходный signed-wire и
    /// заново прогоняет его через `parse`/`verify`/диспетчер. SEC-5 strip:
    /// unverified ⇒ `None` (иначе атакер мог бы скармливать произвольные
    /// чанки в сборку под чужим source).
    pub group_meta_frag: Option<min_lxmf::GroupMetaFragRef>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: `Some(invite_blob)` ⇒ a roster
    /// owner pushed us an invite (`min:rost_inv`) instead of a QR code or
    /// share link. The blob is self-verifying (owner identity and signature
    /// inside it, `min_store::roster_invite::parse_invite`), and the receive
    /// handler additionally requires the LXMF sender to be that owner. Receipt
    /// never mutates the store: the node emits `RosterInviteReceived` and waits
    /// for an explicit accept from the UI (`NodeApi::roster_accept`), so nobody
    /// can silently plant a roster on us. SEC-5 strip: unverified ⇒ `None`
    /// (mirror `min:qr_invite`).
    pub roster_invite_blob: Option<Vec<u8>>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `Some` ⇒ a member confirms it applied
    /// a Welcome/Commit at some epoch (`min:group_ack`), unicast to
    /// whoever delivered it. The receive handler resolves the acker's MLS
    /// credential via `credential_of` and clears only that target's
    /// outstanding retry entry. SEC-5 strip: unverified ⇒ `None` (a forged
    /// ack could otherwise silence a real retry).
    pub group_ack: Option<min_lxmf::GroupAckRef>,
    /// TASK-170 §5: deferred group messages (`lxmf.group_catchup`), sent
    /// in the sender's PQ pair. Unverified is dropped (`from_parsed`).
    pub group_catchup: Option<min_lxmf::GroupCatchup>,
    /// TASK-220: a member names group messages we carried to it that it can
    /// never open (`lxmf.group_nack`). Unverified is dropped (`from_parsed`):
    /// a forged NACK could otherwise pull a resend.
    pub group_nack: Option<min_lxmf::GroupNack>,
    /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ это сообщение
    /// пришло через Resource-over-Link (крупное вложение). UI матчит rhash
    /// против `NodeEvent::ResourceReceiveProgress.rhash_hex`, чтобы рисовать
    /// прогресс-бар на ChatMsg. `None` ⇒ opportunistic single-packet путь
    /// (мелкое вложение или текст; прогресс-бар не нужен).
    pub resource_rhash_hex: Option<String>,
    /// UX-D-3: пакет шёл через ретрансляторы (`DataPacket.hops > 0`). UI
    /// рисует «↔↔» иконку на bubble. Source — receive-side opportunistic
    /// path; Resource-over-Link сейчас всегда `false`
    /// (задача `UX-D-3-resource-via-relay`).
    pub via_relay: bool,
    /// FT-net4 bug-2/7 (Resource-over-Link follow-up): входящий signed-LXMF,
    /// собранный по Resource-over-Link (`ingest_link_lxmf`), ушёл в sealed
    /// spool из-за locked-DEK (фон) — `Some(source_hash)`. node.rs тогда НЕ
    /// эмитит `LxmfReceived` (доедет на drain), а шлёт контент-less
    /// `BackgroundMessageSpooled`. `None` ⇒ не спулилось (зеркало
    /// `DataOutcome::spooled_sender` для opportunistic-пути).
    pub spooled_sender: Option<[u8; ADDRESS_LEN]>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: это сообщение УЖЕ лежит в
    /// inbox'е — доехала вторая копия (пересылка delivery-тика при потерянном
    /// ACK либо офлайн-конверт через propagation-ноду поверх уже доставленной
    /// прямой). Строки не добавилось (`inbox_insert_full` → `Ok(None)` по
    /// UNIQUE-индексу на `msg_hash`), и `LxmfReceived` node.rs не эмитит —
    /// иначе пользователь увидел бы сообщение дважды.
    ///
    /// **Подтверждение приёма при этом обязано уйти:** отправитель молчания не
    /// отличит от потери и будет повторять до самого TTL очереди.
    pub duplicate: bool,
}

impl LxmfOutcome {
    /// SEC-5: единственная точка построения `LxmfOutcome` из распарсенного
    /// `LxmfMessage`. При `verified=false` plaintext-поля (content/title/
    /// reply_quote/image/files) НЕ пробрасываются наверх caller'у — защита
    /// от content-injection якобы от контакта (активный MITM до шифрования
    /// announce). Сохраняются только metadata (source_hash/timestamp/
    /// verified) — caller видит «пришло unverified от X», но не его тело.
    pub fn from_parsed(lxmf: min_lxmf::LxmfMessage, verified: bool) -> Self {
        if verified {
            Self {
                source_hash: lxmf.source_hash,
                destination_hash: lxmf.destination_hash,
                timestamp: lxmf.timestamp,
                title: lxmf.title,
                content: lxmf.content,
                verified: true,
                needs_bundle: false,
                reply_quote: lxmf.reply_quote,
                image: lxmf.image,
                files: lxmf.files,
                read_to: lxmf.read_to,
                delivery_ack: lxmf.delivery_ack,
                reaction: lxmf.reaction,
                channel_id: lxmf.channel_id,
                edit_ref: lxmf.edit_ref,
                delete_target_ts: lxmf.delete_target_ts,
                relayed_from: lxmf.relayed_from,
                typing: lxmf.typing,
                roster_leave: lxmf.roster_leave,
                roster_remove: lxmf.roster_remove,
                roster_join_sig: lxmf.roster_join_sig,
                kp_request: lxmf.kp_request,
                kp_response: lxmf.kp_response,
                mls_welcome: lxmf.mls_welcome,
                mls_commit: lxmf.mls_commit,
                group_msg: lxmf.group_msg,
                welcome_relay: lxmf.welcome_relay,
                mls_left: lxmf.mls_left,
                mls_kicked: lxmf.mls_kicked,
                qr_invite_token: lxmf.qr_invite_token,
                noss: lxmf.noss,
                nofwd: lxmf.nofwd,
                avatar: lxmf.avatar,
                ss_taken: lxmf.ss_taken,
                member_block: lxmf.member_block,
                group_meta_frag: lxmf.group_meta_frag,
                roster_invite_blob: lxmf.roster_invite_blob,
                group_ack: lxmf.group_ack,
                group_catchup: lxmf.group_catchup,
                group_nack: lxmf.group_nack,
                resource_rhash_hex: None,
                via_relay: false,
                spooled_sender: None,
                duplicate: false,
            }
        } else {
            Self {
                source_hash: lxmf.source_hash,
                destination_hash: lxmf.destination_hash,
                timestamp: lxmf.timestamp,
                title: Vec::new(),
                content: Vec::new(),
                verified: false,
                needs_bundle: false,
                reply_quote: None,
                image: None,
                files: Vec::new(),
                read_to: None,
                delivery_ack: None,
                reaction: None,
                channel_id: None,
                edit_ref: None,
                delete_target_ts: None,
                relayed_from: None,
                typing: false,
                roster_leave: None,
                roster_remove: None,
                roster_join_sig: None,
                kp_request: false,
                kp_response: None,
                mls_welcome: None,
                mls_commit: None,
                group_msg: None,
                welcome_relay: None,
                mls_left: None,
                mls_kicked: None,
                qr_invite_token: None,
                noss: None,
                nofwd: None,
                avatar: None,
                ss_taken: false,
                member_block: None,
                group_meta_frag: None,
                roster_invite_blob: None,
                group_ack: None,
                group_catchup: None,
                group_nack: None,
                resource_rhash_hex: None,
                via_relay: false,
                spooled_sender: None,
                duplicate: false,
            }
        }
    }
}

/// Результат `handle_incoming_link_request`. `Some` — link зарегистрирован
/// в LinkRegistry; `None` — LR не к нашему destination, пропущен.
#[derive(Debug, Clone)]
pub struct LinkOutcome {
    pub link_id: [u8; 16],
    pub role: LinkRole,
    /// `LINK-COUNT-UNCAPPED`: сессия, вытесненная капом непрошеных Link'ов
    /// ради этой. `None` — место было.
    ///
    /// Возвращается наружу, потому что снять спутников умершего Link'а
    /// (`resource_links`, `bundle_served`, `sync_links`, ratchet-привязку)
    /// может только `node_loop` — он ими и владеет. Кап на реестр без этой
    /// уборки был бы бесполезен: карты продолжили бы расти.
    pub evicted_link_id: Option<[u8; 16]>,
}
