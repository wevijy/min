//! Типы сообщения и его ссылочных полей плюс `LxmfError`.

use thiserror::Error;

#[allow(unused_imports)]
use crate::*;

/// MSGR-REACT: атомарная пара `(target_ts, emoji)` из `fields[0xFD]`
/// (Min-extension). Конструируется только если ОБА ключа
/// (`min:react_t` + `min:react_e`) присутствуют и target_ts конечен;
/// иначе `None` в [`LxmfMessage.reaction`]. `emoji == ""` =
/// семантический unreact (явное снятие).
/// MSGR-EDITDEL B2: пара (target_ts, new_content) из `fields[0xFD]`
/// (`min:edit_t`+`min:edit_c`). Atomic: оба ключа обязательны (forward-
/// compat — одиночный ⇒ малформ ⇒ игнор).
#[derive(Clone, Debug, PartialEq)]
pub struct EditRef {
    /// LXMF wire-timestamp редактируемого сообщения (отождествляет row
    /// в inbox/outbox по `lxmf_timestamp_f64`). Конечен by construction.
    pub target_ts: f64,
    /// UTF-8 новый text, capped до [`MAX_EDIT_CONTENT_BYTES`].
    pub new_content: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ReactionRef {
    /// LXMF wire-timestamp того сообщения, на которое реагируют (f64
    /// секунд, идентичен `outbox.lxmf_timestamp_f64`/`inbox.lxmf_
    /// timestamp_f64`). Конечен (не NaN/Inf) by construction parse.
    pub target_ts: f64,
    /// UTF-8 emoji ≤ [`MAX_REACT_EMOJI_CHARS`]. `""` = unreact.
    pub emoji: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LxmfMessage {
    pub destination_hash: [u8; DESTINATION_LEN],
    pub source_hash: [u8; DESTINATION_LEN],
    pub signature: [u8; SIGNATURE_LEN],
    pub timestamp: f64,
    pub title: Vec<u8>,
    pub content: Vec<u8>,
    /// MSGR-EPHEMERAL E2: per-message TTL (сек) из `fields[0xFD]
    /// ["min:ttl_s"]` (Min-extension). `None` если поля нет, отправитель
    /// не-Min, или структура малформенна — forward-compat: `parse()`
    /// НЕ падает на чужих/битых полях (interop-выживание).
    pub ttl_secs: Option<u32>,
    /// MSGR-REPLY R1: цитата-сниппет из `fields[0xFD]["min:reply"]`
    /// (Min-extension, тот же толерантный forward-compat-контракт).
    /// `None` если нет/не-Min/малформ/слишком длинно (capped).
    pub reply_quote: Option<String>,
    /// MSGR-ATTACH (R4b): изображение из `fields[0x06]` =
    /// `(type, bytes)` (LXMF reserved FIELD_IMAGE). `None` если нет/
    /// малформ — forward-compat (parse НЕ падает).
    pub image: Option<(String, Vec<u8>)>,
    /// MSGR-FILE (R4b): вложения из `fields[0x05]` =
    /// `[(filename, bytes), …]` (LXMF reserved FIELD_FILE_ATTACHMENTS).
    /// Пусто если нет/малформ.
    pub files: Vec<(String, Vec<u8>)>,
    /// Сколько вложений (`fields[0x05]` + `fields[0x06]`) отправитель приложил,
    /// а разбор **не отдал**: длина за приёмным капом либо малформенный
    /// элемент. `0` — потерь нет.
    ///
    /// Поле существует затем, чтобы отказ был **выразим**. До него пустой
    /// `files` при `Ok(_)` означал одновременно «вложений не было» и
    /// «вложение исчезло», и слой выше их не различал: пользователь видел
    /// пустой пузырь без ошибки и без лога. Замер границы —
    /// `measure_oversize_attachment_vanishes_without_error`: 524 288 Б ⇒
    /// `files=1`, 524 289 Б ⇒ `files=0`, `Ok` в обоих случаях.
    ///
    /// Почему маркер, а не `Err`: разбор `fields` у этого крейта
    /// forward-compat по контракту (чужой клиент с незнакомым полем не должен
    /// ронять приём), и на `Ok` в этой точке стоят тесты соседних крейтов.
    /// Маркер даёт то же знание, не меняя контракта.
    pub attachments_dropped: u32,
    /// MSGR-READ: cursor read-receipt'а из `fields[0xFD]["min:read_to"]`
    /// (Min-extension). `Some(ts_f64)` ⇒ отправитель прочитал все
    /// сообщения с `lxmf_timestamp <= ts_f64` от этого пира. `None`
    /// для обычных сообщений (forward-compat — не Min-клиент / нет
    /// поля).
    pub read_to: Option<f64>,
    /// MSGR-DELIVERY: `Some(msg_hash)` ⇒ это подтверждение доставки
    /// (`fields[0xFD]["min:ack"]`), пустые content/title. Получатель такого
    /// сообщения = исходный отправитель: он помечает свою outbox-строку с этим
    /// `msg_hash` как доставленную. Обычные сообщения — `None`.
    /// SEC-5 strip: unverified ⇒ `None` (чужой подписью нельзя подтвердить
    /// доставку и тем самым остановить повтор).
    pub delivery_ack: Option<[u8; DELIVERY_ACK_LEN]>,
    /// MSGR-REACT: реакция-ссылка из `fields[0xFD]`
    /// (пара `min:react_t`+`min:react_e`, Min-extension). `Some` ⇒
    /// отправитель реагирует на своё сообщение `target_ts` emoji-
    /// строкой (пустая ⇒ unreact). `None` если хотя бы один ключ
    /// отсутствует / target_ts невалиден (forward-compat: parse не
    /// падает на чужих/битых полях).
    pub reaction: Option<ReactionRef>,
    /// MSGR-CHANNEL C-S1: `Some(roster_id_hex)` ⇒ это fan-out копия
    /// channel-post'а из roster'а `roster_id_hex`. Получатель смотрит
    /// roster, валидирует source_hash == owner.dest_hash и эмитит
    /// `ChannelPostReceived` вместо `LxmfReceived` (C-S2). `None` для
    /// обычного direct-LXMF. Forward-compat: невалидный hex /
    /// нестандартная длина ⇒ `None` (поле молча игнорируется).
    pub channel_id: Option<String>,
    /// MSGR-EDITDEL B2: edit-meta-msg (`min:edit_t`+`min:edit_c` pair).
    /// `Some(EditRef)` + пустой content+title ⇒ author редактирует target.
    /// node.rs apply'ит через `inbox_set_edit`/`outbox_set_edit` И НЕ
    /// эмитит `LxmfReceived`. Unverified edit отвергается (`from_parsed`).
    pub edit_ref: Option<EditRef>,
    /// MSGR-EDITDEL B2: delete-meta-msg (`min:del_t` single). `Some(ts)` +
    /// пустой content+title ⇒ author удаляет target. node.rs apply'ит
    /// через `inbox_set_deleted`/`outbox_set_deleted`. Unverified delete
    /// отвергается (`from_parsed`).
    pub delete_target_ts: Option<f64>,
    /// MSGR-GROUP G-S1: hex Ed25519 pubkey оригинального автора (если
    /// post пришёл через owner-relay). UI рисует «Bob: hello» в
    /// roster-view. Sender-verify не ослабляется (source все равно
    /// должен быть owner roster'а); rel_from — дополнительная атрибуция.
    /// `None` для каналов (policy=Channel) и для прямых owner-постов.
    pub relayed_from: Option<String>,
    /// MSGR-TYPING (meta-LXMF): `true` ⇒ это typing-marker (sender печатает).
    /// `false` (по умолчанию) для обычных сообщений. Receiver emit'ит
    /// `TypingReceived`, НЕ inbox_insert (transient). Forward-compat:
    /// если поля нет / не bool ⇒ `false`.
    pub typing: bool,
    /// GROUP-leave-wire: `Some(roster_id_hex)` ⇒ это leave-meta-msg
    /// (sender просит исключить себя из roster'а). Empty content/title.
    /// SEC-5 strip: unverified ⇒ `None` (нельзя инициировать leave чужой
    /// подписью). Forward-compat: невалидный hex/длина ⇒ `None`.
    pub roster_leave: Option<String>,
    /// GROUP-remove-wire: `Some((roster_id_hex, member_identity_hex))` ⇒
    /// это remove-meta-msg от owner'а. Empty content/title. Receiver:
    /// если member == me → удалить roster локально; иначе → удалить
    /// member из своей копии roster'а. SEC-5 strip on !verified.
    pub roster_remove: Option<RosterRemoveRef>,
    /// `ONBOARD-3` join-wire: `Some(sig)` ⇒ отправитель просит владельца
    /// принять его в roster, помеченный парным `channel_id`. `sig` — подпись
    /// владельца, вырезанная из invite-blob; владелец пересобирает
    /// подписанный payload из своей же строки roster'а и проверяет её.
    /// Empty content/title. SEC-5 strip: unverified ⇒ `None` (чужой подписью
    /// нельзя инициировать вступление за третье лицо).
    pub roster_join_sig: Option<[u8; ROSTER_JOIN_SIG_LEN]>,
    /// GROUP-FS F3: `true` ⇒ это KeyPackage-request marker (owner просит
    /// у будущего члена свежий MLS KeyPackage). Empty content/title.
    /// Forward-compat: чужой клиент с `min:kp_req=str` ⇒ `false`.
    pub kp_request: bool,
    /// GROUP-FS F3: `Some(kp_bytes)` ⇒ KeyPackage-response с
    /// сериализованным MLS KeyPackage (`tls_serialize_detached`).
    /// Empty content/title. Cap [`MAX_KP_RESP_BYTES`]; превышение ⇒
    /// `None` (forward-compat, parse не падает).
    pub kp_response: Option<Vec<u8>>,
    /// GROUP-FS F4: `Some(welcome_bytes)` ⇒ MLS Welcome к новому члену.
    /// Empty content/title. `welcome_bytes` = `tls_serialize_detached`
    /// от `MlsMessageOut` после `Session::add_member`. Cap
    /// [`MAX_WELCOME_BYTES`]; превышение ⇒ `None` (forward-compat).
    pub mls_welcome: Option<Vec<u8>>,
    /// GROUP-FS F6: `Some(commit_bytes)` ⇒ MLS Commit для existing-
    /// members (fan-out от owner/admin). Empty content/title.
    /// `commit_bytes` = `tls_serialize_detached` от `MlsMessageOut`
    /// после `Session::add_member`/`remove_member_by_identity`. Cap
    /// [`MAX_COMMIT_BYTES`]; превышение ⇒ `None` (forward-compat).
    pub mls_commit: Option<Vec<u8>>,
    /// GROUP-FS F5: `Some(GroupMessageRef)` ⇒ application-сообщение
    /// группы. Empty content/title (plaintext ВНУТРИ ciphertext'а).
    /// Caps [`MAX_GROUP_ID_BYTES`]/[`MAX_GROUP_MSG_BYTES`]; превышение
    /// либо отсутствие парного поля ⇒ `None` (forward-compat).
    pub group_msg: Option<GroupMessageRef>,
    /// GROUP-FS F6 S4: `Some(WelcomeRelayRef)` ⇒ owner просит current-
    /// epoch member'а форварднуть `welcome_bytes` к `target_dest_hash`
    /// (mesh-realistic fallback когда owner не знает path к new member,
    /// но другой член знает). Forge-protection — relay-receiver делает
    /// membership-check (peek group_id из welcome_bytes). Атомарная пара
    /// `[target, welcome]`; невалидная ⇒ `None` (forward-compat).
    pub welcome_relay: Option<WelcomeRelayRef>,
    /// GROUP-FS F8 S2: `Some(group_id_bytes)` ⇒ leaving-member отправил
    /// `min:mls_left` hint (UI «X покинул(а) группу»). Cap
    /// [`MAX_GROUP_ID_BYTES`]; превышение ⇒ `None` (forward-compat).
    /// **НЕ MLS-Commit** — receiver не делает auto-Commit; UI hint только.
    /// SEC-5 strip on !verified.
    pub mls_left: Option<Vec<u8>>,
    /// GROUP-FS F9 S3: `Some(group_id_bytes)` ⇒ owner отправил
    /// `min:mls_kicked` hint удалённому участнику. Receiver mark'ает
    /// `previous_membership=true` локально + drop'ает entry. Cap
    /// [`MAX_GROUP_ID_BYTES`]; превышение ⇒ `None` (forward-compat).
    /// SEC-5 strip on !verified.
    pub mls_kicked: Option<Vec<u8>>,
    /// GROUP-FS F10 S4: `Some(token_bytes)` ⇒ scanner отправил
    /// `min:qr_invite` с 32-байтным token из `min://invite` QR. Inviter
    /// (handler в `node.rs`) валидирует token против pending-таблицы;
    /// при match — consume + trigger AddGroupMember(source_hash). Длина ≠
    /// [`QR_INVITE_TOKEN_LEN`] ⇒ `None` (forward-compat, parse не падает).
    pub qr_invite_token: Option<Vec<u8>>,
    /// SCRSEC-2 A (screen-policy): `Some(true/false)` ⇒ peer сообщил свою
    /// политику «не скриньте наш чат». `None` для обычных сообщений / не-Min /
    /// малформ (forward-compat: не bool ⇒ `None`). Empty content/title.
    /// Receiver персистит per-conversation и FLAG_SECURE'ит экран этого чата.
    pub noss: Option<bool>,
    /// FWD-POLICY (единица 15): `Some(true/false)` ⇒ peer сообщил политику
    /// «не выноси мои сообщения из чата». Едет в том же policy-сообщении, что
    /// [`Fields::noss`]. `None` — ключа не было (старый клиент / обычное
    /// сообщение / не bool) ⇒ читается как «не просил».
    pub nofwd: Option<bool>,
    /// MSGR-PROFILE: `Some(bytes)` ⇒ peer прислал свой микро-аватар (WebP,
    /// не длиннее [`MAX_AVATAR_BYTES`]). Длиннее потолка / не bin ⇒ `None`
    /// (приёмный кап — на разборе, чтобы чужой клиент не заставил нас
    /// держать в памяти что попало). Empty content/title.
    pub avatar: Option<Vec<u8>>,
    /// SCRSEC-2 уведомление: `true` ⇒ peer сделал скриншот нашего чата
    /// (boolean-marker, mirror `typing`). Empty content/title. Receiver emit'ит
    /// `ScreenshotTaken`, НЕ inbox_insert. Forward-compat: нет/не bool ⇒ `false`.
    pub ss_taken: bool,
    /// GROUP-ROLES S2: `Some(RoleChangeRef)` ⇒ signed admin-действие смены
    /// роли (`min:role_change`). Empty content/title. `new_role` — сырой
    /// wire-байт; семантику (`Role::from_u8` + иерархия `can`) + verified-only
    /// strip применяет receive-handler S3 (`node.rs`). `None` для обычных
    /// сообщений / не-Min / малформ (forward-compat: parse не падает).
    pub role_change: Option<RoleChangeRef>,
    /// GROUP-ROLES S6c: `Some(MemberBlockRef)` ⇒ signed admin-block-действие
    /// (`min:member_block`). Empty content/title.
    /// Authz + LWW по подписанному ts применяет receive-handler (`node.rs`);
    /// verified-only strip в `from_parsed`. `None` для обычных / не-Min /
    /// малформ.
    pub member_block: Option<MemberBlockRef>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `Some(GroupMetaFragRef)` ⇒
    /// это один фрагмент опаковой нарезки более крупного `min:`-сообщения
    /// (Welcome/Commit/burst), сделанной ПОСЛЕ подписи узла-отправителя.
    /// node.rs буферизует фрагменты по `(source, blob_id)` и, собрав
    /// `total` штук, конкатенирует чанки в исходный signed-wire и заново
    /// прогоняет его через `parse`/`verify`/диспетчер — существующий приёмный
    /// путь остаётся неизменным. `None` для обычных сообщений / не-Min /
    /// малформ (forward-compat).
    pub group_meta_frag: Option<GroupMetaFragRef>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: `Some(invite_blob)` ⇒ a roster
    /// owner pushed us an invite blob (`MRI1`, `min:rost_inv`) instead of a QR
    /// code or share link. Self-verifying (owner identity and signature inside
    /// the blob, checked by `min_store::roster_invite::parse_invite` in the
    /// receive handler); stripped for unverified senders in `from_parsed`.
    /// `None` for ordinary, non-Min and malformed messages.
    pub roster_invite_blob: Option<Vec<u8>>,
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2: `Some(RoleCertRef)` ⇒ the
    /// group owner's node delivered an admin's role certificate
    /// (`min:role_cert`). Empty content/title. Opaque here; min-node verifies
    /// it for its own leaf key. Stripped for unverified senders in
    /// `from_parsed`. `None` for ordinary, non-Min and malformed messages.
    pub role_cert: Option<RoleCertRef>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `Some(GroupAckRef)` ⇒ a member confirms
    /// it applied a Welcome/Commit at `epoch` (`min:group_ack`). Empty
    /// content/title. Unicast to whoever delivered that Welcome/Commit;
    /// the receive handler clears only that target's outstanding retry
    /// entry. `None` for ordinary, non-Min and malformed messages.
    pub group_ack: Option<GroupAckRef>,
}

/// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2: the pair `(group_id, cert)` from
/// `fields[0xFD]["min:role_cert"]`. Caps by construction: `group_id` non-empty
/// and at most [`MAX_GROUP_ID_BYTES`], `cert` exactly [`ROLE_CERT_LEN`] bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct RoleCertRef {
    pub group_id: Vec<u8>,
    pub cert: [u8; ROLE_CERT_LEN],
}

/// `GROUP-CONTROL-NO-APPLY-ACK`: the pair `(group_id, epoch)` from
/// `fields[0xFD]["min:group_ack"]`. Caps by construction: `group_id`
/// non-empty and at most [`MAX_GROUP_ID_BYTES`].
#[derive(Clone, Debug, PartialEq)]
pub struct GroupAckRef {
    pub group_id: Vec<u8>,
    pub epoch: u64,
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: один фрагмент нарезки из
/// `fields[0xFD]["min:group_meta_frag"]` — `array[bin blob_id(8), uint index,
/// uint total, bin chunk]`. `blob_id` группирует фрагменты одной нарезки от
/// одного отправителя (различает конкурентные нарезки); `index < total`,
/// `total >= 1` гарантированы парсером (иначе `None` целиком — malformed
/// нарезку нельзя ни собрать, ни отличить дубликат от последнего чанка).
/// Cap чанка [`MAX_GROUP_META_FRAG_CHUNK_BYTES`] — защита декодера, а не
/// бюджет отправителя (реальный бюджет считает `min_packet::mtu` на
/// send-стороне).
#[derive(Clone, Debug, PartialEq)]
pub struct GroupMetaFragRef {
    pub blob_id: [u8; GROUP_META_FRAG_ID_LEN],
    pub index: u8,
    pub total: u8,
    pub chunk: Vec<u8>,
}

/// GROUP-FS F6 S4: тройка `(target_dest_hash, welcome_bytes, group_id)`
/// из `fields[0xFD]["min:mls_welcome_relay"]`. **`group_id` явно в wire**,
/// потому что peek из welcome_bytes невозможен (Welcome MLS-сообщение
/// шифрует group_info joiner_secret'ом; receiver-relayer не имеет к нему
/// доступа). Owner знает group_id и пишет; relayer читает, чтобы выполнить
/// forge-protection check (`am_member_of(group_id)`).
///
/// Cap'ы валидируются by construction parse: `target=[u8; DESTINATION_LEN]` (LXMF
/// dest_hash длина), `welcome ≤ MAX_WELCOME_BYTES`, `group_id ≤
/// MAX_GROUP_ID_BYTES`.
#[derive(Clone, Debug, PartialEq)]
pub struct WelcomeRelayRef {
    pub target_dest_hash: [u8; DESTINATION_LEN],
    pub welcome_bytes: Vec<u8>,
    pub group_id: Vec<u8>,
}

/// GROUP-ROLES S2: тройка `(group_id, target_dest_hash, new_role)` из
/// `fields[0xFD]["min:role_change"]`. Носитель signed admin-действия смены
/// роли (Path 2). `new_role` — СЫРОЙ wire-байт (`Role::to_u8`), НЕ
/// валидируется здесь: codec-слой не знает семантику `Role` (нет dep на
/// min-node), reserved/неизвестный байт проходит forward-compat и
/// fail-closed'ится в receive-handler S3. Cap'ы by construction parse:
/// `group_id` непустой ≤ [`MAX_GROUP_ID_BYTES`], `target` ровно
/// [`DESTINATION_LEN`] байт.
#[derive(Clone, Debug, PartialEq)]
pub struct RoleChangeRef {
    pub group_id: Vec<u8>,
    pub target_dest_hash: [u8; DESTINATION_LEN],
    pub new_role: u8,
}

/// GROUP-ROLES S6c: тройка `(group_id, target_dest_hash, blocked)` из
/// `fields[0xFD]["min:member_block"]`. Носитель signed admin-block-действия.
/// `blocked`: `true`=заблокировать, `false`=снять.
/// Authz (актор owner/admin, иерархия Kick) + LWW-конвергенция по подписанному
/// LXMF-ts — receive-handler (`node.rs`); codec семантику не знает. Cap'ы by
/// construction parse: `group_id` непустой ≤ [`MAX_GROUP_ID_BYTES`], `target`
/// ровно [`DESTINATION_LEN`] байт.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberBlockRef {
    pub group_id: Vec<u8>,
    pub target_dest_hash: [u8; DESTINATION_LEN],
    pub blocked: bool,
}

/// GROUP-remove-wire: пара (roster_id_hex, member_identity_hex). Atomic:
/// оба ключа обязательны (forward-compat — одиночный ⇒ малформ ⇒
/// `roster_remove=None`, как REACT/EDIT pair).
#[derive(Clone, Debug, PartialEq)]
pub struct RosterRemoveRef {
    /// Hex 32 char (16 байт truncated dest_hash). Валиден by construction.
    pub roster_id_hex: String,
    /// Hex 128 char (64 байта member identity = sign+enc). Валиден by
    /// construction parse.
    pub member_identity_hex: String,
}

/// GROUP-FS F5: атомарная пара `(group_id, ciphertext)` из
/// `fields[0xFD]["min:mls_app_msg"]`. `group_id` — raw bytes
/// (`Session::group_id_bytes()`), не truncated_hash; `ciphertext` —
/// `tls_serialize_detached` от MLS `PrivateMessage` (`Session::encrypt`).
/// Caps [`MAX_GROUP_ID_BYTES`] и [`MAX_GROUP_MSG_BYTES`] валидируются by
/// construction parse: невалидные размеры ⇒ `LxmfMessage.group_msg=None`
/// (forward-compat).
#[derive(Clone, Debug, PartialEq)]
pub struct GroupMessageRef {
    /// MLS group_id — указатель на сессию в локальном `GroupRegistry`.
    pub group_id: Vec<u8>,
    /// MLS PrivateMessage ciphertext. Сама MLS-decryption сделает sender-
    /// verify внутри; LXMF transport-verify лишь защищает structural
    /// поля (group_id pointer от подмены).
    pub ciphertext: Vec<u8>,
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: a group control message the sender is not
/// allowed to write, because the field meant to carry it caps shorter.
///
/// Until this existed the encoder filtered the oversized field out and handed
/// back a well-formed, empty meta-LXMF. The newcomer then got a message with
/// no Welcome in it and the sender was told nothing, so a group that outgrew
/// [`MAX_WELCOME_BYTES`] stopped admitting members without a single line
/// anywhere saying so. The refusal is named here so every send path has
/// something to report and to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum GroupMetaTooLarge {
    #[error("MLS Welcome is {len} B, over the {cap} B cap of `min:mls_welcome`")]
    Welcome { len: usize, cap: u64 },
    #[error("MLS Commit is {len} B, over the {cap} B cap of `min:mls_commit`")]
    Commit { len: usize, cap: u64 },
}

#[derive(Debug, Error)]
pub enum LxmfError {
    #[error("wire-buffer слишком короткий: {got} байт (минимум {min})")]
    TooShort { got: usize, min: usize },
    #[error("msgpack decode error: {0}")]
    MsgpackDecode(String),
    #[error("неожиданная структура payload: ожидался msgpack array из 4 элементов")]
    BadPayloadShape,
    #[error("подпись невалидна")]
    BadSignature,
    #[error("публичный ключ источника невалиден")]
    BadSourceKey,
    #[error("batch содержит слишком много сообщений: {0} > u32::MAX")]
    BatchTooLarge(usize),
}
