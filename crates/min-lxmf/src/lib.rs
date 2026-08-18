//! LXMF minimal wire-format. Reference: `LXMF/LXMessage.py::pack`/`unpack`.
//!
//! Wire bytes:
//! ```text
//! destination_hash (24) | source_hash (24) | signature (64) | msgpack_payload
//! ```
//!
//! `msgpack_payload = msgpack.packb([timestamp_f64, title_bin, content_bin, fields_map])`.
//!
//! Подпись: `signature = Ed25519.sign(source.priv, signed_part)` где
//! ```text
//! hashed_part = destination_hash || source_hash || msgpack_payload
//! message_hash = SHA-256(hashed_part)             # 32 bytes
//! signed_part  = hashed_part || message_hash
//! ```
//!
//! `msgpack_payload` в `hashed_part` — **4-элементный**. Отправитель может
//! приложить message-stamp пятым элементом уже ПОСЛЕ подписи, поэтому на
//! проводе payload бывает 5-элементным; перед проверкой подписи stamp
//! отрезается — см. [`signed_payload`] (PKT-F11).
//!
//! Ширина `destination_hash`/`source_hash` у Min — [`DESTINATION_LEN`] (24),
//! а не 16 как в RNS/LXMF (осознанное расхождение, `plans/announce-redesign.md`
//! §4/§9). Байтовая семантика payload'а от этого не зависит и сверяется с
//! реальным python-LXMF (`tests/interop/lxmf_message_stamp_vectors.json`).

use std::borrow::Cow;
use std::io::Cursor;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DESTINATION_LEN: usize = ADDRESS_LEN;
pub const SIGNATURE_LEN: usize = 64;
const HEADER_LEN: usize = DESTINATION_LEN + DESTINATION_LEN + SIGNATURE_LEN; // 112
const MESSAGE_HASH_LEN: usize = 32;

/// LXMF `FIELD_CUSTOM_META` (`LXMF/LXMF.py:36`, python-LXMF 0.9.8) —
/// единственный LXMF-санкционированный слот под произвольную метадату.
/// Min-extension кладёт сюда map с namespace-конвенцией `min:` (НЕ
/// сквоттим неаллоцированный `0x10` — риск коллизии с будущим стандартом).
const FIELD_CUSTOM_META: u8 = 0xFD;
/// LXMF `FIELD_FILE_ATTACHMENTS` (`LXMF/LXMF.py:12`, REAL python-LXMF;
/// reserved — НЕ `min:`-ext, иначе ломается interop с Sideband/
/// Columba). Значение = msgpack-массив `[[fname:str, bytes], …]`
/// (Sideband-конвенция). Запинено из РЕАЛЬНОГО источника (red-line
/// как 0xFD): расхождение байта ⇒ чужой клиент не покажет вложение.
const FIELD_FILE_ATTACHMENTS: u8 = 0x05;
/// LXMF `FIELD_IMAGE` (`LXMF/LXMF.py:13`). Значение = msgpack
/// `[type:str, bytes]`, type ∈ "png"/"jpg"/"webp" (Sideband-конв.).
const FIELD_IMAGE: u8 = 0x06;
/// Ключ TTL внутри `fields[0xFD]`. `min:`-namespace = project-wide
/// конвенция для будущих Min-расширений (новая фича = новый ключ).
const MIN_TTL_KEY: &str = "min:ttl_s";
/// MSGR-REPLY R1: ключ цитаты-сниппета внутри `fields[0xFD]` (тот же
/// 0xFD meta-map, что `min:ttl_s`). Self-contained snippet (НЕ
/// reply-to-id — хрупко на mesh без гарант. истории).
const MIN_REPLY_KEY: &str = "min:reply";
/// MSGR-READ: ключ cursor'а read-receipt'а внутри `fields[0xFD]` —
/// f64 секунд (LXMF wire-timestamp последнего прочитанного сообщения
/// отправителя). Получив, отправитель помечает все outbox-сообщения
/// этому пиру с `lxmf_timestamp <= read_to` как прочитанные.
const MIN_READ_TO_KEY: &str = "min:read_to";
/// MSGR-DELIVERY (SIM-FIND-8): подтверждение доставки — 16-байтовый
/// `truncated_hash` подписанного LXMF-wire того сообщения, которое получатель
/// успешно расшифровал И записал к себе. Отправитель по этому хэшу находит
/// строку очереди и переводит её в «доставлено».
///
/// Почему хэш, а не timestamp-cursor (как `min:read_to`): cursor подтверждает
/// «всё до момента T», что верно для чтения, но неверно для доставки —
/// сообщения в mesh приходят вне порядка, и одно доставленное не означает
/// доставку предыдущих. Точная привязка к сообщению обязательна, иначе повтор
/// потерянного будет отменён подтверждением следующего.
///
/// Едет тем же путём, что и тело (внутри MLS на secure-сессии) ⇒ наблюдателю
/// не виден. ACK на ACK не отправляется — иначе петля.
const MIN_ACK_KEY: &str = "min:ack";
/// Длина значения `min:ack` — 16 байт (`min_identity::TRUNCATED_HASH_LEN`).
pub const DELIVERY_ACK_LEN: usize = 16;
/// MSGR-REACT: target_ts реакции — f64 (LXMF wire-timestamp того
/// сообщения, на которое реагируем). Парный с [`MIN_REACT_EMOJI_KEY`]:
/// `ReactionRef` собирается только если оба ключа присутствуют (decode-
/// атомарность). Парные ключи — намеренное продолжение flat-конвенции
/// `min:ttl_s`/`min:reply`/`min:read_to`; альтернатива (nested map)
/// усложнила бы декодер без выигрыша.
const MIN_REACT_TS_KEY: &str = "min:react_t";
/// MSGR-REACT: emoji реакции — str (UTF-8). Пустой `""` = «снять мою
/// реакцию с target_ts» (unreact); пара ключей всё равно отправляется —
/// получатель различает «нет реакции» (нет ключей) vs «снята явно»
/// (`""`).
const MIN_REACT_EMOJI_KEY: &str = "min:react_e";
/// MSGR-CHANNEL C-S1: ключ roster_id_hex в `fields[0xFD]`. Каждая
/// fan-out копия channel-post'а несёт этот тег; получатель резолвит
/// roster в локальной БД, валидирует source==owner, эмитит
/// `ChannelPostReceived`. Значение всегда hex длиной `ROSTER_ID_HEX_LEN`
/// (16-байт truncated hash → 32 hex). Forward-compat: незнакомые длины/
/// типы молча игнорятся (как у других min:-полей).
const MIN_CHANNEL_KEY: &str = "min:channel";
/// 16 байт roster_id × 2 hex = 32 char. Hard cap при decode'е.
pub const ROSTER_ID_HEX_LEN: usize = 32;
/// MSGR-EDITDEL B2: target lxmf_timestamp редактируемого сообщения (f64,
/// тот же primitive что MSGR-REACT/READ). Парный с [`MIN_EDIT_CONTENT_KEY`].
const MIN_EDIT_TS_KEY: &str = "min:edit_t";
/// Новый text (UTF-8, capped). Парный с [`MIN_EDIT_TS_KEY`]; форwarded-compat:
/// одиночный ключ ⇒ edit_ref=None (atomic-pair, mirror REACT).
const MIN_EDIT_CONTENT_KEY: &str = "min:edit_c";
/// MSGR-EDITDEL B2: target lxmf_timestamp удаляемого сообщения (f64). Single
/// ключ (не pair) — content нет, удалить тело по target_ts достаточно.
const MIN_DELETE_TS_KEY: &str = "min:del_t";
/// Cap edit-content на стороне decode (DoS-резист + UI sanity). 8 KiB —
/// > обычного chat-bubble (~1 KiB UTF-8 кириллица), < полного LXMF body cap.
pub const MAX_EDIT_CONTENT_BYTES: u64 = 8192;
/// MSGR-GROUP G-S1 owner-relay: ASCII hex 32-байт Ed25519 pubkey
/// оригинального автора (для group-policy постов, идущих через owner-
/// relay). Decode требует точную длину 64 chars + all-hex. Парный с
/// `min:channel` — без channel-метки rel_from игнорируется.
const MIN_REL_FROM_KEY: &str = "min:rel_from";
/// 32 байта Ed25519 pubkey × 2 hex = 64 char. Hard cap при decode.
pub const REL_FROM_HEX_LEN: usize = 64;
/// MSGR-TYPING (transient meta-LXMF): boolean-marker «отправитель сейчас
/// печатает». Receiver видит → emit `TypingReceived` event, НЕ
/// inbox-insert (transient meta-msg, как read_to/react/edit/delete).
/// Send-side throttled (Android: ≥5s между отправками); receive-side
/// indicator visible 8s после последнего typing event.
const MIN_TYPING_KEY: &str = "min:typing";
/// SCRSEC-2 (screen-policy A): кооперативная просьба «не делай скриншот
/// нашего чата». Значение — bool (`true` = просить FLAG_SECURE, `false` =
/// снять). Шлётся standalone meta-LXMF на открытии чата + при флипе тогла;
/// receiver персистит per-conversation. Честный Min ставит FLAG_SECURE на
/// экран этого чата; камера/чужой клиент обходят (как секретные чаты
/// Telegram). Verified-only (SEC-5 strip).
const MIN_NOSS_KEY: &str = "min:noss";
/// FWD-POLICY (единица 15): кооперативная просьба «не выноси мои сообщения
/// из этого чата» — не сохранять их себе и не пересылать. Значение — bool
/// (`true` = просить, `false` = снять), едет в ТОМ ЖЕ policy-сообщении, что
/// [`MIN_NOSS_KEY`]: политика чата одна, и слать два пакета на каждое
/// открытие чата вместо одного было бы платой ни за что. Отсутствие ключа
/// (старый клиент) ⇒ `None` ⇒ «не просил». Verified-only (SEC-5 strip).
const MIN_NOFWD_KEY: &str = "min:nofwd";
/// MSGR-PROFILE (единица 15+1): микро-аватар владельца — WebP-байты, которые
/// пир кладёт себе как фото контакта. Едет отдельным пустым meta-LXMF на
/// открытии чата (mirror `min:noss`), в announce ему места нет: бюджет
/// визитки — 300 Б на ВЕСЬ app_data.
const MIN_AVATAR_KEY: &str = "min:avatar";

/// Потолок аватара на проводе, в байтах.
///
/// Выведен из геометрии ОДНОГО opportunistic-пакета, а не из вкуса. Замер
/// (`probe`-прогон единицы 16): пустой meta-LXMF = 142 Б, ключ + msgpack-bin
/// шапка ≈ 14 Б, а под открытый текст SINGLE-пакета остаётся
/// `min_packet::mtu::ENCRYPTED_MDU` = 375 Б. Отсюда предел ≈ 219 Б; берём
/// **208** — с запасом на разброс msgpack-обрамления. Тест
/// `avatar_at_the_cap_fits_a_single_packet` (min-node, где доступны обе
/// константы) не даёт числу разъехаться с MTU молча.
///
/// Что это значит для картинки — тоже замер, и он дважды опроверг ожидания.
/// На хосте (PIL) WebP 16×16 давал 74–114 Б, и казалось, что влезет даже
/// 48×48. На УСТРОЙСТВЕ кодировщик Android другой: WebP имеет пол ≈ 570 Б
/// при ЛЮБОМ размере и качестве (16×16 q20 → 566 Б), JPEG ≈ 790 Б, и только
/// **PNG** ужимается по-настоящему: 16×16 RGB565 → 193 Б, 32×32 → 309 Б.
/// Поэтому аватар по сети — это PNG 16×16 (в круге 46 dp он размытый, и это
/// честная цена одного пакета при MTU 500 без Resource'а).
pub const MAX_AVATAR_BYTES: usize = 208;
/// SCRSEC-2 (уведомление): «я сделал скриншот нашего чата» —
/// boolean-marker (mirror `min:typing`). Receiver → строка «N сделал
/// скриншот». Срабатывает только когда экран НЕ заблокирован (иначе скрин
/// физически невозможен). Verified-only (SEC-5 strip).
const MIN_SS_TAKEN_KEY: &str = "min:ss_taken";
/// GROUP-leave-wire: hex roster_id (16 байт truncated dest_hash → 32 hex char) —
/// member-инициированное «я ухожу» из roster'а. Получатель (owner)
/// валидирует, что sender является member'ом, и удаляет его из roster'а.
const MIN_ROST_LEAVE_KEY: &str = "min:rost_leave";
/// GROUP-remove-wire: paired (roster_id_hex, member_identity_hex) —
/// owner-инициированное «X удалён» из roster'а. Все оставшиеся members
/// получают и удаляют member'а из своих local-копий. Sender-verify =
/// owner roster'а (полная mirror C-S2 channel-post path).
const MIN_ROST_REM_R_KEY: &str = "min:rost_rem_r";
const MIN_ROST_REM_M_KEY: &str = "min:rost_rem_m";
/// 64 байта member_identity (Ed25519 sign + X25519 enc) × 2 hex = 128 char.
pub const MEMBER_IDENTITY_HEX_LEN: usize = 128;
/// GROUP-FS F3: KeyPackage-request marker. Owner просит у будущего члена
/// его свежий MLS KeyPackage. Boolean=true (mirror `min:typing`); body/title
/// пустые. Отправитель = адрес запрашивающего (по source_hash).
const MIN_KP_REQ_KEY: &str = "min:kp_req";
/// GROUP-FS F3: KeyPackage-response — `bin` сериализованного MLS
/// KeyPackage (`Identity::keypackage()` → `tls_serialize_detached`). По
/// ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
/// реальный размер ~500B; cap [`MAX_KP_RESP_BYTES`] оставлен с запасом
/// под будущие extensions, не на конкретное число.
const MIN_KP_RESP_KEY: &str = "min:kp_resp";
/// DoS-резист: cap declared-len для `min:kp_resp` (decode) и при encode'е
/// — отказ выписывать поле длиннее. 3 KiB headroom над фактическими
/// ~500B текущего KP. Sender-path для больших KP может выбрать
/// Resource-over-Link (как attachments R4b), но cap здесь — защита
/// receiver'а от adversarial huge-blob через 0xFD.
pub const MAX_KP_RESP_BYTES: u64 = 3072;
/// GROUP-FS F4: MLS Welcome — `bin` сериализованного `MlsMessageOut`
/// (`Session::add_member().welcome` → `tls_serialize_detached`). Размер
/// зависит от N членов группы и extensions; для 2-4 членов под
/// `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` ≈ 1.5–2.5 KiB.
/// Welcome к новому члену едет ОДИН раз; existing-members получают
/// Commit (F6). Encode в `fields[0xFD]["min:mls_welcome"]`.
const MIN_MLS_WELCOME_KEY: &str = "min:mls_welcome";
/// DoS-резист cap для `min:mls_welcome`. Замер 2026-08-06 (`09bd54b`,
/// пинится тестом `welcome_and_commit_headroom_is_measured`): 847 Б на
/// 2 членах, +≈230 Б на члена, 1803 Б на 6 членах ⇒ cap упирается
/// примерно на 32 членах, а НЕ на N≥5, как здесь стояло раньше.
/// Нарезка крупных Welcome — carry `GROUP-WIRE-RESOURCE-CUT`.
pub const MAX_WELCOME_BYTES: u64 = 8192;
/// SEC-1 P1 (welcome-relay owner-proxy): опциональный override для
/// `owner_dest_hash` при handle_welcome'е на receiver-стороне. Заполняется
/// relayer'ом (member той же группы) при rewrap'е welcome'а в
/// `mls_welcome_relay` handler'е — содержит реальный `owner_dest_hash`
/// группы, известный relayer'у из его GroupEntry. Wire bin, ровно
/// `DESTINATION_LEN` байт; любая другая длина ⇒ `None` (forward-compat).
///
/// **Receive-путь это поле НЕ читает** (SEC-1-P1b): `owner_dest` деривится
/// из pubkey проверенного `min:welcome_owner_sig`, а Welcome без anchor'а
/// дропается целиком. Поле остаётся unsigned-подсказкой и мёртвым
/// wire-байтом на пути доверия — подменяемо любым relayer'ом, поэтому
/// доверять ему нельзя; парсится ради forward-compat.
///
/// Подпись owner'а, которой здесь не хватало, СДЕЛАНА в
/// [`MIN_WELCOME_OWNER_SIG_KEY`]: `DOMAIN ‖ sha256(welcome_bytes)` без
/// `group_id` — тот зашифрован внутри Welcome и получателю до decrypt'а
/// недоступен, а привязка к хешу конкретного Welcome и так исключает
/// cross-group replay (обоснование — min-node `welcome_owner_anchor_msg`).
const MIN_MLS_WELCOME_OWNER_KEY: &str = "min:mls_welcome_owner";
/// GROUP-ROLES S5 (welcome-owner anchor): self-certifying owner-stamp для
/// relay-пути. `fields[0xFD]["min:welcome_owner_sig"]` = msgpack
/// `array[bin owner_pubkey(2016), bin owner_sig(64)]`. Owner подписывает
/// `DOMAIN ‖ sha256(welcome_bytes)` (см. min-node `welcome_owner_anchor_msg`)
/// при построении welcome-relay; подпись+pubkey едут через relayer'а
/// НЕИЗМЕННЫМИ. Receiver: `verify(sig)` под embedded pubkey → деривит
/// owner_dest = `lxmf_dest_hash_of(pubkey)`.
///
/// **Подписи самой по себе НЕ достаточно** (`f6a5e2a`): `welcome_bytes` лежат
/// у relayer'а в открытую, поэтому он подписывает их СВОИМ ключом и кладёт
/// свой pubkey — подпись валидна, owner_dest выводится из ключа атакующего.
/// Поэтому min-node дополнительно сверяет embedded pubkey с СОЗДАТЕЛЕМ группы
/// из MLS-состояния (leaf 0), а Welcome без anchor'а дропает fail-closed.
///
/// `owner_pubkey` ровно [`HYBRID_IDENTITY_LEN`], подпись ровно 64; иначе ⇒
/// `None` (forward-compat). min-lxmf несёт байты непрозрачно (семантику
/// проверяет min-node — mirror `role_change` `new_role` сырым u8).
const MIN_WELCOME_OWNER_SIG_KEY: &str = "min:welcome_owner_sig";
/// GROUP-FS F6: MLS Commit — `bin` сериализованного `MlsMessageOut`
/// (`Session::add_member().commit` / `Session::remove_member_by_identity().commit`
/// → `tls_serialize_detached`). Размер сравним с Welcome для small groups
/// (≈ 0.5–2 KiB под `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`).
/// Commit едет всем existing members при Add/Remove/Update (F6 fan-out).
/// Encode в `fields[0xFD]["min:mls_commit"]`.
const MIN_MLS_COMMIT_KEY: &str = "min:mls_commit";
/// GROUP-FS F8 S2 (Min-extension): hint от leaving-member'а оставшимся, что
/// он добровольно покинул группу. Body — raw `group_id` bytes (cap
/// [`MAX_GROUP_ID_BYTES`]). Это **UI-hint** (forge-возможен; SEC-5 strip
/// при !verified), НЕ MLS-Commit. Блокер нативного SelfRemove — не openmls:
/// `leave_group` и `leave_group_via_self_remove` там публичные (0.8.1,
/// `mls_group/membership.rs:228,273`); в `min-ratchet` нет обработки
/// Proposal'ов вообще, см. `GROUP-SELF-REMOVE-NO-PROPOSAL`. Получатель
/// (owner) НЕ авто-Commit'ит remove; вместо этого UI показывает «X
/// покинул(а) группу» и owner может вручную удалить через
/// `NodeCommand::RemoveGroupMember` (F8 S1).
const MIN_MLS_LEFT_KEY: &str = "min:mls_left";
/// GROUP-FS F9 S3 (Min-extension): hint от owner'а к удалённому участнику —
/// «вы были удалены из группы». Body — raw `group_id` bytes (cap
/// [`MAX_GROUP_ID_BYTES`]). Зеркало `min:mls_left` с обратной стороны
/// remove-flow. Receive-handler: на `am_member_of(gid)` → mark
/// `previous_membership=true` + drop local entry. SEC-5 strip уже отбросил
/// unverified на уровне `from_parsed`; sender-side forge-protection
/// (отправитель должен быть current member группы) гарантирует, что
/// случайный пир не может «выкинуть» нас одним ack-only-LXMF.
const MIN_MLS_KICKED_KEY: &str = "min:mls_kicked";
/// GROUP-ROLES S2 (Min-extension): signed admin-действие смены роли участника.
/// Носитель Path 2 (`plans/group-roles-permissions.md` §4-5). Форма —
/// msgpack `array[bin group_id, bin target_dest_hash(24), uint new_role]`
/// (зеркало `min:mls_welcome_relay` array-pair). `new_role` едет СЫРЫМ
/// `u8` (wire-байт `Role::to_u8`: Owner=0/Admin=1/Member=2); этот слой не
/// знает `Role` (нет dep на min-node) — конверсия + fail-closed на
/// неизвестный/reserved байт = receive-handler S3 (`node.rs`). Reserved-байт
/// (3=Moderator/4=Observer) ПРОХОДИТ codec (forward-compat), S3 дропает.
/// Verified-only: SEC-5 strip в `from_parsed` (S3) — актор = `source_hash`,
/// подпись неявно проверена. `min:` namespace ⇒ python-LXMF игнорит (red-line
/// «wire = RNS/LXMF compat» цел).
const MIN_ROLE_CHANGE_KEY: &str = "min:role_change";
/// GROUP-ROLES S6c (Min-extension): signed admin-action блокировки участника
/// группы — этим ключом закрыт F10-admin-block-sync. Синхронизирует блок между узлами
/// поверх той же signed-meta машины, что `min:role_change`. Форма — msgpack
/// `array[bin group_id, bin target_dest_hash(24), bool blocked]` (`true`=block,
/// `false`=unblock). LWW-ordering = подписанный LXMF-timestamp (как S6a
/// role-конвергенция) ⇒ wire несёт только состояние, не ts. Authz (актор
/// owner/admin) + конвергенция = receive-handler (`node.rs`,
/// `apply_member_block`); этот слой семантику не знает. Verified-only: SEC-5
/// strip в `from_parsed`. `min:` namespace ⇒ python-LXMF игнорит (red-line
/// «wire = RNS/LXMF compat» цел).
const MIN_MEMBER_BLOCK_KEY: &str = "min:member_block";
/// GROUP-FS F10 S4 (Min-extension): QR-invite acceptance — scanner шлёт
/// inviter'у 32-байт token из `min://invite?token=…` QR-кода. Inviter
/// (owner/admin) валидирует token против pending-table сгенерированных
/// им токенов; при match — атомарно consume (one-shot) + triggers
/// AddGroupMember(scanner_source_hash) обычным kp_req flow. Body = `bin`
/// 32 байта; чужая длина ⇒ `None` (forward-compat). SEC-5 strip on
/// !verified — unverified-источнику нельзя инициировать invite-flow.
const MIN_QR_INVITE_KEY: &str = "min:qr_invite";
/// Token-длина для `min:qr_invite` (32B random, генерируется через OsRng
/// в `GroupRegistry::generate_invite_token`). Не путать с MLS init-key —
/// биндинг к KP происходит через token consumption + standard kp_req flow.
pub const QR_INVITE_TOKEN_LEN: usize = 32;
/// DoS-резист cap для `min:mls_commit`. Замер 2026-08-06 (`09bd54b`,
/// пинится тестом `welcome_and_commit_headroom_is_measured`): 743 Б на
/// 2 членах, +≈85 Б на члена, 1143 Б на 6 членах ⇒ cap упирается примерно
/// на 88 членах, а НЕ на N≥5, как здесь стояло раньше. Нарезка крупных
/// Commit'ов — carry `GROUP-WIRE-RESOURCE-CUT` (mirror Welcome).
pub const MAX_COMMIT_BYTES: u64 = 8192;
/// GROUP-FS F6 S4: Welcome-relay — owner шлёт существующим членам пары
/// `[target_dest_hash, welcome_bytes]`. Получатель (current-epoch member
/// той же группы) форвардит `min:mls_welcome` к target_dest_hash через
/// path_table. Форма: msgpack `array[bin 16, bin ≤MAX_WELCOME_BYTES]`,
/// зеркало `min:image` pair-as-array. Forge-protection: relay-payload
/// принимается только от current-epoch member той же группы (peek
/// group_id из welcome_bytes → group_registry membership-check).
const MIN_MLS_WELCOME_RELAY_KEY: &str = "min:mls_welcome_relay";
/// GROUP-FS F5: MLS application-message — атомарная пара
/// `(group_id_bytes, ciphertext_bytes)`. Encode в
/// `fields[0xFD]["min:mls_app_msg"]` как msgpack `array[bin, bin]`
/// (mirror `min:image` pair-as-array). `ciphertext_bytes` =
/// `tls_serialize_detached` от `MlsMessageOut::PrivateMessage`
/// (`Session::encrypt`). Title/content пустые: plaintext едет ВНУТРИ
/// шифротекста, не наружу. Member-resolution — по `group_id` в
/// `GroupRegistry`; transport-destination = LXMF dest конкретного
/// получателя (fan-out per-member).
const MIN_MLS_APP_MSG_KEY: &str = "min:mls_app_msg";
/// DoS-резист cap для `min:mls_app_msg.ciphertext` — защита ДЕКОДЕРА, не
/// бюджет отправителя. Реальный потолок задаёт MTU: групповой app-msg на
/// проводе = `plaintext + 412` Б при `ORIGINATOR_WIRE_MAX` = 475, то есть
/// текст длиннее ≈63 байт уже уезжает oversized-пакетом (замер `09bd54b`).
/// По TCP/BLE такой пакет проходит, на RNS-интерфейсе с MTU 500 теряется.
/// Нарезка Resource'ом — carry `GROUP-WIRE-RESOURCE-CUT`.
pub const MAX_GROUP_MSG_BYTES: u64 = 65_536;
/// GROUP-FS F5: cap длины `group_id_bytes` в `min:mls_app_msg`. OpenMLS
/// генерирует 32-байтные `group_id` в текущем ciphersuite; ходит запас
/// под 64-байтные идентификаторы будущих ciphersuites.
pub const MAX_GROUP_ID_BYTES: u64 = 64;
/// Cap длины цитаты при ENCODE (символы, char-safe — не рвём UTF-8).
/// UX: достаточно для превью; защита от раздувания wire.
const MAX_REPLY_CHARS: usize = 120;
/// Cap при DECODE (байты declared-len): str длиннее ⇒ значение
/// пропускается (`skip_value`), reply=None — НЕ аллоцируем мегабайты
/// по злонамеренному отправителю (DoS-резист, цель п.8). 120 char ×
/// ≤4 байта UTF-8 = 480 → округлили вверх.
const MAX_REPLY_BYTES: u64 = 512;
/// MSGR-REACT: cap символов emoji при ENCODE/DECODE (char-safe). 8
/// codepoints покрывает single emoji + ZWJ-семейные (флаги/family до
/// ~7 ZWJ-склеек). Длиннее ⇒ значение игнорируется (parse не падает).
const MAX_REACT_EMOJI_CHARS: usize = 8;
/// MSGR-REACT: cap байт UTF-8 emoji при DECODE (declared-len gate). 8
/// codepoints × ≤4 байта = 32 → round-up. ZWJ-family-emoji ~24B на
/// практике (Unicode 15). Adversarial гигабайт ⇒ skip + None.
const MAX_REACT_EMOJI_BYTES: u64 = 32;
/// Защита от adversarial глубоко-вложенного msgpack в `skip_value`
/// (forward-compat decode): превышение ⇒ малформенно ⇒ ttl=None, но
/// `parse()` НЕ падает (DoS-резист, цель п.8).
const MAX_SKIP_DEPTH: u32 = 32;
/// Арность payload'а ПОД ПОДПИСЬЮ: `[timestamp, title, content, fields]`
/// (`LXMF/LXMessage.py:359`). Ровно эти элементы попадают в `hashed_part`.
const SIGNED_PAYLOAD_ARITY: u32 = 4;
/// Арность payload'а НА ПРОВОДЕ, когда отправитель приложил message-stamp:
/// `payload.append(stamp)` уже ПОСЛЕ подписи (`LXMF/LXMessage.py:368-370`).
const STAMPED_PAYLOAD_ARITY: u32 = 5;
/// DoS-резист cap для одного bin/str поля в `read_bin_or_str`.
/// Bin32/Str32 с untrusted wire-len аллоцируют до 4 GiB без этой защиты.
/// 512 KiB — разумный верхний предел для любого поля LXMF-payload.
const MAX_BIN_OR_STR_BYTES: u32 = 524_288;
/// DoS-резист cap для `title` в LXMF-payload (декодирование).
pub const MAX_TITLE_BYTES: u32 = 1_024;
/// DoS-резист cap для `content` в LXMF-payload (декодирование).
pub const MAX_CONTENT_BYTES: u32 = 262_144;
/// DoS-резист cap для числа элементов одного Array16/32 или Map16/32
/// в `skip_value` (плоская итерация; depth-guard не закрывает flat loop).
const MAX_SKIP_ELEMENTS: u64 = 65_536;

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

/// GROUP-ROLES S5: self-certifying owner-anchor для welcome-relay.
/// S8c: `owner_pubkey` = hybrid (2016B = 64B core || 1952B ML-DSA pub =
/// `PublicIdentity::hybrid_bytes()`) ⇒ получатель деривует BINDING owner-dest.
/// `owner_sig` = Ed25519-подпись над `DOMAIN ‖ sha256(welcome_bytes)` (НЕ
/// покрывает owner_pubkey ⇒ ширина pubkey не влияет на подпись). min-lxmf
/// хранит байты непрозрачно; verify + derive owner_dest — в min-node.
#[derive(Clone, Debug, PartialEq)]
pub struct WelcomeOwnerAnchor {
    /// 2016B hybrid (`HYBRID_IDENTITY_LEN`).
    pub owner_pubkey: Vec<u8>,
    pub owner_sig: [u8; 64],
}

/// S8c: длина hybrid-identity (core 64 + ML-DSA-65 pub 1952) = 2016B.
pub const HYBRID_IDENTITY_LEN: usize = 64 + min_identity::ML_DSA_65_PUB_LEN;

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
    /// SEC-1 P1: `Some([u8; DESTINATION_LEN])` ⇒ unsigned-hint об
    /// `owner_dest_hash` группы. Заполняется relayer'ом (см.
    /// `mls_welcome_relay` handler в node.rs) — это owner-хеш, известный
    /// relayer'у локально. `None` для direct-welcome'а от owner'а. Wire-cap:
    /// ровно [`DESTINATION_LEN`] байт; иная длина ⇒ `None` (forward-compat).
    ///
    /// **Receive-путь его не читает** (SEC-1-P1b): owner берётся из
    /// проверенного `welcome_owner_sig`. Подменяемо relayer'ом ⇒ доверять
    /// нельзя.
    pub mls_welcome_owner_override: Option<[u8; DESTINATION_LEN]>,
    /// GROUP-ROLES S5 / S8c: self-certifying owner-anchor
    /// (`min:welcome_owner_sig`). `Some(WelcomeOwnerAnchor)` ⇒ welcome несёт
    /// owner-pubkey (hybrid [`HYBRID_IDENTITY_LEN`]) + owner-подпись над
    /// `DOMAIN ‖ sha256(welcome_bytes)`. min-node верифицирует подпись, сверяет
    /// pubkey с создателем группы (leaf 0) и деривит из него `owner_dest`.
    /// `None` ⇒ min-node дропает Welcome fail-closed.
    pub welcome_owner_sig: Option<WelcomeOwnerAnchor>,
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

/// Собрать LXMF-сообщение и его подпись.
///
/// `fields` мы оставляем пустым `{}` (нет map-entries). Title пустой —
/// reference Sideband/Columba используют title для notification preview,
/// в Min Шаге 2d не реализуем.
pub fn build(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
) -> Vec<u8> {
    build_with_ttl(source, destination_hash, timestamp, content, None)
}

/// Как [`build`], но с per-message TTL (MSGR-EPHEMERAL E2). Тонкий
/// делегат к [`build_with_fields`] без цитаты (reply=None) — E2-
/// call-сайты не меняются (ripple-free).
pub fn build_with_ttl(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
) -> Vec<u8> {
    build_with_fields(source, destination_hash, timestamp, content, ttl_secs, None)
}

/// Как [`build`], но с Min-extensions `fields[0xFD]` (E2 ttl +
/// MSGR-REPLY цитата). `ttl_secs=None/0` И `reply_quote=None/пусто`
/// ⇒ пустой `{}` **байт-идентично** [`build`] (regression-safe —
/// golden `empty_fields`). Поля едут в signed_part И wire через
/// ЕДИНЫЙ seam `encode_payload` (advisor guard #6: подпись покрывает
/// поля). Фикс-порядок ключей ttl→reply (golden byte-exact).
pub fn build_with_fields(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
) -> Vec<u8> {
    build_with_attachments(
        source,
        destination_hash,
        timestamp,
        content,
        ttl_secs,
        reply_quote,
        None,
        &[],
    )
}

/// Как [`build_with_fields`], но + LXMF reserved-поля вложений:
/// `image` = `(type, bytes)` → `fields[0x06]`; `files` =
/// `[(filename, bytes), …]` → `fields[0x05]`. Сообщение с вложением
/// велико ⇒ драйвер шлёт его как Resource поверх Link (R4a). Все
/// поля едут в signed_part И wire через ЕДИНЫЙ `encode_payload` seam
/// (подпись покрывает вложения). `image=None ∧ files=[] ∧ ttl=None ∧
/// reply=None` ⇒ байт-идентично [`build`].
#[allow(clippy::too_many_arguments)]
pub fn build_with_attachments(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    image: Option<(&str, &[u8])>,
    files: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let title: &[u8] = b"";
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-CHANNEL C-S1: построить один fan-out LXMF channel-post.
/// Caller (`roster_post` в min-ffi) делает по одному вызову на member ≠ owner;
/// `recipient_hash` — `Destination::single_input(member_identity, LXMF_APP,
/// LXMF_ASPECTS).hash()` каждого получателя; `roster_id_hex` едет в
/// `fields[0xFD]["min:channel"]`. Sender — личная identity (sign owner-only
/// каналом). На приёмнике C-S2 проверяет sender == roster.owner.
pub fn build_channel_post(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    roster_id_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        content,
        channel_id_hex: Some(roster_id_hex),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-GROUP G-S1: расширение `build_channel_post` с rel_from-атрибуцией.
/// Используется (a) member'ом — для отправки группового поста OWNER'у с
/// `rel_from=me`; (b) owner'ом — для re-fan-out: вписывает оригинального
/// автора (`rel_from=member_pub_hex`). UI на приёме рисует «Bob: hello».
pub fn build_channel_post_relayed(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    roster_id_hex: &str,
    relayed_from_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        content,
        channel_id_hex: Some(roster_id_hex),
        relayed_from_hex: Some(relayed_from_hex),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-EDITDEL B2: empty-meta-msg для редактирования сообщения с
/// `target_ts` (wire-ts оригинала) на `new_content`. Title/content пустые;
/// получатель смотрит `min:edit_t`+`min:edit_c` в `fields[0xFD]` и
/// apply'ит к своему inbox-row (см. `inbox_set_edit`). SEC-5: unverified
/// edit отвергается (`from_parsed` обнуляет `edit_ref`).
pub fn build_edit_message(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts: f64,
    new_content: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        edit_meta: Some((target_ts, new_content)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-EDITDEL B2: empty-meta-msg для удаления сообщения с `target_ts`.
/// `min:del_t` single (без content — для delete достаточно target_ts).
/// Получатель apply'ит через `inbox_set_deleted`.
pub fn build_delete_message(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        delete_target_ts: Some(target_ts),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-READ: «пустой» LXMF read-receipt — title=[], content=[],
/// `fields[0xFD]={"min:read_to": ts_f64}` (Min-extension). Получатель
/// (он же отправитель тех сообщений) видит непустой `read_to` и
/// помечает свои outbox-записи к пиру с `lxmf_timestamp <= ts_f64`
/// как прочитанные. Подпись/source_hash — обычные.
pub fn build_read_receipt(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    read_to_f64: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        read_to: Some(read_to_f64),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-DELIVERY (SIM-FIND-8): «пустой» LXMF delivery-ACK — title=[],
/// content=[], `fields[0xFD]={"min:ack": <16 байт хэша>}`.
///
/// `msg_hash` = `min_identity::truncated_hash` подписанного LXMF-wire того
/// сообщения, которое мы успешно расшифровали и записали. Отправитель по нему
/// находит строку очереди и переводит её в «доставлено», прекращая повторы.
///
/// Отправляется ТОЛЬКО после фактической записи сообщения — «доставлено»
/// означает «лежит у получателя», а не «долетели байты» (для второго уже есть
/// транспортный PROOF 0x03 на opportunistic-пути).
pub fn build_delivery_ack(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    msg_hash: &[u8; DELIVERY_ACK_LEN],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        delivery_ack: Some(msg_hash),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-REACT S1: «пустой» LXMF reaction-meta — title=[], content=[],
/// `fields[0xFD]={"min:react_t": target_ts, "min:react_e": emoji}`
/// (Min-extension). Получатель видит непустой `reaction` и применяет
/// его к **target_ts** в своей outbox или inbox (зависит от
/// направления реакции). `emoji=""` — семантический unreact (явное
/// снятие; парная пустая строка различает «не было» от «снято»).
/// Подпись/source_hash — обычные (SEC-5 strip on !verified действует
/// на стороне приёмника так же как для read_to/reply_quote).
pub fn build_reaction(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts_f64: f64,
    emoji: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        reaction: Some((target_ts_f64, emoji)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-TYPING (transient meta-LXMF): «пустой» LXMF с marker'ом
/// `fields[0xFD]={"min:typing": true}`. Title/content пустые. Send-side
/// throttled (UI debounce — ≥5s между отправками); receive-side
/// indicator visible 8s после последнего typing event.
pub fn build_typing(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        typing: true,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// SCRSEC-2 A (screen-policy): «пустой» LXMF с marker'ом
/// `fields[0xFD]={"min:noss": <bool>}`. Title/content пустые. `no_screenshot`
/// = текущее состояние тогла A отправителя (true = просить FLAG_SECURE,
/// false = снять). Шлётся на открытии чата + при флипе тогла; receiver
/// персистит per-conversation. Verified-only на receive (SEC-5 strip).
pub fn build_screen_policy(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    no_screenshot: bool,
    no_forward: bool,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        noss: Some(no_screenshot),
        nofwd: Some(no_forward),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-PROFILE (единица 16): «пустой» LXMF с микро-аватаром отправителя
/// `fields[0xFD]={"min:avatar": <webp bytes>}`. Title/content пустые.
/// Шлётся на открытии чата (mirror [`build_screen_policy`]); `avatar` длиннее
/// [`MAX_AVATAR_BYTES`] обрезке НЕ подлежит — такой вызов бессмыслен, поэтому
/// байты просто не попадут в пакет (см. `encode_payload`), и получатель
/// увидит пустой meta-LXMF. Отправляющая сторона обязана уложиться сама.
pub fn build_avatar(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    avatar: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        avatar: Some(avatar),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// SCRSEC-2 уведомление: «пустой» LXMF с marker'ом
/// `fields[0xFD]={"min:ss_taken": true}` (mirror [`build_typing`]).
/// Title/content пустые. Шлётся когда отправитель сделал скриншот чата с
/// получателем (только при незаблокированном экране). Verified-only.
pub fn build_screenshot_taken(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        ss_taken: true,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-leave-wire: empty-meta-msg от member'а к owner'у —
/// `fields[0xFD]={"min:rost_leave": roster_id_hex}`. Получатель валидирует,
/// что отправитель действительно член этого roster'а, и удаляет его.
/// SEC-5 (`from_parsed`) обнуляет `roster_leave` при !verified.
pub fn build_roster_leave(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    roster_id_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        roster_leave_hex: Some(roster_id_hex),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-remove-wire: empty-meta-msg от owner'а к каждому оставшемуся
/// member'у — `fields[0xFD]={"min:rost_rem_r": roster_id_hex,
/// "min:rost_rem_m": member_identity_hex}`. Receiver: если member == me →
/// удалить весь roster локально (я был исключён); иначе → удалить member
/// из своей копии. SEC-5 обнуляет `roster_remove` при !verified.
pub fn build_roster_remove(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    roster_id_hex: &str,
    member_identity_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        roster_remove: Some((roster_id_hex, member_identity_hex)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F3: KeyPackage-request — empty-meta-msg от owner'а к будущему
/// члену группы. `fields[0xFD]={"min:kp_req": true}`. Title/content пустые.
/// Получатель отвечает [`build_kp_response`] со своим свежим KeyPackage
/// (`Identity::keypackage()`). Pending-invite state (TTL 1h) — в F4 на
/// уровне node.rs, не часть wire-codec'а.
pub fn build_kp_request(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        kp_request: true,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F4: MLS Welcome — empty-meta-msg от owner'а к новому члену
/// после успешного `Session::add_member`. `fields[0xFD]={"min:mls_welcome":
/// <welcome_bytes>}`. `welcome_bytes` = `tls_serialize_detached` от
/// `MlsMessageOut` (Welcome). Title/content пустые. Cap
/// [`MAX_WELCOME_BYTES`]: больший Welcome тут не выписывается — но молчания
/// уже нет, caller в min-node сверяет длину до отправки и отчитывается
/// `GroupMemberInviteFailed` (`09bd54b`).
pub fn build_mls_welcome(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    welcome_bytes: &[u8],
) -> Vec<u8> {
    build_mls_welcome_inner(
        source,
        destination_hash,
        timestamp,
        welcome_bytes,
        None,
        None,
    )
}

/// `SEC-1-P1b`: прямой Welcome от owner'а к новичку **с owner-anchor**
/// (`min:welcome_owner_sig` = owner-pubkey + подпись над
/// `DOMAIN ‖ sha256(welcome_bytes)`).
///
/// Отличается от [`build_mls_welcome_owner_proxy_anchored`] отсутствием
/// unsigned `mls_welcome_owner_override`: его пишет relayer как подсказку, а
/// owner'у подсказывать нечего — pubkey в anchor'е и есть ответ. Нужен
/// потому, что получатель теперь fail-closed отбрасывает Welcome без anchor'а
/// (иначе член группы снимал бы anchor и записывался владельцем), а прямой
/// путь owner→новичок до этого шёл голым [`build_mls_welcome`].
pub fn build_mls_welcome_anchored(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    welcome_bytes: &[u8],
    owner_pubkey: &[u8],
    owner_sig: &[u8; 64],
) -> Vec<u8> {
    build_mls_welcome_inner(
        source,
        destination_hash,
        timestamp,
        welcome_bytes,
        None,
        Some((owner_pubkey, owner_sig)),
    )
}

/// SEC-1 P1 (welcome-relay owner-proxy v1): как [`build_mls_welcome`], но
/// с явным `owner_dest_hash_override` — это owner-хеш группы, известный
/// relayer'у локально (через `group_owner_dest_hash`).
///
/// **Продакшн этот путь не использует** (SEC-1-P1b): receiver дропает
/// Welcome без owner-anchor'а, поэтому релей строится
/// [`build_mls_welcome_owner_proxy_anchored`], а override едет лишь
/// unsigned-подсказкой. Функция оставлена для wire-тестов «anchor снят».
pub fn build_mls_welcome_with_owner_override(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    welcome_bytes: &[u8],
    owner_dest_hash_override: &[u8; DESTINATION_LEN],
) -> Vec<u8> {
    build_mls_welcome_inner(
        source,
        destination_hash,
        timestamp,
        welcome_bytes,
        Some(owner_dest_hash_override),
        None,
    )
}

/// GROUP-ROLES S5: как [`build_mls_welcome_with_owner_override`], но с
/// **self-certifying owner-anchor** (`min:welcome_owner_sig` = owner-pubkey +
/// подпись над `DOMAIN ‖ sha256(welcome_bytes)`). Relayer форвардит anchor,
/// полученный от owner'а, НЕИЗМЕННЫМ — подделать не может (нет owner-ключа).
/// Receiver (`handle_welcome`-arm) верифицирует подпись и деривит ДОВЕРЕННЫЙ
/// owner_dest из pubkey ⇒ закрывает `owner-sig-welcome-relay`. `owner_override`
/// остаётся unsigned-hint (back-compat для legacy-receiver'ов).
#[allow(clippy::too_many_arguments)]
pub fn build_mls_welcome_owner_proxy_anchored(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    welcome_bytes: &[u8],
    owner_dest_hash_override: &[u8; DESTINATION_LEN],
    owner_pubkey: &[u8],
    owner_sig: &[u8; 64],
) -> Vec<u8> {
    build_mls_welcome_inner(
        source,
        destination_hash,
        timestamp,
        welcome_bytes,
        Some(owner_dest_hash_override),
        Some((owner_pubkey, owner_sig)),
    )
}

fn build_mls_welcome_inner(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    welcome_bytes: &[u8],
    owner_dest_hash_override: Option<&[u8; DESTINATION_LEN]>,
    owner_anchor: Option<(&[u8], &[u8; 64])>,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_welcome: Some(welcome_bytes),
        mls_welcome_owner_override: owner_dest_hash_override,
        welcome_owner_sig: owner_anchor,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F6 S4: Welcome-relay payload — owner шлёт existing-членам
/// пару `(target_dest_hash, welcome_bytes)`. Получатель (current-epoch
/// member той же группы) опционально форвардит `min:mls_welcome` к
/// `target_dest_hash` (HIT-only по path_table). Forge-protection —
/// relay-receiver валидирует group-membership через peek_group_id
/// внутри welcome_bytes. `fields[0xFD]={"min:mls_welcome_relay": [target,
/// welcome]}`. Title/content пустые. Cap [`MAX_WELCOME_BYTES`] на
/// welcome (target длина гарантирована типом).
pub fn build_mls_welcome_relay(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
) -> Vec<u8> {
    build_mls_welcome_relay_inner(
        source,
        destination_hash,
        timestamp,
        target_dest_hash,
        welcome_bytes,
        group_id,
        None,
    )
}

/// GROUP-ROLES S5: как [`build_mls_welcome_relay`], но несёт **owner-anchor**
/// (`min:welcome_owner_sig`), который relayer перешлёт новичку неизменным.
/// Owner подписывает `DOMAIN ‖ sha256(welcome_bytes)` (min-node
/// `welcome_owner_anchor_msg`) ⇒ relayer не может подменить owner'а.
#[allow(clippy::too_many_arguments)]
pub fn build_mls_welcome_relay_anchored(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    owner_pubkey: &[u8],
    owner_sig: &[u8; 64],
) -> Vec<u8> {
    build_mls_welcome_relay_inner(
        source,
        destination_hash,
        timestamp,
        target_dest_hash,
        welcome_bytes,
        group_id,
        Some((owner_pubkey, owner_sig)),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_mls_welcome_relay_inner(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    owner_anchor: Option<(&[u8], &[u8; 64])>,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        welcome_relay: Some((target_dest_hash, welcome_bytes, group_id)),
        welcome_owner_sig: owner_anchor,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F6: MLS Commit — empty-meta-msg от owner/admin'а каждому
/// existing-члену после успешного `Session::add_member` /
/// `Session::remove_member_by_identity`. Fan-out caller вызывает
/// per-member (HIT-only по path_table). `fields[0xFD]={"min:mls_commit":
/// <commit_bytes>}`. `commit_bytes` = `tls_serialize_detached` от
/// `MlsMessageOut` (Commit). Title/content пустые. Cap
/// [`MAX_COMMIT_BYTES`]: больший Commit тут не выписывается — но молчания
/// уже нет, caller в min-node сверяет длину до отправки и пишет `warn!`
/// вместо тихого пропуска (`09bd54b`).
pub fn build_mls_commit(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    commit_bytes: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_commit: Some(commit_bytes),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F5: MLS application-message — empty-meta-msg к ОДНОМУ члену
/// группы (fan-out caller вызывает per-member). `fields[0xFD]=
/// {"min:mls_app_msg": [<group_id>, <ciphertext>]}`. `ciphertext` =
/// `Session::encrypt(plaintext)` → `tls_serialize_detached` от MLS
/// `PrivateMessage` (`MlsMessageOut`). Title/content пустые — plaintext
/// едет ВНУТРИ ciphertext'а. Caps [`MAX_GROUP_ID_BYTES`]/
/// [`MAX_GROUP_MSG_BYTES`]: невалидная пара тут не выписывается — но
/// молчания уже нет, caller в min-node сверяет длину до отправки и отдаёт
/// честный `Failed` (`09bd54b`). Нарезка крупных payload'ов —
/// carry `GROUP-WIRE-RESOURCE-CUT`.
pub fn build_mls_app_msg(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_msg: Some((group_id, ciphertext)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F8 S2: hint «X покинул(а) группу» — empty-meta-msg от
/// leaving-member'а ОДНОМУ оставшемуся члену (fan-out caller вызывает
/// per-member, mirror F5 `build_mls_app_msg`). `fields[0xFD]=
/// {"min:mls_left": <group_id_bytes>}`. Title/content пустые.
/// Cap [`MAX_GROUP_ID_BYTES`]; превышение/пустой ⇒ молча НЕ выписывается
/// (forward-compat). UI hint — НЕ MLS-Commit (см. `MIN_MLS_LEFT_KEY`).
pub fn build_mls_left(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_left: Some(group_id),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F9 S3: hint «вы удалены из группы» — owner шлёт удалённому
/// одиночному адресату. `fields[0xFD]={"min:mls_kicked": <group_id_bytes>}`.
/// Title/content пустые. Cap [`MAX_GROUP_ID_BYTES`]; превышение/пустой ⇒
/// молча НЕ выписывается. Receiver mark'ает `previous_membership=true`
/// + drop'ает local entry (см. `MIN_MLS_KICKED_KEY`).
pub fn build_mls_kicked(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_kicked: Some(group_id),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-ROLES S2: signed смена роли — owner/admin шлёт каждому члену группы
/// (fan-out caller per-member, mirror `build_mls_kicked`). `fields[0xFD]=
/// {"min:role_change": [<group_id>, <target_dest_hash>, <new_role u8>]}`.
/// Title/content пустые. `new_role` = `Role::to_u8` (0/1/2). `group_id`
/// пустой/оверсайз ⇒ молча НЕ выписывается (forward-compat; target гарантирован
/// типом). Receiver (S3) verify'ит подпись (актор = source_hash), проверяет
/// `can(actor, PromoteDemote, target)` + иерархию `new_role ≤ actor`, иначе drop.
pub fn build_role_change(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    target_dest_hash: &[u8; DESTINATION_LEN],
    new_role: u8,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        role_change: Some((group_id, target_dest_hash, new_role)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-ROLES S6c: signed admin-block — owner/admin шлёт каждому члену группы
/// (fan-out caller per-member, mirror [`build_role_change`]). `fields[0xFD]=
/// {"min:member_block": [<group_id>, <target_dest_hash>, <blocked bool>]}`.
/// Title/content пустые. `blocked` — `true`=block, `false`=unblock. `group_id`
/// пустой/оверсайз ⇒ молча НЕ выписывается (forward-compat; target гарантирован
/// типом). Receiver authz'ит (актор = `source_hash`, `can(actor, Kick, target)`)
/// + LWW по подписанному ts, иначе drop.
pub fn build_member_block(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    target_dest_hash: &[u8; DESTINATION_LEN],
    blocked: bool,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        member_block: Some((group_id, target_dest_hash, blocked)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F10 S4: invite-acceptance — scanner шлёт inviter'у 32-байт token
/// из `min://invite` QR-кода. `fields[0xFD]={"min:qr_invite": <token>}`.
/// Title/content пустые. Длина токена ≠ [`QR_INVITE_TOKEN_LEN`] ⇒ молча НЕ
/// выписывается (sender-баг, не silent crash). Inviter (handler в `node.rs`)
/// валидирует token против pending-таблицы; при match — atomic consume +
/// trigger AddGroupMember(source_hash) обычным kp_req-flow.
pub fn build_qr_invite(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    token: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        qr_invite_token: Some(token),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F3: KeyPackage-response — empty-meta-msg от будущего члена в
/// ответ на [`build_kp_request`]. `fields[0xFD]={"min:kp_resp": <kp_bytes>}`.
/// `kp_bytes` = `Identity::keypackage()` (tls_serialize_detached). Cap
/// [`MAX_KP_RESP_BYTES`]: больший KP молча НЕ выписывается (sender должен
/// использовать Resource-over-Link для больших, как attachments R4b).
pub fn build_kp_response(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    kp_bytes: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        kp_response: Some(kp_bytes),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// Общий хвост сборки wire'а: hashed_part → message_hash → signed_part →
/// signature → wire. Извлечён чтобы [`build_with_attachments`] и
/// [`build_read_receipt`] не дублировали 15 строк.
/// Хеш в source-поле LXMF = **LXMF delivery-destination отправителя**
/// (`Destination::single_input(pub, "lxmf", ["delivery"]).hash`), ровно то,
/// что python-LXMF кладёт в `source` (`LXMessage.source.hash`, где source —
/// RNS.Destination "lxmf.delivery"). Раньше тут был identity-hash
/// (`source.hash()`) — отклонение от wire-эталона, из-за которого announce
/// (несёт dest-hash) и входящее сообщение (несло identity-hash)键овались
/// разными hash → «2 односторонних чата». Теперь source == announce-dest →
/// единый ключ пира на всех слоях (announce/send/receive/store).
/// `single_input` падает только на невалидных aspect-именах — "lxmf"/"delivery"
/// валидны всегда.
fn lxmf_source_hash(source_pub: &PublicIdentity) -> [u8; DESTINATION_LEN] {
    Destination::single_input(source_pub, "lxmf", &["delivery"])
        .expect("lxmf/delivery — валидные aspect-имена")
        .hash
}

fn assemble_signed_wire(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let source_hash = lxmf_source_hash(&source.public());

    let mut hashed_part = Vec::with_capacity(DESTINATION_LEN * 2 + payload.len());
    hashed_part.extend_from_slice(&destination_hash);
    hashed_part.extend_from_slice(&source_hash);
    hashed_part.extend_from_slice(payload);

    let mut hasher = Sha256::new();
    hasher.update(&hashed_part);
    let message_hash = hasher.finalize();

    let mut signed_part = Vec::with_capacity(hashed_part.len() + MESSAGE_HASH_LEN);
    signed_part.extend_from_slice(&hashed_part);
    signed_part.extend_from_slice(&message_hash);

    let signature = source.sign(&signed_part);

    let mut wire = Vec::with_capacity(HEADER_LEN + payload.len());
    wire.extend_from_slice(&destination_hash);
    wire.extend_from_slice(&source_hash);
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(payload);
    wire
}

/// Распарсить wire-байты в `LxmfMessage` БЕЗ верификации подписи.
/// Для verify смотри `verify` ниже.
/// PROD-WIRE-TS-GUARD: нормализовать untrusted wire-timestamp. NaN/±Inf
/// (которые `as i64` превратил бы в `0`/`i64::MAX` и сломали бы сортировку
/// inbox/group-history и read-receipt-курсоры) → `0.0`. Конечные значения
/// (включая «будущие» — легитимная прерогатива отправителя в LXMF) проходят
/// нетронутыми. Enforces инвариант «`LxmfMessage.timestamp` конечен».
#[inline]
fn finite_or_zero(ts: f64) -> f64 {
    if ts.is_finite() {
        ts
    } else {
        0.0
    }
}

pub fn parse(buf: &[u8]) -> Result<LxmfMessage, LxmfError> {
    if buf.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: buf.len(),
            min: HEADER_LEN,
        });
    }
    let mut destination_hash = [0u8; DESTINATION_LEN];
    destination_hash.copy_from_slice(&buf[..DESTINATION_LEN]);
    let mut source_hash = [0u8; DESTINATION_LEN];
    source_hash.copy_from_slice(&buf[DESTINATION_LEN..DESTINATION_LEN * 2]);
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&buf[DESTINATION_LEN * 2..HEADER_LEN]);
    let payload_bytes = &buf[HEADER_LEN..];

    let p = decode_payload(payload_bytes)?;

    Ok(LxmfMessage {
        destination_hash,
        source_hash,
        signature,
        // PROD-WIRE-TS-GUARD: untrusted msgpack-f64 — NaN/Inf обнуляем здесь
        // (единственный choke-point входящего wire), делая инвариант «timestamp
        // конечен» истинным для ВСЕХ потребителей: `(ts*1000.0) as i64`
        // (node.rs group-history — иначе 0/i64::MAX ломает сортировку),
        // store `lxmf_timestamp_f64`, read-receipt MAX-cursor, event-emit.
        timestamp: finite_or_zero(p.timestamp),
        title: p.title,
        content: p.content,
        ttl_secs: p.fields.ttl_secs,
        reply_quote: p.fields.reply_quote,
        image: p.fields.image,
        files: p.fields.files,
        read_to: p.fields.read_to,
        delivery_ack: p.fields.delivery_ack,
        reaction: p.fields.reaction,
        channel_id: p.fields.channel_id,
        edit_ref: p.fields.edit_ref,
        delete_target_ts: p.fields.delete_target_ts,
        relayed_from: p.fields.relayed_from,
        typing: p.fields.typing,
        roster_leave: p.fields.roster_leave,
        roster_remove: p.fields.roster_remove,
        kp_request: p.fields.kp_request,
        kp_response: p.fields.kp_response,
        mls_welcome: p.fields.mls_welcome,
        mls_welcome_owner_override: p.fields.mls_welcome_owner_override,
        welcome_owner_sig: p.fields.welcome_owner_sig,
        mls_commit: p.fields.mls_commit,
        group_msg: p.fields.group_msg,
        welcome_relay: p.fields.welcome_relay,
        mls_left: p.fields.mls_left,
        mls_kicked: p.fields.mls_kicked,
        qr_invite_token: p.fields.qr_invite_token,
        noss: p.fields.noss,
        nofwd: p.fields.nofwd,
        avatar: p.fields.avatar,
        ss_taken: p.fields.ss_taken,
        role_change: p.fields.role_change,
        member_block: p.fields.member_block,
    })
}

/// Байты payload'а, которые были **под подписью**, из payload'а с провода.
///
/// LXMF подписывает 4-элементный payload и лишь ПОТОМ дописывает
/// message-stamp пятым элементом (`LXMF/LXMessage.py:359-383`):
///
/// ```text
/// payload     = [ts, title, content, fields]        # подписывается
/// signature   = sign(dst‖src‖packb(payload) ‖ SHA256(…))
/// payload.append(stamp)                             # только теперь
/// wire        = dst‖src‖signature‖packb(payload)    # 5 элементов
/// ```
///
/// Симметрично `LXMessage.unpack_from_bytes` (`LXMF/LXMessage.py:743-753`)
/// перед хэшированием отрезает `payload[4]` и **перепаковывает** `payload[:4]`.
/// Валидатор, который хэширует хвост wire как есть, отвергает любое
/// штампованное сообщение стандартного клиента (PKT-F11).
///
/// Reference перепаковывает через `msgpack.packb(unpacked_payload[:4])`; мы
/// копируем байтовый **span** элементов `0..4` под fixarray-заголовком — те же
/// байты (umsgpack эмитит fixarray для len<16, а элементы пришли от него же),
/// но без ре-энкода: наш декодер толерантен и чужие поля не сохраняет, а
/// span-копия гарантирует, что верифицируются ровно те байты, которые
/// [`parse`] и разбирает.
///
/// Принимает **msgpack-payload** (хвост wire после заголовка), а не весь wire:
/// ширина адресов у Min своя (`ADDRESS_LEN=24` против 16 у RNS, см.
/// `plans/announce-redesign.md` §4), а семантика штампа от неё не зависит —
/// так функция сверяется с golden'ом реального LXMF напрямую.
///
/// Непроштампованный (4-элементный) payload возвращается без копии.
pub fn signed_payload(wire_payload: &[u8]) -> Result<Cow<'_, [u8]>, LxmfError> {
    let mut cursor = Cursor::new(wire_payload);
    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if array_len == SIGNED_PAYLOAD_ARITY {
        return Ok(Cow::Borrowed(wire_payload));
    }
    if array_len != STAMPED_PAYLOAD_ARITY {
        return Err(LxmfError::BadPayloadShape);
    }

    let body_start = cursor.position() as usize;
    for _ in 0..SIGNED_PAYLOAD_ARITY {
        skip_value(&mut cursor, 0).map_err(|()| LxmfError::BadPayloadShape)?;
    }
    let body_end = cursor.position() as usize;
    let body = wire_payload
        .get(body_start..body_end)
        .ok_or(LxmfError::BadPayloadShape)?;

    let mut out = Vec::with_capacity(1 + body.len());
    rmp::encode::write_array_len(&mut out, SIGNED_PAYLOAD_ARITY).expect("write_array_len to Vec");
    out.extend_from_slice(body);
    Ok(Cow::Owned(out))
}

/// Проверить подпись `msg` против `source_public`. `source_public.hash()` должен
/// совпадать с `msg.source_hash`, иначе подпись отвергается даже если математика сошлась.
///
/// Message-stamp (`payload[4]`) в `hashed_part` НЕ входит — см.
/// [`signed_payload`]. Это означает и то, что stamp подписью не покрыт:
/// LXMF валидирует его отдельно (`LXMessage.validate_stamp`), по стоимости.
pub fn verify(
    msg: &LxmfMessage,
    source_public: &PublicIdentity,
    wire: &[u8],
) -> Result<(), LxmfError> {
    // source_hash = LXMF delivery-dest отправителя (не identity-hash) — см.
    // [`lxmf_source_hash`]. Сверяем dest-hash источника, не identity-hash.
    if lxmf_source_hash(source_public) != msg.source_hash {
        return Err(LxmfError::BadSourceKey);
    }
    if wire.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: wire.len(),
            min: HEADER_LEN,
        });
    }
    // PKT-F11: под подписью — payload БЕЗ message-stamp'а, а не сырой хвост wire.
    let payload = signed_payload(&wire[HEADER_LEN..])?;

    let mut hashed_part = Vec::with_capacity(DESTINATION_LEN * 2 + payload.len());
    hashed_part.extend_from_slice(&msg.destination_hash);
    hashed_part.extend_from_slice(&msg.source_hash);
    hashed_part.extend_from_slice(&payload);

    let mut hasher = Sha256::new();
    hasher.update(&hashed_part);
    let message_hash = hasher.finalize();

    let mut signed_part = Vec::with_capacity(hashed_part.len() + MESSAGE_HASH_LEN);
    signed_part.extend_from_slice(&hashed_part);
    signed_part.extend_from_slice(&message_hash);

    if source_public.verify(&signed_part, &msg.signature) {
        Ok(())
    } else {
        Err(LxmfError::BadSignature)
    }
}

/// `transient_id` сообщения — RNS `Identity.full_hash(lxmf_data)` = полный
/// SHA-256 (32 байта) сырых wire-байт. Дедуп-ключ propagation-очереди
/// (Шаг 4.5). В отличие от identity/destination hash (truncated 16) — НЕ
/// обрезается.
pub fn transient_id(lxmf_wire: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(lxmf_wire);
    hasher.finalize().into()
}

/// Контейнер пачки для propagation: `msgpack([timebase_f64, [lxmf_bytes,…]])`
/// (reference LXMF `LXMRouter.propagation_packet` / peering payload).
/// Используется client→node ingestion (Шаг 4.5 Phase 2/3).
pub fn encode_propagation_batch(timebase: f64, messages: &[Vec<u8>]) -> Result<Vec<u8>, LxmfError> {
    let count =
        u32::try_from(messages.len()).map_err(|_| LxmfError::BatchTooLarge(messages.len()))?;
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 2).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timebase).expect("write_f64 timebase");
    rmp::encode::write_array_len(&mut buf, count).expect("write_array_len msgs");
    for m in messages {
        rmp::encode::write_bin(&mut buf, m).expect("write_bin lxmf");
    }
    Ok(buf)
}

/// Распарсить propagation-пачку. Возвращает `(timebase, lxmf_msgs)`.
/// Каждый элемент — сырые LXMF wire-байты (НЕ верифицируются здесь).
pub fn parse_propagation_batch(buf: &[u8]) -> Result<(f64, Vec<Vec<u8>>), LxmfError> {
    let mut cursor = Cursor::new(buf);
    let outer = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if outer != 2 {
        return Err(LxmfError::BadPayloadShape);
    }
    let timebase = read_f64_flexible(&mut cursor)?;
    let n = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    // `WITH-CAPACITY-UNTRUSTED-N`: `n` — заявленная длина массива из чужого
    // msgpack'а, до цикла ничем не подтверждённая. Каждый элемент занимает на
    // проводе минимум байт заголовка, поэтому больше `buf.len()` элементов в
    // буфере не помещается физически, и это честная верхняя оценка.
    // Без неё `n = u32::MAX` резервирует ~103 ГБ под `Vec<Vec<u8>>` и роняет
    // процесс раньше, чем `read_bin_or_str` вернёт `Err` на усечении.
    //
    // Сегодня функция не имеет production-вызывающих (только тесты), но она
    // `pub` — то есть часть поверхности крейта. Удаление мёртвого API —
    // отдельное решение, ему не место зайцем в security-правке.
    let mut messages = Vec::with_capacity((n as usize).min(buf.len()));
    for _ in 0..n {
        messages.push(read_bin_or_str(&mut cursor, MAX_BIN_OR_STR_BYTES)?);
    }
    // PROD-WIRE-TS-GUARD: timebase — untrusted wire-f64 (propagation pickup).
    Ok((finite_or_zero(timebase), messages))
}

/// msgpack-кодирование `[timestamp_f64, title_bin, content_bin, fields_map]`.
/// Используется как для signed_part, так и для wire payload — идентичные байты.
/// `fields` = `{}` (нет Min-полей) либо `{0xFD: <meta>}` где `meta` —
/// **фиксированный порядок ключей `min:ttl_s` → `min:reply`** (umsgpack
/// сохраняет порядок dict; golden обязан совпасть byte-exact, поэтому
/// порядок детерминирован, НЕ зависит от наличия ttl). ttl-only ⇒
/// байт-идентично E2 (regression). Byte-exact vs `RNS.vendor.umsgpack`
/// (golden `lxmf_fields_compat`).
/// Именованные аргументы для [`encode_payload`] (RORO). Все поля кроме
/// `timestamp`/`title`/`content` опциональны и по умолчанию «выключены»
/// (`None`/`false`/`&[]`), поэтому каждый `build_*` указывает только
/// релевантные поля: `EncodePayloadArgs { timestamp, content, mls_commit:
/// Some(..), ..Default::default() }`. Замена прежних 26 позиционных
/// параметров — устраняет класс ошибок «перепутать соседний `Option<>`».
#[derive(Default)]
struct EncodePayloadArgs<'a> {
    timestamp: f64,
    title: &'a [u8],
    content: &'a [u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&'a str>,
    image: Option<(&'a str, &'a [u8])>,
    files: &'a [(String, Vec<u8>)],
    read_to: Option<f64>,
    reaction: Option<(f64, &'a str)>,
    channel_id_hex: Option<&'a str>,
    edit_meta: Option<(f64, &'a str)>,
    delete_target_ts: Option<f64>,
    relayed_from_hex: Option<&'a str>,
    typing: bool,
    roster_leave_hex: Option<&'a str>,
    roster_remove: Option<(&'a str, &'a str)>,
    kp_request: bool,
    kp_response: Option<&'a [u8]>,
    mls_welcome: Option<&'a [u8]>,
    mls_commit: Option<&'a [u8]>,
    group_msg: Option<(&'a [u8], &'a [u8])>,
    welcome_relay: Option<(&'a [u8; DESTINATION_LEN], &'a [u8], &'a [u8])>,
    mls_left: Option<&'a [u8]>,
    mls_kicked: Option<&'a [u8]>,
    qr_invite_token: Option<&'a [u8]>,
    mls_welcome_owner_override: Option<&'a [u8; DESTINATION_LEN]>,
    noss: Option<bool>,
    /// FWD-POLICY: второй флаг того же policy-сообщения (см. `MIN_NOFWD_KEY`).
    nofwd: Option<bool>,
    /// MSGR-PROFILE: микро-аватар (WebP, ≤ [`MAX_AVATAR_BYTES`]).
    avatar: Option<&'a [u8]>,
    ss_taken: bool,
    /// GROUP-ROLES S2: `(group_id, target_dest_hash, new_role u8)`.
    role_change: Option<(&'a [u8], &'a [u8; DESTINATION_LEN], u8)>,
    /// GROUP-ROLES S6c: `(group_id, target_dest_hash, blocked)`.
    member_block: Option<(&'a [u8], &'a [u8; DESTINATION_LEN], bool)>,
    /// GROUP-ROLES S5 / S8c: welcome-owner anchor `(owner_pubkey 2016B hybrid,
    /// owner_sig 64)`. Выписывается только вместе с welcome ИЛИ welcome_relay.
    welcome_owner_sig: Option<(&'a [u8], &'a [u8; 64])>,
    /// MSGR-DELIVERY: подтверждение доставки — хэш подтверждаемого сообщения.
    delivery_ack: Option<&'a [u8; DELIVERY_ACK_LEN]>,
}

fn encode_payload(args: EncodePayloadArgs) -> Vec<u8> {
    let EncodePayloadArgs {
        timestamp,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
        read_to,
        reaction,
        channel_id_hex,
        edit_meta,
        delete_target_ts,
        relayed_from_hex,
        typing,
        roster_leave_hex,
        roster_remove,
        kp_request,
        kp_response,
        mls_welcome,
        mls_commit,
        group_msg,
        welcome_relay,
        mls_left,
        mls_kicked,
        qr_invite_token,
        mls_welcome_owner_override,
        noss,
        nofwd,
        avatar,
        ss_taken,
        role_change,
        member_block,
        welcome_owner_sig,
        delivery_ack,
    } = args;
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 4).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timestamp).expect("write_f64");
    rmp::encode::write_bin(&mut buf, title).expect("write_bin title");
    rmp::encode::write_bin(&mut buf, content).expect("write_bin content");

    let ttl = ttl_secs.filter(|&t| t > 0);
    // char-safe cap (НЕ рвём UTF-8); пустая после trim/cap ⇒ нет ключа.
    let reply: Option<String> = reply_quote.and_then(|s| {
        let capped: String = s.chars().take(MAX_REPLY_CHARS).collect();
        (!capped.is_empty()).then_some(capped)
    });
    // MSGR-REACT: char-safe cap emoji; target_ts должен быть конечен.
    // ВАЖНО: пустой emoji ОК (unreact) — поэтому не фильтруем по len.
    let react: Option<(f64, String)> = reaction.and_then(|(t, e)| {
        t.is_finite().then(|| {
            let capped: String = e.chars().take(MAX_REACT_EMOJI_CHARS).collect();
            (t, capped)
        })
    });

    // 2 ключа на одну реакцию (atomic pair): react_t + react_e.
    let react_keys = if react.is_some() { 2 } else { 0 };
    // MSGR-CHANNEL: cap'аем длину до ROSTER_ID_HEX_LEN; не-hex символ
    // ⇒ канал-метка дропается (forward-compat — НЕ обрываем encode).
    let channel: Option<&str> = channel_id_hex
        .filter(|s| s.len() == ROSTER_ID_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()));
    // MSGR-EDITDEL: edit pair (target_ts finite + content within cap).
    let edit: Option<(f64, &str)> = edit_meta.and_then(|(t, c)| {
        if !t.is_finite() {
            return None;
        }
        if (c.len() as u64) > MAX_EDIT_CONTENT_BYTES {
            return None;
        }
        Some((t, c))
    });
    let edit_keys = if edit.is_some() { 2 } else { 0 };
    let delete: Option<f64> = delete_target_ts.filter(|t| t.is_finite());
    // MSGR-GROUP G-S1: rel_from cap'аем до REL_FROM_HEX_LEN ASCII hex.
    let rel_from: Option<&str> = relayed_from_hex
        .filter(|s| s.len() == REL_FROM_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()));
    // GROUP-leave-wire: roster_id_hex (32 char). Невалид ⇒ silently drop.
    let rost_leave: Option<&str> = roster_leave_hex
        .filter(|s| s.len() == ROSTER_ID_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()));
    // GROUP-remove-wire: pair (roster_id_hex, member_identity_hex).
    // Atomic: оба ключа валидны или ни одного (regression-safe).
    let rost_remove: Option<(&str, &str)> = roster_remove.and_then(|(r, m)| {
        let r_ok = r.len() == ROSTER_ID_HEX_LEN && r.chars().all(|c| c.is_ascii_hexdigit());
        let m_ok = m.len() == MEMBER_IDENTITY_HEX_LEN && m.chars().all(|c| c.is_ascii_hexdigit());
        (r_ok && m_ok).then_some((r, m))
    });
    let rost_remove_keys = if rost_remove.is_some() { 2 } else { 0 };
    // GROUP-FS F3: kp_response — cap при encode'е (mirror cap при decode'е).
    // Слишком большой KP ⇒ молча не выписываем поле (sender path для
    // больших KP должен использовать Resource-over-Link, не custom-meta).
    let kp_resp: Option<&[u8]> = kp_response.filter(|b| (b.len() as u64) <= MAX_KP_RESP_BYTES);
    // GROUP-FS F4: mls_welcome — cap при encode'е (mirror cap при decode'е).
    let welcome: Option<&[u8]> = mls_welcome.filter(|b| (b.len() as u64) <= MAX_WELCOME_BYTES);
    // SEC-1 P1: owner-override выписывается ТОЛЬКО вместе с welcome (без
    // welcome поле бессмысленно — handle_welcome'а не будет). Это сохраняет
    // byte-exact backward-compat для всех путей без welcome'а.
    let welcome_owner: Option<&[u8; DESTINATION_LEN]> = welcome.and(mls_welcome_owner_override);
    // GROUP-FS F6: mls_commit — cap при encode'е (mirror cap при decode'е).
    let commit: Option<&[u8]> = mls_commit.filter(|b| (b.len() as u64) <= MAX_COMMIT_BYTES);
    // GROUP-FS F5: group_msg — обе половины пары валидируются атомарно
    // (gid≤MAX_GROUP_ID_BYTES, ct≤MAX_GROUP_MSG_BYTES). Невалидная пара ⇒
    // молча НЕ выписываем поле (caller получит ошибку отправки на стадии
    // node_loop send-path: gid слишком длинный = баг ratchet'а, не silent
    // wire-degradation; такой случай не предполагается).
    let app_msg: Option<(&[u8], &[u8])> = group_msg.filter(|(gid, ct)| {
        (gid.len() as u64) <= MAX_GROUP_ID_BYTES
            && !gid.is_empty()
            && (ct.len() as u64) <= MAX_GROUP_MSG_BYTES
            && !ct.is_empty()
    });
    // GROUP-FS F6 S4: welcome_relay — атомарная тройка (target+welcome+
    // group_id). target длина гарантирована типом; welcome cap MAX_WELCOME_
    // BYTES; group_id cap MAX_GROUP_ID_BYTES; gid пустой ⇒ невалидно.
    let relay: Option<(&[u8; DESTINATION_LEN], &[u8], &[u8])> =
        welcome_relay.filter(|(_, w, g)| {
            (w.len() as u64) <= MAX_WELCOME_BYTES
                && !w.is_empty()
                && (g.len() as u64) <= MAX_GROUP_ID_BYTES
                && !g.is_empty()
        });
    // GROUP-FS F8 S2: mls_left — raw group_id bytes, cap MAX_GROUP_ID_BYTES,
    // непустой. Невалид ⇒ молча НЕ выписываем (forward-compat).
    let left: Option<&[u8]> =
        mls_left.filter(|g| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // GROUP-FS F9 S3: mls_kicked — raw group_id bytes (зеркало mls_left,
    // от owner'а удалённому). Cap MAX_GROUP_ID_BYTES, непустой.
    let kicked: Option<&[u8]> =
        mls_kicked.filter(|g| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // GROUP-FS F10 S4: qr_invite_token — фикс 32 байта. Любая другая длина ⇒
    // молча НЕ выписываем (sender-баг = wire-degradation; не сильный crash).
    let qr_tok: Option<&[u8]> = qr_invite_token.filter(|t| t.len() == QR_INVITE_TOKEN_LEN);
    // GROUP-ROLES S2: role_change — group_id непустой ≤ MAX_GROUP_ID_BYTES
    // (target длина гарантирована типом; new_role — любой u8, семантику
    // проверяет S3). Невалид ⇒ молча НЕ выписываем (forward-compat).
    let role_chg: Option<(&[u8], &[u8; DESTINATION_LEN], u8)> =
        role_change.filter(|(g, _, _)| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // GROUP-ROLES S6c: member_block — те же cap'ы, что role_change (group_id
    // непустой ≤ MAX_GROUP_ID_BYTES; target гарантирован типом; blocked — bool).
    let mb_chg: Option<(&[u8], &[u8; DESTINATION_LEN], bool)> =
        member_block.filter(|(g, _, _)| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // GROUP-ROLES S5: owner-anchor выписывается ТОЛЬКО когда есть welcome или
    // welcome_relay для заякоривания (без них поле бессмысленно). Длины
    // гарантированы типом ([u8;64]). В конце meta-map ⇒ regression-safe.
    let owner_anchor: Option<(&[u8], &[u8; 64])> =
        welcome_owner_sig.filter(|_| welcome.is_some() || relay.is_some());
    let meta_count = u32::from(ttl.is_some())
        + u32::from(reply.is_some())
        + u32::from(read_to.is_some())
        + react_keys
        + u32::from(channel.is_some())
        + edit_keys
        + u32::from(delete.is_some())
        + u32::from(rel_from.is_some())
        + u32::from(typing)
        + u32::from(rost_leave.is_some())
        + rost_remove_keys
        + u32::from(kp_request)
        + u32::from(kp_resp.is_some())
        + u32::from(welcome.is_some())
        + u32::from(welcome_owner.is_some())
        + u32::from(commit.is_some())
        + u32::from(app_msg.is_some())
        + u32::from(relay.is_some())
        + u32::from(left.is_some())
        + u32::from(kicked.is_some())
        + u32::from(qr_tok.is_some())
        + u32::from(noss.is_some())
        + u32::from(nofwd.is_some())
        + u32::from(avatar.is_some_and(|a| a.len() <= MAX_AVATAR_BYTES))
        + u32::from(ss_taken)
        + u32::from(role_chg.is_some())
        + u32::from(mb_chg.is_some())
        + u32::from(owner_anchor.is_some())
        + u32::from(delivery_ack.is_some());
    let has_files = !files.is_empty();
    let has_image = image.is_some();
    // fields-map count = присутствующие field-id (0x05/0x06/0xFD).
    let fields_count = u32::from(has_files) + u32::from(has_image) + u32::from(meta_count > 0);
    rmp::encode::write_map_len(&mut buf, fields_count).expect("write_map_len fields");
    if fields_count == 0 {
        return buf; // байт-идентично прежнему build (regression-safe)
    }

    // Порядок ключей = ВОЗРАСТАНИЕ field-id (0x05 < 0x06 < 0xFD) —
    // детерминизм для byte-exact golden. Field-id-ключи = minimal-uint
    // (`write_uint`, umsgpack `cc <id>`); строки = `write_str` (fixstr,
    // НЕ `write_bin`); бинарь вложения = `write_bin` (advisor guard #1).
    if has_files {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_FILE_ATTACHMENTS))
            .expect("write 0x05 key");
        rmp::encode::write_array_len(&mut buf, files.len() as u32).expect("files arr");
        for (name, bytes) in files {
            rmp::encode::write_array_len(&mut buf, 2).expect("file pair");
            rmp::encode::write_str(&mut buf, name).expect("write filename");
            rmp::encode::write_bin(&mut buf, bytes).expect("write file bytes");
        }
    }
    if let Some((itype, idata)) = image {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_IMAGE)).expect("write 0x06 key");
        rmp::encode::write_array_len(&mut buf, 2).expect("image pair");
        rmp::encode::write_str(&mut buf, itype).expect("write image type");
        rmp::encode::write_bin(&mut buf, idata).expect("write image bytes");
    }
    if meta_count > 0 {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_CUSTOM_META)).expect("write 0xFD key");
        rmp::encode::write_map_len(&mut buf, meta_count).expect("write_map_len meta");
        // Порядок мета-ключей фикс: ttl_s → reply → read_to →
        // react_t → react_e. react в конце ⇒ ttl/reply/read_to
        // комбинации байт-идентичны прежнему wire (regression-safe).
        if let Some(t) = ttl {
            rmp::encode::write_str(&mut buf, MIN_TTL_KEY).expect("write min:ttl_s key");
            rmp::encode::write_uint(&mut buf, u64::from(t)).expect("write ttl value");
        }
        if let Some(r) = reply.as_deref() {
            rmp::encode::write_str(&mut buf, MIN_REPLY_KEY).expect("write min:reply key");
            rmp::encode::write_str(&mut buf, r).expect("write reply value");
        }
        if let Some(rt) = read_to {
            rmp::encode::write_str(&mut buf, MIN_READ_TO_KEY).expect("write min:read_to key");
            rmp::encode::write_f64(&mut buf, rt).expect("write read_to value");
        }
        if let Some((rt, ref re)) = react {
            rmp::encode::write_str(&mut buf, MIN_REACT_TS_KEY).expect("write min:react_t key");
            rmp::encode::write_f64(&mut buf, rt).expect("write react_t value");
            rmp::encode::write_str(&mut buf, MIN_REACT_EMOJI_KEY).expect("write min:react_e key");
            rmp::encode::write_str(&mut buf, re).expect("write react_e value");
        }
        // MSGR-CHANNEL: min:channel в конце meta-map ⇒ комбинации без него
        // байт-идентичны прежнему wire (regression-safe).
        if let Some(c) = channel {
            rmp::encode::write_str(&mut buf, MIN_CHANNEL_KEY).expect("write min:channel key");
            rmp::encode::write_str(&mut buf, c).expect("write min:channel value");
        }
        // MSGR-EDITDEL: edit pair (t→c) после channel; delete one — за edit.
        // Все прежние комбинации без edit/delete остаются байт-идентичны.
        if let Some((t, c)) = edit {
            rmp::encode::write_str(&mut buf, MIN_EDIT_TS_KEY).expect("write min:edit_t key");
            rmp::encode::write_f64(&mut buf, t).expect("write min:edit_t value");
            rmp::encode::write_str(&mut buf, MIN_EDIT_CONTENT_KEY).expect("write min:edit_c key");
            rmp::encode::write_str(&mut buf, c).expect("write min:edit_c value");
        }
        if let Some(t) = delete {
            rmp::encode::write_str(&mut buf, MIN_DELETE_TS_KEY).expect("write min:del_t key");
            rmp::encode::write_f64(&mut buf, t).expect("write min:del_t value");
        }
        // MSGR-GROUP G-S1: rel_from в конце meta-map ⇒ комбинации без него
        // байт-идентичны прежнему wire (regression-safe — 7-й min:-key).
        if let Some(r) = rel_from {
            rmp::encode::write_str(&mut buf, MIN_REL_FROM_KEY).expect("write min:rel_from key");
            rmp::encode::write_str(&mut buf, r).expect("write min:rel_from value");
        }
        // MSGR-TYPING (meta-LXMF, 8-й min:-key): boolean true. Без typing
        // ключ отсутствует → wire байт-идентичен прежнему (regression-safe).
        if typing {
            rmp::encode::write_str(&mut buf, MIN_TYPING_KEY).expect("write min:typing key");
            rmp::encode::write_bool(&mut buf, true).expect("write min:typing value");
        }
        // GROUP-leave-wire (9-й min:-key): single roster_id_hex.
        if let Some(r) = rost_leave {
            rmp::encode::write_str(&mut buf, MIN_ROST_LEAVE_KEY).expect("write min:rost_leave key");
            rmp::encode::write_str(&mut buf, r).expect("write min:rost_leave value");
        }
        // GROUP-remove-wire (10-11-й min:-keys, paired): rost_rem_r → rost_rem_m.
        if let Some((r, m)) = rost_remove {
            rmp::encode::write_str(&mut buf, MIN_ROST_REM_R_KEY).expect("write min:rost_rem_r key");
            rmp::encode::write_str(&mut buf, r).expect("write min:rost_rem_r value");
            rmp::encode::write_str(&mut buf, MIN_ROST_REM_M_KEY).expect("write min:rost_rem_m key");
            rmp::encode::write_str(&mut buf, m).expect("write min:rost_rem_m value");
        }
        // GROUP-FS F3 (12-13-й min:-keys): kp_req → kp_resp. В конце meta-map
        // ⇒ все прежние комбинации без kp_* остаются байт-идентичны (regression-
        // safe). kp_req — bool true; kp_resp — bin tls_codec KeyPackage.
        if kp_request {
            rmp::encode::write_str(&mut buf, MIN_KP_REQ_KEY).expect("write min:kp_req key");
            rmp::encode::write_bool(&mut buf, true).expect("write min:kp_req value");
        }
        if let Some(kp) = kp_resp {
            rmp::encode::write_str(&mut buf, MIN_KP_RESP_KEY).expect("write min:kp_resp key");
            rmp::encode::write_bin(&mut buf, kp).expect("write min:kp_resp value");
        }
        // GROUP-FS F4 (14-й min:-key): mls_welcome — bin tls_codec Welcome.
        // В конце meta-map ⇒ все прежние комбинации без welcome остаются
        // байт-идентичны (regression-safe).
        if let Some(w) = welcome {
            rmp::encode::write_str(&mut buf, MIN_MLS_WELCOME_KEY)
                .expect("write min:mls_welcome key");
            rmp::encode::write_bin(&mut buf, w).expect("write min:mls_welcome value");
        }
        // GROUP-FS F5 (15-й min:-key): mls_app_msg — array[bin gid, bin ct].
        // В конце meta-map ⇒ все прежние комбинации без mls_app_msg остаются
        // байт-идентичны (regression-safe).
        if let Some((gid, ct)) = app_msg {
            rmp::encode::write_str(&mut buf, MIN_MLS_APP_MSG_KEY)
                .expect("write min:mls_app_msg key");
            rmp::encode::write_array_len(&mut buf, 2).expect("write_array_len app_msg");
            rmp::encode::write_bin(&mut buf, gid).expect("write app_msg gid");
            rmp::encode::write_bin(&mut buf, ct).expect("write app_msg ct");
        }
        // GROUP-FS F6 (16-й min:-key): mls_commit — bin tls_codec Commit.
        // В конце meta-map ⇒ все прежние комбинации без commit остаются
        // байт-идентичны (regression-safe; mirror F4 mls_welcome pattern).
        if let Some(c) = commit {
            rmp::encode::write_str(&mut buf, MIN_MLS_COMMIT_KEY).expect("write min:mls_commit key");
            rmp::encode::write_bin(&mut buf, c).expect("write min:mls_commit value");
        }
        // GROUP-FS F6 S4 (17-й min:-key): mls_welcome_relay — array[bin
        // target_dest_hash, bin welcome_bytes, bin group_id]. group_id
        // явно в wire потому что peek из welcome_bytes невозможен
        // (Welcome шифрует group_info). В конце meta-map ⇒ прежние
        // комбинации без relay остаются байт-идентичны.
        if let Some((target, w, g)) = relay {
            rmp::encode::write_str(&mut buf, MIN_MLS_WELCOME_RELAY_KEY)
                .expect("write min:mls_welcome_relay key");
            rmp::encode::write_array_len(&mut buf, 3).expect("write_array_len relay");
            rmp::encode::write_bin(&mut buf, target).expect("write relay target");
            rmp::encode::write_bin(&mut buf, w).expect("write relay welcome bytes");
            rmp::encode::write_bin(&mut buf, g).expect("write relay group_id");
        }
        // GROUP-FS F8 S2 (18-й min:-key): mls_left — bin group_id. В конце
        // meta-map ⇒ все прежние комбинации без mls_left остаются
        // байт-идентичны (regression-safe).
        if let Some(g) = left {
            rmp::encode::write_str(&mut buf, MIN_MLS_LEFT_KEY).expect("write min:mls_left key");
            rmp::encode::write_bin(&mut buf, g).expect("write min:mls_left value");
        }
        // GROUP-FS F9 S3 (19-й min:-key): mls_kicked — bin group_id. Зеркало
        // mls_left от owner'а к удалённому. В конце meta-map ⇒ все прежние
        // комбинации без mls_kicked остаются байт-идентичны (regression-safe).
        if let Some(g) = kicked {
            rmp::encode::write_str(&mut buf, MIN_MLS_KICKED_KEY).expect("write min:mls_kicked key");
            rmp::encode::write_bin(&mut buf, g).expect("write min:mls_kicked value");
        }
        // GROUP-FS F10 S4 (20-й min:-key): qr_invite — bin 32 байта токена.
        // В конце meta-map ⇒ все прежние комбинации без qr_invite остаются
        // байт-идентичны (regression-safe; mirror F9 S3 mls_kicked pattern).
        if let Some(t) = qr_tok {
            rmp::encode::write_str(&mut buf, MIN_QR_INVITE_KEY).expect("write min:qr_invite key");
            rmp::encode::write_bin(&mut buf, t).expect("write min:qr_invite value");
        }
        // SEC-1 P1 (21-й min:-key): mls_welcome_owner — owner-override для
        // handle_welcome receiver-side. Выписывается ТОЛЬКО вместе с welcome
        // (`welcome.and(mls_welcome_owner_override)`). В конце meta-map ⇒
        // прежние комбинации без owner-override остаются байт-идентичны
        // (regression-safe; golden welcome_lxmf_golden / welcome_relay_golden
        // не зависят от поля).
        if let Some(o) = welcome_owner {
            rmp::encode::write_str(&mut buf, MIN_MLS_WELCOME_OWNER_KEY)
                .expect("write min:mls_welcome_owner key");
            rmp::encode::write_bin(&mut buf, o).expect("write min:mls_welcome_owner value");
        }
        // SCRSEC-2 A (21-й min:-key): noss — bool политики (true/false).
        // В конце meta-map ⇒ все прежние комбинации без noss остаются
        // байт-идентичны (regression-safe). Значение — реальный bool, чтобы
        // выразить и включение, и снятие политики.
        if let Some(b) = noss {
            rmp::encode::write_str(&mut buf, MIN_NOSS_KEY).expect("write min:noss key");
            rmp::encode::write_bool(&mut buf, b).expect("write min:noss value");
        }
        // SCRSEC-2 уведомление (22-й min:-key): ss_taken — bool true marker
        // (mirror min:typing). В конце meta-map ⇒ regression-safe.
        if ss_taken {
            rmp::encode::write_str(&mut buf, MIN_SS_TAKEN_KEY).expect("write min:ss_taken key");
            rmp::encode::write_bool(&mut buf, true).expect("write min:ss_taken value");
        }
        // GROUP-ROLES S2: role_change — array[bin group_id, bin target_dest_hash,
        // uint new_role]. В конце meta-map ⇒ все прежние комбинации без
        // role_change остаются байт-идентичны (regression-safe; mirror F6 S4
        // welcome_relay array-pattern). new_role — uint (НЕ строка), чтобы S3
        // читал его как `Role::to_u8` байт.
        if let Some((g, target, role)) = role_chg {
            rmp::encode::write_str(&mut buf, MIN_ROLE_CHANGE_KEY)
                .expect("write min:role_change key");
            rmp::encode::write_array_len(&mut buf, 3).expect("write_array_len role_change");
            rmp::encode::write_bin(&mut buf, g).expect("write role_change group_id");
            rmp::encode::write_bin(&mut buf, target).expect("write role_change target");
            rmp::encode::write_uint(&mut buf, u64::from(role)).expect("write role_change new_role");
        }
        // GROUP-ROLES S6c: member_block — array[bin group_id, bin
        // target_dest_hash, bool blocked]. В конце meta-map ⇒ все прежние
        // комбинации без member_block остаются байт-идентичны (regression-safe;
        // mirror role_change array-pattern). blocked — реальный bool (0xC3/0xC2),
        // чтобы выразить и block, и unblock одним ключом.
        if let Some((g, target, blocked)) = mb_chg {
            rmp::encode::write_str(&mut buf, MIN_MEMBER_BLOCK_KEY)
                .expect("write min:member_block key");
            rmp::encode::write_array_len(&mut buf, 3).expect("write_array_len member_block");
            rmp::encode::write_bin(&mut buf, g).expect("write member_block group_id");
            rmp::encode::write_bin(&mut buf, target).expect("write member_block target");
            rmp::encode::write_bool(&mut buf, blocked).expect("write member_block blocked");
        }
        // GROUP-ROLES S5: welcome_owner_sig — array[bin owner_pubkey(64),
        // bin owner_sig(64)]. В конце meta-map ⇒ regression-safe (golden
        // welcome_lxmf_golden / welcome_relay_golden без anchor байт-идентичны).
        if let Some((pubkey, sig)) = owner_anchor {
            rmp::encode::write_str(&mut buf, MIN_WELCOME_OWNER_SIG_KEY)
                .expect("write min:welcome_owner_sig key");
            rmp::encode::write_array_len(&mut buf, 2).expect("write_array_len owner_sig");
            rmp::encode::write_bin(&mut buf, pubkey).expect("write owner_sig pubkey");
            rmp::encode::write_bin(&mut buf, sig).expect("write owner_sig sig");
        }
        // MSGR-DELIVERY (26-й min:-key): delivery_ack — bin 16 байт хэша
        // подтверждаемого сообщения. В конце meta-map ⇒ все прежние комбинации
        // без ack остаются байт-идентичны (regression-safe).
        if let Some(h) = delivery_ack {
            rmp::encode::write_str(&mut buf, MIN_ACK_KEY).expect("write min:ack key");
            rmp::encode::write_bin(&mut buf, h).expect("write min:ack value");
        }
        // FWD-POLICY (27-й min:-key): nofwd — bool политики. В САМОМ конце
        // meta-map ⇒ все прежние комбинации, включая одиночный min:noss,
        // остаются байт-идентичны (regression-safe, как каждый ключ до него).
        if let Some(b) = nofwd {
            rmp::encode::write_str(&mut buf, MIN_NOFWD_KEY).expect("write min:nofwd key");
            rmp::encode::write_bool(&mut buf, b).expect("write min:nofwd value");
        }
        // MSGR-PROFILE (28-й min:-key): avatar — bin WebP, не длиннее
        // MAX_AVATAR_BYTES. Перебор потолка НЕ обрезается: обрезанный WebP —
        // это битая картинка, а не маленькая, и получателю от неё пользы нет.
        // Такой аватар просто не выписывается (счётчик выше знает об этом).
        if let Some(a) = avatar.filter(|a| a.len() <= MAX_AVATAR_BYTES) {
            rmp::encode::write_str(&mut buf, MIN_AVATAR_KEY).expect("write min:avatar key");
            rmp::encode::write_bin(&mut buf, a).expect("write min:avatar value");
        }
    }
    buf
}

/// Min-расширения из `fields[0xFD]` (RORO, толерантный forward-compat).
#[derive(Default)]
struct MinFields {
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
    /// MSGR-DELIVERY: хэш подтверждаемого сообщения (`min:ack`).
    delivery_ack: Option<[u8; DELIVERY_ACK_LEN]>,
    read_to: Option<f64>,
    reaction: Option<ReactionRef>,
    channel_id: Option<String>,
    edit_ref: Option<EditRef>,
    delete_target_ts: Option<f64>,
    relayed_from: Option<String>,
    typing: bool,
    roster_leave: Option<String>,
    roster_remove: Option<RosterRemoveRef>,
    kp_request: bool,
    kp_response: Option<Vec<u8>>,
    mls_welcome: Option<Vec<u8>>,
    mls_welcome_owner_override: Option<[u8; DESTINATION_LEN]>,
    welcome_owner_sig: Option<WelcomeOwnerAnchor>,
    mls_commit: Option<Vec<u8>>,
    group_msg: Option<GroupMessageRef>,
    welcome_relay: Option<WelcomeRelayRef>,
    mls_left: Option<Vec<u8>>,
    mls_kicked: Option<Vec<u8>>,
    qr_invite_token: Option<Vec<u8>>,
    noss: Option<bool>,
    nofwd: Option<bool>,
    avatar: Option<Vec<u8>>,
    ss_taken: bool,
    role_change: Option<RoleChangeRef>,
    member_block: Option<MemberBlockRef>,
}

/// Разобранный payload (RORO — вместо «очень сложного» tuple).
struct DecodedPayload {
    timestamp: f64,
    title: Vec<u8>,
    content: Vec<u8>,
    fields: MinFields,
}

/// Декодирование msgpack-payload `[timestamp, title, content, fields, …]`.
/// `fields` парсится **толерантно** (E2/MSGR-REPLY): извлекаем только
/// `0xFD → {"min:ttl_s":uint, "min:reply":str}`; чужие поля/типы/битьё
/// ⇒ соответствующее поле `None`, но НЕ ошибка (forward-compat: чужой
/// LXMF-клиент с FIELD_TELEMETRY и т.п. рядом не должен ронять приём).
/// Опциональный stamp (`[4]`) игнор.
fn decode_payload(payload: &[u8]) -> Result<DecodedPayload, LxmfError> {
    let mut cursor = Cursor::new(payload);

    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if !(SIGNED_PAYLOAD_ARITY..=STAMPED_PAYLOAD_ARITY).contains(&array_len) {
        return Err(LxmfError::BadPayloadShape);
    }

    let timestamp = read_f64_flexible(&mut cursor)?;
    let title = read_bin_or_str(&mut cursor, MAX_TITLE_BYTES)?;
    let content = read_bin_or_str(&mut cursor, MAX_CONTENT_BYTES)?;
    // fields[0xFD] — Min-extensions; всё прочее толерантно пропускаем.
    // stamp ([4]) не читаем (нам нужен только [3]).
    let fields = decode_min_fields(&mut cursor);
    Ok(DecodedPayload {
        timestamp,
        title,
        content,
        fields,
    })
}

/// Толерантно извлечь Min-поля из `fields[0xFD]` (элемент `[3]`). НИКОГДА
/// не ошибка — любое отклонение ⇒ соответствующее поле `None`. Внешний
/// цикл не десинкается: значение каждого entry проматывается
/// `skip_value` по байтовому span'у; разбор `0xFD` изолирован
/// (малформенный `0xFD` ⇒ пустые поля, а не сбой parse).
fn decode_min_fields(cursor: &mut Cursor<&[u8]>) -> MinFields {
    let mut out = MinFields::default();
    let Some(n) = peek_map_len(cursor) else {
        return out; // не map ⇒ fields отсутствуют (LXMF всегда map)
    };
    for _ in 0..n {
        // FIELD-ключи = int; десинк недопустим → возвращаем что есть.
        let Ok(key) = rmp::decode::read_int::<u64, _>(cursor) else {
            return out;
        };
        let start = cursor.position() as usize;
        if skip_value(cursor, 0).is_err() {
            return out;
        }
        let end = cursor.position() as usize;
        let Some(slice) = cursor.get_ref().get(start..end) else {
            continue;
        };
        // Merge (НЕ replace — порядок 0x05<0x06<0xFD, иначе 0xFD
        // затёр бы image/files). Каждый field изолирован по span'у,
        // малформ ⇒ это поле default, parse НЕ падает (forward-compat).
        if key == u64::from(FIELD_CUSTOM_META) {
            let m = extract_min_fields(slice);
            out.ttl_secs = m.ttl_secs;
            out.reply_quote = m.reply_quote;
            out.read_to = m.read_to;
            out.delivery_ack = m.delivery_ack;
            out.reaction = m.reaction;
            out.channel_id = m.channel_id;
            out.edit_ref = m.edit_ref;
            out.delete_target_ts = m.delete_target_ts;
            out.relayed_from = m.relayed_from;
            out.typing = m.typing;
            out.roster_leave = m.roster_leave;
            out.roster_remove = m.roster_remove;
            out.kp_request = m.kp_request;
            out.kp_response = m.kp_response;
            out.mls_welcome = m.mls_welcome;
            out.mls_welcome_owner_override = m.mls_welcome_owner_override;
            out.welcome_owner_sig = m.welcome_owner_sig;
            out.mls_commit = m.mls_commit;
            out.group_msg = m.group_msg;
            out.welcome_relay = m.welcome_relay;
            out.mls_left = m.mls_left;
            out.mls_kicked = m.mls_kicked;
            out.qr_invite_token = m.qr_invite_token;
            out.noss = m.noss;
            out.nofwd = m.nofwd;
            out.avatar = m.avatar;
            out.ss_taken = m.ss_taken;
            out.role_change = m.role_change;
            out.member_block = m.member_block;
        } else if key == u64::from(FIELD_IMAGE) {
            out.image = parse_image_field(slice);
        } else if key == u64::from(FIELD_FILE_ATTACHMENTS) {
            out.files = parse_files_field(slice);
        }
    }
    out
}

/// `fields[0x06]` = `[type:str, bytes]` → `(type, bytes)`. Любой
/// структурный сбой ⇒ `None` (parse НЕ падает; forward-compat).
fn parse_image_field(bytes: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let itype = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    let idata = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    Some((String::from_utf8(itype).ok()?, idata))
}

/// `fields[0x05]` = `[[fname:str, bytes], …]` → `Vec<(fname, bytes)>`.
/// Толерантно: битый элемент прерывает разбор (возвращаем собранное).
fn parse_files_field(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut c = Cursor::new(bytes);
    let Ok(n) = rmp::decode::read_array_len(&mut c) else {
        return out;
    };
    for _ in 0..n {
        if rmp::decode::read_array_len(&mut c).ok() != Some(2) {
            return out;
        }
        let Ok(name) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return out;
        };
        let Ok(data) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return out;
        };
        let Ok(name) = String::from_utf8(name) else {
            return out;
        };
        out.push((name, data));
    }
    out
}

/// Прочитать длину map-маркера (`fixmap`/`map16`/`map32`), продвинув
/// курсор. Если следующий тип НЕ map — `None`.
fn peek_map_len(cursor: &mut Cursor<&[u8]>) -> Option<u32> {
    rmp::decode::read_map_len(cursor).ok()
}

/// Изолированный толерантный разбор `{ "min:ttl_s":uint,
/// "min:reply":str, … }` (порядок-независим). Любой структурный сбой
/// конкретного значения ⇒ это поле `None` (остальные сохраняются;
/// каждое значение изолировано по span'у — десинк-безопасно).
/// `ttl == 0` ⇒ `None` (выкл, E1b-UI: `received_at+0`=мгнов. истечение).
fn extract_min_fields(bytes: &[u8]) -> MinFields {
    let mut out = MinFields::default();
    let mut react_ts: Option<f64> = None;
    let mut react_emoji: Option<String> = None;
    let mut edit_ts: Option<f64> = None;
    let mut edit_content: Option<String> = None;
    let mut rost_rem_r: Option<String> = None;
    let mut rost_rem_m: Option<String> = None;
    let mut c = Cursor::new(bytes);
    let Ok(n) = rmp::decode::read_map_len(&mut c) else {
        return out;
    };
    for _ in 0..n {
        let Ok(key) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return out;
        };
        let start = c.position() as usize;
        if skip_value(&mut c, 0).is_err() {
            return out;
        }
        let end = c.position() as usize;
        let Some(val) = bytes.get(start..end) else {
            return out;
        };
        if key == MIN_TTL_KEY.as_bytes() {
            out.ttl_secs = parse_uint_slice(val)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&t| t > 0);
        } else if key == MIN_REPLY_KEY.as_bytes() {
            out.reply_quote = parse_capped_reply(val);
        } else if key == MIN_READ_TO_KEY.as_bytes() {
            out.read_to = parse_f64_slice(val);
        } else if key == MIN_ACK_KEY.as_bytes() {
            out.delivery_ack = parse_delivery_ack_slice(val);
        } else if key == MIN_REACT_TS_KEY.as_bytes() {
            // f64 + finite-guard (NaN/Inf ⇒ None — несравнимы с cursor)
            react_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_REACT_EMOJI_KEY.as_bytes() {
            react_emoji = parse_capped_emoji(val);
        } else if key == MIN_CHANNEL_KEY.as_bytes() {
            out.channel_id = parse_channel_id_slice(val);
        } else if key == MIN_EDIT_TS_KEY.as_bytes() {
            edit_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_EDIT_CONTENT_KEY.as_bytes() {
            edit_content = parse_capped_edit_content(val);
        } else if key == MIN_DELETE_TS_KEY.as_bytes() {
            out.delete_target_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_REL_FROM_KEY.as_bytes() {
            out.relayed_from = parse_rel_from_slice(val);
        } else if key == MIN_TYPING_KEY.as_bytes() {
            // MSGR-TYPING: ожидаем boolean true. Любой другой тип/значение
            // ⇒ typing=false (forward-compat: чужой клиент с min:typing=str
            // не считается typing-marker'ом).
            out.typing = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_ROST_LEAVE_KEY.as_bytes() {
            out.roster_leave = parse_roster_id_hex_slice(val);
        } else if key == MIN_ROST_REM_R_KEY.as_bytes() {
            rost_rem_r = parse_roster_id_hex_slice(val);
        } else if key == MIN_ROST_REM_M_KEY.as_bytes() {
            rost_rem_m = parse_member_identity_hex_slice(val);
        } else if key == MIN_KP_REQ_KEY.as_bytes() {
            // GROUP-FS F3: ожидаем boolean true (mirror min:typing).
            // Любой другой тип/значение ⇒ kp_request=false (forward-compat).
            out.kp_request = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_KP_RESP_KEY.as_bytes() {
            out.kp_response = parse_kp_response_slice(val);
        } else if key == MIN_MLS_WELCOME_KEY.as_bytes() {
            out.mls_welcome = parse_welcome_slice(val);
        } else if key == MIN_MLS_WELCOME_OWNER_KEY.as_bytes() {
            out.mls_welcome_owner_override = parse_welcome_owner_slice(val);
        } else if key == MIN_WELCOME_OWNER_SIG_KEY.as_bytes() {
            out.welcome_owner_sig = parse_welcome_owner_sig_slice(val);
        } else if key == MIN_MLS_COMMIT_KEY.as_bytes() {
            out.mls_commit = parse_commit_slice(val);
        } else if key == MIN_MLS_APP_MSG_KEY.as_bytes() {
            out.group_msg = parse_group_msg_slice(val);
        } else if key == MIN_MLS_WELCOME_RELAY_KEY.as_bytes() {
            out.welcome_relay = parse_welcome_relay_slice(val);
        } else if key == MIN_MLS_LEFT_KEY.as_bytes() {
            out.mls_left = parse_mls_left_slice(val);
        } else if key == MIN_MLS_KICKED_KEY.as_bytes() {
            out.mls_kicked = parse_mls_kicked_slice(val);
        } else if key == MIN_QR_INVITE_KEY.as_bytes() {
            out.qr_invite_token = parse_qr_invite_slice(val);
        } else if key == MIN_NOSS_KEY.as_bytes() {
            // SCRSEC-2 A: bool политики (true/false). Не bool ⇒ None
            // (forward-compat: чужой клиент с min:noss=str игнорируется).
            out.noss = parse_bool_slice(val);
        } else if key == MIN_NOFWD_KEY.as_bytes() {
            // FWD-POLICY: bool политики. Не bool ⇒ None (forward-compat).
            out.nofwd = parse_bool_slice(val);
        } else if key == MIN_AVATAR_KEY.as_bytes() {
            // MSGR-PROFILE: ПРИЁМНЫЙ кап. Чужой клиент волен прислать что
            // угодно — длиннее потолка не берём вовсе, а не обрезаем: аватар
            // либо целый, либо его нет.
            out.avatar = parse_avatar_slice(val);
        } else if key == MIN_SS_TAKEN_KEY.as_bytes() {
            // SCRSEC-2 уведомление: ожидаем bool true (mirror min:typing).
            out.ss_taken = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_ROLE_CHANGE_KEY.as_bytes() {
            out.role_change = parse_role_change_slice(val);
        } else if key == MIN_MEMBER_BLOCK_KEY.as_bytes() {
            out.member_block = parse_member_block_slice(val);
        }
    }
    // Атомарная сборка: оба ключа обязательны (forward-compat —
    // одиночный ключ ⇒ малформ ⇒ молча игнор).
    if let (Some(t), Some(e)) = (react_ts, react_emoji) {
        out.reaction = Some(ReactionRef {
            target_ts: t,
            emoji: e,
        });
    }
    if let (Some(t), Some(c)) = (edit_ts, edit_content) {
        out.edit_ref = Some(EditRef {
            target_ts: t,
            new_content: c,
        });
    }
    if let (Some(r), Some(m)) = (rost_rem_r, rost_rem_m) {
        out.roster_remove = Some(RosterRemoveRef {
            roster_id_hex: r,
            member_identity_hex: m,
        });
    }
    out
}

/// GROUP-leave/remove-wire: msgpack-str → roster_id_hex (32 char hex).
/// Невалидный hex/длина ⇒ `None` (forward-compat, как `parse_rel_from_slice`).
fn parse_roster_id_hex_slice(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > 64 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != ROSTER_ID_HEX_LEN {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s)
}

/// GROUP-remove-wire: msgpack-str → member_identity_hex (128 char hex).
/// Невалидный hex/длина ⇒ `None` (forward-compat).
fn parse_member_identity_hex_slice(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > 192 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != MEMBER_IDENTITY_HEX_LEN {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s)
}

/// MSGR-GROUP G-S1: msgpack-str слайс → relayed_from hex (Ed25519 pubkey).
/// Принимаем строго [`REL_FROM_HEX_LEN`] ASCII-hex символов.
fn parse_rel_from_slice(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > 96 {
        return None; // declared-span sanity
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != REL_FROM_HEX_LEN {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s)
}

/// MSGR-EDITDEL: msgpack-str слайс → capped UTF-8 edit-content. Declared-
/// span gate (+headroom) + raw-len gate (вход в [`MAX_EDIT_CONTENT_BYTES`]) +
/// UTF-8 validity. Невалидный → `None` (forward-compat — поле дропается,
/// edit-pair тогда невалиден атомарно).
fn parse_capped_edit_content(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_EDIT_CONTENT_BYTES + 8 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > MAX_EDIT_CONTENT_BYTES {
        return None;
    }
    String::from_utf8(raw).ok()
}

/// MSGR-TYPING: msgpack-bool слайс → Some(true)/Some(false). Любой другой
/// маркер ⇒ None (forward-compat). `read_bool` принимает оба `c2/c3` маркера.
fn parse_bool_slice(bytes: &[u8]) -> Option<bool> {
    let mut c = Cursor::new(bytes);
    rmp::decode::read_bool(&mut c).ok()
}

/// Общий DoS-резист парсер msgpack-bin/str слайса с cap'ом собранной длины.
/// Declared-span gate (`bytes.len() > cap + 16` — раннее отсеивание
/// adversarial blob'а до аллокации по злонамеренной длине) + raw-len gate
/// в `cap`. `reject_empty=true` ⇒ пустой результат → `None` (group_id-путь).
/// Любой структурный сбой / переразмер ⇒ `None` (forward-compat). Единый
/// helper для 5 `parse_*_slice` с идентичным телом (различие — cap + empty).
fn parse_capped_bin(bytes: &[u8], cap: u64, reject_empty: bool) -> Option<Vec<u8>> {
    if bytes.len() as u64 > cap + 16 {
        return None; // declared span сам слишком велик
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > cap || (reject_empty && raw.is_empty()) {
        return None;
    }
    Some(raw)
}

/// GROUP-FS F3: msgpack-bin слайс → KeyPackage bytes. Cap [`MAX_KP_RESP_BYTES`].
fn parse_kp_response_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_KP_RESP_BYTES, false)
}

/// MSGR-DELIVERY: msgpack-bin слайс → хэш подтверждаемого сообщения.
/// Длина ровно [`DELIVERY_ACK_LEN`]; иное ⇒ `None` (forward-compat/fuzz).
/// Зеркало [`parse_welcome_owner_slice`].
fn parse_delivery_ack_slice(bytes: &[u8]) -> Option<[u8; DELIVERY_ACK_LEN]> {
    // 16B value + ≤8B msgpack-bin header — declared-span sanity.
    if bytes.len() as u64 > DELIVERY_ACK_LEN as u64 + 8 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != DELIVERY_ACK_LEN {
        return None;
    }
    let mut out = [0u8; DELIVERY_ACK_LEN];
    out.copy_from_slice(&raw);
    Some(out)
}

/// GROUP-FS F4: msgpack-bin слайс → MLS Welcome bytes. Cap [`MAX_WELCOME_BYTES`].
fn parse_welcome_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_WELCOME_BYTES, false)
}

/// SEC-1 P1: msgpack-bin слайс → owner_dest_hash для override'а в
/// `handle_welcome`. Длина ровно [`DESTINATION_LEN`]; иное ⇒ `None`
/// (forward-compat — старые узлы / fuzz).
fn parse_welcome_owner_slice(bytes: &[u8]) -> Option<[u8; DESTINATION_LEN]> {
    // 16B value + ≤8B msgpack-bin header — declared-span sanity.
    if bytes.len() as u64 > DESTINATION_LEN as u64 + 8 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != DESTINATION_LEN {
        return None;
    }
    let mut out = [0u8; DESTINATION_LEN];
    out.copy_from_slice(&raw);
    Some(out)
}

/// GROUP-FS F6: msgpack-bin слайс → MLS Commit bytes. Cap [`MAX_COMMIT_BYTES`].
fn parse_commit_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_COMMIT_BYTES, false)
}

/// GROUP-FS F8 S2: bin → group_id. Forward-compat: пустой / overlong ⇒
/// `None` (не ломаем receive). Cap зеркалит [`MAX_GROUP_ID_BYTES`].
fn parse_mls_left_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_GROUP_ID_BYTES, true)
}

/// GROUP-FS F9 S3: зеркало [`parse_mls_left_slice`] для `min:mls_kicked`.
/// Тот же контракт (raw group_id bytes, cap [`MAX_GROUP_ID_BYTES`],
/// forward-compat, непустой).
fn parse_mls_kicked_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_GROUP_ID_BYTES, true)
}

/// GROUP-ROLES S2: `[bin group_id, bin target_dest_hash(24), uint new_role]`
/// → [`RoleChangeRef`]. Любой структурный сбой ⇒ `None` (forward-compat,
/// parse не падает). Cap'ы: `group_id` непустой ≤ [`MAX_GROUP_ID_BYTES`];
/// `target` ровно [`DESTINATION_LEN`] байт; `new_role` влезает в `u8`
/// (uint вне 0..=255 / отрицательный ⇒ `None`). **`new_role` НЕ валидируется
/// по `Role`** — codec не знает семантику; reserved/неизвестный байт проходит,
/// fail-closed на S3 (`Role::from_u8`).
fn parse_role_change_slice(bytes: &[u8]) -> Option<RoleChangeRef> {
    // declared-span gate (group_id + target + role uint + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + DESTINATION_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    let gid = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if gid.is_empty() || (gid.len() as u64) > MAX_GROUP_ID_BYTES {
        return None;
    }
    let target_raw = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if target_raw.len() != DESTINATION_LEN {
        return None;
    }
    let role_u64 = rmp::decode::read_int::<u64, _>(&mut c).ok()?;
    let new_role = u8::try_from(role_u64).ok()?;
    let mut target_dest_hash = [0u8; DESTINATION_LEN];
    target_dest_hash.copy_from_slice(&target_raw);
    Some(RoleChangeRef {
        group_id: gid,
        target_dest_hash,
        new_role,
    })
}

/// GROUP-ROLES S6c: `[bin group_id, bin target_dest_hash(24), bool blocked]`
/// → [`MemberBlockRef`]. Любой структурный сбой ⇒ `None` (forward-compat,
/// parse не падает). Cap'ы: `group_id` непустой ≤ [`MAX_GROUP_ID_BYTES`];
/// `target` ровно [`DESTINATION_LEN`] байт; `blocked` — строго msgpack bool
/// (не bool ⇒ `None`). Семантику (authz/LWW) проверяет receive-handler.
fn parse_member_block_slice(bytes: &[u8]) -> Option<MemberBlockRef> {
    // declared-span gate (group_id + target + bool + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + DESTINATION_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    let gid = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if gid.is_empty() || (gid.len() as u64) > MAX_GROUP_ID_BYTES {
        return None;
    }
    let target_raw = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if target_raw.len() != DESTINATION_LEN {
        return None;
    }
    let blocked = rmp::decode::read_bool(&mut c).ok()?;
    let mut target_dest_hash = [0u8; DESTINATION_LEN];
    target_dest_hash.copy_from_slice(&target_raw);
    Some(MemberBlockRef {
        group_id: gid,
        target_dest_hash,
        blocked,
    })
}

/// GROUP-ROLES S5 / S8c: msgpack-array[bin owner_pubkey(2016), bin
/// owner_sig(64)] → [`WelcomeOwnerAnchor`]. `owner_pubkey` ровно
/// [`HYBRID_IDENTITY_LEN`] (core 64 + ML-DSA-65 pub 1952), подпись ровно 64;
/// любое отклонение (не array / неверная длина / переразмер) ⇒ `None`
/// (forward-compat). Семантику подписи (verify под pubkey) проверяет min-node.
fn parse_welcome_owner_sig_slice(bytes: &[u8]) -> Option<WelcomeOwnerAnchor> {
    // S8c declared-span gate: HYBRID pubkey + 64 sig + msgpack headers (array
    // + bin16 + bin8). owner_pubkey теперь 2016B.
    if bytes.len() > HYBRID_IDENTITY_LEN + 64 + 16 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let pubkey_raw = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if pubkey_raw.len() != HYBRID_IDENTITY_LEN {
        return None;
    }
    let sig_raw = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if sig_raw.len() != 64 {
        return None;
    }
    let mut owner_sig = [0u8; 64];
    owner_sig.copy_from_slice(&sig_raw);
    Some(WelcomeOwnerAnchor {
        owner_pubkey: pubkey_raw,
        owner_sig,
    })
}

/// GROUP-FS F10 S4: bin → 32-байт QR-invite token. Длина ≠
/// [`QR_INVITE_TOKEN_LEN`] ⇒ `None` (forward-compat: parse не падает).
/// Strict 32-байт (mirror плану «token проверяет KP init-key одноразовость»
/// — token имеет фиксированную форму, consume в pending-table).
fn parse_qr_invite_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    // DoS-cap пред-read: msgpack header + payload ≈ 2 + QR_INVITE_TOKEN_LEN.
    if bytes.len() > QR_INVITE_TOKEN_LEN + 16 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != QR_INVITE_TOKEN_LEN {
        return None;
    }
    Some(raw)
}

/// MSGR-PROFILE: `bin` микро-аватара → байты. Приёмный кап: длиннее
/// [`MAX_AVATAR_BYTES`] не берём ВОВСЕ (аватар либо целый, либо его нет);
/// DoS-cap стоит до чтения, как у остальных bin-полей.
fn parse_avatar_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > MAX_AVATAR_BYTES + 16 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() > MAX_AVATAR_BYTES || raw.is_empty() {
        return None;
    }
    Some(raw)
}

/// GROUP-FS F5: msgpack-array[bin gid, bin ct] → [`GroupMessageRef`].
/// Атомарная пара: обе половины валидны или поле дропается (forward-
/// compat). Declared-span gate + per-field cap. Любой структурный сбой
/// (не array / неправильная длина / переразмер) ⇒ `None`.
fn parse_group_msg_slice(bytes: &[u8]) -> Option<GroupMessageRef> {
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + MAX_GROUP_MSG_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let gid = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if gid.is_empty() || (gid.len() as u64) > MAX_GROUP_ID_BYTES {
        return None;
    }
    let ct = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if ct.is_empty() || (ct.len() as u64) > MAX_GROUP_MSG_BYTES {
        return None;
    }
    Some(GroupMessageRef {
        group_id: gid,
        ciphertext: ct,
    })
}

/// GROUP-FS F6 S4: `[target_dest_hash bin 24, welcome_bytes bin ≤cap,
/// group_id bin ≤cap]`. Любой структурный сбой ⇒ `None` (forward-compat).
/// Размерные cap'ы: target ровно [`DESTINATION_LEN`] байт; welcome ≤
/// `MAX_WELCOME_BYTES`; group_id ≤ `MAX_GROUP_ID_BYTES`.
fn parse_welcome_relay_slice(bytes: &[u8]) -> Option<WelcomeRelayRef> {
    if bytes.len() as u64 > MAX_WELCOME_BYTES + DESTINATION_LEN as u64 + MAX_GROUP_ID_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    let target_raw = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if target_raw.len() != DESTINATION_LEN {
        return None;
    }
    let welcome = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if welcome.is_empty() || (welcome.len() as u64) > MAX_WELCOME_BYTES {
        return None;
    }
    let group_id = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    if group_id.is_empty() || (group_id.len() as u64) > MAX_GROUP_ID_BYTES {
        return None;
    }
    let mut target_dest_hash = [0u8; DESTINATION_LEN];
    target_dest_hash.copy_from_slice(&target_raw);
    Some(WelcomeRelayRef {
        target_dest_hash,
        welcome_bytes: welcome,
        group_id,
    })
}

/// Извлечь `f64` из одного msgpack-маркера (`0xCB` = float64 BE). Любой
/// другой маркер ⇒ `None` (forward-compat — поле молча игнорируется).
fn parse_f64_slice(bytes: &[u8]) -> Option<f64> {
    let mut c = Cursor::new(bytes);
    rmp::decode::read_f64(&mut c).ok()
}

/// msgpack-int слайс → `u64` (изолированно; не-int ⇒ `None`).
fn parse_uint_slice(bytes: &[u8]) -> Option<u64> {
    rmp::decode::read_int::<u64, _>(&mut Cursor::new(bytes)).ok()
}

/// MSGR-CHANNEL: msgpack-str/bin слайс → roster_id_hex. Принимаем
/// **строго** [`ROSTER_ID_HEX_LEN`] ASCII-hex символов (длина+алфавит =
/// гарантия что C-S2 может `hex::decode` без второй проверки). Иначе
/// `None` (forward-compat молчаливое отбрасывание).
fn parse_channel_id_slice(bytes: &[u8]) -> Option<String> {
    // declared span sanity (24B msgpack str header + 32 char + headroom)
    if bytes.len() as u64 > 64 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != ROSTER_ID_HEX_LEN {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s)
}

/// MSGR-REACT: msgpack-str слайс → capped UTF-8 emoji. Отличия от
/// [`parse_capped_reply`]: (1) **пустая строка ОК** (`""` = unreact —
/// семантическая разница «нет ключа» vs «явно снято»); (2) cap
/// [`MAX_REACT_EMOJI_BYTES`] / [`MAX_REACT_EMOJI_CHARS`] (8 chars,
/// 32 байт UTF-8 — покрывает ZWJ-family).
fn parse_capped_emoji(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_REACT_EMOJI_BYTES + 8 {
        return None; // declared span слишком велик
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > MAX_REACT_EMOJI_BYTES {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    // char-safe cap (НЕ рвём UTF-8/ZWJ); пустая ⇒ оставляем (unreact).
    Some(s.chars().take(MAX_REACT_EMOJI_CHARS).collect())
}

/// msgpack-str/bin слайс → capped UTF-8 String. Слишком длинный
/// (> [`MAX_REPLY_BYTES`]) ⇒ `None` (значение игнорируется, parse НЕ
/// падает). Невалидный UTF-8 ⇒ `None`. Пустой ⇒ `None`. char-safe cap.
fn parse_capped_reply(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_REPLY_BYTES + 8 {
        return None; // declared span сам велик → не аллоцируем
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > MAX_REPLY_BYTES {
        return None;
    }
    let capped: String = String::from_utf8(raw)
        .ok()?
        .chars()
        .take(MAX_REPLY_CHARS)
        .collect();
    (!capped.is_empty()).then_some(capped)
}

/// Промотать ровно одно msgpack-значение (forward-compat). `Err(())` —
/// малформенно/слишком глубоко (caller трактует как `None`). Рекурсия
/// ограничена [`MAX_SKIP_DEPTH`] (DoS-резист на adversarial вложенность).
fn skip_value(cursor: &mut Cursor<&[u8]>, depth: u32) -> Result<(), ()> {
    use rmp::Marker;
    if depth > MAX_SKIP_DEPTH {
        return Err(());
    }
    let marker = rmp::decode::read_marker(cursor).map_err(|_| ())?;
    let advance = |c: &mut Cursor<&[u8]>, n: u64| -> Result<(), ()> {
        let new = c.position().checked_add(n).ok_or(())?;
        if new as usize > c.get_ref().len() {
            return Err(());
        }
        c.set_position(new);
        Ok(())
    };
    let len_pfx = |c: &mut Cursor<&[u8]>, bytes: usize| -> Result<u64, ()> {
        let p = c.position() as usize;
        let s = c.get_ref().get(p..p + bytes).ok_or(())?;
        let mut v: u64 = 0;
        for &b in s {
            v = (v << 8) | u64::from(b);
        }
        c.set_position((p + bytes) as u64);
        Ok(v)
    };
    match marker {
        Marker::FixPos(_) | Marker::FixNeg(_) | Marker::Null | Marker::True | Marker::False => {
            Ok(())
        }
        Marker::U8 | Marker::I8 => advance(cursor, 1),
        Marker::U16 | Marker::I16 => advance(cursor, 2),
        Marker::U32 | Marker::I32 | Marker::F32 => advance(cursor, 4),
        Marker::U64 | Marker::I64 | Marker::F64 => advance(cursor, 8),
        Marker::FixStr(n) => advance(cursor, u64::from(n)),
        Marker::Str8 | Marker::Bin8 => {
            let l = len_pfx(cursor, 1)?;
            advance(cursor, l)
        }
        Marker::Str16 | Marker::Bin16 => {
            let l = len_pfx(cursor, 2)?;
            advance(cursor, l)
        }
        Marker::Str32 | Marker::Bin32 => {
            let l = len_pfx(cursor, 4)?;
            advance(cursor, l)
        }
        Marker::FixArray(n) => {
            for _ in 0..n {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::Array16 | Marker::Array32 => {
            let cnt = len_pfx(cursor, if marker == Marker::Array16 { 2 } else { 4 })?;
            if cnt > MAX_SKIP_ELEMENTS {
                return Err(());
            }
            for _ in 0..cnt {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::FixMap(n) => {
            for _ in 0..(u64::from(n) * 2) {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::Map16 | Marker::Map32 => {
            let cnt = len_pfx(cursor, if marker == Marker::Map16 { 2 } else { 4 })?;
            if cnt > MAX_SKIP_ELEMENTS {
                return Err(());
            }
            for _ in 0..(cnt * 2) {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::FixExt1 => advance(cursor, 2),
        Marker::FixExt2 => advance(cursor, 3),
        Marker::FixExt4 => advance(cursor, 5),
        Marker::FixExt8 => advance(cursor, 9),
        Marker::FixExt16 => advance(cursor, 17),
        Marker::Ext8 => {
            let l = len_pfx(cursor, 1)?;
            advance(cursor, l + 1)
        }
        Marker::Ext16 => {
            let l = len_pfx(cursor, 2)?;
            advance(cursor, l + 1)
        }
        Marker::Ext32 => {
            let l = len_pfx(cursor, 4)?;
            advance(cursor, l + 1)
        }
        Marker::Reserved => Err(()),
    }
}

fn read_f64_flexible(cursor: &mut Cursor<&[u8]>) -> Result<f64, LxmfError> {
    use rmp::decode::read_marker;
    use rmp::Marker;
    let pos = cursor.position();
    let marker = read_marker(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    cursor.set_position(pos);
    match marker {
        Marker::F64 => {
            rmp::decode::read_f64(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))
        }
        Marker::F32 => rmp::decode::read_f32(cursor)
            .map(|v| v as f64)
            .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}"))),
        _ => Err(LxmfError::BadPayloadShape),
    }
}

/// Прочитать `bin` или `str` msgpack тип. Reference LXMF кодирует bytes как `bin`.
/// `max_bytes` — hard cap на declared-len; превышение ⇒ `BadPayloadShape`.
/// Передайте `MAX_BIN_OR_STR_BYTES` для общих полей или более жёсткий cap
/// для title/content.
fn read_bin_or_str(cursor: &mut Cursor<&[u8]>, max_bytes: u32) -> Result<Vec<u8>, LxmfError> {
    use rmp::decode::read_marker;
    use rmp::Marker;
    use std::io::Read;

    let marker = read_marker(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    let len: u32 = match marker {
        Marker::Bin8 | Marker::Str8 => {
            let mut b = [0u8; 1];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            b[0] as u32
        }
        Marker::Bin16 | Marker::Str16 => {
            let mut b = [0u8; 2];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            u16::from_be_bytes(b) as u32
        }
        Marker::Bin32 | Marker::Str32 => {
            let mut b = [0u8; 4];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            u32::from_be_bytes(b)
        }
        Marker::FixStr(n) => n as u32,
        _ => return Err(LxmfError::BadPayloadShape),
    };
    if len > max_bytes {
        return Err(LxmfError::BadPayloadShape);
    }
    let mut buf = vec![0u8; len as usize];
    cursor
        .read_exact(&mut buf)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::Destination;

    fn make_dest(recipient: &PublicIdentity) -> [u8; DESTINATION_LEN] {
        Destination::single_input(recipient, "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    #[test]
    fn build_then_parse_then_verify_roundtrip() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());

        let wire = build(&alice, bob_dest, 1_700_000_000.5, b"hello, bob");
        let msg = parse(&wire).unwrap();
        assert_eq!(msg.destination_hash, bob_dest);
        // source_hash = LXMF delivery-dest отправителя (как python-LXMF), не identity-hash.
        assert_eq!(msg.source_hash, make_dest(&alice.public()));
        assert_eq!(msg.content, b"hello, bob");
        assert_eq!(msg.title, b"");
        assert!((msg.timestamp - 1_700_000_000.5).abs() < 1e-6);

        verify(&msg, &alice.public(), &wire).unwrap();
    }

    /// PROD-WIRE-TS-GUARD: NaN/±Inf wire-timestamp нормализуется в 0.0 на parse
    /// (иначе `(ts*1000.0) as i64` дал бы 0/i64::MAX и сломал сортировку). verify
    /// проходит — guard трогает лишь поле, не подписанные байты.
    #[test]
    fn parse_sanitizes_nonfinite_timestamp() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let wire = build(&alice, bob_dest, bad, b"x");
            let msg = parse(&wire).unwrap();
            assert_eq!(msg.timestamp, 0.0, "non-finite ts {bad} → 0.0");
            // Подпись охватывает сырой payload (с NaN-байтами) ⇒ verify цел.
            verify(&msg, &alice.public(), &wire).unwrap();
        }
        // Конечные значения (включая «будущие») проходят нетронутыми.
        let wire = build(&alice, bob_dest, 4_000_000_000.0, b"x");
        assert_eq!(parse(&wire).unwrap().timestamp, 4_000_000_000.0);
    }

    #[test]
    fn finite_or_zero_unit() {
        assert_eq!(finite_or_zero(1.5), 1.5);
        assert_eq!(finite_or_zero(0.0), 0.0);
        assert_eq!(finite_or_zero(-2.0), -2.0);
        assert_eq!(finite_or_zero(f64::NAN), 0.0);
        assert_eq!(finite_or_zero(f64::INFINITY), 0.0);
        assert_eq!(finite_or_zero(f64::NEG_INFINITY), 0.0);
    }

    #[test]
    fn verify_fails_with_wrong_source_pubkey() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let mallory = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());

        let wire = build(&alice, bob_dest, 1.0, b"x");
        let msg = parse(&wire).unwrap();
        assert!(matches!(
            verify(&msg, &mallory.public(), &wire),
            Err(LxmfError::BadSourceKey)
        ));
    }

    #[test]
    fn transient_id_is_full_sha256_and_stable() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let wire = build(&alice, make_dest(&bob.public()), 1.0, b"hi");
        let t1 = transient_id(&wire);
        let t2 = transient_id(&wire);
        assert_eq!(t1, t2, "детерминирован");
        assert_eq!(t1.len(), 32, "полный SHA-256, не truncated");
        // Чувствителен к содержимому.
        let mut tampered = wire.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 0x01;
        assert_ne!(transient_id(&tampered), t1);
    }

    #[test]
    fn propagation_batch_roundtrip() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        let m1 = build(&alice, bob_dest, 1.0, b"first");
        let m2 = build(&alice, bob_dest, 2.0, b"second");

        let encoded = encode_propagation_batch(1700.5, &[m1.clone(), m2.clone()]).unwrap();
        let (timebase, msgs) = parse_propagation_batch(&encoded).unwrap();
        assert!((timebase - 1700.5).abs() < 1e-6);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0], m1);
        assert_eq!(msgs[1], m2);
        // Распарсенное сообщение всё ещё валидный LXMF.
        let parsed = parse(&msgs[0]).unwrap();
        assert_eq!(parsed.content, b"first");
    }

    #[test]
    fn parse_propagation_batch_rejects_bad_shape() {
        // 3-элементный outer вместо 2 → BadPayloadShape.
        let mut buf = Vec::new();
        rmp::encode::write_array_len(&mut buf, 3).unwrap();
        rmp::encode::write_f64(&mut buf, 1.0).unwrap();
        rmp::encode::write_array_len(&mut buf, 0).unwrap();
        rmp::encode::write_nil(&mut buf).unwrap();
        assert!(matches!(
            parse_propagation_batch(&buf),
            Err(LxmfError::BadPayloadShape)
        ));
    }

    #[test]
    fn verify_fails_with_tampered_content() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());

        let mut wire = build(&alice, bob_dest, 1.0, b"original");
        let len = wire.len();
        wire[len - 1] ^= 0x01;
        let msg = parse(&wire).unwrap();
        assert!(matches!(
            verify(&msg, &alice.public(), &wire),
            Err(LxmfError::BadSignature)
        ));
    }

    // --- MSGR-EPHEMERAL E2: ttl wire roundtrip + forward-compat decode ---

    #[test]
    fn build_with_ttl_roundtrips_and_build_is_none() {
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());

        let w = build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(3600));
        assert_eq!(parse(&w).unwrap().ttl_secs, Some(3600));
        // verify покрывает signed_part (поля под подписью).
        let m = parse(&w).unwrap();
        verify(&m, &alice.public(), &w).unwrap();

        // build() (без ttl) и build_with_ttl(None)/Some(0) ⇒ None и
        // байт-идентичны (regression: signed_part==wire, пустой fields).
        let plain = build(&alice, bob_dest, 1.0, b"eph");
        assert_eq!(parse(&plain).unwrap().ttl_secs, None);
        assert_eq!(build_with_ttl(&alice, bob_dest, 1.0, b"eph", None), plain);
        assert_eq!(
            build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(0)),
            plain
        );
    }

    /// Хелпер: собрать payload `[ts,"",content,fields]` и завернуть в
    /// dummy header (parse не верифицирует подпись).
    fn wire_with_fields(content: &[u8], fields: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        rmp::encode::write_array_len(&mut payload, 4).unwrap();
        rmp::encode::write_f64(&mut payload, 1.0).unwrap();
        rmp::encode::write_bin(&mut payload, b"").unwrap();
        rmp::encode::write_bin(&mut payload, content).unwrap();
        payload.extend_from_slice(fields);
        let mut wire = vec![0u8; HEADER_LEN];
        wire.extend_from_slice(&payload);
        wire
    }

    #[test]
    fn decode_ttl_zero_is_none() {
        // fields = {0xFD: {"min:ttl_s": 0}} → 0 трактуется как выкл.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 0).unwrap();
        assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().ttl_secs, None);
    }

    #[test]
    fn decode_forward_compat_malformed_0xfd_and_unknown_keys() {
        // (a) 0xFD-значение не map (битьё/чужой клиент) → ttl None, parse OK.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_str(&mut f, "garbage-not-a-map").unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.ttl_secs, None);
        assert_eq!(m.content, b"x"); // payload по-прежнему распарсен

        // (b) только чужие поля (FIELD_TELEMETRY=0x02 с bin) → None, не падает.
        let mut g = Vec::new();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_uint(&mut g, 0x02).unwrap();
        rmp::encode::write_bin(&mut g, b"\x00\x01foreign").unwrap();
        assert_eq!(parse(&wire_with_fields(b"y", &g)).unwrap().ttl_secs, None);

        // (c) 0xFD map без "min:ttl_s" (другой min:-ключ) → None.
        let mut h = Vec::new();
        rmp::encode::write_map_len(&mut h, 1).unwrap();
        rmp::encode::write_uint(&mut h, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut h, 1).unwrap();
        rmp::encode::write_str(&mut h, "min:other").unwrap();
        rmp::encode::write_uint(&mut h, 42).unwrap();
        assert_eq!(parse(&wire_with_fields(b"z", &h)).unwrap().ttl_secs, None);
    }

    // --- MSGR-REPLY R1: reply snippet codec (roundtrip, cap, forward-compat) ---

    #[test]
    fn reply_roundtrip_cap_and_combo() {
        let a = PrivateIdentity::generate();
        let d = make_dest(&PrivateIdentity::generate().public());

        // reply-only roundtrip + signature покрывает поле.
        let w = build_with_fields(&a, d, 1.0, b"body", None, Some("quoted bit"));
        let m = parse(&w).unwrap();
        assert_eq!(m.reply_quote.as_deref(), Some("quoted bit"));
        assert_eq!(m.ttl_secs, None);
        verify(&m, &a.public(), &w).unwrap();

        // ttl + reply вместе.
        let w2 = build_with_fields(&a, d, 1.0, b"b", Some(3600), Some("q"));
        let m2 = parse(&w2).unwrap();
        assert_eq!(
            (m2.ttl_secs, m2.reply_quote.as_deref()),
            (Some(3600), Some("q"))
        );

        // char-safe cap: >120 символов → ровно 120 (не байт-срез UTF-8).
        let long: String = "д".repeat(300); // 2-байтные кодпоинты
        let wl = build_with_fields(&a, d, 1.0, b"b", None, Some(&long));
        let got = parse(&wl).unwrap().reply_quote.unwrap();
        assert_eq!(got.chars().count(), MAX_REPLY_CHARS);
        assert!(got.chars().all(|c| c == 'д')); // не порвали кодпоинт

        // None/пусто ⇒ байт-идентично build() (regression-safe).
        let plain = build(&a, d, 1.0, b"b");
        assert_eq!(build_with_fields(&a, d, 1.0, b"b", None, None), plain);
        assert_eq!(build_with_fields(&a, d, 1.0, b"b", None, Some("")), plain);
        assert_eq!(parse(&plain).unwrap().reply_quote, None);
    }

    #[test]
    fn decode_reply_oversized_ignored_keeps_ttl() {
        // 0xFD = { "min:ttl_s": 7, "min:reply": <600-байтная строка> }.
        // Порядок-независимый decode: ttl извлекается, reply отвергается
        // (> MAX_REPLY_BYTES) — parse НЕ падает (forward-compat/DoS).
        let huge = "a".repeat(600);
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 7).unwrap();
        rmp::encode::write_str(&mut f, "min:reply").unwrap();
        rmp::encode::write_str(&mut f, &huge).unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.ttl_secs, Some(7), "ttl извлечён несмотря на битый reply");
        assert_eq!(m.reply_quote, None, "oversized reply отвергнут");

        // reply рядом с чужим inner-ключом → reply всё равно извлекается.
        let mut g = Vec::new();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_uint(&mut g, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut g, 2).unwrap();
        rmp::encode::write_str(&mut g, "x:foreign").unwrap();
        rmp::encode::write_array_len(&mut g, 0).unwrap();
        rmp::encode::write_str(&mut g, "min:reply").unwrap();
        rmp::encode::write_str(&mut g, "ok").unwrap();
        assert_eq!(
            parse(&wire_with_fields(b"y", &g))
                .unwrap()
                .reply_quote
                .as_deref(),
            Some("ok"),
        );
    }

    #[test]
    fn build_read_receipt_roundtrip_and_signed() {
        // MSGR-READ S1: read_to f64 → wire → parse → ts матчится; верифицируется.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        let cursor_ts = 1_700_000_123.456;
        let w = build_read_receipt(&alice, bob_dest, 1.0, cursor_ts);
        let m = parse(&w).unwrap();
        assert!(verify(&m, &alice.public(), &w).is_ok());
        assert_eq!(m.read_to, Some(cursor_ts), "cursor дошёл");
        assert!(m.content.is_empty(), "read-receipt без контента");
        assert!(m.title.is_empty(), "read-receipt без title");
        assert_eq!(m.ttl_secs, None);
        assert_eq!(m.reply_quote, None);
        assert!(m.image.is_none() && m.files.is_empty());
    }

    #[test]
    fn read_to_decoded_alongside_ttl_and_reply_any_order() {
        // 0xFD = { min:read_to: f64, min:ttl_s: 3, min:reply: "hi" }
        // в произвольном порядке — все три извлекаются (forward-compat).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 3).unwrap();
        rmp::encode::write_str(&mut f, "min:read_to").unwrap();
        rmp::encode::write_f64(&mut f, 42.5).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 3).unwrap();
        rmp::encode::write_str(&mut f, "min:reply").unwrap();
        rmp::encode::write_str(&mut f, "hi").unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.read_to, Some(42.5));
        assert_eq!(m.ttl_secs, Some(3));
        assert_eq!(m.reply_quote.as_deref(), Some("hi"));
    }

    #[test]
    fn read_to_wrong_type_ignored_does_not_break_parse() {
        // min:read_to с не-f64 значением (str) ⇒ read_to=None, parse не падает
        // (forward-compat). Соседний ttl всё ещё извлечён.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 7).unwrap();
        rmp::encode::write_str(&mut f, "min:read_to").unwrap();
        rmp::encode::write_str(&mut f, "not-a-float").unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.ttl_secs, Some(7));
        assert_eq!(m.read_to, None, "wrong-type read_to молча игнорируется");
    }

    #[test]
    fn build_without_read_to_is_byte_identical_to_pre_read_to() {
        // Regression: read_to=None путь — bytes без MIN_READ_TO_KEY
        // (build/build_with_ttl/reply остаются байт-идентичны прежним).
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        let plain = build(&alice, bob_dest, 1.0, b"hello");
        assert!(!plain.windows(11).any(|w| w == b"min:read_to"));
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hello", Some(60));
        assert!(!with_ttl.windows(11).any(|w| w == b"min:read_to"));
    }

    // --- MSGR-REACT S1: emoji-реакции через парные min:react_t/_e ---

    #[test]
    fn build_reaction_roundtrip_and_signed() {
        // Roundtrip + Ed25519-verify: target_ts И emoji дошли в reaction.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        let target_ts = 1_700_000_123.456;
        let w = build_reaction(&alice, bob_dest, 1.0, target_ts, "👍");
        let m = parse(&w).unwrap();
        assert!(verify(&m, &alice.public(), &w).is_ok());
        let r = m.reaction.expect("reaction присутствует");
        assert!((r.target_ts - target_ts).abs() < 1e-9, "ts матчится");
        assert_eq!(r.emoji, "👍");
        assert!(m.content.is_empty() && m.title.is_empty());
        // Не задевает другие поля.
        assert_eq!(m.ttl_secs, None);
        assert_eq!(m.reply_quote, None);
        assert_eq!(m.read_to, None);
    }

    #[test]
    fn build_reaction_unreact_preserves_empty_emoji() {
        // emoji="" = семантический unreact (явно снято) — пара ключей
        // всё равно отправлена; reaction.emoji=="" различает «нет»
        // (reaction=None) от «снято» (reaction=Some{e:""}).
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let w = build_reaction(&alice, bob_dest, 1.0, 42.5, "");
        let r = parse(&w)
            .unwrap()
            .reaction
            .expect("парные ключи отправлены");
        assert_eq!(r.target_ts, 42.5);
        assert_eq!(r.emoji, "", "пустая ⇒ unreact-семантика сохранена");
    }

    #[test]
    fn reaction_decoded_alongside_other_min_fields_any_order() {
        // 0xFD с произвольным порядком ttl/reply/read_to/react_t/react_e —
        // forward-compat: все поля извлекаются.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 5).unwrap();
        rmp::encode::write_str(&mut f, "min:react_e").unwrap();
        rmp::encode::write_str(&mut f, "❤️").unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 3).unwrap();
        rmp::encode::write_str(&mut f, "min:react_t").unwrap();
        rmp::encode::write_f64(&mut f, 100.25).unwrap();
        rmp::encode::write_str(&mut f, "min:read_to").unwrap();
        rmp::encode::write_f64(&mut f, 50.0).unwrap();
        rmp::encode::write_str(&mut f, "min:reply").unwrap();
        rmp::encode::write_str(&mut f, "hi").unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.ttl_secs, Some(3));
        assert_eq!(m.reply_quote.as_deref(), Some("hi"));
        assert_eq!(m.read_to, Some(50.0));
        let r = m.reaction.expect("react собран из пары в произв. порядке");
        assert_eq!(r.target_ts, 100.25);
        assert_eq!(r.emoji, "❤️");
    }

    #[test]
    fn reaction_atomic_pair_partial_keys_ignored() {
        // Только react_t (без react_e) ⇒ reaction=None (атомарность пары).
        // Только react_e (без react_t) ⇒ тоже None.
        // Любой невалидный тип у одного ⇒ оба ⇒ None.
        let mk = |single_key: &str, encode: &dyn Fn(&mut Vec<u8>)| {
            let mut f = Vec::new();
            rmp::encode::write_map_len(&mut f, 1).unwrap();
            rmp::encode::write_uint(&mut f, 0xFD).unwrap();
            rmp::encode::write_map_len(&mut f, 1).unwrap();
            rmp::encode::write_str(&mut f, single_key).unwrap();
            encode(&mut f);
            wire_with_fields(b"x", &f)
        };
        let only_ts = mk("min:react_t", &|b| {
            rmp::encode::write_f64(b, 1.5).unwrap();
        });
        assert!(parse(&only_ts).unwrap().reaction.is_none(), "ts без e");
        let only_e = mk("min:react_e", &|b| {
            rmp::encode::write_str(b, "👍").unwrap();
        });
        assert!(parse(&only_e).unwrap().reaction.is_none(), "e без ts");

        // wrong-type react_t (str вместо f64) — пара невалидна.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:react_t").unwrap();
        rmp::encode::write_str(&mut f, "not-float").unwrap();
        rmp::encode::write_str(&mut f, "min:react_e").unwrap();
        rmp::encode::write_str(&mut f, "👍").unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .reaction
            .is_none());
    }

    #[test]
    fn reaction_emoji_oversized_dropped_pair_invalid() {
        // emoji-строка длиннее MAX_REACT_EMOJI_BYTES (declared span gate) ⇒
        // emoji=None ⇒ пара невалидна ⇒ reaction=None. Adversarial-DoS-резист.
        let huge = "x".repeat(1024);
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:react_t").unwrap();
        rmp::encode::write_f64(&mut f, 1.0).unwrap();
        rmp::encode::write_str(&mut f, "min:react_e").unwrap();
        rmp::encode::write_str(&mut f, &huge).unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .reaction
            .is_none());
    }

    #[test]
    fn reaction_non_finite_ts_dropped() {
        // NaN/Inf target_ts ⇒ reaction=None (несравнимо с lxmf_timestamp_f64
        // cursor; explicit finite-guard в extract).
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut f = Vec::new();
            rmp::encode::write_map_len(&mut f, 1).unwrap();
            rmp::encode::write_uint(&mut f, 0xFD).unwrap();
            rmp::encode::write_map_len(&mut f, 2).unwrap();
            rmp::encode::write_str(&mut f, "min:react_t").unwrap();
            rmp::encode::write_f64(&mut f, bad).unwrap();
            rmp::encode::write_str(&mut f, "min:react_e").unwrap();
            rmp::encode::write_str(&mut f, "👍").unwrap();
            assert!(parse(&wire_with_fields(b"x", &f))
                .unwrap()
                .reaction
                .is_none());
        }
    }

    #[test]
    fn build_without_reaction_is_byte_identical_to_pre_react() {
        // Regression: react=None путь — bytes без react-ключей. build/
        // build_with_ttl/reply/read_receipt остаются байт-идентичны прежним.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = make_dest(&bob.public());
        let plain = build(&alice, bob_dest, 1.0, b"hello");
        assert!(!plain
            .windows(12)
            .any(|w| w == b"min:react_t" || w == b"min:react_e"));
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hello", Some(60));
        assert!(!with_ttl
            .windows(12)
            .any(|w| w == b"min:react_t" || w == b"min:react_e"));
        let receipt = build_read_receipt(&alice, bob_dest, 1.0, 42.0);
        assert!(!receipt
            .windows(12)
            .any(|w| w == b"min:react_t" || w == b"min:react_e"));
    }

    // --- MSGR-CHANNEL C-S1: min:channel wire-extension ---

    #[test]
    fn build_channel_post_roundtrips_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let roster_id_hex = "aabbccddeeff00112233445566778899";
        let w = build_channel_post(&alice, bob_dest, 1.0, b"hello channel", roster_id_hex);
        let m = parse(&w).unwrap();
        assert!(verify(&m, &alice.public(), &w).is_ok());
        assert_eq!(m.channel_id.as_deref(), Some(roster_id_hex));
        assert_eq!(m.content, b"hello channel");
        // Не задевает другие поля.
        assert_eq!(m.ttl_secs, None);
        assert_eq!(m.reply_quote, None);
        assert_eq!(m.read_to, None);
        assert!(m.reaction.is_none());
    }

    #[test]
    fn build_without_channel_id_is_byte_identical_to_pre_channel() {
        // Regression: channel=None путь — bytes без min:channel ключа.
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        assert!(!plain.windows(11).any(|w| w == b"min:channel"));
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        assert!(!with_ttl.windows(11).any(|w| w == b"min:channel"));
        let receipt = build_read_receipt(&alice, bob_dest, 1.0, 42.0);
        assert!(!receipt.windows(11).any(|w| w == b"min:channel"));
        let react = build_reaction(&alice, bob_dest, 1.0, 5.0, "👍");
        assert!(!react.windows(11).any(|w| w == b"min:channel"));
    }

    #[test]
    fn channel_id_invalid_length_dropped_at_decode() {
        // Слишком короткий hex — decoder возвращает channel_id=None.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:channel").unwrap();
        rmp::encode::write_str(&mut f, "abc123").unwrap(); // 6 chars
        assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().channel_id, None);
    }

    #[test]
    fn channel_id_non_hex_chars_dropped_at_decode() {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:channel").unwrap();
        rmp::encode::write_str(&mut f, "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap(); // 32 не-hex
        assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().channel_id, None);
    }

    #[test]
    fn channel_id_invalid_input_to_encode_drops_silently() {
        // sender передал bad hex → encoder dropнул поле (НЕ panic'нет).
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let bad = "not-hex-at-all-1234567890123456"; // 32 char но не hex
        let w = build_channel_post(&alice, bob_dest, 1.0, b"x", bad);
        let m = parse(&w).unwrap();
        assert_eq!(
            m.channel_id, None,
            "невалидный hex отбрасывается encoder'ом"
        );
        // Wire НЕ содержит min:channel (поле полностью отсутствует).
        assert!(!w.windows(11).any(|w| w == b"min:channel"));
    }

    // --- MSGR-EDITDEL B2: edit/delete wire ---

    #[test]
    fn build_edit_message_roundtrips_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let target = 1_700_000_123.5;
        let w = build_edit_message(&alice, bob_dest, 1.0, target, "исправлено");
        let m = parse(&w).unwrap();
        assert!(verify(&m, &alice.public(), &w).is_ok());
        let e = m.edit_ref.expect("edit_ref present");
        assert!((e.target_ts - target).abs() < 1e-9);
        assert_eq!(e.new_content, "исправлено");
        assert!(m.content.is_empty() && m.title.is_empty(), "meta-msg");
        assert!(m.delete_target_ts.is_none(), "edit ≠ delete");
        // Не задевает другие поля.
        assert_eq!(m.ttl_secs, None);
        assert_eq!(m.reply_quote, None);
        assert_eq!(m.read_to, None);
        assert!(m.reaction.is_none());
        assert_eq!(m.channel_id, None);
    }

    #[test]
    fn build_delete_message_roundtrips_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let target = 42.0;
        let w = build_delete_message(&alice, bob_dest, 2.0, target);
        let m = parse(&w).unwrap();
        assert!(verify(&m, &alice.public(), &w).is_ok());
        assert_eq!(m.delete_target_ts, Some(target));
        assert!(m.edit_ref.is_none(), "delete ≠ edit (no pair)");
        assert!(m.content.is_empty() && m.title.is_empty());
    }

    #[test]
    fn build_without_edit_delete_is_byte_identical_to_pre_editdel() {
        // Regression: edit_ref+delete_target=None → bytes без новых ключей.
        let alice = PrivateIdentity::generate();
        let bob_dest = make_dest(&PrivateIdentity::generate().public());
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        assert!(!plain
            .windows(10)
            .any(|w| w == b"min:edit_t" || w == b"min:edit_c" || w == b"min:del_t"));
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        assert!(!with_ttl.windows(10).any(|w| w == b"min:edit_t"));
        let react = build_reaction(&alice, bob_dest, 1.0, 5.0, "👍");
        assert!(!react.windows(9).any(|w| w == b"min:del_t"));
    }

    #[test]
    fn edit_pair_partial_keys_dropped_atomic() {
        // Только min:edit_t без min:edit_c ⇒ edit_ref=None.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
        rmp::encode::write_f64(&mut f, 1.0).unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .edit_ref
            .is_none());

        // Только min:edit_c — тоже невалидно.
        let mut g = Vec::new();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_uint(&mut g, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut g, 1).unwrap();
        rmp::encode::write_str(&mut g, "min:edit_c").unwrap();
        rmp::encode::write_str(&mut g, "orphan").unwrap();
        assert!(parse(&wire_with_fields(b"x", &g))
            .unwrap()
            .edit_ref
            .is_none());
    }

    #[test]
    fn edit_oversized_content_dropped_at_decode() {
        // 8193 байт > MAX_EDIT_CONTENT_BYTES=8192 ⇒ content=None ⇒ pair invalid.
        let huge = "a".repeat((MAX_EDIT_CONTENT_BYTES + 1) as usize);
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
        rmp::encode::write_f64(&mut f, 1.0).unwrap();
        rmp::encode::write_str(&mut f, "min:edit_c").unwrap();
        rmp::encode::write_str(&mut f, &huge).unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .edit_ref
            .is_none());
    }

    #[test]
    fn delete_non_finite_ts_dropped() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut f = Vec::new();
            rmp::encode::write_map_len(&mut f, 1).unwrap();
            rmp::encode::write_uint(&mut f, 0xFD).unwrap();
            rmp::encode::write_map_len(&mut f, 1).unwrap();
            rmp::encode::write_str(&mut f, "min:del_t").unwrap();
            rmp::encode::write_f64(&mut f, bad).unwrap();
            assert!(parse(&wire_with_fields(b"x", &f))
                .unwrap()
                .delete_target_ts
                .is_none());
        }
    }

    #[test]
    fn channel_id_decoded_alongside_other_min_fields_any_order() {
        let rid = "0123456789abcdef0123456789abcdef";
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 3).unwrap();
        // Произвольный порядок: channel перед ttl и reply.
        rmp::encode::write_str(&mut f, "min:channel").unwrap();
        rmp::encode::write_str(&mut f, rid).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 60).unwrap();
        rmp::encode::write_str(&mut f, "min:reply").unwrap();
        rmp::encode::write_str(&mut f, "q").unwrap();
        let m = parse(&wire_with_fields(b"x", &f)).unwrap();
        assert_eq!(m.channel_id.as_deref(), Some(rid));
        assert_eq!(m.ttl_secs, Some(60));
        assert_eq!(m.reply_quote.as_deref(), Some("q"));
    }

    // --- GROUP-leave/remove-wire: min:rost_leave + min:rost_rem_r/_m ---

    fn roster_id_hex() -> String {
        "0123456789abcdef0123456789abcdef".to_string()
    }
    fn member_identity_hex() -> String {
        // 128 char hex.
        "00112233445566778899aabbccddeeff\
         00112233445566778899aabbccddeeff\
         00112233445566778899aabbccddeeff\
         00112233445566778899aabbccddeeff"
            .to_string()
    }

    #[test]
    fn build_roster_leave_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let rid = roster_id_hex();
        let w = build_roster_leave(&alice, bob_dest, 1.0, &rid);
        let m = parse(&w).expect("parse leave");
        assert_eq!(m.roster_leave.as_deref(), Some(rid.as_str()));
        assert!(m.title.is_empty() && m.content.is_empty());
        // SEC-5 surface: meta-only.
        assert!(m.roster_remove.is_none());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn build_roster_remove_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let rid = roster_id_hex();
        let mid = member_identity_hex();
        let w = build_roster_remove(&alice, bob_dest, 1.0, &rid, &mid);
        let m = parse(&w).expect("parse remove");
        let r = m.roster_remove.clone().expect("roster_remove present");
        assert_eq!(r.roster_id_hex, rid);
        assert_eq!(r.member_identity_hex, mid);
        assert!(m.title.is_empty() && m.content.is_empty());
        assert!(m.roster_leave.is_none());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn no_roster_keys_byte_identical_to_pre_carry() {
        // Regression: build_with_ttl без rost_* должен оставить wire
        // байт-идентичным к билду до carry.
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let wire_with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        // Wire НЕ содержит min:rost_leave / min:rost_rem_r/_m.
        assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_leave"));
        assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_rem_r"));
        assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_rem_m"));
    }

    #[test]
    fn roster_remove_atomic_pair_missing_one_key_ignored() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        // Сконструируем wire с ОДНИМ rost_rem_r без rost_rem_m.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:rost_rem_r").unwrap();
        rmp::encode::write_str(&mut f, &roster_id_hex()).unwrap();
        // Используем существующий wire-helper из tests-mod.
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        // Atomic pair: одного ключа недостаточно — поле игнорируется.
        assert!(m.roster_remove.is_none());
        let _ = alice;
        let _ = bob_dest;
    }

    #[test]
    fn roster_leave_invalid_hex_length_ignored() {
        let alice = PrivateIdentity::generate();
        let _ = alice;
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:rost_leave").unwrap();
        // Кривая длина (4 hex вместо 32).
        rmp::encode::write_str(&mut f, "abcd").unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(m.roster_leave.is_none());
    }

    // --- GROUP-FS F3: KeyPackage exchange (min:kp_req / min:kp_resp) ---

    #[test]
    fn build_kp_request_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let w = build_kp_request(&alice, bob_dest, 1.5);
        let m = parse(&w).expect("parse kp_req");
        assert!(m.kp_request, "kp_request marker должен быть true");
        assert!(m.kp_response.is_none(), "kp_response не выписан");
        assert!(m.title.is_empty() && m.content.is_empty());
        // SEC-5 surface: ни одно из меток ttl/reply/typing/etc. не set.
        assert_eq!(m.ttl_secs, None);
        assert!(!m.typing);
        assert!(m.roster_leave.is_none());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn build_kp_response_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        // Opaque KP-bytes (proxy for tls_codec(KeyPackage)). Реальный KP
        // ~500B; здесь используем неmagic-bytes 256B + sentinels.
        let kp: Vec<u8> = (0..256u32).map(|i| (i ^ 0xA5) as u8).collect();
        let w = build_kp_response(&alice, bob_dest, 2.0, &kp);
        let m = parse(&w).expect("parse kp_resp");
        assert!(!m.kp_request, "request marker не set");
        assert_eq!(m.kp_response.as_deref(), Some(kp.as_slice()));
        assert!(m.title.is_empty() && m.content.is_empty());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn kp_response_oversize_dropped_at_encode() {
        // Sender путь: KP длиннее MAX_KP_RESP_BYTES молча НЕ выписывается
        // в wire (force-Resource-path semantic). Receiver видит «нет поля».
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_KP_RESP_BYTES as usize) + 1];
        let w = build_kp_response(&alice, bob_dest, 1.0, &huge);
        let m = parse(&w).expect("parse");
        assert!(
            m.kp_response.is_none(),
            "oversize KP не должен попадать в wire"
        );
        // Wire НЕ содержит ключ — meta_count=0 ⇒ всё ещё валидная LXMF.
        assert!(!w.windows(11).any(|w| w == b"min:kp_resp"));
    }

    #[test]
    fn kp_response_oversize_dropped_at_decode() {
        // Receiver: даже если злонамеренный sender проигнорировал cap и
        // выписал больший blob — receiver его игнорирует (DoS-резист).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
        // Превышение cap'а ровно на 1 байт.
        let huge: Vec<u8> = vec![0u8; (MAX_KP_RESP_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не должен падать на adversarial blob");
        assert!(m.kp_response.is_none(), "receiver dropнул oversize KP");
    }

    #[test]
    fn kp_response_at_cap_accepted() {
        // Boundary: ровно MAX_KP_RESP_BYTES — принимается. Это запинивает
        // cap'у в decode-инварианте.
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let kp: Vec<u8> = vec![0x42; MAX_KP_RESP_BYTES as usize];
        let w = build_kp_response(&alice, bob_dest, 1.0, &kp);
        let m = parse(&w).expect("parse");
        assert_eq!(m.kp_response.as_deref(), Some(kp.as_slice()));
    }

    #[test]
    fn no_kp_keys_byte_identical_to_pre_f3() {
        // Regression: все прежние builders без kp_* должны оставлять wire
        // байт-идентичным к билду до F3. Проверяем 4 ключевых: build,
        // build_with_ttl, build_with_fields, build_typing.
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        let with_reply = build_with_fields(&alice, bob_dest, 1.0, b"hi", None, Some("q"));
        let typing = build_typing(&alice, bob_dest, 1.0);
        for w in [&plain, &with_ttl, &with_reply, &typing] {
            assert!(
                !w.windows(10)
                    .any(|s| s == b"min:kp_req" || s == b"min:kp_res"),
                "wire не должен содержать kp_* ключи"
            );
        }
    }

    // --- SCRSEC-2: min:noss (screen-policy A) + min:ss_taken (уведомление) ---

    #[test]
    fn build_screen_policy_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        for want in [true, false] {
            let w = build_screen_policy(&alice, bob_dest, 1.0, want, false);
            let m = parse(&w).expect("parse screen_policy");
            assert_eq!(m.noss, Some(want));
            assert!(m.title.is_empty() && m.content.is_empty());
            // SEC-5 surface: meta-only, не задеваем соседние маркеры.
            assert!(!m.ss_taken && !m.typing);
            verify(&m, &alice.public(), &w).expect("verify signature");
        }
    }

    // --- MSGR-PROFILE (единица 16): min:avatar, микро-аватар по сети ---

    /// РУКА «ПОСЛЕ»: аватар в пределах потолка доезжает байт-в-байт.
    #[test]
    fn avatar_roundtrip_within_cap() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let webp: Vec<u8> = (0..MAX_AVATAR_BYTES as u8).collect();
        let w = build_avatar(&alice, bob_dest, 1.0, &webp);
        let m = parse(&w).expect("parse avatar");
        assert_eq!(m.avatar.as_deref(), Some(webp.as_slice()));
        assert!(m.title.is_empty() && m.content.is_empty());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    /// ПРИЁМНЫЙ КАП: на байт длиннее потолка — аватара нет вовсе. Не обрезаем:
    /// обрезанный WebP это битая картинка, а не маленькая.
    #[test]
    fn avatar_over_the_cap_is_dropped_not_truncated() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let too_big = vec![7u8; MAX_AVATAR_BYTES + 1];
        let w = build_avatar(&alice, bob_dest, 1.0, &too_big);
        let m = parse(&w).expect("parse");
        assert_eq!(m.avatar, None, "перебор потолка ⇒ поля нет");
        assert!(
            !w.windows(10).any(|s| s == b"min:avatar"),
            "и на провод такой аватар не выписывается"
        );
    }

    /// КОНТРОЛЬ: ключ не протекает в соседние пакеты, а пустой аватар — не
    /// аватар (иначе «фото есть, но нулевой длины» стало бы отдельным
    /// состоянием, которое нечем отличить от «фото нет»).
    #[test]
    fn control_avatar_key_absent_elsewhere_and_empty_is_none() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        for w in [
            build(&alice, bob_dest, 1.0, b"hi"),
            build_typing(&alice, bob_dest, 1.0),
            build_screen_policy(&alice, bob_dest, 1.0, true, true),
        ] {
            assert!(!w.windows(10).any(|s| s == b"min:avatar"));
            assert_eq!(parse(&w).expect("parse").avatar, None);
        }
        let empty = build_avatar(&alice, bob_dest, 1.0, &[]);
        assert_eq!(parse(&empty).expect("parse").avatar, None);
    }

    // --- FWD-POLICY (единица 15): min:nofwd в том же policy-сообщении ---

    /// РУКА «ПОСЛЕ»: оба флага политики доезжают независимо друг от друга.
    /// Четыре комбинации, чтобы «доехало» не спуталось с «совпало».
    #[test]
    fn policy_carries_both_flags_independently() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        for noss in [true, false] {
            for nofwd in [true, false] {
                let w = build_screen_policy(&alice, bob_dest, 1.0, noss, nofwd);
                let m = parse(&w).expect("parse policy");
                assert_eq!(m.noss, Some(noss), "screen-policy испорчена");
                assert_eq!(m.nofwd, Some(nofwd), "forward-policy испорчена");
                assert!(m.title.is_empty() && m.content.is_empty());
                verify(&m, &alice.public(), &w).expect("verify signature");
            }
        }
    }

    /// РУКА «ДО»: пакет старого клиента — тот же policy БЕЗ ключа `min:nofwd`
    /// (ровно то, что собирал прежний builder: `nofwd` по умолчанию `None`).
    /// Читается как «не просил», а не как «просил false» и не как ошибка.
    #[test]
    fn arm_before_policy_without_the_key_reads_as_not_asked() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let payload = encode_payload(EncodePayloadArgs {
            timestamp: 1.0,
            noss: Some(true),
            ..Default::default()
        });
        let w = assemble_signed_wire(&alice, bob_dest, &payload);
        assert!(
            !w.windows(9).any(|s| s == b"min:nofwd"),
            "рука «до» обязана быть без нового ключа — иначе она не «до»"
        );
        let m = parse(&w).expect("parse old policy");
        assert_eq!(m.noss, Some(true), "старый флаг читается как раньше");
        assert_eq!(m.nofwd, None, "нового ключа не было ⇒ None");
    }

    /// КОНТРОЛЬ: новый ключ не появляется в пакетах, которые его не несут —
    /// обычное сообщение, typing и уведомление о скриншоте остаются прежними
    /// (mirror `no_kp_keys_byte_identical_to_pre_f3`).
    #[test]
    fn control_nofwd_key_absent_from_other_builders() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        let typing = build_typing(&alice, bob_dest, 1.0);
        let ss = build_screenshot_taken(&alice, bob_dest, 1.0);
        for w in [&plain, &typing, &ss] {
            assert!(
                !w.windows(9).any(|s| s == b"min:nofwd"),
                "ключ политики не должен протекать в чужие пакеты"
            );
            assert_eq!(parse(w).expect("parse").nofwd, None);
        }
    }

    #[test]
    fn build_screenshot_taken_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let w = build_screenshot_taken(&alice, bob_dest, 1.0);
        let m = parse(&w).expect("parse screenshot_taken");
        assert!(m.ss_taken);
        assert_eq!(m.noss, None);
        assert!(m.title.is_empty() && m.content.is_empty());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn no_scrsec_keys_byte_identical() {
        // Regression: builders без scrsec не содержат min:noss / min:ss_taken
        // ⇒ wire байт-идентичен прежнему (append-в-конце meta-map).
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        let typing = build_typing(&alice, bob_dest, 1.0);
        for w in [&plain, &with_ttl, &typing] {
            assert!(!w.windows(8).any(|s| s == b"min:noss"));
            assert!(!w.windows(11).any(|s| s == b"min:ss_take"));
        }
    }

    #[test]
    fn scrsec_forward_compat_non_bool_ignored() {
        // Чужой клиент с min:noss=str / min:ss_taken=str ⇒ noss=None,
        // ss_taken=false (parse не падает, forward-compat).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:noss").unwrap();
        rmp::encode::write_str(&mut f, "yes").unwrap();
        rmp::encode::write_str(&mut f, "min:ss_taken").unwrap();
        rmp::encode::write_str(&mut f, "yes").unwrap();
        let m = parse(&wire_with_fields(b"", &f)).expect("parse");
        assert_eq!(m.noss, None);
        assert!(!m.ss_taken);
    }

    #[test]
    fn scrsec_coexists_with_other_min_fields_any_order() {
        // Адверсариальный wire: min:ttl_s + min:noss(false) в произвольном
        // порядке (parse порядок-независим). Оба извлекаются.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:noss").unwrap();
        rmp::encode::write_bool(&mut f, false).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 60).unwrap();
        let m = parse(&wire_with_fields(b"", &f)).expect("parse");
        assert_eq!(m.ttl_secs, Some(60));
        assert_eq!(m.noss, Some(false));
    }

    #[test]
    fn kp_keys_coexist_with_other_min_fields_any_order() {
        // Адверсариальный wire: 0xFD с min:ttl_s + min:kp_req + min:kp_resp
        // в произвольном порядке (parse порядок-независим). Все три
        // должны быть извлечены.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 3).unwrap();
        // Намеренно «неправильный» порядок: kp_resp → ttl → kp_req.
        let kp_bytes = b"opaque-keypackage-bytes-here";
        rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
        rmp::encode::write_bin(&mut f, kp_bytes).unwrap();
        rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
        rmp::encode::write_uint(&mut f, 60).unwrap();
        rmp::encode::write_str(&mut f, "min:kp_req").unwrap();
        rmp::encode::write_bool(&mut f, true).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert_eq!(m.ttl_secs, Some(60));
        assert!(m.kp_request);
        assert_eq!(m.kp_response.as_deref(), Some(kp_bytes.as_slice()));
    }

    #[test]
    fn kp_request_wrong_type_ignored() {
        // Forward-compat: чужой клиент с min:kp_req=str ⇒ kp_request=false.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:kp_req").unwrap();
        rmp::encode::write_str(&mut f, "yes").unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(!m.kp_request);
    }

    #[test]
    fn kp_response_wrong_type_ignored() {
        // min:kp_resp = str (а не bin) ⇒ parse не падает, поле дропается.
        // (read_bin_or_str технически принимает str, но это OK — главное
        // что parse не падает на adversarial типе).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
        // Целое вместо bin ⇒ форвард-компат drop.
        rmp::encode::write_uint(&mut f, 42).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(m.kp_response.is_none());
    }

    // --- GROUP-FS F4: MLS Welcome (min:mls_welcome) ---

    #[test]
    fn build_mls_welcome_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        // Proxy для tls_codec Welcome bytes; реальный размер ~1.5-2.5KB
        // тестируется golden в min-node/tests/group_first_welcome_e2e.rs.
        let welcome: Vec<u8> = (0..1024u32).map(|i| (i ^ 0xC3) as u8).collect();
        let w = build_mls_welcome(&alice, bob_dest, 3.0, &welcome);
        let m = parse(&w).expect("parse welcome");
        assert_eq!(m.mls_welcome.as_deref(), Some(welcome.as_slice()));
        assert!(m.title.is_empty() && m.content.is_empty());
        assert!(!m.kp_request);
        assert!(m.kp_response.is_none());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn welcome_oversize_dropped_at_encode() {
        // Sender путь: Welcome длиннее MAX_WELCOME_BYTES молча НЕ выписывается.
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
        let w = build_mls_welcome(&alice, bob_dest, 1.0, &huge);
        let m = parse(&w).expect("parse");
        assert!(
            m.mls_welcome.is_none(),
            "oversize Welcome не должен быть в wire"
        );
        assert!(!w.windows(15).any(|s| s == b"min:mls_welcome"));
    }

    #[test]
    fn welcome_oversize_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap ⇒ receiver всё равно дропает.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не должен падать");
        assert!(m.mls_welcome.is_none());
    }

    #[test]
    fn welcome_at_cap_accepted() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let w_bytes: Vec<u8> = vec![0x77; MAX_WELCOME_BYTES as usize];
        let w = build_mls_welcome(&alice, bob_dest, 1.0, &w_bytes);
        let m = parse(&w).expect("parse");
        assert_eq!(m.mls_welcome.as_deref(), Some(w_bytes.as_slice()));
    }

    #[test]
    fn no_welcome_key_byte_identical_to_pre_f4() {
        // Regression: все прежние builders без mls_welcome остаются byte-id.
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        let kp_req = build_kp_request(&alice, bob_dest, 1.0);
        let kp_resp = build_kp_response(&alice, bob_dest, 1.0, b"opaque-kp");
        for w in [&plain, &with_ttl, &kp_req, &kp_resp] {
            assert!(
                !w.windows(15).any(|s| s == b"min:mls_welcome"),
                "wire НЕ должен содержать min:mls_welcome"
            );
        }
    }

    #[test]
    fn welcome_coexists_with_kp_resp() {
        // Адверсариально: 0xFD с min:kp_resp + min:mls_welcome одновременно
        // (нелогичный, но wire-валидный сценарий). Parser извлекает оба.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        let kp_bytes = b"kp";
        let welcome_bytes = b"welcome-blob";
        rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
        rmp::encode::write_bin(&mut f, kp_bytes).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
        rmp::encode::write_bin(&mut f, welcome_bytes).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert_eq!(m.kp_response.as_deref(), Some(kp_bytes.as_slice()));
        assert_eq!(m.mls_welcome.as_deref(), Some(welcome_bytes.as_slice()));
    }

    // --- GROUP-FS F6 S1: MLS Commit (min:mls_commit) ---

    #[test]
    fn build_mls_commit_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        // Proxy для tls_codec Commit bytes; real-MLS golden — в
        // min-node/tests/commit_lxmf_golden.rs.
        let commit: Vec<u8> = (0..768u32).map(|i| (i ^ 0xA5) as u8).collect();
        let w = build_mls_commit(&alice, bob_dest, 5.0, &commit);
        let m = parse(&w).expect("parse commit");
        assert_eq!(m.mls_commit.as_deref(), Some(commit.as_slice()));
        assert!(m.title.is_empty() && m.content.is_empty());
        assert!(m.mls_welcome.is_none());
        assert!(m.group_msg.is_none());
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn commit_oversize_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_COMMIT_BYTES as usize) + 1];
        let w = build_mls_commit(&alice, bob_dest, 1.0, &huge);
        let m = parse(&w).expect("parse");
        assert!(m.mls_commit.is_none());
        assert!(!w.windows(14).any(|s| s == b"min:mls_commit"));
    }

    #[test]
    fn commit_oversize_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap ⇒ receiver всё равно дропает.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_commit").unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_COMMIT_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не должен падать");
        assert!(m.mls_commit.is_none());
    }

    #[test]
    fn no_commit_key_byte_identical_to_pre_f6() {
        // Regression: все прежние builders без mls_commit остаются byte-id —
        // ключ НЕ появляется на wire когда поле не запрошено.
        let alice = PrivateIdentity::generate();
        let bob_dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, bob_dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
        let kp_req = build_kp_request(&alice, bob_dest, 1.0);
        let welcome = build_mls_welcome(&alice, bob_dest, 1.0, b"welcome-blob");
        for w in [&plain, &with_ttl, &kp_req, &welcome] {
            assert!(
                !w.windows(14).any(|s| s == b"min:mls_commit"),
                "wire НЕ должен содержать min:mls_commit"
            );
        }
    }

    // --- GROUP-FS F6 S4: Welcome-relay (min:mls_welcome_relay) ---

    #[test]
    fn build_mls_welcome_relay_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [4u8; DESTINATION_LEN]; // relayer (existing member)
        let carol_target = [9u8; DESTINATION_LEN]; // new member
        let welcome: Vec<u8> = (0..512u32).map(|i| (i ^ 0x55) as u8).collect();
        let gid = b"test-gid-32-bytes-padding-zzzzzz".to_vec();
        let w = build_mls_welcome_relay(&alice, bob_dest, 7.0, &carol_target, &welcome, &gid);
        let m = parse(&w).expect("parse relay");
        let relay = m.welcome_relay.clone().expect("welcome_relay parsed");
        assert_eq!(relay.target_dest_hash, carol_target);
        assert_eq!(relay.welcome_bytes, welcome);
        assert_eq!(relay.group_id, gid);
        assert!(m.title.is_empty() && m.content.is_empty());
        assert!(
            m.mls_welcome.is_none(),
            "relay не должен populate mls_welcome"
        );
        verify(&m, &alice.public(), &w).expect("verify signature");
    }

    #[test]
    fn welcome_owner_anchor_roundtrip_and_regression() {
        // GROUP-ROLES S5: anchored relay несёт min:welcome_owner_sig; plain
        // relay — нет (regression byte-safe: ключ отсутствует).
        let alice = PrivateIdentity::generate();
        let bob_dest = [4u8; DESTINATION_LEN];
        let carol = [9u8; DESTINATION_LEN];
        let welcome: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let gid = b"gid-roles-s5".to_vec();
        // S8c: owner_pubkey = 2016B hybrid.
        let pubkey = vec![0xABu8; HYBRID_IDENTITY_LEN];
        let sig = [0xCDu8; 64];

        let plain = build_mls_welcome_relay(&alice, bob_dest, 1.0, &carol, &welcome, &gid);
        let mp = parse(&plain).expect("parse plain");
        assert!(mp.welcome_owner_sig.is_none(), "plain relay без anchor");
        assert!(!plain.windows(21).any(|s| s == b"min:welcome_owner_sig"));

        let anchored = build_mls_welcome_relay_anchored(
            &alice, bob_dest, 1.0, &carol, &welcome, &gid, &pubkey, &sig,
        );
        let ma = parse(&anchored).expect("parse anchored");
        let a = ma.welcome_owner_sig.clone().expect("anchor parsed");
        assert_eq!(a.owner_pubkey, pubkey);
        assert_eq!(a.owner_sig, sig);
        // welcome_relay сосуществует с anchor.
        assert!(ma.welcome_relay.is_some());
        verify(&ma, &alice.public(), &anchored).expect("verify");
    }

    /// `SEC-1-P1b`: прямой anchored Welcome (owner → новичок).
    ///
    /// Byte-golden, а не только round-trip: сцена детерминирована целиком
    /// (`from_seeds` + фиксированные welcome/подпись + Ed25519 детерминистичен
    /// по RFC 8032), поэтому пинится SHA-256 всего wire'а. Любая правка
    /// порядка ключей, кодирования timestamp'а или состава meta-map ломает
    /// пин здесь, а не у получателя.
    #[test]
    fn build_mls_welcome_anchored_golden_bytes() {
        use sha2::{Digest, Sha256};

        let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();
        let owner_pubkey = owner().public_hybrid_bytes();
        let owner_sig = owner().sign(b"golden-anchor-msg");

        let wire = build_mls_welcome_anchored(
            &owner(),
            [0x11u8; DESTINATION_LEN],
            42.0,
            &welcome,
            &owner_pubkey,
            &owner_sig,
        );

        // Замер 2026-08-06; SHA-256 wire'а — целочисленными литералами.
        const GOLDEN_WIRE_LEN: usize = 2557;
        const GOLDEN_WIRE_SHA256: [u8; 32] = [
            0x5E, 0xC8, 0xC5, 0x0D, 0x41, 0x69, 0xB3, 0xEC, 0x3C, 0x19, 0xBD, 0x6C, 0x03, 0x00,
            0x60, 0x1E, 0x2F, 0x76, 0xD9, 0xF1, 0x12, 0xE4, 0xA2, 0x18, 0x05, 0x8C, 0x47, 0x48,
            0x56, 0xF4, 0x13, 0xD4,
        ];
        assert_eq!(wire.len(), GOLDEN_WIRE_LEN, "длина wire'а сменилась");
        assert_eq!(
            Sha256::digest(&wire).as_slice(),
            &GOLDEN_WIRE_SHA256[..],
            "байты anchored-welcome'а сменились — это wire-формат, пересчитай пин глазами"
        );

        // Что именно запинено: welcome + anchor, БЕЗ unsigned override.
        let m = parse(&wire).expect("parse anchored welcome");
        assert_eq!(m.mls_welcome.as_deref(), Some(welcome.as_slice()));
        let anchor = m.welcome_owner_sig.clone().expect("anchor present");
        assert_eq!(anchor.owner_pubkey, owner_pubkey);
        assert_eq!(anchor.owner_sig, owner_sig);
        assert!(
            m.mls_welcome_owner_override.is_none(),
            "owner'у unsigned-подсказка не нужна — pubkey в anchor'е и есть ответ"
        );
        assert!(m.welcome_relay.is_none() && m.title.is_empty() && m.content.is_empty());
        verify(&m, &owner().public(), &wire).expect("verify");
    }

    /// MSGR-DELIVERY: ACK round-trip — хэш доезжает целым и подпись сходится.
    #[test]
    fn delivery_ack_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [0x7Au8; DESTINATION_LEN];
        let msg_hash = [0x5Cu8; DELIVERY_ACK_LEN];
        let w = build_delivery_ack(&alice, bob_dest, 3.5, &msg_hash);
        let m = parse(&w).expect("parse delivery ack");
        assert_eq!(m.delivery_ack, Some(msg_hash));
        assert!(m.content.is_empty() && m.title.is_empty(), "ACK — meta-msg");
        verify(&m, &alice.public(), &w).expect("verify");
    }

    /// Обычное сообщение не несёт `min:ack` — иначе получатель принял бы
    /// тело за подтверждение и молча выбросил его вместо показа в чате.
    #[test]
    fn ordinary_message_has_no_delivery_ack() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [1u8; DESTINATION_LEN];
        let w = build(&alice, bob_dest, 1.0, b"hello");
        let m = parse(&w).expect("parse");
        assert!(m.delivery_ack.is_none());
        assert!(!w.windows(7).any(|s| s == b"min:ack"));
    }

    /// Forward-compat/fuzz: значение не 16 байт ⇒ поле молча игнорируется,
    /// parse не падает (общий контракт `min:`-полей).
    #[test]
    fn delivery_ack_wrong_length_ignored() {
        for bad in [0usize, 8, 15, 17, 32] {
            let mut buf = Vec::new();
            rmp::encode::write_bin(&mut buf, &vec![0xEEu8; bad]).unwrap();
            assert!(
                parse_delivery_ack_slice(&buf).is_none(),
                "длина {bad} должна отвергаться",
            );
        }
        // Ровно 16 — принимается (контроль, что тест не всегда-None).
        let mut ok = Vec::new();
        rmp::encode::write_bin(&mut ok, &[0xEEu8; DELIVERY_ACK_LEN]).unwrap();
        assert_eq!(
            parse_delivery_ack_slice(&ok),
            Some([0xEEu8; DELIVERY_ACK_LEN])
        );
    }

    #[test]
    fn welcome_owner_anchor_malformed_dropped() {
        // Битая длина любой половины ⇒ welcome_owner_sig=None (forward-compat).
        // Прямой вызов parse_welcome_owner_sig_slice на разных малформах.
        assert!(parse_welcome_owner_sig_slice(&[0x01, 0x02, 0x03]).is_none());
        // Array из 1 элемента (не 2) ⇒ None.
        let mut buf = Vec::new();
        rmp::encode::write_array_len(&mut buf, 1).unwrap();
        rmp::encode::write_bin(&mut buf, &[0u8; 64]).unwrap();
        assert!(parse_welcome_owner_sig_slice(&buf).is_none());
        // Array[2] но pubkey 32 байта (не 64) ⇒ None.
        let mut buf2 = Vec::new();
        rmp::encode::write_array_len(&mut buf2, 2).unwrap();
        rmp::encode::write_bin(&mut buf2, &[0u8; 32]).unwrap();
        rmp::encode::write_bin(&mut buf2, &[0u8; 64]).unwrap();
        assert!(parse_welcome_owner_sig_slice(&buf2).is_none());
    }

    #[test]
    fn relay_oversize_welcome_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [4u8; DESTINATION_LEN];
        let carol = [9u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
        let gid = b"gid".to_vec();
        let w = build_mls_welcome_relay(&alice, bob_dest, 1.0, &carol, &huge, &gid);
        let m = parse(&w).expect("parse");
        assert!(m.welcome_relay.is_none(), "oversize → encode drop");
        assert!(!w.windows(20).any(|s| s == b"min:mls_welcome_relay"));
    }

    #[test]
    fn relay_oversize_welcome_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, &[0u8; DESTINATION_LEN]).unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.welcome_relay.is_none());
    }

    #[test]
    fn relay_bad_target_length_dropped() {
        // target=8 байт вместо 16 ⇒ малформ ⇒ None.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
        rmp::encode::write_bin(&mut f, b"welcome").unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(m.welcome_relay.is_none(), "bad target len → None");
    }

    #[test]
    fn relay_missing_group_id_dropped() {
        // 2-elem array (без gid) ⇒ малформ ⇒ None (S4 wire post-fix).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
        rmp::encode::write_array_len(&mut f, 2).unwrap();
        rmp::encode::write_bin(&mut f, &[0u8; DESTINATION_LEN]).unwrap();
        rmp::encode::write_bin(&mut f, b"welcome").unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(m.welcome_relay.is_none(), "2-elem array (no gid) → None");
    }

    #[test]
    fn no_relay_key_byte_identical_to_pre_s4() {
        // Regression: 17-й min:-key добавляется ТОЛЬКО когда set; прежние
        // builders без relay → byte-identical (relay-key не появляется).
        let alice = PrivateIdentity::generate();
        let dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
        let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob");
        let commit = build_mls_commit(&alice, dest, 1.0, b"commit-blob");
        for w in [&plain, &with_ttl, &welcome, &commit] {
            assert!(
                !w.windows(20).any(|s| s == b"min:mls_welcome_relay"),
                "wire НЕ должен содержать min:mls_welcome_relay"
            );
        }
    }

    // ===== GROUP-FS F8 S2 unit tests: min:mls_left =====

    #[test]
    fn build_mls_left_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [5u8; DESTINATION_LEN];
        let gid = b"sample-mls-group-id-bytes".to_vec();
        let w = build_mls_left(&alice, bob_dest, 7.0, &gid);
        let m = parse(&w).expect("parse");
        assert_eq!(m.mls_left.as_deref(), Some(gid.as_slice()));
        verify(&m, &alice.public(), &w).expect("signature verifies");
    }

    #[test]
    fn build_mls_left_oversize_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [5u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        let w = build_mls_left(&alice, bob_dest, 1.0, &huge);
        let m = parse(&w).expect("parse");
        assert!(m.mls_left.is_none(), "oversize → encode drop");
        assert!(!w.windows(13).any(|s| s == b"min:mls_left"));
    }

    #[test]
    fn build_mls_left_empty_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [5u8; DESTINATION_LEN];
        let w = build_mls_left(&alice, bob_dest, 1.0, &[]);
        let m = parse(&w).expect("parse");
        assert!(m.mls_left.is_none(), "empty gid → encode drop");
    }

    #[test]
    fn mls_left_oversize_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_left").unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.mls_left.is_none());
    }

    #[test]
    fn no_mls_left_key_byte_identical_to_pre_f8() {
        // Regression: 18-й min:-key добавляется ТОЛЬКО когда set; прежние
        // builders без mls_left → wire НЕ содержит min:mls_left ключа.
        let alice = PrivateIdentity::generate();
        let dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
        let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob");
        let commit = build_mls_commit(&alice, dest, 1.0, b"commit-blob");
        for w in [&plain, &with_ttl, &welcome, &commit] {
            assert!(
                !w.windows(13).any(|s| s == b"min:mls_left"),
                "wire НЕ должен содержать min:mls_left"
            );
        }
    }

    // ===== GROUP-FS F9 S3 unit tests: min:mls_kicked =====

    #[test]
    fn build_mls_kicked_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [5u8; DESTINATION_LEN];
        let gid = b"sample-mls-group-id-bytes".to_vec();
        let w = build_mls_kicked(&alice, bob_dest, 7.0, &gid);
        let m = parse(&w).expect("parse");
        assert_eq!(m.mls_kicked.as_deref(), Some(gid.as_slice()));
        assert!(
            m.mls_left.is_none(),
            "kicked НЕ должен спутаться с left на decode"
        );
        verify(&m, &alice.public(), &w).expect("signature verifies");
    }

    #[test]
    fn build_mls_kicked_oversize_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [5u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        let w = build_mls_kicked(&alice, bob_dest, 1.0, &huge);
        let m = parse(&w).expect("parse");
        assert!(m.mls_kicked.is_none(), "oversize → encode drop");
        assert!(!w.windows(15).any(|s| s == b"min:mls_kicked"));
    }

    #[test]
    fn build_mls_kicked_empty_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [5u8; DESTINATION_LEN];
        let w = build_mls_kicked(&alice, bob_dest, 1.0, &[]);
        let m = parse(&w).expect("parse");
        assert!(m.mls_kicked.is_none(), "empty gid → encode drop");
    }

    #[test]
    fn mls_kicked_oversize_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_kicked").unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.mls_kicked.is_none());
    }

    #[test]
    fn no_mls_kicked_key_byte_identical_to_pre_f9() {
        // Regression: 19-й min:-key добавляется ТОЛЬКО когда set; прежние
        // builders без mls_kicked → wire НЕ содержит min:mls_kicked ключа.
        let alice = PrivateIdentity::generate();
        let dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
        let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob");
        let left = build_mls_left(&alice, dest, 1.0, b"gid");
        for w in [&plain, &with_ttl, &welcome, &left] {
            assert!(
                !w.windows(15).any(|s| s == b"min:mls_kicked"),
                "wire НЕ должен содержать min:mls_kicked"
            );
        }
    }

    // ===== GROUP-ROLES S2 unit tests: min:role_change =====

    #[test]
    fn build_role_change_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate(); // актор (owner/admin)
        let dest = [5u8; DESTINATION_LEN]; // адресат fan-out'а
        let target = [0x11u8; DESTINATION_LEN]; // чью роль меняют
        let gid = b"sample-mls-group-id-bytes".to_vec();
        let w = build_role_change(&alice, dest, 7.0, &gid, &target, 1 /* Admin */);
        let m = parse(&w).expect("parse");
        let rc = m.role_change.clone().expect("role_change parsed");
        assert_eq!(rc.group_id, gid);
        assert_eq!(rc.target_dest_hash, target);
        assert_eq!(rc.new_role, 1);
        assert!(m.title.is_empty() && m.content.is_empty());
        assert!(
            m.mls_kicked.is_none(),
            "role_change не должен спутаться с kicked"
        );
        verify(&m, &alice.public(), &w).expect("signature verifies");
    }

    #[test]
    fn role_change_golden_bytes() {
        // Golden: байт-точная форма meta-фрагмента role_change. Пинит
        // fixstr-ключ, array(3), bin8-framing и — главное — new_role как
        // positive-fixint (0x02 Member), НЕ строку (`feedback_byte_constants_
        // not_string_literals`). Ожидаемые байты выписаны независимо (литерал),
        // не через encode_payload ⇒ non-circular.
        let alice = PrivateIdentity::generate();
        let dest = [5u8; DESTINATION_LEN];
        let target = [0xABu8; DESTINATION_LEN];
        let w = build_role_change(&alice, dest, 1.0, b"gid8", &target, 2 /* Member */);
        let mut expected = vec![
            0xAF, // fixstr len 15
            b'm',
            b'i',
            b'n',
            b':',
            b'r',
            b'o',
            b'l',
            b'e',
            b'_',
            b'c',
            b'h',
            b'a',
            b'n',
            b'g',
            b'e',
            0x93, // array len 3
            0xC4,
            0x04,
            b'g',
            b'i',
            b'd',
            b'8', // bin8(4) group_id
            0xC4,
            DESTINATION_LEN as u8, // bin8 target_dest_hash
        ];
        expected.extend_from_slice(&target);
        expected.push(0x02); // positive fixint new_role=2 (Member), НЕ str
        assert!(
            w.windows(expected.len()).any(|s| s == expected.as_slice()),
            "golden byte-exact role_change-фрагмент не найден в wire"
        );
    }

    #[test]
    fn build_role_change_oversize_gid_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let dest = [5u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        let w = build_role_change(&alice, dest, 1.0, &huge, &[1u8; DESTINATION_LEN], 1);
        let m = parse(&w).expect("parse");
        assert!(m.role_change.is_none(), "oversize gid → encode drop");
        assert!(!w.windows(15).any(|s| s == b"min:role_change"));
    }

    #[test]
    fn build_role_change_empty_gid_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let dest = [5u8; DESTINATION_LEN];
        let w = build_role_change(&alice, dest, 1.0, &[], &[1u8; DESTINATION_LEN], 1);
        let m = parse(&w).expect("parse");
        assert!(m.role_change.is_none(), "empty gid → encode drop");
    }

    #[test]
    fn role_change_reserved_role_byte_passthrough_at_decode() {
        // Forward-compat: reserved/неизвестный role-байт (3=Moderator) ПРОХОДИТ
        // codec как сырой u8 — fail-closed остаётся на S3 (Role::from_u8).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:role_change").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        rmp::encode::write_bin(&mut f, &[7u8; DESTINATION_LEN]).unwrap();
        rmp::encode::write_uint(&mut f, 3).unwrap(); // reserved
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert_eq!(m.role_change.expect("present").new_role, 3);
    }

    #[test]
    fn role_change_bad_target_length_dropped_at_decode() {
        // target=8 байт вместо 16 ⇒ малформ ⇒ None.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:role_change").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
        rmp::encode::write_uint(&mut f, 1).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(m.role_change.is_none(), "bad target len → None");
    }

    #[test]
    fn role_change_oversize_gid_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:role_change").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
        rmp::encode::write_uint(&mut f, 1).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.role_change.is_none());
    }

    #[test]
    fn role_change_role_too_big_dropped_at_decode() {
        // new_role не влезает в u8 (300) ⇒ None (forward-compat).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:role_change").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
        rmp::encode::write_uint(&mut f, 300).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.role_change.is_none(), "role > 255 → None");
    }

    #[test]
    fn no_role_change_key_byte_identical() {
        // Regression: role_change-ключ добавляется ТОЛЬКО когда set; прежние
        // builders без role_change → wire НЕ содержит min:role_change.
        let alice = PrivateIdentity::generate();
        let dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, dest, 1.0, b"hi");
        let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
        let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
        let typing = build_typing(&alice, dest, 1.0);
        for w in [&plain, &with_ttl, &kicked, &typing] {
            assert!(
                !w.windows(15).any(|s| s == b"min:role_change"),
                "wire НЕ должен содержать min:role_change"
            );
        }
    }

    // ===== GROUP-ROLES S6c unit tests: min:member_block =====

    #[test]
    fn build_member_block_roundtrip_and_signed() {
        let alice = PrivateIdentity::generate(); // актор (owner/admin)
        let dest = [5u8; DESTINATION_LEN]; // адресат fan-out'а
        let target = [0x11u8; DESTINATION_LEN]; // кого блокируют
        let gid = b"sample-mls-group-id-bytes".to_vec();
        // block=true
        let w = build_member_block(&alice, dest, 7.0, &gid, &target, true);
        let m = parse(&w).expect("parse");
        let mb = m.member_block.clone().expect("member_block parsed");
        assert_eq!(mb.group_id, gid);
        assert_eq!(mb.target_dest_hash, target);
        assert!(mb.blocked);
        assert!(m.title.is_empty() && m.content.is_empty());
        assert!(
            m.role_change.is_none(),
            "member_block не путается с role_change"
        );
        verify(&m, &alice.public(), &w).expect("signature verifies");
        // unblock=false тоже round-trip'ит (один ключ выражает оба).
        let w2 = build_member_block(&alice, dest, 8.0, &gid, &target, false);
        let m2 = parse(&w2).expect("parse");
        assert!(
            !m2.member_block.expect("present").blocked,
            "unblock = false"
        );
    }

    #[test]
    fn member_block_golden_bytes() {
        // Golden: байт-точная форма meta-фрагмента member_block. Пинит
        // fixstr-ключ, array(3), bin8-framing и — главное — blocked как
        // msgpack bool 0xC3 (true), НЕ строку/uint. Литерал, non-circular.
        let alice = PrivateIdentity::generate();
        let dest = [5u8; DESTINATION_LEN];
        let target = [0xABu8; DESTINATION_LEN];
        let w = build_member_block(&alice, dest, 1.0, b"gid8", &target, true);
        // "min:member_block" = 16 символов ⇒ fixstr 0xB0 (0xA0|16).
        let mut expected = vec![
            0xB0, // fixstr len 16
            b'm',
            b'i',
            b'n',
            b':',
            b'm',
            b'e',
            b'm',
            b'b',
            b'e',
            b'r',
            b'_',
            b'b',
            b'l',
            b'o',
            b'c',
            b'k',
            0x93, // array len 3
            0xC4,
            0x04,
            b'g',
            b'i',
            b'd',
            b'8', // bin8(4) group_id
            0xC4,
            DESTINATION_LEN as u8, // bin8 target_dest_hash
        ];
        expected.extend_from_slice(&target);
        expected.push(0xC3); // msgpack bool true, НЕ str/uint
        assert!(
            w.windows(expected.len()).any(|s| s == expected.as_slice()),
            "golden byte-exact member_block-фрагмент не найден в wire"
        );
    }

    #[test]
    fn build_member_block_oversize_gid_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let dest = [5u8; DESTINATION_LEN];
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        let w = build_member_block(&alice, dest, 1.0, &huge, &[1u8; DESTINATION_LEN], true);
        let m = parse(&w).expect("parse");
        assert!(m.member_block.is_none(), "oversize gid → encode drop");
        assert!(!w.windows(16).any(|s| s == b"min:member_block"));
    }

    #[test]
    fn build_member_block_empty_gid_dropped_at_encode() {
        let alice = PrivateIdentity::generate();
        let dest = [5u8; DESTINATION_LEN];
        let w = build_member_block(&alice, dest, 1.0, &[], &[1u8; DESTINATION_LEN], true);
        let m = parse(&w).expect("parse");
        assert!(m.member_block.is_none(), "empty gid → encode drop");
    }

    #[test]
    fn member_block_bad_target_length_dropped_at_decode() {
        // target=8 байт вместо 16 ⇒ малформ ⇒ None.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:member_block").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
        rmp::encode::write_bool(&mut f, true).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(m.member_block.is_none(), "bad target len → None");
    }

    #[test]
    fn member_block_oversize_gid_dropped_at_decode() {
        // Adversarial: sender проигнорировал cap.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:member_block").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
        rmp::encode::write_bin(&mut f, &huge).unwrap();
        rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
        rmp::encode::write_bool(&mut f, true).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.member_block.is_none());
    }

    #[test]
    fn member_block_non_bool_dropped_at_decode() {
        // blocked-поле не bool (uint) ⇒ малформ ⇒ None (forward-compat).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:member_block").unwrap();
        rmp::encode::write_array_len(&mut f, 3).unwrap();
        rmp::encode::write_bin(&mut f, b"gid").unwrap();
        rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
        rmp::encode::write_uint(&mut f, 1).unwrap(); // НЕ bool
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.member_block.is_none(), "non-bool blocked → None");
    }

    #[test]
    fn no_member_block_key_byte_identical() {
        // Regression: member_block-ключ добавляется ТОЛЬКО когда set; прежние
        // builders без member_block → wire НЕ содержит min:member_block.
        let alice = PrivateIdentity::generate();
        let dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, dest, 1.0, b"hi");
        let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
        let role = build_role_change(&alice, dest, 1.0, b"gid", &[1u8; DESTINATION_LEN], 1);
        for w in [&plain, &kicked, &role] {
            assert!(
                !w.windows(16).any(|s| s == b"min:member_block"),
                "wire НЕ должен содержать min:member_block"
            );
        }
    }

    // ===== GROUP-FS F10 S4 unit tests: min:qr_invite =====

    #[test]
    fn build_qr_invite_roundtrip_and_signed() {
        let scanner = PrivateIdentity::generate();
        let inviter_dest = [9u8; DESTINATION_LEN];
        let token: [u8; QR_INVITE_TOKEN_LEN] = [0xABu8; QR_INVITE_TOKEN_LEN];
        let w = build_qr_invite(&scanner, inviter_dest, 4.0, &token);
        let m = parse(&w).expect("parse");
        assert_eq!(m.qr_invite_token.as_deref(), Some(token.as_slice()));
        assert!(m.mls_left.is_none() && m.mls_kicked.is_none() && !m.kp_request);
        verify(&m, &scanner.public(), &w).expect("signature verifies");
    }

    #[test]
    fn build_qr_invite_wrong_length_dropped_at_encode() {
        let scanner = PrivateIdentity::generate();
        let inviter_dest = [9u8; DESTINATION_LEN];
        // Слишком короткий (31B).
        let short: [u8; 31] = [1u8; 31];
        let w = build_qr_invite(&scanner, inviter_dest, 1.0, &short);
        let m = parse(&w).expect("parse");
        assert!(m.qr_invite_token.is_none(), "wrong-len token ⇒ encode drop");
        assert!(!w.windows(13).any(|s| s == b"min:qr_invite"));
    }

    #[test]
    fn qr_invite_wrong_length_dropped_at_decode() {
        // Adversarial: sender проигнорировал length-cap.
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:qr_invite").unwrap();
        let too_long: Vec<u8> = vec![0u8; QR_INVITE_TOKEN_LEN + 1];
        rmp::encode::write_bin(&mut f, &too_long).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse не падает");
        assert!(m.qr_invite_token.is_none());
    }

    #[test]
    fn no_qr_invite_key_byte_identical_to_pre_f10() {
        let alice = PrivateIdentity::generate();
        let dest = [3u8; DESTINATION_LEN];
        let plain = build(&alice, dest, 1.0, b"hi");
        let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob");
        let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
        for w in [&plain, &welcome, &kicked] {
            assert!(
                !w.windows(13).any(|s| s == b"min:qr_invite"),
                "wire НЕ должен содержать min:qr_invite"
            );
        }
    }

    #[test]
    fn commit_coexists_with_welcome() {
        // Адверсариально: 0xFD с min:mls_welcome + min:mls_commit одновременно
        // (на practice — разные LXMF-сообщения; но parser должен быть
        // безопасен на смешанном payload'е).
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        let welcome_bytes = b"welcome";
        let commit_bytes = b"commit";
        rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
        rmp::encode::write_bin(&mut f, welcome_bytes).unwrap();
        rmp::encode::write_str(&mut f, "min:mls_commit").unwrap();
        rmp::encode::write_bin(&mut f, commit_bytes).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert_eq!(m.mls_welcome.as_deref(), Some(welcome_bytes.as_slice()));
        assert_eq!(m.mls_commit.as_deref(), Some(commit_bytes.as_slice()));
    }
}
