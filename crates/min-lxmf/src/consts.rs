// SPDX-License-Identifier: Apache-2.0
//! Константы протокола: field-id, все `min:`-ключи расширений и капы длин.

use min_identity::ADDRESS_LEN;

#[allow(unused_imports)]
use crate::*;

pub const DESTINATION_LEN: usize = ADDRESS_LEN;

pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;

pub(crate) const HEADER_LEN: usize = DESTINATION_LEN + DESTINATION_LEN + SIGNATURE_LEN; // 112
pub(crate) const MESSAGE_HASH_LEN: usize = 32;

/// LXMF `FIELD_CUSTOM_META` (`LXMF/LXMF.py:36`, python-LXMF 0.9.8) —
/// единственный LXMF-санкционированный слот под произвольную метадату.
/// Min-extension кладёт сюда map с namespace-конвенцией `min:` (НЕ
/// сквоттим неаллоцированный `0x10` — риск коллизии с будущим стандартом).
pub(crate) const FIELD_CUSTOM_META: u8 = 0xFD;

/// LXMF `FIELD_FILE_ATTACHMENTS` (`LXMF/LXMF.py:12`, REAL python-LXMF;
/// reserved — НЕ `min:`-ext, иначе ломается interop с Sideband/
/// Columba). Значение = msgpack-массив `[[fname:str, bytes], …]`
/// (Sideband-конвенция). Запинено из РЕАЛЬНОГО источника (red-line
/// как 0xFD): расхождение байта ⇒ чужой клиент не покажет вложение.
pub(crate) const FIELD_FILE_ATTACHMENTS: u8 = 0x05;

/// LXMF `FIELD_IMAGE` (`LXMF/LXMF.py:13`). Значение = msgpack
/// `[type:str, bytes]`, type ∈ "png"/"jpg"/"webp" (Sideband-конв.).
pub(crate) const FIELD_IMAGE: u8 = 0x06;

/// Ключ TTL внутри `fields[0xFD]`. `min:`-namespace = project-wide
/// конвенция для будущих Min-расширений (новая фича = новый ключ).
pub(crate) const MIN_TTL_KEY: &str = "min:ttl_s";

/// MSGR-REPLY R1: ключ цитаты-сниппета внутри `fields[0xFD]` (тот же
/// 0xFD meta-map, что `min:ttl_s`). Self-contained snippet (НЕ
/// reply-to-id — хрупко на mesh без гарант. истории).
pub(crate) const MIN_REPLY_KEY: &str = "min:reply";

/// MSGR-READ: ключ cursor'а read-receipt'а внутри `fields[0xFD]` —
/// f64 секунд (LXMF wire-timestamp последнего прочитанного сообщения
/// отправителя). Получив, отправитель помечает все outbox-сообщения
/// этому пиру с `lxmf_timestamp <= read_to` как прочитанные.
pub(crate) const MIN_READ_TO_KEY: &str = "min:read_to";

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
pub(crate) const MIN_ACK_KEY: &str = "min:ack";

/// Длина значения `min:ack` — 16 байт (`min_identity::TRUNCATED_HASH_LEN`).
pub const DELIVERY_ACK_LEN: usize = 16;

/// MSGR-REACT: target_ts реакции — f64 (LXMF wire-timestamp того
/// сообщения, на которое реагируем). Парный с [`MIN_REACT_EMOJI_KEY`]:
/// `ReactionRef` собирается только если оба ключа присутствуют (decode-
/// атомарность). Парные ключи — намеренное продолжение flat-конвенции
/// `min:ttl_s`/`min:reply`/`min:read_to`; альтернатива (nested map)
/// усложнила бы декодер без выигрыша.
pub(crate) const MIN_REACT_TS_KEY: &str = "min:react_t";

/// MSGR-REACT: emoji реакции — str (UTF-8). Пустой `""` = «снять мою
/// реакцию с target_ts» (unreact); пара ключей всё равно отправляется —
/// получатель различает «нет реакции» (нет ключей) vs «снята явно»
/// (`""`).
pub(crate) const MIN_REACT_EMOJI_KEY: &str = "min:react_e";

/// MSGR-CHANNEL C-S1: ключ roster_id_hex в `fields[0xFD]`. Каждая
/// fan-out копия channel-post'а несёт этот тег; получатель резолвит
/// roster в локальной БД, валидирует source==owner, эмитит
/// `ChannelPostReceived`. Значение всегда hex длиной `ROSTER_ID_HEX_LEN`
/// (16-байт truncated hash → 32 hex). Forward-compat: незнакомые длины/
/// типы молча игнорятся (как у других min:-полей).
pub(crate) const MIN_CHANNEL_KEY: &str = "min:channel";

/// 16 байт roster_id × 2 hex = 32 char. Hard cap при decode'е.
pub const ROSTER_ID_HEX_LEN: usize = 32;

/// MSGR-EDITDEL B2: target lxmf_timestamp редактируемого сообщения (f64,
/// тот же primitive что MSGR-REACT/READ). Парный с [`MIN_EDIT_CONTENT_KEY`].
pub(crate) const MIN_EDIT_TS_KEY: &str = "min:edit_t";

/// Новый text (UTF-8, capped). Парный с [`MIN_EDIT_TS_KEY`]; форwarded-compat:
/// одиночный ключ ⇒ edit_ref=None (atomic-pair, mirror REACT).
pub(crate) const MIN_EDIT_CONTENT_KEY: &str = "min:edit_c";

/// MSGR-EDITDEL B2: target lxmf_timestamp удаляемого сообщения (f64). Single
/// ключ (не pair) — content нет, удалить тело по target_ts достаточно.
pub(crate) const MIN_DELETE_TS_KEY: &str = "min:del_t";

/// Cap edit-content на стороне decode (DoS-резист + UI sanity). 8 KiB —
/// > обычного chat-bubble (~1 KiB UTF-8 кириллица), < полного LXMF body cap.
pub const MAX_EDIT_CONTENT_BYTES: u64 = 8192;

/// MSGR-GROUP G-S1 owner-relay: ASCII hex 32-байт Ed25519 pubkey
/// оригинального автора (для group-policy постов, идущих через owner-
/// relay). Decode требует точную длину 64 chars + all-hex. Парный с
/// `min:channel` — без channel-метки rel_from игнорируется.
pub(crate) const MIN_REL_FROM_KEY: &str = "min:rel_from";

/// 32 байта Ed25519 pubkey × 2 hex = 64 char. Hard cap при decode.
pub const REL_FROM_HEX_LEN: usize = 64;

/// MSGR-TYPING (transient meta-LXMF): boolean-marker «отправитель сейчас
/// печатает». Receiver видит → emit `TypingReceived` event, НЕ
/// inbox-insert (transient meta-msg, как read_to/react/edit/delete).
/// Send-side throttled (Android: ≥5s между отправками); receive-side
/// indicator visible 8s после последнего typing event.
pub(crate) const MIN_TYPING_KEY: &str = "min:typing";

/// SCRSEC-2 (screen-policy A): кооперативная просьба «не делай скриншот
/// нашего чата». Значение — bool (`true` = просить FLAG_SECURE, `false` =
/// снять). Шлётся standalone meta-LXMF на открытии чата + при флипе тогла;
/// receiver персистит per-conversation. Честный Min ставит FLAG_SECURE на
/// экран этого чата; камера/чужой клиент обходят (как секретные чаты
/// Telegram). Verified-only (SEC-5 strip).
pub(crate) const MIN_NOSS_KEY: &str = "min:noss";

/// FWD-POLICY (единица 15): кооперативная просьба «не выноси мои сообщения
/// из этого чата» — не сохранять их себе и не пересылать. Значение — bool
/// (`true` = просить, `false` = снять), едет в ТОМ ЖЕ policy-сообщении, что
/// [`MIN_NOSS_KEY`]: политика чата одна, и слать два пакета на каждое
/// открытие чата вместо одного было бы платой ни за что. Отсутствие ключа
/// (старый клиент) ⇒ `None` ⇒ «не просил». Verified-only (SEC-5 strip).
pub(crate) const MIN_NOFWD_KEY: &str = "min:nofwd";

/// MSGR-PROFILE (единица 15+1): микро-аватар владельца — WebP-байты, которые
/// пир кладёт себе как фото контакта. Едет отдельным пустым meta-LXMF на
/// открытии чата (mirror `min:noss`), в announce ему места нет: бюджет
/// визитки — 300 Б на ВЕСЬ app_data.
pub(crate) const MIN_AVATAR_KEY: &str = "min:avatar";

/// `META-PADDING-POLICY`: носитель набивки до границы пакета.
///
/// Решение автора 2026-08-23: **бакет = целый пакет** (`ENCRYPTED_MDU` под
/// single-конвертом, `LINK_MDU` под Link'ом), а не круглые числа и не
/// фрагмент BLE — величина фрагмента в момент набивки не известна в
/// принципе (набивка end-to-end, фрагментация по-хоповая).
///
/// Ключ существующий `fields[0xFD]`, а не новый конверт: `decode_min_fields`
/// пропускает незнакомые ключи по байтовому span'у, поэтому сборка без
/// поддержки набивки её просто не заметит. Значение — нули; смысла в них
/// нет, они добирают длину.
pub(crate) const MIN_PAD_KEY: &str = "min:pad";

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
pub(crate) const MIN_SS_TAKEN_KEY: &str = "min:ss_taken";

/// GROUP-leave-wire: hex roster_id (16 байт truncated dest_hash → 32 hex char) —
/// member-инициированное «я ухожу» из roster'а. Получатель (owner)
/// валидирует, что sender является member'ом, и удаляет его из roster'а.
pub(crate) const MIN_ROST_LEAVE_KEY: &str = "min:rost_leave";

/// GROUP-remove-wire: paired (roster_id_hex, member_identity_hex) —
/// owner-инициированное «X удалён» из roster'а. Все оставшиеся members
/// получают и удаляют member'а из своих local-копий. Sender-verify =
/// owner roster'а (полная mirror C-S2 channel-post path).
pub(crate) const MIN_ROST_REM_R_KEY: &str = "min:rost_rem_r";

pub(crate) const MIN_ROST_REM_M_KEY: &str = "min:rost_rem_m";

/// 64 байта member_identity (Ed25519 sign + X25519 enc) × 2 hex = 128 char.
pub const MEMBER_IDENTITY_HEX_LEN: usize = 128;

/// `ONBOARD-3` join-wire: подпись владельца, вырезанная из invite-blob
/// (`MRI1`), которую вступивший по ссылке возвращает владельцу как
/// доказательство «ссылка у меня действительно есть». Обратно
/// невоспроизводима без приватного ключа владельца, поэтому одного этого
/// поля хватает: остальное содержимое инвайта владелец знает по своей же
/// строке roster'а и пересобирает сам.
///
/// Roster_id едет НЕ здесь, а в парном [`MIN_CHANNEL_KEY`] — той же метке,
/// что у channel-post'а. Это не экономия ключа: `is_channel_post` в
/// `min-node/src/handlers.rs` держится именно за `min:channel`, и без него
/// пустой join-request завёл бы у владельца пустую строку в переписке.
/// Body = `bin` ровно [`ROSTER_JOIN_SIG_LEN`] байт; чужая длина ⇒ `None`
/// (forward-compat, mirror `min:qr_invite`). SEC-5 strip on !verified.
pub(crate) const MIN_ROST_JOIN_KEY: &str = "min:rost_join";

/// Ed25519-подпись владельца в invite-blob — 64 байта.
pub const ROSTER_JOIN_SIG_LEN: usize = 64;

/// GROUP-FS F3: KeyPackage-request marker. Owner просит у будущего члена
/// его свежий MLS KeyPackage. Boolean=true (mirror `min:typing`); body/title
/// пустые. Отправитель = адрес запрашивающего (по source_hash).
pub(crate) const MIN_KP_REQ_KEY: &str = "min:kp_req";

/// GROUP-FS F3: KeyPackage-response — `bin` сериализованного MLS
/// KeyPackage (`Identity::keypackage()` → `tls_serialize_detached`). По
/// ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
/// реальный размер ~500B; cap [`MAX_KP_RESP_BYTES`] оставлен с запасом
/// под будущие extensions, не на конкретное число.
pub(crate) const MIN_KP_RESP_KEY: &str = "min:kp_resp";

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
pub(crate) const MIN_MLS_WELCOME_KEY: &str = "min:mls_welcome";

/// DoS-резист cap для `min:mls_welcome`, приехавшего ОДНИМ обычным пакетом.
/// Такой пакет стоит отправителю один `min_crypto::pair_envelope::seal`, и это число —
/// граница выделения, которое им можно заказать.
///
/// Размер группы он больше НЕ задаёт (`GROUP-SIZE-CEILING-IS-SILENT`): у
/// Welcome'а, приехавшего носителем, свой потолок
/// [`MAX_WELCOME_CARRIED_BYTES`]. Замер, пока этот cap был единственным
/// (`probe_welcome_cap_group_size`): 34 участника при Welcome 8027 Б, на
/// 35-м — 8238 Б.
pub const MAX_WELCOME_BYTES: u64 = 8192;

/// `GROUP-SIZE-CEILING-IS-SILENT`: cap того же `min:mls_welcome`, когда
/// сообщение приехало НОСИТЕЛЕМ, уже заплатившим за вход — склейкой
/// `min:group_meta_frag` либо Resource'ом поверх поднятого Link'а.
///
/// Два cap'а, а не один поднятый, потому что [`MAX_WELCOME_BYTES`] охраняет
/// не размер группы, а ОДИН обычный пакет: тот стоит атакующему один
/// `min_crypto::pair_envelope::seal`, и cap — это ровно граница выделения, которое таким
/// пакетом можно заказать. У носителя своя приёмка: склейка ограничена
/// числом частей и числом буферов (`MAX_FRAG_BUFS` в `group_session.rs`), а
/// Resource требует поднятого Link'а и объявляет длину заранее. Поднимать
/// из-за больших групп cap одиночного пакета значило бы платить за них той
/// стороной, которая к группам отношения не имеет.
///
/// Величина выбрана не круглой ради круглости: вместе с
/// [`MAX_COMMIT_CARRIED_BYTES`] она обязана уложиться в то, что способен
/// увезти сегментированный носитель ([`MAX_GROUP_META_FRAG_PARTS`] частей
/// минус паритет), потому что залп добавления несёт Welcome и Commit ОДНИМ
/// сообщением. `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX` поднял оба cap'а
/// вместе с потолком частей; группу какого размера они держат, называет
/// `probe_welcome_cap_group_size` замером, а не этот комментарий. Держит это
/// утверждение не арифметика в комментарии, а
/// `min-node/tests/wire_group_meta_budget.rs::carried_caps_fit_the_segmented_carrier`
/// — он собирает настоящий залп на обоих cap'ах и считает его части.
pub const MAX_WELCOME_CARRIED_BYTES: u64 = 128 * 1024;

/// GROUP-FS F6: MLS Commit — `bin` сериализованного `MlsMessageOut`
/// (`Session::add_member().commit` / `Session::remove_member_by_identity().commit`
/// → `tls_serialize_detached`). Размер сравним с Welcome для small groups
/// (≈ 0.5–2 KiB под `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`).
/// Commit едет всем existing members при Add/Remove/Update (F6 fan-out).
/// Encode в `fields[0xFD]["min:mls_commit"]`.
pub(crate) const MIN_MLS_COMMIT_KEY: &str = "min:mls_commit";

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
pub(crate) const MIN_MLS_LEFT_KEY: &str = "min:mls_left";

/// GROUP-FS F9 S3 (Min-extension): hint от owner'а к удалённому участнику —
/// «вы были удалены из группы». Body — raw `group_id` bytes (cap
/// [`MAX_GROUP_ID_BYTES`]). Зеркало `min:mls_left` с обратной стороны
/// remove-flow. Receive-handler: на `am_member_of(gid)` → mark
/// `previous_membership=true` + drop local entry. SEC-5 strip уже отбросил
/// unverified на уровне `from_parsed`; sender-side forge-protection
/// (отправитель должен быть current member группы) гарантирует, что
/// случайный пир не может «выкинуть» нас одним ack-only-LXMF.
pub(crate) const MIN_MLS_KICKED_KEY: &str = "min:mls_kicked";

/// GROUP-ROLES S6c (Min-extension): signed admin-action блокировки участника
/// группы — этим ключом закрыт F10-admin-block-sync. Синхронизирует блок между узлами
/// поверх signed-meta машины. Форма — msgpack
/// `array[bin group_id, bin target_dest_hash(24), bool blocked]` (`true`=block,
/// `false`=unblock). LWW-ordering = подписанный LXMF-timestamp (как S6a
/// role-конвергенция) ⇒ wire несёт только состояние, не ts. Authz (актор
/// owner/admin) + конвергенция = receive-handler (`node.rs`,
/// `apply_member_block`); этот слой семантику не знает. Verified-only: SEC-5
/// strip в `from_parsed`. `min:` namespace ⇒ python-LXMF игнорит (red-line
/// «wire = RNS/LXMF compat» цел).
pub(crate) const MIN_MEMBER_BLOCK_KEY: &str = "min:member_block";

/// GROUP-FS F10 S4 (Min-extension): QR-invite acceptance — scanner шлёт
/// inviter'у 32-байт token из `min://invite?token=…` QR-кода. Inviter
/// (owner/admin) валидирует token против pending-table сгенерированных
/// им токенов; при match — атомарно consume (one-shot) + triggers
/// AddGroupMember(scanner_source_hash) обычным kp_req flow. Body = `bin`
/// 32 байта; чужая длина ⇒ `None` (forward-compat). SEC-5 strip on
/// !verified — unverified-источнику нельзя инициировать invite-flow.
pub(crate) const MIN_QR_INVITE_KEY: &str = "min:qr_invite";

/// Token-длина для `min:qr_invite` (32B random, генерируется через OsRng
/// в `GroupRegistry::generate_invite_token`). Не путать с MLS init-key —
/// биндинг к KP происходит через token consumption + standard kp_req flow.
pub const QR_INVITE_TOKEN_LEN: usize = 32;

/// DoS-резист cap для `min:mls_commit`, приехавшего ОДНИМ обычным пакетом —
/// зеркало [`MAX_WELCOME_BYTES`] и по той же причине. Потолок носимой формы
/// — [`MAX_COMMIT_CARRIED_BYTES`]. Замер наклона
/// (`probe_welcome_cap_group_size`): ≈82 Б на члена.
pub const MAX_COMMIT_BYTES: u64 = 8192;

/// Зеркало [`MAX_WELCOME_CARRIED_BYTES`] для `min:mls_commit`. Меньше его
/// ровно потому, что Commit растёт медленнее Welcome'а (замер
/// `probe_welcome_cap_group_size`: ≈82 Б на члена против ≈211), и оба
/// обязаны уместиться в один залп.
pub const MAX_COMMIT_CARRIED_BYTES: u64 = 48 * 1024;

/// GROUP-FS F6 S4: Welcome-relay — owner шлёт существующим членам
/// `[target_dest_hash, welcome_bytes, group_id, forwarders]`. Получатель
/// (current-epoch member той же группы), названный в `forwarders`, форвардит
/// `min:mls_welcome` к target_dest_hash.
/// Form: msgpack `array[bin DESTINATION_LEN, bin ≤cap, bin ≤MAX_GROUP_ID_BYTES,
/// bin WELCOME_FORWARDERS·DESTINATION_LEN]` (`fields::parse_welcome_relay_slice`). Forge-protection: relay-payload
/// принимается только от current-epoch member той же группы (group_id →
/// group_registry membership-check).
pub(crate) const MIN_MLS_WELCOME_RELAY_KEY: &str = "min:mls_welcome_relay";

/// TASK-234: how many members the owner names to forward a newcomer's
/// Welcome. Every member forwarding made a join cost the group's size
/// squared on the wire; k named ones make it O(k). The list always holds
/// exactly this many addresses, so the burst stays one length for every
/// recipient whatever the group's size.
pub const WELCOME_FORWARDERS: usize = 3;

/// GROUP-FS F5: MLS application-message — атомарная пара
/// `(group_id_bytes, ciphertext_bytes)`. Encode в
/// `fields[0xFD]["min:mls_app_msg"]` как msgpack `array[bin, bin]`
/// (mirror `min:image` pair-as-array). `ciphertext_bytes` =
/// `tls_serialize_detached` от `MlsMessageOut::PrivateMessage`
/// (`Session::encrypt`). Title/content пустые: plaintext едет ВНУТРИ
/// шифротекста, не наружу. Member-resolution — по `group_id` в
/// `GroupRegistry`; transport-destination = LXMF dest конкретного
/// получателя (fan-out per-member).
pub(crate) const MIN_MLS_APP_MSG_KEY: &str = "min:mls_app_msg";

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

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: сегментация группового
/// мета-трафика (Welcome/Commit/burst), которые за одно сообщение
/// превышают честный RNS MTU 500. Нарезка — на уровне транспорта
/// (node.rs), ПОСЛЕ подписи: каждый фрагмент сам по себе валидное,
/// отдельно проверяемое `min:`-сообщение, поэтому существующий приёмный
/// путь (`parse`/`verify`) не меняется. Wire:
/// `array[bin blob_id(8), uint index, uint total, bin chunk]`.
pub(crate) const MIN_GROUP_META_FRAG_KEY: &str = "min:group_meta_frag";

/// Длина `blob_id` — случайного идентификатора фрагментируемого блоба
/// (различает конкурентные нарезки от одного отправителя).
pub const GROUP_META_FRAG_ID_LEN: usize = 8;

/// DoS-резист cap одного чанка [`MIN_GROUP_META_FRAG_KEY`]. С запасом над
/// реальным бюджетом originator-пакета (`min_packet::mtu::ORIGINATOR_WIRE_MAX`
/// = 475 Б минус заголовок/конверт/LXMF-обвязка этого же поля): отправитель
/// режет ощутимо меньше, cap здесь — защита декодера от adversarial-
/// огромного значения, не бюджет отправителя.
pub const MAX_GROUP_META_FRAG_CHUNK_BYTES: u64 = 512;

/// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: the most parts one
/// [`MIN_GROUP_META_FRAG_KEY`] cut may declare, parity included.
///
/// `index`/`total` are msgpack `uint` on the wire and always were; the old
/// `u8` in the types capped a cut at 255 parts and, as a side effect, capped
/// what a stranger could make the reassembler allocate for one cut. This
/// constant is that bound named, so widening the type to `u16` does not
/// silently raise it to 65 535. Decode refuses a larger `total`, encode
/// mirrors it. The aggregate budget across cuts lives in the reassembler
/// (`group_session.rs`).
pub const MAX_GROUP_META_FRAG_PARTS: u16 = 1024;

/// Cap длины цитаты при ENCODE (символы, char-safe — не рвём UTF-8).
/// UX: достаточно для превью; защита от раздувания wire.
pub(crate) const MAX_REPLY_CHARS: usize = 120;

/// Cap при DECODE (байты declared-len): str длиннее ⇒ значение
/// пропускается (`skip_value`), reply=None — НЕ аллоцируем мегабайты
/// по злонамеренному отправителю (DoS-резист, цель п.8). 120 char ×
/// ≤4 байта UTF-8 = 480 → округлили вверх.
pub(crate) const MAX_REPLY_BYTES: u64 = 512;

/// MSGR-REACT: cap символов emoji при ENCODE/DECODE (char-safe). 8
/// codepoints покрывает single emoji + ZWJ-семейные (флаги/family до
/// ~7 ZWJ-склеек). Длиннее ⇒ значение игнорируется (parse не падает).
pub(crate) const MAX_REACT_EMOJI_CHARS: usize = 8;

/// MSGR-REACT: cap байт UTF-8 emoji при DECODE (declared-len gate). 8
/// codepoints × ≤4 байта = 32 → round-up. ZWJ-family-emoji ~24B на
/// практике (Unicode 15). Adversarial гигабайт ⇒ skip + None.
pub(crate) const MAX_REACT_EMOJI_BYTES: u64 = 32;

/// Защита от adversarial глубоко-вложенного msgpack в `skip_value`
/// (forward-compat decode): превышение ⇒ малформенно ⇒ ttl=None, но
/// `parse()` НЕ падает (DoS-резист, цель п.8).
pub(crate) const MAX_SKIP_DEPTH: u32 = 32;

/// Арность payload'а ПОД ПОДПИСЬЮ: `[timestamp, title, content, fields]`
/// (`LXMF/LXMessage.py:359`). Ровно эти элементы попадают в `hashed_part`.
pub(crate) const SIGNED_PAYLOAD_ARITY: u32 = 4;

/// Арность payload'а НА ПРОВОДЕ, когда отправитель приложил message-stamp:
/// `payload.append(stamp)` уже ПОСЛЕ подписи (`LXMF/LXMessage.py:368-370`).
pub(crate) const STAMPED_PAYLOAD_ARITY: u32 = 5;

/// DoS-резист cap для одного bin/str поля в `read_bin_or_str`.
/// Bin32/Str32 с untrusted wire-len аллоцируют до 4 GiB без этой защиты.
/// 512 KiB — разумный верхний предел для любого поля LXMF-payload.
pub(crate) const MAX_BIN_OR_STR_BYTES: u32 = 524_288;

/// DoS-резист cap для `title` в LXMF-payload (декодирование).
pub const MAX_TITLE_BYTES: u32 = 1_024;

/// DoS-резист cap для `content` в LXMF-payload (декодирование).
pub const MAX_CONTENT_BYTES: u32 = 262_144;

/// DoS-резист cap для числа элементов одного Array16/32 или Map16/32
/// в `skip_value` (плоская итерация; depth-guard не закрывает flat loop).
pub(crate) const MAX_SKIP_ELEMENTS: u64 = 65_536;

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: meta key of an invite blob a roster
/// owner pushes straight to a known contact instead of a QR code or share
/// link. Value = `bin`, the `MRI1` output of
/// `min_store::roster_invite::sign_invite`, self-verifying (owner identity and
/// signature inside the blob). The receiver runs `parse_invite` and asks the
/// user; receipt never mutates the store. SEC-5 strips it for an unverified
/// sender (mirror `min:qr_invite`).
pub(crate) const MIN_ROST_INVITE_KEY: &str = "min:rost_inv";

/// DoS cap for `min:rost_inv`. The largest invite blob is
/// `HEADER_LEN(2031) + MAX_NAME_LEN(256) + SIG_LEN(64)` = 2351 B
/// (`min_store::roster_invite`); rounded up for headroom. min-node guards the
/// pair with a longest-name invite that must survive build and parse.
pub const MAX_ROSTER_INVITE_BYTES: u64 = 2560;

/// `GROUP-CONTROL-NO-APPLY-ACK` (Min-extension): a member confirms it
/// decrypted and applied a Welcome or Commit, unicast straight back to
/// whoever delivered that Welcome/Commit — not the group owner separately,
/// not the whole group (decision 2026-09-14, "receiver = only the
/// issuer"). Form — msgpack `array[bin group_id, uint epoch]`. Carries
/// exactly `applied, epoch=N` and nothing else (privacy review 2026-09-14:
/// no extra telemetry beyond what the retry queue needs to clear one
/// target's entry). `min:` namespace ⇒ python-LXMF ignores it.
pub(crate) const MIN_GROUP_ACK_KEY: &str = "min:group_ack";

/// TASK-170 §5: group messages sent one peer outside MLS, over the PQ
/// pair (`crate::group_catchup`). `min:` namespace ⇒ python-LXMF ignores it.
pub(crate) const MIN_GROUP_CATCHUP_KEY: &str = "min:group_catchup";

/// TASK-220: a member names the group messages it can never open, back to
/// the member that carried them (`crate::group_nack`). `min:` namespace ⇒
/// python-LXMF ignores it.
pub(crate) const MIN_GROUP_NACK_KEY: &str = "min:group_nack";
