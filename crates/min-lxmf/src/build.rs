//! Публичные конструкторы LXMF-сообщений — тонкие обёртки над единым
//! seam'ом [`crate::encode::encode_payload`].

use min_identity::PrivateIdentity;

#[allow(unused_imports)]
use crate::*;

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

/// Сколько кругов итерации набивки допускается. Каждый круг либо попадает в
/// границу бакета, либо перескакивает её на рост msgpack-префикса, и тогда
/// целью становится следующая граница. Границ роста префикса у `bin` две
/// (256, 65536), плюс круг на появление самого ключа ⇒ трёх хватает; восемь
/// стоят с запасом.
const PAD_ROUNDS_MAX: usize = 8;

/// `META-PADDING-POLICY`: сколько байт набивки положить, чтобы длина,
/// которую отдаёт `wire_len`, стала кратна `bucket`.
///
/// **Итерация, а не арифметика**, и это ловушка реализации:
/// msgpack пишет длину `bin`-поля
/// префиксом переменного размера, поэтому «добавить N байт» меняет ИТОГОВУЮ
/// длину не на N. Считать надо по итоговой длине пакета, а не по длине поля.
///
/// `bucket == 0` ⇒ набивка выключена.
fn pad_len_for_bucket(bucket: usize, wire_len: impl Fn(usize) -> usize) -> usize {
    if bucket == 0 {
        return 0;
    }
    let mut pad = 0usize;
    for _ in 0..PAD_ROUNDS_MAX {
        let len = wire_len(pad);
        if len % bucket == 0 {
            return pad;
        }
        pad += len.div_ceil(bucket) * bucket - len;
    }
    debug_assert!(
        wire_len(pad) % bucket == 0,
        "набивка не сошлась за {PAD_ROUNDS_MAX} кругов",
    );
    pad
}

/// `META-PADDING-POLICY`: то же, что [`build_with_attachments`], но итоговая
/// длина wire'а набита до кратности `bucket` байт.
///
/// **Бакет = целый пакет** (решение автора 2026-08-23): вызывающий передаёт
/// `min_packet::mtu::ENCRYPTED_MDU` под single-конвертом либо
/// `min_packet::mtu::LINK_MDU` под Link'ом. Числа приходят снаружи, а не
/// живут здесь: `min-lxmf` про конверт ничего не знает и знать не должен, а
/// величина фрагмента BLE в момент набивки не известна в принципе — набивка
/// end-to-end, фрагментация по-хоповая.
///
/// `bucket == 0` ⇒ вызов байт-идентичен [`build_with_attachments`].
///
/// **Порядок жёсткий: сперва сжать, потом набить.** Здесь он выполняется по
/// построению — `content` приезжает готовым, набивка ставится последней.
/// Обратный порядок бессмыслен: компрессор схлопнул бы набивку обратно.
#[allow(clippy::too_many_arguments)]
pub fn build_with_attachments_padded(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    image: Option<(&str, &[u8])>,
    files: &[(String, Vec<u8>)],
    bucket: usize,
) -> Vec<u8> {
    let payload_with = |pad_len: usize| {
        encode_payload(EncodePayloadArgs {
            timestamp,
            title: b"",
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            pad_len,
            ..Default::default()
        })
    };
    // Подпись длину не двигает (Ed25519 — фиксированные 64 Б), поэтому
    // итерация идёт по payload'у, а подпись ставится один раз.
    let pad_len = pad_len_for_bucket(bucket, |n| HEADER_LEN + payload_with(n).len());
    assemble_signed_wire(source, destination_hash, &payload_with(pad_len))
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

/// `ONBOARD-3` join-wire: empty-meta-msg от вступившего по ссылке к владельцу
/// roster'а — `fields[0xFD]={"min:channel": roster_id_hex,
/// "min:rost_join": invite_sig}`. Владелец пересобирает подписанный payload
/// инвайта из своей же строки roster'а, проверяет подпись и заводит
/// отправителя в `roster_members` — до этого его в фан-ауте постов нет вовсе.
///
/// `invite_sig` — последние [`ROSTER_JOIN_SIG_LEN`] байт invite-blob'а
/// (`min_store::roster_invite::RosterInvite::invite_sig`). SEC-5
/// (`from_parsed`) обнуляет `roster_join_sig` при !verified.
pub fn build_roster_join(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    roster_id_hex: &str,
    invite_sig: &[u8; ROSTER_JOIN_SIG_LEN],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        channel_id_hex: Some(roster_id_hex),
        roster_join_sig: Some(invite_sig),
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

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: empty meta message from a roster
/// owner to a known contact, `fields[0xFD]={"min:rost_inv": invite_blob}`.
/// `invite_blob` is the output of `min_store::roster_invite::sign_invite`
/// (`MRI1`), the very object a QR code or share link carries; only the
/// delivery differs. The receiver runs `parse_invite` and asks the user
/// (accept goes through `NodeApi::roster_accept`, as for a QR invite). SEC-5
/// nulls `roster_invite_blob` for an unverified sender. The node sends it only
/// inside a secure-MLS session (`PQ-BODY-1`), never opportunistically.
pub fn build_roster_invite(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    invite_blob: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        roster_invite_blob: Some(invite_blob),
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

pub(crate) fn build_mls_welcome_inner(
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
        None,
        Some((owner_pubkey, owner_sig)),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_mls_welcome_relay_inner(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    commit_bytes: Option<&[u8]>,
    owner_anchor: Option<(&[u8], &[u8; 64])>,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_commit: commit_bytes,
        welcome_relay: Some((target_dest_hash, welcome_bytes, group_id)),
        welcome_owner_sig: owner_anchor,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// `GROUP-BURST-SORTS-RECIPIENTS`: единый пакет залпа add-member. Тот же
/// `min:mls_welcome_relay`, что и у [`build_mls_welcome_relay_anchored`], но
/// в одном LXMF с `min:mls_commit` — и адресуется он **всем** получателям
/// залпа, включая самого новичка (`target_dest_hash` = его адрес).
///
/// Смысл: пока новичку уезжал `min:mls_welcome`, а каждому старому члену
/// `min:mls_commit` + `min:mls_welcome_relay`, релей на пути сортировал
/// получателей по числу пакетов (1 против 2) и по их длинам. Один и тот же
/// payload всем получателям делает обе величины одинаковыми.
///
/// Получатель различает свою роль по `target_dest_hash`: он мой ⇒ Welcome
/// адресован мне (join, commit игнорируется — он уже учтён в welcome'е);
/// чужой ⇒ я старый член (apply commit + форвард welcome'а к target'у).
#[allow(clippy::too_many_arguments)]
pub fn build_mls_add_burst_anchored(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    commit_bytes: &[u8],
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
        Some(commit_bytes),
        Some((owner_pubkey, owner_sig)),
    )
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

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: один фрагмент опаковой
/// нарезки более крупного, уже подписанного `min:`-сообщения (Welcome/
/// Commit/burst), сделанной на send-стороне node.rs, когда его wire-длина
/// превышает честный originator-бюджет (`min_packet::mtu::ORIGINATOR_WIRE_MAX`
/// = 475 Б на MTU 500). `chunk` — непрозрачный кусок исходного signed-wire;
/// `blob_id` группирует фрагменты одной нарезки, `index`/`total` задают
/// порядок и полноту. Empty content/title (mirror остальных meta-msg).
/// `fields[0xFD]={"min:group_meta_frag": [blob_id, index, total, chunk]}`.
/// Приёмник (node.rs `handle_incoming_group_meta`) буферизует по
/// `(source, blob_id)`, а собрав `total` штук — конкатенирует чанки в
/// исходный signed-wire и заново прогоняет его через `parse`/`verify` +
/// диспетчер, поэтому сам приёмный путь для Welcome/Commit/burst не
/// меняется вообще.
pub fn build_group_meta_frag(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    blob_id: &[u8; GROUP_META_FRAG_ID_LEN],
    index: u8,
    total: u8,
    chunk: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_meta_frag: Some((blob_id, index, total, chunk)),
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
