//! Кодирование payload'а: аргументы, стадирование мета-ключей, запись.

#[allow(unused_imports)]
use crate::*;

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
pub(crate) struct EncodePayloadArgs<'a> {
    pub(crate) timestamp: f64,
    pub(crate) title: &'a [u8],
    pub(crate) content: &'a [u8],
    pub(crate) ttl_secs: Option<u32>,
    pub(crate) reply_quote: Option<&'a str>,
    pub(crate) image: Option<(&'a str, &'a [u8])>,
    pub(crate) files: &'a [(String, Vec<u8>)],
    pub(crate) read_to: Option<f64>,
    pub(crate) reaction: Option<(f64, &'a str)>,
    pub(crate) channel_id_hex: Option<&'a str>,
    pub(crate) edit_meta: Option<(f64, &'a str)>,
    pub(crate) delete_target_ts: Option<f64>,
    pub(crate) relayed_from_hex: Option<&'a str>,
    pub(crate) typing: bool,
    pub(crate) roster_leave_hex: Option<&'a str>,
    pub(crate) roster_remove: Option<(&'a str, &'a str)>,
    /// `ONBOARD-3`: подпись владельца из invite-blob. Едет парой с
    /// `channel_id_hex` (roster_id) — без него приёмник не знает, о каком
    /// roster'е просят, и поле игнорируется.
    pub(crate) roster_join_sig: Option<&'a [u8; ROSTER_JOIN_SIG_LEN]>,
    pub(crate) kp_request: bool,
    pub(crate) kp_response: Option<&'a [u8]>,
    pub(crate) mls_welcome: Option<&'a [u8]>,
    pub(crate) mls_commit: Option<&'a [u8]>,
    pub(crate) group_msg: Option<(&'a [u8], &'a [u8])>,
    pub(crate) welcome_relay: Option<(&'a [u8; DESTINATION_LEN], &'a [u8], &'a [u8])>,
    pub(crate) mls_left: Option<&'a [u8]>,
    pub(crate) mls_kicked: Option<&'a [u8]>,
    pub(crate) qr_invite_token: Option<&'a [u8]>,
    pub(crate) noss: Option<bool>,
    /// FWD-POLICY: второй флаг того же policy-сообщения (см. `MIN_NOFWD_KEY`).
    pub(crate) nofwd: Option<bool>,
    /// MSGR-PROFILE: микро-аватар (WebP, ≤ [`MAX_AVATAR_BYTES`]).
    pub(crate) avatar: Option<&'a [u8]>,
    pub(crate) ss_taken: bool,
    /// GROUP-ROLES S2: `(group_id, target_dest_hash, new_role u8)`.
    pub(crate) role_change: Option<(&'a [u8], &'a [u8; DESTINATION_LEN], u8)>,
    /// GROUP-ROLES S6c: `(group_id, target_dest_hash, blocked)`.
    pub(crate) member_block: Option<(&'a [u8], &'a [u8; DESTINATION_LEN], bool)>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `(blob_id, index, total,
    /// chunk)` — один фрагмент нарезки.
    pub(crate) group_meta_frag: Option<(&'a [u8; GROUP_META_FRAG_ID_LEN], u8, u8, &'a [u8])>,
    /// `META-PADDING-POLICY`: сколько байт набивки положить в
    /// [`MIN_PAD_KEY`]. `0` ⇒ ключа нет вовсе, байты payload'а
    /// байт-идентичны прежним (все golden'ы держатся на этом).
    pub(crate) pad_len: usize,
    /// MSGR-DELIVERY: подтверждение доставки — хэш подтверждаемого сообщения.
    pub(crate) delivery_ack: Option<&'a [u8; DELIVERY_ACK_LEN]>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: invite blob (`MRI1`) a roster
    /// owner pushes to a known contact instead of a QR code or share link.
    pub(crate) roster_invite_blob: Option<&'a [u8]>,
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2: `(group_id, cert)` — an
    /// admin's role certificate the group owner's node delivers to that admin.
    pub(crate) role_cert: Option<(&'a [u8], &'a [u8])>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `(group_id, epoch)` — a member's
    /// confirmation that it applied a Welcome/Commit.
    pub(crate) group_ack: Option<(&'a [u8], u64)>,
}

/// Значение мета-ключа `fields[0xFD]` в стадированном виде.
///
/// Инвентарь форм снят с прежней секции записи и покрывает её без остатка:
/// скаляры плюс четыре массивных ключа (`mls_app_msg` — пара;
/// `mls_welcome_relay`, `role_change`, `member_block` — тройки).
pub(crate) enum MetaVal<'a> {
    Uint(u64),
    F64(f64),
    Str(&'a str),
    Bool(bool),
    Bin(&'a [u8]),
    /// Аллоцирует только для четырёх массивных ключей.
    Arr(Vec<MetaVal<'a>>),
}

/// Выписать одно мета-значение. Writer'ы те же, что были на каждом сайте:
/// строки — `write_str` (fixstr, НЕ `write_bin`), бинарь — `write_bin`,
/// целые — minimal-uint.
pub(crate) fn write_meta_val(buf: &mut Vec<u8>, val: &MetaVal) {
    match val {
        MetaVal::Uint(v) => rmp::encode::write_uint(buf, *v)
            .map(|_| ())
            .expect("write uint"),
        MetaVal::F64(v) => rmp::encode::write_f64(buf, *v).expect("write f64"),
        MetaVal::Str(v) => rmp::encode::write_str(buf, v).expect("write str"),
        MetaVal::Bool(v) => rmp::encode::write_bool(buf, *v).expect("write bool"),
        MetaVal::Bin(v) => rmp::encode::write_bin(buf, v).expect("write bin"),
        MetaVal::Arr(items) => {
            rmp::encode::write_array_len(buf, items.len() as u32).expect("write_array_len");
            for it in items {
                write_meta_val(buf, it);
            }
        }
    }
}

pub(crate) fn encode_payload(args: EncodePayloadArgs) -> Vec<u8> {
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
        roster_join_sig,
        kp_request,
        kp_response,
        mls_welcome,
        mls_commit,
        group_msg,
        welcome_relay,
        mls_left,
        mls_kicked,
        qr_invite_token,
        noss,
        nofwd,
        avatar,
        ss_taken,
        role_change,
        member_block,
        delivery_ack,
        group_meta_frag,
        roster_invite_blob,
        role_cert,
        group_ack,
        pad_len,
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
    // GROUP-FS F3: kp_response — cap при encode'е (mirror cap при decode'е).
    // Слишком большой KP ⇒ молча не выписываем поле (sender path для
    // больших KP должен использовать Resource-over-Link, не custom-meta).
    let kp_resp: Option<&[u8]> = kp_response.filter(|b| (b.len() as u64) <= MAX_KP_RESP_BYTES);
    // GROUP-FS F4 / F6: mls_welcome и mls_commit пишутся как дали.
    // `GROUP-SIZE-CEILING-IS-SILENT`: размерный cap стоял ЗДЕСЬ и вырезал
    // поле молча — отправитель получал валидный пустой meta-LXMF и не мог
    // отличить его от отправленного приглашения. Теперь длину меряет
    // единственный владелец правила (`check_welcome_len`/`check_commit_len`
    // в `build.rs`), и превышение — названный отказ, а не тишина.
    let welcome: Option<&[u8]> = mls_welcome;
    let commit: Option<&[u8]> = mls_commit;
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
    // group_id). target длина гарантирована типом; group_id cap
    // MAX_GROUP_ID_BYTES; gid пустой ⇒ невалидно. Длину welcome'а этот
    // предикат больше НЕ решает (`GROUP-SIZE-CEILING-IS-SILENT`): её меряет
    // `check_welcome_len` и отвечает отказом, а не вырезанным полем.
    let relay: Option<(&[u8; DESTINATION_LEN], &[u8], &[u8])> =
        welcome_relay.filter(|(_, w, g)| {
            !w.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES && !g.is_empty()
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
    // MSGR-PROFILE: единственное из мета-полей, чей предикат был написан
    // дважды — в счётчике и в блоке записи. Свёрнут в локаль, как остальные 28.
    let av: Option<&[u8]> = avatar.filter(|a| a.len() <= MAX_AVATAR_BYTES);
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: cap чанка при encode'е
    // (mirror cap при decode'е) + структурная валидность (index<total,
    // total>=1, чанк непустой) — mirror decode-side гейта.
    let frag: Option<(&[u8; GROUP_META_FRAG_ID_LEN], u8, u8, &[u8])> =
        group_meta_frag.filter(|(_, index, total, chunk)| {
            *total > 0
                && index < total
                && !chunk.is_empty()
                && (chunk.len() as u64) <= MAX_GROUP_META_FRAG_CHUNK_BYTES
        });
    // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: non-empty and capped on encode,
    // mirroring the cap on decode.
    let rost_invite: Option<&[u8]> =
        roster_invite_blob.filter(|b| !b.is_empty() && (b.len() as u64) <= MAX_ROSTER_INVITE_BYTES);
    // M2 role certificate: group id non-empty and capped, certificate exactly
    // ROLE_CERT_LEN, mirroring decode.
    let role_cert: Option<(&[u8], &[u8])> = role_cert.filter(|(g, c)| {
        !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES && c.len() == ROLE_CERT_LEN
    });
    // GROUP-CONTROL-NO-APPLY-ACK: group id non-empty and capped, mirroring
    // decode. `epoch` is any `u64` — no structural constraint to mirror.
    let group_ack: Option<(&[u8], u64)> =
        group_ack.filter(|(g, _)| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // Мета-записи стадируются в список В ТОМ ЖЕ порядке, в котором писались
    // раньше, и длина берётся из него. До этого каждое из 32 расширений жило
    // в функции трижды: фильтр-локаль, слагаемое в сумме на 29 членов и блок
    // записи. Сумма обязана была совпадать с числом фактических записей —
    // ручной инвариант, который теперь гарантирован конструкцией.
    //
    // Порядок — red-line: он зафиксирован golden-байтами, и каждый ключ
    // добавлялся В КОНЕЦ, чтобы прежние комбинации оставались байт-идентичны.
    let mut meta: Vec<(&str, MetaVal)> = Vec::new();
    if let Some(t) = ttl {
        meta.push((MIN_TTL_KEY, MetaVal::Uint(u64::from(t))));
    }
    if let Some(r) = reply.as_deref() {
        meta.push((MIN_REPLY_KEY, MetaVal::Str(r)));
    }
    if let Some(rt) = read_to {
        meta.push((MIN_READ_TO_KEY, MetaVal::F64(rt)));
    }
    if let Some((rt, ref re)) = react {
        meta.push((MIN_REACT_TS_KEY, MetaVal::F64(rt)));
        meta.push((MIN_REACT_EMOJI_KEY, MetaVal::Str(re)));
    }
    if let Some(c) = channel {
        meta.push((MIN_CHANNEL_KEY, MetaVal::Str(c)));
    }
    if let Some((t, c)) = edit {
        meta.push((MIN_EDIT_TS_KEY, MetaVal::F64(t)));
        meta.push((MIN_EDIT_CONTENT_KEY, MetaVal::Str(c)));
    }
    if let Some(t) = delete {
        meta.push((MIN_DELETE_TS_KEY, MetaVal::F64(t)));
    }
    if let Some(r) = rel_from {
        meta.push((MIN_REL_FROM_KEY, MetaVal::Str(r)));
    }
    if typing {
        meta.push((MIN_TYPING_KEY, MetaVal::Bool(true)));
    }
    if let Some(r) = rost_leave {
        meta.push((MIN_ROST_LEAVE_KEY, MetaVal::Str(r)));
    }
    if let Some((r, m)) = rost_remove {
        meta.push((MIN_ROST_REM_R_KEY, MetaVal::Str(r)));
        meta.push((MIN_ROST_REM_M_KEY, MetaVal::Str(m)));
    }
    // `ONBOARD-3`: join-request выписывается ТОЛЬКО вместе с валидной
    // channel-меткой. Одинокая подпись адресует ноль roster'ов, а на приёме
    // выглядела бы полем, которое «просто не сработало»; здесь она не
    // выписывается вовсе (mirror atomic-пары rost_remove).
    if let (Some(sig), Some(_)) = (roster_join_sig, channel) {
        meta.push((MIN_ROST_JOIN_KEY, MetaVal::Bin(&sig[..])));
    }
    if kp_request {
        meta.push((MIN_KP_REQ_KEY, MetaVal::Bool(true)));
    }
    if let Some(kp) = kp_resp {
        meta.push((MIN_KP_RESP_KEY, MetaVal::Bin(kp)));
    }
    if let Some(w) = welcome {
        meta.push((MIN_MLS_WELCOME_KEY, MetaVal::Bin(w)));
    }
    if let Some((gid, ct)) = app_msg {
        meta.push((
            MIN_MLS_APP_MSG_KEY,
            MetaVal::Arr(vec![MetaVal::Bin(gid), MetaVal::Bin(ct)]),
        ));
    }
    if let Some(c) = commit {
        meta.push((MIN_MLS_COMMIT_KEY, MetaVal::Bin(c)));
    }
    if let Some((target, w, g)) = relay {
        meta.push((
            MIN_MLS_WELCOME_RELAY_KEY,
            MetaVal::Arr(vec![MetaVal::Bin(target), MetaVal::Bin(w), MetaVal::Bin(g)]),
        ));
    }
    if let Some(g) = left {
        meta.push((MIN_MLS_LEFT_KEY, MetaVal::Bin(g)));
    }
    if let Some(g) = kicked {
        meta.push((MIN_MLS_KICKED_KEY, MetaVal::Bin(g)));
    }
    if let Some(t) = qr_tok {
        meta.push((MIN_QR_INVITE_KEY, MetaVal::Bin(t)));
    }
    if let Some(b) = noss {
        meta.push((MIN_NOSS_KEY, MetaVal::Bool(b)));
    }
    if ss_taken {
        meta.push((MIN_SS_TAKEN_KEY, MetaVal::Bool(true)));
    }
    if let Some((g, target, role)) = role_chg {
        meta.push((
            MIN_ROLE_CHANGE_KEY,
            MetaVal::Arr(vec![
                MetaVal::Bin(g),
                MetaVal::Bin(target),
                MetaVal::Uint(u64::from(role)),
            ]),
        ));
    }
    if let Some((g, target, blocked)) = mb_chg {
        meta.push((
            MIN_MEMBER_BLOCK_KEY,
            MetaVal::Arr(vec![
                MetaVal::Bin(g),
                MetaVal::Bin(target),
                MetaVal::Bool(blocked),
            ]),
        ));
    }
    if let Some(h) = delivery_ack {
        meta.push((MIN_ACK_KEY, MetaVal::Bin(h)));
    }
    if let Some(b) = nofwd {
        meta.push((MIN_NOFWD_KEY, MetaVal::Bool(b)));
    }
    if let Some(a) = av {
        meta.push((MIN_AVATAR_KEY, MetaVal::Bin(a)));
    }
    if let Some((blob_id, index, total, chunk)) = frag {
        meta.push((
            MIN_GROUP_META_FRAG_KEY,
            MetaVal::Arr(vec![
                MetaVal::Bin(blob_id),
                MetaVal::Uint(u64::from(index)),
                MetaVal::Uint(u64::from(total)),
                MetaVal::Bin(chunk),
            ]),
        ));
    }
    if let Some(b) = rost_invite {
        meta.push((MIN_ROST_INVITE_KEY, MetaVal::Bin(b)));
    }
    if let Some((group_id, cert)) = role_cert {
        meta.push((
            MIN_ROLE_CERT_KEY,
            MetaVal::Arr(vec![MetaVal::Bin(group_id), MetaVal::Bin(cert)]),
        ));
    }
    if let Some((group_id, epoch)) = group_ack {
        meta.push((
            MIN_GROUP_ACK_KEY,
            MetaVal::Arr(vec![MetaVal::Bin(group_id), MetaVal::Uint(epoch)]),
        ));
    }
    // `META-PADDING-POLICY`: набивка — ПОСЛЕДНИЙ ключ. Тогда сообщение без
    // набивки байт-идентично прежнему, и ни один golden не сдвигается.
    let padding = vec![0u8; pad_len];
    if pad_len > 0 {
        meta.push((MIN_PAD_KEY, MetaVal::Bin(&padding)));
    }

    let has_files = !files.is_empty();
    let has_image = image.is_some();
    // fields-map count = присутствующие field-id (0x05/0x06/0xFD).
    let fields_count = u32::from(has_files) + u32::from(has_image) + u32::from(!meta.is_empty());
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
    if !meta.is_empty() {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_CUSTOM_META)).expect("write 0xFD key");
        rmp::encode::write_map_len(&mut buf, meta.len() as u32).expect("write_map_len meta");
        for (key, val) in &meta {
            rmp::encode::write_str(&mut buf, key).expect("write min:-key");
            write_meta_val(&mut buf, val);
        }
    }
    buf
}
