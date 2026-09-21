//! Разбор payload'а и извлечение Min-расширений из `fields[0xFD]`.

use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// `GROUP-SIZE-CEILING-IS-SILENT`: какие потолки этот разбор предлагает двум
/// MLS-полям управления.
///
/// Не константа, потому что потолок зависит от НОСИТЕЛЯ, а не от поля:
/// одиночный пакет стоит отправителю один `encrypt`, склейка фрагментов и
/// Resource поверх Link'а — заметно дороже и ограничены собственными
/// приёмными потолками. Остальные поля потолок не меняют: у них нет
/// носителя, который платил бы за вход.
#[derive(Clone, Copy)]
pub(crate) struct GroupMetaCaps {
    pub(crate) welcome: u64,
    pub(crate) commit: u64,
}

impl GroupMetaCaps {
    /// Сообщение пришло одним обычным пакетом — потолки DoS-резиста.
    pub(crate) const SINGLE_PACKET: Self = Self {
        welcome: MAX_WELCOME_BYTES,
        commit: MAX_COMMIT_BYTES,
    };
    /// Сообщение собрано носителем: склейка `min:group_meta_frag` либо
    /// Resource поверх поднятого Link'а.
    pub(crate) const CARRIED: Self = Self {
        welcome: MAX_WELCOME_CARRIED_BYTES,
        commit: MAX_COMMIT_CARRIED_BYTES,
    };
}

/// Min-расширения из `fields[0xFD]` (RORO, толерантный forward-compat).
#[derive(Default)]
pub(crate) struct MinFields {
    pub(crate) ttl_secs: Option<u32>,
    pub(crate) reply_quote: Option<String>,
    pub(crate) image: Option<(String, Vec<u8>)>,
    pub(crate) files: Vec<(String, Vec<u8>)>,
    /// Сколько вложений отправитель приложил, а разбор не отдал.
    pub(crate) attachments_dropped: u32,
    /// MSGR-DELIVERY: хэш подтверждаемого сообщения (`min:ack`).
    pub(crate) delivery_ack: Option<[u8; DELIVERY_ACK_LEN]>,
    pub(crate) read_to: Option<f64>,
    pub(crate) reaction: Option<ReactionRef>,
    pub(crate) channel_id: Option<String>,
    pub(crate) edit_ref: Option<EditRef>,
    pub(crate) delete_target_ts: Option<f64>,
    pub(crate) relayed_from: Option<String>,
    pub(crate) typing: bool,
    pub(crate) roster_leave: Option<String>,
    pub(crate) roster_remove: Option<RosterRemoveRef>,
    /// `ONBOARD-3`: подпись владельца из invite-blob (`min:rost_join`).
    pub(crate) roster_join_sig: Option<[u8; ROSTER_JOIN_SIG_LEN]>,
    pub(crate) kp_request: bool,
    pub(crate) kp_response: Option<Vec<u8>>,
    pub(crate) mls_welcome: Option<Vec<u8>>,
    pub(crate) mls_commit: Option<Vec<u8>>,
    pub(crate) group_msg: Option<GroupMessageRef>,
    pub(crate) welcome_relay: Option<WelcomeRelayRef>,
    pub(crate) mls_left: Option<Vec<u8>>,
    pub(crate) mls_kicked: Option<Vec<u8>>,
    pub(crate) qr_invite_token: Option<Vec<u8>>,
    pub(crate) noss: Option<bool>,
    pub(crate) nofwd: Option<bool>,
    pub(crate) avatar: Option<Vec<u8>>,
    pub(crate) ss_taken: bool,
    pub(crate) role_change: Option<RoleChangeRef>,
    pub(crate) member_block: Option<MemberBlockRef>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: один фрагмент нарезки
    /// (`min:group_meta_frag`).
    pub(crate) group_meta_frag: Option<GroupMetaFragRef>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: invite blob pushed by a roster
    /// owner (`min:rost_inv`).
    pub(crate) roster_invite_blob: Option<Vec<u8>>,
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2: an admin's role certificate
    /// delivered by the group owner's node (`min:role_cert`).
    pub(crate) role_cert: Option<RoleCertRef>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: a member's confirmation that it applied
    /// a Welcome/Commit at some epoch (`min:group_ack`).
    pub(crate) group_ack: Option<GroupAckRef>,
}

/// Разобранный payload (RORO — вместо «очень сложного» tuple).
pub(crate) struct DecodedPayload {
    pub(crate) timestamp: f64,
    pub(crate) title: Vec<u8>,
    pub(crate) content: Vec<u8>,
    pub(crate) fields: MinFields,
}

/// Декодирование msgpack-payload `[timestamp, title, content, fields, …]`.
/// `fields` парсится **толерантно** (E2/MSGR-REPLY): извлекаем только
/// `0xFD → {"min:ttl_s":uint, "min:reply":str}`; чужие поля/типы/битьё
/// ⇒ соответствующее поле `None`, но НЕ ошибка (forward-compat: чужой
/// LXMF-клиент с FIELD_TELEMETRY и т.п. рядом не должен ронять приём).
/// Опциональный stamp (`[4]`) игнор.
pub(crate) fn decode_payload(
    payload: &[u8],
    caps: GroupMetaCaps,
) -> Result<DecodedPayload, LxmfError> {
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
    let fields = decode_min_fields(&mut cursor, caps);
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
pub(crate) fn decode_min_fields(cursor: &mut Cursor<&[u8]>, caps: GroupMetaCaps) -> MinFields {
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
            // Functional record update вместо 29 строк `out.X = m.X`:
            // `extract_min_fields` не трогает image/files (они ставятся только
            // в ветках 0x06/0x05 ниже), поэтому перенос всех остальных полей
            // разом эквивалентен — и пропуск поля перестаёт быть возможным
            // молча, его ловит компилятор.
            out = MinFields {
                image: out.image,
                files: out.files,
                attachments_dropped: out.attachments_dropped,
                ..extract_min_fields(slice, caps)
            };
        } else if key == u64::from(FIELD_IMAGE) {
            // Поле 0x06 на проводе было; ничего не отдали ⇒ это потеря, а не
            // «картинки не приложили». См. `MinFields::attachments_dropped`.
            match parse_image_field(slice) {
                Some(image) => out.image = Some(image),
                None => out.attachments_dropped += 1,
            }
        } else if key == u64::from(FIELD_FILE_ATTACHMENTS) {
            let ParsedFiles { files, dropped } = parse_files_field(slice);
            out.files = files;
            out.attachments_dropped += dropped;
        }
    }
    out
}

/// `fields[0x06]` = `[type:str, bytes]` → `(type, bytes)`. Любой
/// структурный сбой ⇒ `None` (parse НЕ падает; forward-compat).
pub(crate) fn parse_image_field(bytes: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let itype = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    let idata = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    Some((String::from_utf8(itype).ok()?, idata))
}

/// Разбор `fields[0x05]` (RORO): что доехало и сколько записей **не**
/// доехало. Второе поле существует затем, чтобы отказ был выразим —
/// см. [`LxmfMessage::attachments_dropped`].
pub(crate) struct ParsedFiles {
    pub(crate) files: Vec<(String, Vec<u8>)>,
    pub(crate) dropped: u32,
}

/// `fields[0x05]` = `[[fname:str, bytes], …]` → `Vec<(fname, bytes)>`.
/// Толерантно: битый элемент прерывает разбор (возвращаем собранное).
/// Прерванный хвост при этом **сосчитан**: раньше вложение за капом
/// [`MAX_BIN_OR_STR_BYTES`] исчезало без единого следа.
pub(crate) fn parse_files_field(bytes: &[u8]) -> ParsedFiles {
    let mut files = Vec::new();
    let mut c = Cursor::new(bytes);
    let Ok(n) = rmp::decode::read_array_len(&mut c) else {
        // Заголовок массива не читается ⇒ сколько записей приложил
        // отправитель, неизвестно; но поле 0x05 на проводе было, то есть
        // приложил хотя бы одну.
        return ParsedFiles { files, dropped: 1 };
    };
    // `files.len() <= n` по построению (не более одного push за итерацию),
    // поэтому разность — это ровно объявленный, но не отданный хвост.
    let give_up = |files: Vec<(String, Vec<u8>)>| {
        let dropped = n - files.len() as u32;
        ParsedFiles { files, dropped }
    };
    for _ in 0..n {
        if rmp::decode::read_array_len(&mut c).ok() != Some(2) {
            return give_up(files);
        }
        let Ok(name) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return give_up(files);
        };
        let Ok(data) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return give_up(files);
        };
        let Ok(name) = String::from_utf8(name) else {
            return give_up(files);
        };
        files.push((name, data));
    }
    ParsedFiles { files, dropped: 0 }
}

/// Прочитать длину map-маркера (`fixmap`/`map16`/`map32`), продвинув
/// курсор. Если следующий тип НЕ map — `None`.
pub(crate) fn peek_map_len(cursor: &mut Cursor<&[u8]>) -> Option<u32> {
    rmp::decode::read_map_len(cursor).ok()
}

/// Изолированный толерантный разбор `{ "min:ttl_s":uint,
/// "min:reply":str, … }` (порядок-независим). Любой структурный сбой
/// конкретного значения ⇒ это поле `None` (остальные сохраняются;
/// каждое значение изолировано по span'у — десинк-безопасно).
/// `ttl == 0` ⇒ `None` (выкл, E1b-UI: `received_at+0`=мгнов. истечение).
pub(crate) fn extract_min_fields(bytes: &[u8], caps: GroupMetaCaps) -> MinFields {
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
        if key == MIN_PAD_KEY.as_bytes() {
            // `META-PADDING-POLICY`: набивка — добор длины кадра, а не поле;
            // читать в ней нечего. Ветка стоит ЯВНО, чтобы «ключ не
            // разбирается» было решением, а не пропуском: пропуск здесь
            // молчалив по построению (сообщение разберётся, поля просто не
            // будет), и ровно на это стоит
            // `every_min_key_is_both_written_and_read`.
            continue;
        }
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
        } else if key == MIN_ROST_JOIN_KEY.as_bytes() {
            out.roster_join_sig = parse_roster_join_sig_slice(val);
        } else if key == MIN_KP_REQ_KEY.as_bytes() {
            // GROUP-FS F3: ожидаем boolean true (mirror min:typing).
            // Любой другой тип/значение ⇒ kp_request=false (forward-compat).
            out.kp_request = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_KP_RESP_KEY.as_bytes() {
            out.kp_response = parse_kp_response_slice(val);
        } else if key == MIN_MLS_WELCOME_KEY.as_bytes() {
            out.mls_welcome = parse_welcome_slice(val, caps.welcome);
        } else if key == MIN_MLS_COMMIT_KEY.as_bytes() {
            out.mls_commit = parse_commit_slice(val, caps.commit);
        } else if key == MIN_MLS_APP_MSG_KEY.as_bytes() {
            out.group_msg = parse_group_msg_slice(val);
        } else if key == MIN_MLS_WELCOME_RELAY_KEY.as_bytes() {
            out.welcome_relay = parse_welcome_relay_slice(val, caps.welcome);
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
        } else if key == MIN_GROUP_META_FRAG_KEY.as_bytes() {
            out.group_meta_frag = parse_group_meta_frag_slice(val);
        } else if key == MIN_ROST_INVITE_KEY.as_bytes() {
            out.roster_invite_blob = parse_roster_invite_slice(val);
        } else if key == MIN_ROLE_CERT_KEY.as_bytes() {
            out.role_cert = parse_role_cert_slice(val);
        } else if key == MIN_GROUP_ACK_KEY.as_bytes() {
            out.group_ack = parse_group_ack_slice(val);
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
