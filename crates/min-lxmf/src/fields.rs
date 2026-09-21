//! Парсеры отдельных значений `min:`-ключей.

use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// Общее тело парсеров hex-строк фиксированной длины: declared-span гейт →
/// [`read_bin_or_str`] → точная длина → ASCII-hex алфавит.
///
/// `max_span` передаётся, а не выводится из `expect_len`: у четырёх сайтов
/// гейты исторически разные (64/192/96), и доказать их взаимозаменяемость
/// дешевле не вышло, чем просто сохранить каждый.
pub(crate) fn parse_fixed_hex_slice(
    bytes: &[u8],
    max_span: u64,
    expect_len: usize,
) -> Option<String> {
    if bytes.len() as u64 > max_span {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != expect_len {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s)
}

/// Общее тело парсеров msgpack-bin ровно `N` байт: declared-span гейт
/// (`N + 8` — значение плюс msgpack-bin заголовок) → чтение → точная длина.
pub(crate) fn parse_fixed_bin<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() as u64 > N as u64 + 8 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Some(out)
}

/// GROUP-leave/remove-wire: msgpack-str → roster_id_hex (32 char hex).
/// Невалидный hex/длина ⇒ `None` (forward-compat, как `parse_rel_from_slice`).
pub(crate) fn parse_roster_id_hex_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 64, ROSTER_ID_HEX_LEN)
}

/// GROUP-remove-wire: msgpack-str → member_identity_hex (128 char hex).
/// Невалидный hex/длина ⇒ `None` (forward-compat).
pub(crate) fn parse_member_identity_hex_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 192, MEMBER_IDENTITY_HEX_LEN)
}

/// MSGR-GROUP G-S1: msgpack-str слайс → relayed_from hex (Ed25519 pubkey).
/// Принимаем строго [`REL_FROM_HEX_LEN`] ASCII-hex символов.
pub(crate) fn parse_rel_from_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 96, REL_FROM_HEX_LEN)
}

/// MSGR-EDITDEL: msgpack-str слайс → capped UTF-8 edit-content. Declared-
/// span gate (+headroom) + raw-len gate (вход в [`MAX_EDIT_CONTENT_BYTES`]) +
/// UTF-8 validity. Невалидный → `None` (forward-compat — поле дропается,
/// edit-pair тогда невалиден атомарно).
pub(crate) fn parse_capped_edit_content(bytes: &[u8]) -> Option<String> {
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
pub(crate) fn parse_bool_slice(bytes: &[u8]) -> Option<bool> {
    let mut c = Cursor::new(bytes);
    rmp::decode::read_bool(&mut c).ok()
}

/// Общий DoS-резист парсер msgpack-bin/str слайса с cap'ом собранной длины.
/// Declared-span gate (`bytes.len() > cap + 16` — раннее отсеивание
/// adversarial blob'а до аллокации по злонамеренной длине) + raw-len gate
/// в `cap`. `reject_empty=true` ⇒ пустой результат → `None` (group_id-путь).
/// Любой структурный сбой / переразмер ⇒ `None` (forward-compat). Единый
/// helper для 5 `parse_*_slice` с идентичным телом (различие — cap + empty).
pub(crate) fn parse_capped_bin(bytes: &[u8], cap: u64, reject_empty: bool) -> Option<Vec<u8>> {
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
pub(crate) fn parse_kp_response_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_KP_RESP_BYTES, false)
}

/// MSGR-DELIVERY: msgpack-bin слайс → хэш подтверждаемого сообщения.
/// Длина ровно [`DELIVERY_ACK_LEN`]; иное ⇒ `None` (forward-compat/fuzz).
pub(crate) fn parse_delivery_ack_slice(bytes: &[u8]) -> Option<[u8; DELIVERY_ACK_LEN]> {
    parse_fixed_bin::<DELIVERY_ACK_LEN>(bytes)
}

/// GROUP-FS F4: msgpack-bin слайс → MLS Welcome bytes. `cap` приходит от
/// разбора (`GroupMetaCaps`), а не берётся константой:
/// `GROUP-SIZE-CEILING-IS-SILENT` даёт одному и тому же полю разный потолок
/// в зависимости от того, каким носителем сообщение приехало.
pub(crate) fn parse_welcome_slice(bytes: &[u8], cap: u64) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, cap, false)
}

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: msgpack-bin slice → invite blob
/// (`MRI1`) bytes, capped at [`MAX_ROSTER_INVITE_BYTES`]. The content is not
/// parsed or verified here; the caller runs
/// `min_store::roster_invite::parse_invite` (min-lxmf does not depend on
/// min-store).
pub(crate) fn parse_roster_invite_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_ROSTER_INVITE_BYTES, true)
}

/// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2: `[bin group_id, bin cert]` →
/// [`RoleCertRef`]. Any structural fault ⇒ `None` (forward-compat, parse does
/// not fail). `group_id` non-empty ≤ [`MAX_GROUP_ID_BYTES`]; the certificate
/// exactly [`ROLE_CERT_LEN`] bytes.
pub(crate) fn parse_role_cert_slice(bytes: &[u8]) -> Option<RoleCertRef> {
    // declared-span gate (group_id + certificate + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + ROLE_CERT_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let cert = read_exact_bin::<ROLE_CERT_LEN>(&mut c)?;
    Some(RoleCertRef { group_id, cert })
}

/// `GROUP-CONTROL-NO-APPLY-ACK`: `[bin group_id, uint epoch]` →
/// [`GroupAckRef`]. Any structural fault ⇒ `None` (forward-compat, parse
/// does not fail). `group_id` non-empty ≤ [`MAX_GROUP_ID_BYTES`]; `epoch`
/// any `u64`.
pub(crate) fn parse_group_ack_slice(bytes: &[u8]) -> Option<GroupAckRef> {
    // declared-span gate (group_id + epoch uint + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let epoch = rmp::decode::read_int::<u64, _>(&mut c).ok()?;
    Some(GroupAckRef { group_id, epoch })
}

/// GROUP-FS F6: msgpack-bin слайс → MLS Commit bytes. `cap` — как у
/// [`parse_welcome_slice`], от носителя.
pub(crate) fn parse_commit_slice(bytes: &[u8], cap: u64) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, cap, false)
}

/// GROUP-FS F8 S2: bin → group_id. Forward-compat: пустой / overlong ⇒
/// `None` (не ломаем receive). Cap зеркалит [`MAX_GROUP_ID_BYTES`].
pub(crate) fn parse_mls_left_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_GROUP_ID_BYTES, true)
}

/// GROUP-FS F9 S3: зеркало [`parse_mls_left_slice`] для `min:mls_kicked`.
/// Тот же контракт (raw group_id bytes, cap [`MAX_GROUP_ID_BYTES`],
/// forward-compat, непустой).
pub(crate) fn parse_mls_kicked_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_GROUP_ID_BYTES, true)
}

/// Прочитать из курсора msgpack-bin/str, непустой и не длиннее `cap`.
///
/// Общий шаг четырёх групповых парсеров (`role_change`, `member_block`,
/// `group_msg`, `welcome_relay`): у всех `group_id`/`ciphertext`/`welcome`
/// читаются ровно так. Порядок полей у них РАЗНЫЙ, поэтому общий «пролог»
/// им не подходит — общими оказались именно эти два примитива.
pub(crate) fn read_capped_nonempty(c: &mut Cursor<&[u8]>, cap: u64) -> Option<Vec<u8>> {
    let v = read_bin_or_str(c, MAX_BIN_OR_STR_BYTES).ok()?;
    if v.is_empty() || (v.len() as u64) > cap {
        return None;
    }
    Some(v)
}

/// Прочитать из курсора msgpack-bin/str ровно `N` байт в массив.
pub(crate) fn read_exact_bin<const N: usize>(c: &mut Cursor<&[u8]>) -> Option<[u8; N]> {
    let raw = read_bin_or_str(c, MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Some(out)
}

/// GROUP-ROLES S2: `[bin group_id, bin target_dest_hash(24), uint new_role]`
/// → [`RoleChangeRef`]. Любой структурный сбой ⇒ `None` (forward-compat,
/// parse не падает). Cap'ы: `group_id` непустой ≤ [`MAX_GROUP_ID_BYTES`];
/// `target` ровно [`DESTINATION_LEN`] байт; `new_role` влезает в `u8`
/// (uint вне 0..=255 / отрицательный ⇒ `None`). **`new_role` НЕ валидируется
/// по `Role`** — codec не знает семантику; reserved/неизвестный байт проходит,
/// fail-closed на S3 (`Role::from_u8`).
pub(crate) fn parse_role_change_slice(bytes: &[u8]) -> Option<RoleChangeRef> {
    // declared-span gate (group_id + target + role uint + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + DESTINATION_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let target_dest_hash = read_exact_bin::<DESTINATION_LEN>(&mut c)?;
    let new_role = u8::try_from(rmp::decode::read_int::<u64, _>(&mut c).ok()?).ok()?;
    Some(RoleChangeRef {
        group_id,
        target_dest_hash,
        new_role,
    })
}

/// GROUP-ROLES S6c: `[bin group_id, bin target_dest_hash(24), bool blocked]`
/// → [`MemberBlockRef`]. Любой структурный сбой ⇒ `None` (forward-compat,
/// parse не падает). Cap'ы: `group_id` непустой ≤ [`MAX_GROUP_ID_BYTES`];
/// `target` ровно [`DESTINATION_LEN`] байт; `blocked` — строго msgpack bool
/// (не bool ⇒ `None`). Семантику (authz/LWW) проверяет receive-handler.
pub(crate) fn parse_member_block_slice(bytes: &[u8]) -> Option<MemberBlockRef> {
    // declared-span gate (group_id + target + bool + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + DESTINATION_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let target_dest_hash = read_exact_bin::<DESTINATION_LEN>(&mut c)?;
    let blocked = rmp::decode::read_bool(&mut c).ok()?;
    Some(MemberBlockRef {
        group_id,
        target_dest_hash,
        blocked,
    })
}

/// GROUP-FS F10 S4: bin → 32-байт QR-invite token. Длина ≠
/// [`QR_INVITE_TOKEN_LEN`] ⇒ `None` (forward-compat: parse не падает).
/// Strict 32-байт (mirror плану «token проверяет KP init-key одноразовость»
/// — token имеет фиксированную форму, consume в pending-table).
pub(crate) fn parse_qr_invite_slice(bytes: &[u8]) -> Option<Vec<u8>> {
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

/// `ONBOARD-3`: bin → 64-байт подпись владельца из invite-blob. Длина ≠
/// [`ROSTER_JOIN_SIG_LEN`] ⇒ `None` (forward-compat: parse не падает).
/// Strict-длина здесь не украшение — короче/длиннее верификатору подать
/// нечего, а `copy_from_slice` на несовпадающей длине паникует.
pub(crate) fn parse_roster_join_sig_slice(bytes: &[u8]) -> Option<[u8; ROSTER_JOIN_SIG_LEN]> {
    // DoS-cap пред-read: msgpack header + payload ≈ 2 + ROSTER_JOIN_SIG_LEN.
    if bytes.len() > ROSTER_JOIN_SIG_LEN + 16 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    let sig: [u8; ROSTER_JOIN_SIG_LEN] = raw.try_into().ok()?;
    Some(sig)
}

/// MSGR-PROFILE: `bin` микро-аватара → байты. Приёмный кап: длиннее
/// [`MAX_AVATAR_BYTES`] не берём ВОВСЕ (аватар либо целый, либо его нет);
/// DoS-cap стоит до чтения, как у остальных bin-полей.
pub(crate) fn parse_avatar_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_AVATAR_BYTES as u64, true)
}

/// GROUP-FS F5: msgpack-array[bin gid, bin ct] → [`GroupMessageRef`].
/// Атомарная пара: обе половины валидны или поле дропается (forward-
/// compat). Declared-span gate + per-field cap. Любой структурный сбой
/// (не array / неправильная длина / переразмер) ⇒ `None`.
pub(crate) fn parse_group_msg_slice(bytes: &[u8]) -> Option<GroupMessageRef> {
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + MAX_GROUP_MSG_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    Some(GroupMessageRef {
        group_id: read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?,
        ciphertext: read_capped_nonempty(&mut c, MAX_GROUP_MSG_BYTES)?,
    })
}

/// GROUP-FS F6 S4: `[target_dest_hash bin 24, welcome_bytes bin ≤cap,
/// group_id bin ≤cap]`. Любой структурный сбой ⇒ `None` (forward-compat).
/// Размерные cap'ы: target ровно [`DESTINATION_LEN`] байт; welcome ≤ `cap`
/// (от носителя, см. [`parse_welcome_slice`]); group_id ≤
/// `MAX_GROUP_ID_BYTES`.
pub(crate) fn parse_welcome_relay_slice(bytes: &[u8], cap: u64) -> Option<WelcomeRelayRef> {
    if bytes.len() as u64 > cap + DESTINATION_LEN as u64 + MAX_GROUP_ID_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    Some(WelcomeRelayRef {
        target_dest_hash: read_exact_bin::<DESTINATION_LEN>(&mut c)?,
        welcome_bytes: read_capped_nonempty(&mut c, cap)?,
        group_id: read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?,
    })
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `[bin blob_id(8), uint index,
/// uint total, bin chunk]` → [`GroupMetaFragRef`]. Любой структурный сбой ⇒
/// `None` (forward-compat). `total==0` либо `index>=total` ⇒ `None`
/// (malformed — приёмник не сможет ни собрать нарезку, ни отличить дубликат
/// от последнего чанка).
pub(crate) fn parse_group_meta_frag_slice(bytes: &[u8]) -> Option<GroupMetaFragRef> {
    // declared-span gate: blob_id + два uint + chunk + msgpack headers.
    if bytes.len() as u64 > MAX_GROUP_META_FRAG_CHUNK_BYTES + GROUP_META_FRAG_ID_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 4 {
        return None;
    }
    let blob_id = read_exact_bin::<GROUP_META_FRAG_ID_LEN>(&mut c)?;
    let index = u8::try_from(rmp::decode::read_int::<u64, _>(&mut c).ok()?).ok()?;
    let total = u8::try_from(rmp::decode::read_int::<u64, _>(&mut c).ok()?).ok()?;
    if total == 0 || index >= total {
        return None;
    }
    let chunk = read_capped_nonempty(&mut c, MAX_GROUP_META_FRAG_CHUNK_BYTES)?;
    Some(GroupMetaFragRef {
        blob_id,
        index,
        total,
        chunk,
    })
}

/// Извлечь `f64` из одного msgpack-маркера (`0xCB` = float64 BE). Любой
/// другой маркер ⇒ `None` (forward-compat — поле молча игнорируется).
pub(crate) fn parse_f64_slice(bytes: &[u8]) -> Option<f64> {
    let mut c = Cursor::new(bytes);
    rmp::decode::read_f64(&mut c).ok()
}

/// msgpack-int слайс → `u64` (изолированно; не-int ⇒ `None`).
pub(crate) fn parse_uint_slice(bytes: &[u8]) -> Option<u64> {
    rmp::decode::read_int::<u64, _>(&mut Cursor::new(bytes)).ok()
}

/// MSGR-CHANNEL: msgpack-str/bin слайс → roster_id_hex. Принимаем
/// **строго** [`ROSTER_ID_HEX_LEN`] ASCII-hex символов (длина+алфавит =
/// гарантия что C-S2 может `hex::decode` без второй проверки). Иначе
/// `None` (forward-compat молчаливое отбрасывание).
pub(crate) fn parse_channel_id_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 64, ROSTER_ID_HEX_LEN)
}

/// MSGR-REACT: msgpack-str слайс → capped UTF-8 emoji. Отличия от
/// [`parse_capped_reply`]: (1) **пустая строка ОК** (`""` = unreact —
/// семантическая разница «нет ключа» vs «явно снято»); (2) cap
/// [`MAX_REACT_EMOJI_BYTES`] / [`MAX_REACT_EMOJI_CHARS`] (8 chars,
/// 32 байт UTF-8 — покрывает ZWJ-family).
pub(crate) fn parse_capped_emoji(bytes: &[u8]) -> Option<String> {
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
pub(crate) fn parse_capped_reply(bytes: &[u8]) -> Option<String> {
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
