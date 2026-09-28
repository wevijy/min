// SPDX-License-Identifier: Apache-2.0
//! MSGR-PROFILE wire-codec: сериализация self-профиля (display-name + status
//! + PQ-BODY-1 B.3 офлайн ML-KEM пре-ключ) в announce `app_data`.
//!
//! Формат v2 (`[0x02][u16 name_len BE][name][u16 status_len BE][status]
//! [u16 prekey_len BE][prekey]`) версионирован тегом в первом байте. `0x02` —
//! управляющий символ, не встречающийся первым байтом UTF-8 display-name, поэтому
//! [`decode`] безопасно отличает структурный формат от legacy plain-name announce
//! (только имя, без тега) и от прежнего v1 (`0x01`, без пре-ключа). Ошибка/
//! несоответствие длин при разборе → legacy-fallback (весь буфер = имя, статус
//! пуст, пре-ключ None) — приём не паникует на битом/чужом app_data.
//!
//! **B.3 пре-ключ:** `prekey` = статический ML-KEM-1024 encapsulation-key (1568B,
//! [`min_ratchet::pqxdh::MLKEM1024_EK_LEN`]) — публичный офлайн пре-ключ, по
//! которому отправитель запечатывает офлайн PQ-конверт (P3-C). `prekey_len=0` ⇒
//! пир не объявил пре-ключ (`None`). Неверная длина ⇒ пре-ключ игнорируется
//! (fail-safe), профиль остаётся валиден.
//!
//! TASK-99 §3.8.6: a wrapped node appends a fourth field, its
//! [`EndpointHint`]; user announces never carry it, so their bytes are unchanged.
//!
//! `encode`/`decode` симметричны и покрыты round-trip + golden-vector тестами
//! (единственный источник байтовой формы — этот модуль).

use std::net::{IpAddr, SocketAddr};

use min_ratchet::pqxdh::MLKEM1024_EK_LEN;

/// Тег версии профиля v1 (display-name + status, без пре-ключа). Принимается на
/// приём для обратной совместимости; на отправку больше не эмитится.
const PROFILE_V1: u8 = 0x01;

/// Тег версии профиля v2 (v1 + офлайн ML-KEM пре-ключ). Эмитится на отправку.
const PROFILE_V2: u8 = 0x02;

/// Верхняя граница display-name в байтах: обрезка по char-boundary на отправке
/// ([`encode`]) и на ВСЕХ приёмных ветках ([`decode`], v1 и v2).
/// `PROFILE-V2-NAME-NO-RX-CAP`: раньше потолок стоял только на отправке и в
/// legacy-ветке, поэтому чужое имя в v1/v2 доезжало до ≈508 Б — наш декодер
/// был снисходительнее нашего же формата.
const MAX_NAME_BYTES: usize = 128;

/// Верхняя граница статуса в байтах (аналогично [`MAX_NAME_BYTES`]).
const MAX_STATUS_BYTES: usize = 256;

/// Служебные байты профиля v2: тег + три длины `u16`.
const PROFILE_V2_OVERHEAD: usize = 1 + 2 + 2 + 2;

/// `ANNOUNCE-SEND-NO-MTU-GATE`: сколько `app_data` влезает в визитку, которую
/// релей ещё способен переретранслировать.
///
/// Оба прежних потолка (128 имени + 256 статуса) выбирались против ПРИЁМНОГО
/// потолка `announce::MAX_APP_DATA_LEN` = 512, и в него они влезали — 391 Б.
/// Но приёмный потолок отвечает на другой вопрос: он про чужой пакет. Бюджет
/// провода строже: визитка целиком = 175 Б шапки + `app_data`, а релею нужно
/// уложиться в [`min_packet::mtu::ORIGINATOR_WIRE_MAX`] = 475 Б (MTU минус
/// байт IFAC минус 24 Б transport_id, которые релей ДОПИСЫВАЕТ). 175 + 391 =
/// 566 — на 91 Б больше, чем мы сами готовы утащить дальше.
///
/// Считается из констант, а не пишется числом: подвинется MTU или шапка
/// визитки — подвинется и бюджет, а не разъедется с ними молча.
const ANNOUNCE_APP_DATA_BUDGET: usize =
    min_packet::mtu::ORIGINATOR_WIRE_MAX - min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1;

/// Профиль пира, извлечённый из announce `app_data`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// Отображаемое имя (RNS-конвенция app_data). Может быть пустым.
    pub name: String,
    /// MSGR-PROFILE: статус/подпись пира. Пуст, если пир его не задал или
    /// прислал legacy plain-name announce.
    pub status: String,
    /// PQ-BODY-1 B.3: статический ML-KEM-1024 офлайн пре-ключ пира (1568B), если
    /// он объявил его в announce (v2). `None` — legacy/v1 announce либо неверная
    /// длина. Потребитель (P3-C offline-seal) шифрует по нему офлайн-конверт.
    pub mlkem_prekey: Option<Vec<u8>>,
    /// TASK-99 §3.8.6: where a wrapped node listens now, if it said so.
    pub endpoint: Option<EndpointHint>,
}

/// TASK-99 §3.8.6: "the node with this `w` key listens at `addr`". It rides in
/// the signed announce, so a node whose home IP rotates stays reachable for
/// everyone who saved its link. Trust comes from the key, not the announce:
/// the client adopts `addr` only after the wrapper handshake there succeeds,
/// which only the holder of `node_key` can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointHint {
    /// The node's static wrapper key — the `<pub>` of its `w=n1.`/`w=t1.`.
    pub node_key: [u8; 32],
    /// The public address to reach it at.
    pub addr: SocketAddr,
}

/// Hint body: key + port + IPv4 / IPv6 octets.
const ENDPOINT_HINT_V4_LEN: usize = 32 + 2 + 4;
const ENDPOINT_HINT_V6_LEN: usize = 32 + 2 + 16;

impl EndpointHint {
    fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENDPOINT_HINT_V6_LEN);
        out.extend_from_slice(&self.node_key);
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        match self.addr.ip() {
            IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
        }
        out
    }

    fn from_bytes(raw: &[u8]) -> Option<Self> {
        let ip = match raw.len() {
            ENDPOINT_HINT_V4_LEN => IpAddr::from(<[u8; 4]>::try_from(&raw[34..]).ok()?),
            ENDPOINT_HINT_V6_LEN => IpAddr::from(<[u8; 16]>::try_from(&raw[34..]).ok()?),
            _ => return None,
        };
        Some(Self {
            node_key: raw[..32].try_into().ok()?,
            addr: SocketAddr::new(ip, u16::from_be_bytes([raw[32], raw[33]])),
        })
    }
}

/// Обрезать `s` до не более `max` байт по char-boundary (без «рваного»
/// UTF-8). Возвращает срез исходной строки.
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    // Ищем наибольший char-boundary ≤ max.
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Записать поле `[u16 len BE][bytes]` в `out`.
fn write_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Кодировать `(name, status, mlkem_prekey)` в app_data формата v2.
/// `name`/`status` обрезаются до [`MAX_NAME_BYTES`]/[`MAX_STATUS_BYTES`] по
/// char-boundary. `mlkem_prekey` (`None` ⇒ `prekey_len=0`) — статический
/// ML-KEM пре-ключ (ожидается ровно [`MLKEM1024_EK_LEN`] байт). Формат единый
/// (тег ставится всегда), поэтому все announce-сайты байт-идентичны при
/// одинаковом входе.
pub fn encode(name: &str, status: &str, mlkem_prekey: Option<&[u8]>) -> Vec<u8> {
    encode_with_endpoint(name, status, mlkem_prekey, None)
}

/// [`encode`] plus an optional [`EndpointHint`] as a fourth `[u16 len]` field
/// after the pre-key. Without a hint the bytes are exactly [`encode`]'s; with
/// one, the status gives up the hint's bytes so the announce still fits the
/// relay budget.
pub fn encode_with_endpoint(
    name: &str,
    status: &str,
    mlkem_prekey: Option<&[u8]>,
    endpoint: Option<&EndpointHint>,
) -> Vec<u8> {
    let hint = endpoint.map(|h| h.to_bytes());
    let hint_len = hint.as_ref().map_or(0, |h| 2 + h.len());
    let name = truncate_bytes(name, MAX_NAME_BYTES).as_bytes();
    let prekey = mlkem_prekey.unwrap_or(&[]);
    // `ANNOUNCE-SEND-NO-MTU-GATE`: статус берёт то, что осталось от бюджета
    // провода после имени и пре-ключа. Режется именно он: имя — это то, по чему
    // собеседника узнают, а статус — приписка. Бюджет считается от ФАКТИЧЕСКОЙ
    // длины имени, а не от его потолка, поэтому у обычного пользователя с
    // коротким именем статус не укорачивается вовсе.
    //
    // Пре-ключ в бюджет НЕ входит намеренно: он длиной 1568 Б, и никакая
    // обрезка статуса визитку с ним в бюджет не вернёт (ловушка на этот случай
    // — в `worst_case_profile_fits_announce_app_data_cap`). Вычитать его
    // значило бы молча стирать статус там, где это ничего не спасает —
    // проверено тестом `round_trip_name_status_prekey`, который на такой
    // редакции покраснел.
    let status_budget = ANNOUNCE_APP_DATA_BUDGET
        .saturating_sub(PROFILE_V2_OVERHEAD + name.len() + hint_len)
        .min(MAX_STATUS_BYTES);
    let status = truncate_bytes(status, status_budget).as_bytes();
    let mut out =
        Vec::with_capacity(1 + 2 + name.len() + 2 + status.len() + 2 + prekey.len() + hint_len);
    out.push(PROFILE_V2);
    write_field(&mut out, name);
    write_field(&mut out, status);
    write_field(&mut out, prekey);
    if let Some(hint) = hint {
        write_field(&mut out, &hint);
    }
    out
}

/// Декодировать app_data в [`Profile`]. Порядок: пустой буфер → пустой
/// профиль; тег `0x02` → v2; тег `0x01` → v1 (пре-ключ `None`); иначе (или при
/// несоответствии длин) → legacy-fallback (весь буфер = имя UTF-8 lossy,
/// статус пуст, пре-ключ `None`). Никогда не паникует.
pub fn decode(app_data: &[u8]) -> Profile {
    if app_data.is_empty() {
        return Profile::default();
    }
    // `PKT-F10d` G6: визитка propagation-ноды (тег `0x03`) — не профиль
    // пользователя. Без этой ветки она попала бы в legacy-fallback и стала бы
    // «именем контакта» из мусорных байт, потому что fallback принимает ЛЮБОЙ
    // нераспознанный буфер.
    if crate::pn_announce::is_pn_app_data(app_data) {
        return Profile::default();
    }
    // A channel pointer (tag `0x04`) is not a profile either.
    if crate::channel_card::is_channel_app_data(app_data) {
        return Profile::default();
    }
    match app_data[0] {
        PROFILE_V2 => {
            if let Some(p) = decode_v2(&app_data[1..]) {
                return p;
            }
        }
        PROFILE_V1 => {
            if let Some(p) = decode_v1(&app_data[1..]) {
                return p;
            }
        }
        _ => {}
    }
    // Тег не распознан / тело битое — legacy-fallback. Имя обрезаем тем же
    // потолком, что и на отправке: в этой ветке рамки полей НЕТ вообще, длина
    // имени = длина всего чужого буфера. `min_packet::announce::MAX_APP_DATA_LEN`
    // её уже ограничил, но своим форматом эта ветка отвечает сама — `decode`
    // публична и зовётся по сырым чужим байтам.
    //
    // `PROFILE-V2-NAME-NO-RX-CAP` (та самая «отдельная строка»): ветки v1/v2
    // теперь режут теми же потолками. Прежний довод «там имя обрамлено
    // `read_field`, значит ограничено буфером» верен как утверждение о памяти,
    // но потолок нужен не против DoS: `MAX_NAME_BYTES` — это граница НАШЕГО
    // формата, и принимать значение, которого наш же кодировщик никогда не
    // произведёт, значит требовать кап от каждого потребителя по отдельности
    // (Android-список, CLI, будущий веб) — то есть тот же кап в N местах.
    let lossy = String::from_utf8_lossy(app_data);
    Profile {
        name: truncate_bytes(&lossy, MAX_NAME_BYTES).to_owned(),
        status: String::new(),
        mlkem_prekey: None,
        endpoint: None,
    }
}

/// Разобрать тело v1 (`[u16 name_len][name][u16 status_len][status]`).
/// `None` при любом выходе за границы буфера — вызывающий сделает fallback.
fn decode_v1(body: &[u8]) -> Option<Profile> {
    let mut cursor = 0usize;
    let name = read_field(body, &mut cursor)?;
    let status = read_field(body, &mut cursor)?;
    // Ровно потреблённый буфер — иначе формат подозрителен.
    if cursor != body.len() {
        return None;
    }
    Some(Profile {
        name: capped_name(name),
        status: capped_status(status),
        mlkem_prekey: None,
        endpoint: None,
    })
}

/// Разобрать тело v2 (v1-поля + `[u16 prekey_len][prekey]` + optional
/// `[u16 len][endpoint hint]`). Неверная длина
/// пре-ключа ⇒ `mlkem_prekey = None` (fail-safe), профиль остаётся валиден;
/// the same for a hint of a length no address family has.
fn decode_v2(body: &[u8]) -> Option<Profile> {
    let mut cursor = 0usize;
    let name = read_field(body, &mut cursor)?;
    let status = read_field(body, &mut cursor)?;
    let prekey = read_field(body, &mut cursor)?;
    let endpoint = if cursor < body.len() {
        EndpointHint::from_bytes(read_field(body, &mut cursor)?)
    } else {
        None
    };
    if cursor != body.len() {
        return None;
    }
    let mlkem_prekey = match prekey.len() {
        0 => None,
        MLKEM1024_EK_LEN => Some(prekey.to_vec()),
        // Неверная длина: игнорируем пре-ключ, но профиль (name/status) валиден.
        _ => None,
    };
    Some(Profile {
        name: capped_name(name),
        status: capped_status(status),
        mlkem_prekey,
        endpoint,
    })
}

/// Чужие байты → строка под нашим потолком. Обрезка по char-boundary, поэтому
/// многобайтовый символ не рвётся пополам (иначе `from_utf8_lossy` подставил бы
/// U+FFFD и «обрезка» меняла бы последний видимый символ).
fn capped_name(raw: &[u8]) -> String {
    truncate_bytes(&String::from_utf8_lossy(raw), MAX_NAME_BYTES).to_owned()
}

/// Зеркало [`capped_name`] для статуса.
fn capped_status(raw: &[u8]) -> String {
    truncate_bytes(&String::from_utf8_lossy(raw), MAX_STATUS_BYTES).to_owned()
}

/// Прочитать `[u16 len BE][len bytes]` из `buf` начиная с `*cursor`,
/// продвинув курсор. `None` при нехватке байт.
fn read_field<'a>(buf: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let start = *cursor;
    let len_end = start.checked_add(2)?;
    if len_end > buf.len() {
        return None;
    }
    let len = u16::from_be_bytes([buf[start], buf[start + 1]]) as usize;
    let data_end = len_end.checked_add(len)?;
    if data_end > buf.len() {
        return None;
    }
    *cursor = data_end;
    Some(&buf[len_end..data_end])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Валидный пре-ключ-заполнитель (детерминированные 1568B).
    fn fake_prekey() -> Vec<u8> {
        (0..MLKEM1024_EK_LEN).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn round_trip_name_status_prekey() {
        let pk = fake_prekey();
        let enc = encode("Алиса", "на связи 🛰", Some(&pk));
        let dec = decode(&enc);
        assert_eq!(dec.name, "Алиса");
        assert_eq!(dec.status, "на связи 🛰");
        assert_eq!(dec.mlkem_prekey.as_deref(), Some(pk.as_slice()));
    }

    #[test]
    fn round_trip_no_prekey() {
        let enc = encode("bob", "", None);
        let dec = decode(&enc);
        assert_eq!(dec.name, "bob");
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn golden_vector_v2_no_prekey() {
        // "ab" (name) + "" (status) + no prekey: тег 0x02, len=2 "ab", len=0, len=0.
        assert_eq!(
            encode("ab", "", None),
            vec![0x02, 0x00, 0x02, b'a', b'b', 0x00, 0x00, 0x00, 0x00]
        );
        // "a" + "hi" + no prekey.
        assert_eq!(
            encode("a", "hi", None),
            vec![0x02, 0x00, 0x01, b'a', 0x00, 0x02, b'h', b'i', 0x00, 0x00]
        );
    }

    #[test]
    fn golden_vector_v2_prekey_framing() {
        // Пре-ключ из 3 байт (тест только framing длины, не крипто).
        let enc = encode("x", "", Some(&[0xAA, 0xBB, 0xCC]));
        assert_eq!(
            enc,
            vec![0x02, 0x00, 0x01, b'x', 0x00, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC]
        );
    }

    #[test]
    fn prekey_wrong_length_ignored_profile_valid() {
        // v2 с пре-ключом неверной длины (3B ≠ 1568) ⇒ mlkem_prekey None,
        // name/status целы.
        let enc = encode("carol", "hi", Some(&[1, 2, 3]));
        let dec = decode(&enc);
        assert_eq!(dec.name, "carol");
        assert_eq!(dec.status, "hi");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn decode_v1_still_supported() {
        // Прежний v1-байт-формат (тег 0x01, без prekey-поля) читается,
        // пре-ключ None. Собираем v1 вручную (encode больше его не эмитит).
        let v1 = vec![0x01, 0x00, 0x03, b'i', b'v', b'a', 0x00, 0x00];
        let dec = decode(&v1);
        assert_eq!(dec.name, "iva");
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn legacy_plain_name_fallback() {
        // Старый announce: app_data = сырой UTF-8 name без тега.
        let legacy = "carol".as_bytes();
        let dec = decode(legacy);
        assert_eq!(dec.name, "carol");
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    #[test]
    fn empty_buffer_is_empty_profile() {
        assert_eq!(decode(&[]), Profile::default());
    }

    #[test]
    fn truncation_respects_char_boundary() {
        // Многобайтовые символы: обрезка не рвёт UTF-8.
        let long_name = "я".repeat(100); // 200 байт > MAX_NAME_BYTES(128)
        let enc = encode(&long_name, "", None);
        let dec = decode(&enc);
        assert!(dec.name.len() <= MAX_NAME_BYTES);
        assert!(!dec.name.contains('\u{FFFD}'));
        assert!(long_name.starts_with(&dec.name));
    }

    #[test]
    fn corrupt_v2_body_falls_back_to_legacy() {
        // Тег 0x02, но объявленная длина имени вылезает за буфер.
        let corrupt = vec![0x02, 0xFF, 0xFF, b'x'];
        let dec = decode(&corrupt);
        assert_eq!(dec.status, "");
        assert_eq!(dec.mlkem_prekey, None);
    }

    /// Legacy-ветка обрезает имя тем же потолком, что и отправка. До правки она
    /// делала `from_utf8_lossy` по ВСЕМУ чужому буферу: «именем контакта»
    /// становилось всё, что пролезло в announce (а пролезало 64 КиБ).
    /// Собрать тело профиля РУКАМИ, минуя [`encode`]: он режет на отправке,
    /// поэтому через него переросшее имя не выразить. Ровно так его и пришлёт
    /// чужой узел с другой реализацией.
    fn handmade(tag: u8, name: &[u8], status: &[u8], prekey: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        for f in [name, status, prekey] {
            out.extend_from_slice(&(f.len() as u16).to_be_bytes());
            out.extend_from_slice(f);
        }
        if tag == PROFILE_V1 {
            out.truncate(1 + 2 + name.len() + 2 + status.len());
        }
        out
    }

    /// `PROFILE-V2-NAME-NO-RX-CAP`: имя из чужого v2 обязано резаться тем же
    /// потолком, что и на отправке. До правки сюда доезжало ≈508 Б.
    #[test]
    fn v2_name_and_status_are_capped_on_receive() {
        let long_name = "n".repeat(500);
        let long_status = "s".repeat(500);
        let raw = handmade(
            PROFILE_V2,
            long_name.as_bytes(),
            long_status.as_bytes(),
            &[],
        );

        let p = decode(&raw);
        assert_eq!(
            p.name.len(),
            MAX_NAME_BYTES,
            "имя обязано быть под потолком"
        );
        assert_eq!(p.status.len(), MAX_STATUS_BYTES, "статус — тоже");
    }

    /// Тот же потолок на v1-ветке: класс общий, сайтов два.
    #[test]
    fn v1_name_and_status_are_capped_on_receive() {
        let raw = handmade(
            PROFILE_V1,
            "n".repeat(400).as_bytes(),
            "s".repeat(400).as_bytes(),
            &[],
        );
        let p = decode(&raw);
        assert_eq!(p.name.len(), MAX_NAME_BYTES);
        assert_eq!(p.status.len(), MAX_STATUS_BYTES);
    }

    /// Контрольная рука: кап не должен трогать нормальные значения. Без неё
    /// «режем всё до нуля» прошло бы тесты выше.
    #[test]
    fn short_name_survives_the_receive_cap_untouched() {
        let raw = handmade(PROFILE_V2, "алиса".as_bytes(), "на связи".as_bytes(), &[]);
        let p = decode(&raw);
        assert_eq!(p.name, "алиса");
        assert_eq!(p.status, "на связи");
    }

    /// Обрезка чужого имени обязана резать по char-boundary: иначе последний
    /// многобайтовый символ превратился бы в U+FFFD, то есть кап МЕНЯЛ бы
    /// видимое имя, а не укорачивал его.
    #[test]
    fn receive_cap_does_not_split_a_multibyte_char() {
        // «я» = 2 байта; 100 штук = 200 Б > 128.
        let raw = handmade(PROFILE_V2, "я".repeat(100).as_bytes(), b"", &[]);
        let p = decode(&raw);
        assert!(p.name.len() <= MAX_NAME_BYTES);
        assert!(
            !p.name.contains('\u{FFFD}'),
            "обрезка порвала символ пополам: {:?}",
            p.name
        );
        assert!(p.name.chars().all(|c| c == 'я'));
    }

    #[test]
    fn legacy_fallback_name_is_capped_at_max_name_bytes() {
        let legacy = "я".repeat(200); // 400 Б сырого UTF-8 без тега
        let dec = decode(legacy.as_bytes());
        assert_eq!(dec.name.len(), 128, "ровно потолок: 64 символа по 2 байта");
        assert!(!dec.name.contains('\u{FFFD}'), "обрезка не рвёт UTF-8");
        assert!(legacy.starts_with(&dec.name));
        assert_eq!(dec.status, "");
    }

    /// Единственная не-круговая связь между приёмным потолком announce
    /// (`min_packet`, крейт НИЖЕ по зависимостям — сослаться на нас он не
    /// может) и тем, что наш отправитель реально способен выпустить.
    ///
    /// Числа выписаны явно: 1 Б тега + (2+128) имени + (2+165) статуса + (2+0)
    /// пре-ключа = 300 Б при приёмном потолке 512. Подними [`MAX_NAME_BYTES`]
    /// за этот запас — и собственные визитки перестанут приниматься сетью;
    /// скажет об этом тест, а не пользователь.
    ///
    /// `ANNOUNCE-SEND-NO-MTU-GATE`: было 391 Б, потому что статус резался
    /// потолком 256, выбранным против приёмного потолка. Теперь его режет
    /// БЮДЖЕТ ПРОВОДА ([`ANNOUNCE_APP_DATA_BUDGET`] = 300), и худший случай
    /// упирается ровно в него — а `worst_case_announce_fits_the_relay_budget`
    /// сторожит это со стороны собранного пакета.
    #[test]
    fn worst_case_profile_fits_announce_app_data_cap() {
        let enc = encode(&"x".repeat(1000), &"y".repeat(1000), None);
        assert_eq!(enc.len(), 300);
        assert_eq!(enc.len(), ANNOUNCE_APP_DATA_BUDGET);
        assert_eq!(enc.len(), PROFILE_V2_OVERHEAD + MAX_NAME_BYTES + 165);
        assert_eq!(min_packet::announce::MAX_APP_DATA_LEN, 512);
        assert!(enc.len() < min_packet::announce::MAX_APP_DATA_LEN);

        // Короткое имя статус НЕ укорачивает: бюджет считается от фактической
        // длины имени, поэтому обычный пользователь прежних 256 Б не теряет.
        let short_name = encode("ann", &"y".repeat(1000), None);
        assert_eq!(short_name.len(), PROFILE_V2_OVERHEAD + 3 + MAX_STATUS_BYTES);
        assert!(min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + short_name.len() <= 475);

        // Сегодняшняя реальная визитка: 12 Б app_data ⇒ 187 Б на проводе
        // (замер `line_convergence`, см. `min_packet::announce`).
        assert_eq!(encode("alice", "", None).len(), 12);
        assert_eq!(
            min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + 12,
            187,
            "потолок обязан быть заведомо выше того, что мы шлём"
        );

        // Ловушка на будущее: с пре-ключом профиль в приёмный потолок НЕ лезет
        // (1959 > 512). Сегодня это никого не задевает — announce-сайты после
        // `ANNOUNCE-A5` передают `None`, а пре-ключ едет PQ-бандлом. Но если
        // кто-то вернёт его в визитку, её отвергнет КАЖДЫЙ получатель, и путь
        // не выучится нигде. Пусть об этом скажет assert, а не полевая сеть.
        let with_prekey = encode("alice", "", Some(&vec![0u8; MLKEM1024_EK_LEN]));
        assert_eq!(with_prekey.len(), 1580);
        assert!(with_prekey.len() > min_packet::announce::MAX_APP_DATA_LEN);
    }

    /// `ANNOUNCE-SEND-NO-MTU-GATE`: вторая не-круговая связь — между профилем и
    /// БЮДЖЕТОМ ПРОВОДА. Приёмный потолок (512) отвечает на другой вопрос: он
    /// про чужой пакет. А здесь проверяется наш собственный: визитку, которую
    /// мы способны выпустить, обязан утащить релей.
    #[test]
    fn worst_case_announce_fits_the_relay_budget() {
        let me = min_identity::PrivateIdentity::generate();
        let dest =
            min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let app_data = encode(&"x".repeat(1000), &"y".repeat(1000), None);
        let wire = min_packet::AnnouncePacket::build(&me, &dest, [0x11; 10], &app_data).to_bytes();
        assert!(
            min_packet::mtu::ensure_relayable(&wire).is_ok(),
            "визитка максимального профиля — {} Б при бюджете {} Б: мы способны \
             выпустить announce, который сами же не переретранслируем",
            wire.len(),
            min_packet::mtu::ORIGINATOR_WIRE_MAX,
        );
    }

    #[test]
    fn real_prekey_length_roundtrip() {
        // Полноразмерный (1568B) пре-ключ проходит round-trip как Some.
        let pk = fake_prekey();
        assert_eq!(pk.len(), MLKEM1024_EK_LEN);
        let dec = decode(&encode("d", "s", Some(&pk)));
        assert_eq!(dec.mlkem_prekey.as_deref(), Some(pk.as_slice()));
    }

    fn hint(addr: &str) -> EndpointHint {
        EndpointHint {
            node_key: [0x5a; 32],
            addr: addr.parse().unwrap(),
        }
    }

    /// TASK-99 §3.8.6: a node's signed announce names where it listens now.
    #[test]
    fn endpoint_hint_round_trips_for_both_families() {
        for addr in ["203.0.113.7:4242", "[2001:db8::1]:65535"] {
            let enc = encode_with_endpoint("node", "up", None, Some(&hint(addr)));
            let dec = decode(&enc);
            assert_eq!(dec.name, "node");
            assert_eq!(dec.status, "up");
            assert_eq!(dec.endpoint, Some(hint(addr)), "{addr}");
        }
    }

    /// No hint ⇒ the very bytes every user announce carries today.
    #[test]
    fn no_endpoint_hint_keeps_the_profile_bytes() {
        assert_eq!(
            encode_with_endpoint("alice", "hi", None, None),
            encode("alice", "hi", None)
        );
        assert_eq!(decode(&encode("alice", "hi", None)).endpoint, None);
    }

    /// The hint comes out of the status budget, never past the relay budget.
    #[test]
    fn worst_case_profile_with_endpoint_hint_fits_the_budget() {
        let enc = encode_with_endpoint(
            &"x".repeat(1000),
            &"y".repeat(1000),
            None,
            Some(&hint("[2001:db8::1]:65535")),
        );
        assert_eq!(enc.len(), ANNOUNCE_APP_DATA_BUDGET);
        let dec = decode(&enc);
        assert_eq!(dec.name.len(), MAX_NAME_BYTES);
        assert_eq!(dec.endpoint, Some(hint("[2001:db8::1]:65535")));
    }

    /// A hint of a length no family has is dropped; the profile stays.
    #[test]
    fn malformed_endpoint_hint_is_ignored() {
        let mut enc = encode("node", "up", None);
        enc.extend_from_slice(&[0, 3, 1, 2, 3]);
        let dec = decode(&enc);
        assert_eq!(dec.name, "node");
        assert_eq!(dec.status, "up");
        assert_eq!(dec.endpoint, None);
    }
}
