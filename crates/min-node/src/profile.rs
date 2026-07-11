//! MSGR-PROFILE wire-codec: сериализация self-профиля (display-name + status)
//! в announce `app_data`.
//!
//! Формат v1 (`[0x01][u16 name_len BE][name][u16 status_len BE][status]`,
//! всё UTF-8) версионирован тегом в первом байте. `0x01` — управляющий
//! символ, не встречающийся первым байтом UTF-8 display-name, поэтому
//! [`decode`] безопасно отличает структурный формат от legacy plain-name
//! announce (только имя, без тега). Ошибка/несоответствие длин при разборе
//! v1 → тот же legacy-fallback (весь буфер = имя, статус пуст) — приём не
//! паникует на битом/чужом app_data.
//!
//! `encode`/`decode` симметричны и покрыты round-trip + golden-vector
//! тестами (единственный источник байтовой формы — этот модуль).

/// Тег версии профиля в первом байте app_data (см. модульный docstring).
const PROFILE_V1: u8 = 0x01;

/// Верхняя граница display-name в байтах (DoS-cap на приём + обрезка на
/// отправку по char-boundary).
const MAX_NAME_BYTES: usize = 128;

/// Верхняя граница статуса в байтах (аналогично [`MAX_NAME_BYTES`]).
const MAX_STATUS_BYTES: usize = 256;

/// Профиль пира, извлечённый из announce `app_data`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// Отображаемое имя (RNS-конвенция app_data). Может быть пустым.
    pub name: String,
    /// MSGR-PROFILE: статус/подпись пира. Пуст, если пир его не задал или
    /// прислал legacy plain-name announce.
    pub status: String,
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

/// Кодировать `(name, status)` в app_data формата v1. `name`/`status`
/// обрезаются до [`MAX_NAME_BYTES`]/[`MAX_STATUS_BYTES`] по char-boundary.
/// Формат единый (тег ставится всегда, даже при пустом статусе), поэтому
/// все announce-сайты байт-идентичны при одинаковом входе.
pub fn encode(name: &str, status: &str) -> Vec<u8> {
    let name = truncate_bytes(name, MAX_NAME_BYTES).as_bytes();
    let status = truncate_bytes(status, MAX_STATUS_BYTES).as_bytes();
    let mut out = Vec::with_capacity(1 + 2 + name.len() + 2 + status.len());
    out.push(PROFILE_V1);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&(status.len() as u16).to_be_bytes());
    out.extend_from_slice(status);
    out
}

/// Декодировать app_data в [`Profile`]. Порядок: пустой буфер → пустой
/// профиль; тег `0x01` + валидные длины → v1; иначе (или при
/// несоответствии длин) → legacy-fallback (весь буфер = имя UTF-8 lossy,
/// статус пуст). Никогда не паникует.
pub fn decode(app_data: &[u8]) -> Profile {
    if app_data.is_empty() {
        return Profile::default();
    }
    if app_data[0] == PROFILE_V1 {
        if let Some(p) = decode_v1(&app_data[1..]) {
            return p;
        }
        // Тег совпал, но тело битое — legacy-fallback ниже.
    }
    Profile {
        name: String::from_utf8_lossy(app_data).into_owned(),
        status: String::new(),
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
        name: String::from_utf8_lossy(name).into_owned(),
        status: String::from_utf8_lossy(status).into_owned(),
    })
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

    #[test]
    fn round_trip_name_and_status() {
        let enc = encode("Алиса", "на связи 🛰");
        let dec = decode(&enc);
        assert_eq!(dec.name, "Алиса");
        assert_eq!(dec.status, "на связи 🛰");
    }

    #[test]
    fn round_trip_empty_status() {
        let enc = encode("bob", "");
        let dec = decode(&enc);
        assert_eq!(dec.name, "bob");
        assert_eq!(dec.status, "");
    }

    #[test]
    fn golden_vector_v1() {
        // "ab" (name) + "" (status): тег 0x01, len=2 "ab", len=0.
        assert_eq!(
            encode("ab", ""),
            vec![0x01, 0x00, 0x02, b'a', b'b', 0x00, 0x00]
        );
        // "a" + "hi": тег, 1 "a", 2 "hi".
        assert_eq!(
            encode("a", "hi"),
            vec![0x01, 0x00, 0x01, b'a', 0x00, 0x02, b'h', b'i']
        );
    }

    #[test]
    fn legacy_plain_name_fallback() {
        // Старый announce: app_data = сырой UTF-8 name без тега.
        let legacy = "carol".as_bytes();
        let dec = decode(legacy);
        assert_eq!(dec.name, "carol");
        assert_eq!(dec.status, "");
    }

    #[test]
    fn empty_buffer_is_empty_profile() {
        assert_eq!(decode(&[]), Profile::default());
    }

    #[test]
    fn truncation_respects_char_boundary() {
        // Многобайтовые символы: обрезка не рвёт UTF-8.
        let long_name = "я".repeat(100); // 200 байт > MAX_NAME_BYTES(128)
        let enc = encode(&long_name, "");
        let dec = decode(&enc);
        assert!(dec.name.len() <= MAX_NAME_BYTES);
        // Все символы целы (нет replacement char от рваного UTF-8).
        assert!(!dec.name.contains('\u{FFFD}'));
        assert!(long_name.starts_with(&dec.name));
    }

    #[test]
    fn corrupt_v1_body_falls_back_to_legacy() {
        // Тег 0x01, но объявленная длина имени вылезает за буфер.
        let corrupt = vec![0x01, 0xFF, 0xFF, b'x'];
        let dec = decode(&corrupt);
        // Fallback: весь буфер как lossy-name, без паники.
        assert_eq!(dec.status, "");
    }
}
