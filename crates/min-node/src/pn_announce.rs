// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10d` **G6**: announce propagation-ноды несёт её собственные поля,
//! а не профиль пользователя.
//!
//! Порт `LXMRouter.get_propagation_node_app_data` (`LXMF/LXMRouter.py:306-318`)
//! и валидатора `pn_announce_data_is_valid` (`LXMF/LXMF.py:191-216`).
//!
//! # Зачем
//!
//! До этого propagation-destination анонсился с тем же `app_data`, что и
//! delivery — [`crate::profile::encode`] (имя + статус + ML-KEM пре-ключ).
//! Следствия, все три из находки G6:
//! 1. узел не мог сказать «я больше не пропагирую» — клиенты слали бы в него
//!    до тайм-аута;
//! 2. **стоимость штампа клиенту не сообщалась**: он брал её из своего
//!    конфига, и нода, поднявшая цену, молча отвергала старых клиентов
//!    (`PKT-F10b`, §«Чего это НЕ закрывает»);
//! 3. имени у узла не было, поэтому адрес приходилось вбивать hex'ом руками.
//!
//! # Какие поля взяты, а какие нет
//!
//! LXMF публикует семь полей. Взяты три с половиной: **флаг работы**,
//! **timebase**, **стоимость штампа** и **имя** (метаданные).
//!
//! Не взяты намеренно:
//! - `propagation_per_transfer_limit` / `propagation_per_sync_limit` — мы их
//!   **не соблюдаем** (остаток §G4: вход ограничен только размером одного
//!   Resource). Объявлять потолок, которого нода не держит, — врать клиенту
//!   тем же способом, каким врал `enforce_stamps` до `PKT-F10`.
//! - `stamp_cost_flexibility` и `peering_cost` — у нас нет ни допуска по
//!   гибкости (валидатор сравнивает с одним числом), ни пиринга (§G3).
//!   Появятся вместе с механизмами, а не до них.
//! - legacy-флаг LXMF (`data[0] = False`) — нам нечего им переключать.
//!
//! # Формат (константы — целочисленные литералы)
//!
//! ```text
//! [0]      0x03            тег PN-app_data (0x01/0x02 заняты profile v1/v2)
//! [1]      flags           бит 0 = propagation включён; остальные 0
//! [2..10]  u64 BE          timebase, unix-секунды часов узла
//! [10..14] u32 BE          stamp_cost — стоимость PoW в битах
//! [14..16] u16 BE          длина имени
//! [16..]   name            UTF-8, ≤ MAX_NODE_NAME_BYTES
//! ```
//!
//! Тег `0x03` выбран так, чтобы [`crate::profile::decode`] отличал PN-визитку
//! от профиля и не превращал её в «имя контакта» из мусорных байт.

/// Тег PN-`app_data`. Продолжает нумерацию [`crate::profile`] (`0x01` — profile
/// v1, `0x02` — v2), поэтому один байт разводит все три формата.
pub const PN_APP_DATA_TAG: u8 = 0x03;

/// Бит «узел принимает и хранит чужую почту». Ноль ⇒ клиент не должен туда
/// заливать (порт `node_state` из `LXMRouter.py:308`).
const FLAG_PROPAGATION_ENABLED: u8 = 0x01;

/// Потолок имени узла в байтах (зеркало `profile::MAX_NAME_BYTES`).
const MAX_NODE_NAME_BYTES: usize = 128;

/// Минимальная длина PN-визитки: тег + флаги + timebase + cost + len имени.
const PN_MIN_LEN: usize = 1 + 1 + 8 + 4 + 2;

/// Разобранная визитка propagation-ноды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnAnnounce {
    /// Узел принимает почту прямо сейчас. `false` ⇒ не заливать.
    pub enabled: bool,
    /// Unix-секунды часов узла на момент выпуска визитки.
    pub timebase: u64,
    /// Стоимость PoW в битах, которую узел требует за заливку
    /// (`config.propagation.stamp_cost`). Клиент обязан платить **её**, а не
    /// своё локальное число.
    pub stamp_cost: u32,
    /// Имя узла для UI. Может быть пустым.
    pub name: String,
}

/// Обрезать по char-boundary (копия приёма из [`crate::profile`] — обе
/// функции локальны своим форматам, общий helper связал бы два wire-модуля).
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Собрать PN-`app_data`.
pub fn encode(enabled: bool, timebase: u64, stamp_cost: u32, name: &str) -> Vec<u8> {
    let name = truncate_bytes(name, MAX_NODE_NAME_BYTES).as_bytes();
    let mut out = Vec::with_capacity(PN_MIN_LEN + name.len());
    out.push(PN_APP_DATA_TAG);
    out.push(if enabled { FLAG_PROPAGATION_ENABLED } else { 0 });
    out.extend_from_slice(&timebase.to_be_bytes());
    out.extend_from_slice(&stamp_cost.to_be_bytes());
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out
}

/// Разобрать PN-`app_data`. `None` — это **не** PN-визитка (чужой тег,
/// короткий буфер, несогласованная длина имени): вызывающий обязан считать
/// «узел о себе ничего не сказал», а не подставлять своё число. Никогда не
/// паникует — на вход приходит чужой announce.
pub fn decode(app_data: &[u8]) -> Option<PnAnnounce> {
    if app_data.len() < PN_MIN_LEN || app_data[0] != PN_APP_DATA_TAG {
        return None;
    }
    let flags = app_data[1];
    let timebase = u64::from_be_bytes(app_data[2..10].try_into().ok()?);
    let stamp_cost = u32::from_be_bytes(app_data[10..14].try_into().ok()?);
    let name_len = u16::from_be_bytes(app_data[14..16].try_into().ok()?) as usize;
    let end = PN_MIN_LEN.checked_add(name_len)?;
    if end != app_data.len() {
        return None;
    }
    Some(PnAnnounce {
        enabled: flags & FLAG_PROPAGATION_ENABLED != 0,
        timebase,
        stamp_cost,
        name: String::from_utf8_lossy(&app_data[PN_MIN_LEN..end]).into_owned(),
    })
}

/// Является ли буфер PN-визиткой. Дешёвая проверка тега для мест, где
/// разбирать целиком не нужно (например, [`crate::profile::decode`], чтобы не
/// превратить визитку узла в «имя контакта»).
pub fn is_pn_app_data(app_data: &[u8]) -> bool {
    app_data.first() == Some(&PN_APP_DATA_TAG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_bytes_enabled_named() {
        // enabled, timebase = 0x0000_0000_6800_0000, cost = 10, name = "min"
        let enc = encode(true, 0x0000_0000_6800_0000, 10, "min");
        assert_eq!(
            enc,
            vec![
                0x03, 0x01, // тег, флаги
                0x00, 0x00, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00, // timebase
                0x00, 0x00, 0x00, 0x0A, // stamp_cost = 10
                0x00, 0x03, b'm', b'i', b'n', // имя
            ]
        );
    }

    #[test]
    fn golden_bytes_disabled_unnamed() {
        assert_eq!(
            encode(false, 0, 0, ""),
            vec![0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00]
        );
    }

    #[test]
    fn round_trip() {
        let src = PnAnnounce {
            enabled: true,
            timebase: 1_755_000_000,
            stamp_cost: 13,
            name: "узел Ω".to_string(),
        };
        let dec = decode(&encode(
            src.enabled,
            src.timebase,
            src.stamp_cost,
            &src.name,
        ))
        .unwrap();
        assert_eq!(dec, src);
    }

    /// Профиль пользователя не должен читаться как PN-визитка — иначе клиент
    /// брал бы «стоимость» из случайных байт чужого имени.
    #[test]
    fn profile_app_data_is_not_pn() {
        let profile = crate::profile::encode("alice", "hi", None);
        assert!(decode(&profile).is_none());
        assert!(!is_pn_app_data(&profile));
    }

    /// И наоборот: PN-визитка не должна превращаться в имя контакта.
    #[test]
    fn pn_app_data_is_not_a_profile_name() {
        let pn = encode(true, 1, 10, "node-c");
        let p = crate::profile::decode(&pn);
        assert_eq!(p.name, "", "PN-визитка не имя контакта");
        assert_eq!(p.status, "");
        assert!(p.mlkem_prekey.is_none());
    }

    #[test]
    fn truncated_or_inconsistent_buffers_are_rejected() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[0x03]).is_none());
        // Длина имени больше остатка буфера.
        let mut bad = encode(true, 1, 2, "abc");
        bad[15] = 0xFF;
        assert!(decode(&bad).is_none());
        // Хвостовые байты сверх объявленного имени.
        let mut trailing = encode(true, 1, 2, "abc");
        trailing.push(0xEE);
        assert!(decode(&trailing).is_none());
    }

    #[test]
    fn name_truncation_respects_char_boundary() {
        let long = "я".repeat(100);
        let dec = decode(&encode(true, 0, 0, &long)).unwrap();
        assert!(dec.name.len() <= MAX_NODE_NAME_BYTES);
        assert!(!dec.name.contains('\u{FFFD}'));
        assert!(long.starts_with(&dec.name));
    }

    /// Визитка обязана влезать в один announce рядом с подписью — она едет
    /// не отдельным пакетом.
    #[test]
    fn pn_app_data_is_small() {
        assert_eq!(encode(true, u64::MAX, u32::MAX, "").len(), PN_MIN_LEN);
        assert!(encode(true, 1, 10, &"x".repeat(200)).len() <= PN_MIN_LEN + MAX_NODE_NAME_BYTES);
        // `ANNOUNCE-SEND-NO-MTU-GATE`: второй продюсер `app_data` визитки —
        // и его худший случай в бюджет провода влезает (175 + 144 = 319 при
        // 475). Проверяется здесь, а не глазами: у профиля пользователя тот же
        // расчёт разошёлся с бюджетом на 91 Б и стоил дефекта.
        let worst = PN_MIN_LEN + MAX_NODE_NAME_BYTES;
        assert!(
            min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + worst
                <= min_packet::mtu::ORIGINATOR_WIRE_MAX
        );
    }
}
