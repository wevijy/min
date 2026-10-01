// SPDX-License-Identifier: Apache-2.0
//! Pure-function ядро AutoInterface: вычисление multicast group address и peering hash.
//!
//! Все функции детерминированные — без сокетов, без I/O — поэтому unit-тестируются
//! против reference RNS 1.2.5 значений.
//!
//! Reference: `python-rns/RNS/Interfaces/AutoInterface.py`:
//! - `__init__` строки 202-212 — multicast group формула.
//! - `peer_announce` строка 494 — peering hash формула.
//! - `descope_linklocal` строки 80-85.

use std::net::Ipv6Addr;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Default group_id (`AutoInterface.DEFAULT_GROUP_ID = "reticulum".encode("utf-8")`).
pub const DEFAULT_GROUP_ID: &[u8] = b"reticulum";
/// `AutoInterface.DEFAULT_DISCOVERY_PORT = 29716` — multicast UDP.
pub const DEFAULT_DISCOVERY_PORT: u16 = 29716;
/// `AutoInterface.DEFAULT_DATA_PORT = 42671` — unicast UDP для Reticulum packets.
pub const DEFAULT_DATA_PORT: u16 = 42671;

/// Unicast-порт реверс-анонса: `discovery_port + 1` (`AutoInterface.py:173`).
///
/// Это НЕ стилистика и не запас на будущее — реверс на `discovery_port`
/// эталон не слышит физически. Свой multicast-сокет он биндит на САМ
/// multicast-адрес (`AutoInterface.py:290-296`), поэтому unicast-датаграмму
/// с чужим destination IP ядро ему не отдаёт вовсе; под unicast у него
/// отдельный сокет на `link_local%ifname:discovery_port+1` (`:256-269`),
/// и туда же он шлёт свои реверсы (`:482`). Оба сокета кормят один и тот же
/// `discovery_handler` (`:300-305`), то есть валидация у них общая.
///
/// `None` только при `discovery_port == 65535`: следующего порта не существует.
/// Эталон в этом случае падает внутри `getaddrinfo`, мы отказываемся вслух.
pub fn unicast_discovery_port(discovery_port: u16) -> Option<u16> {
    discovery_port.checked_add(1)
}

/// Длина peering hash = `Identity.HASHLENGTH // 8 = 32` байта (полный SHA-256).
pub const PEERING_HASH_LEN: usize = 32;

/// Потолок таблицы пиров AutoInterface.
///
/// `AUTOIFACE-PEER-TABLE-UNCAPPED`: капа не было вовсе, а единственный гейт —
/// [`peering_hash`] от [`DEFAULT_GROUP_ID`], то есть от **публичной константы
/// RNS**, а не от секрета. Замер: 200 000 источников → 200 000 записей, 0
/// отказов, 200 000 целей обратного announce за один тик, RSS +18.8 МБ. Вторая
/// половина вреда — отражение: цель реверса выбирает атакующий, называя
/// адресата адресом источника.
///
/// Число не выведено из эталона (у RNS капа нет) — это наша политика:
/// L2-сегмент с более чем 256 узлами Min не тот случай, ради которого стоит
/// держать неограниченную таблицу, а цена потолка при 256 пирах — 256
/// 32-байтовых датаграмм за тик.
pub const MAX_PEERS: usize = 256;

/// How many peers of ONE interface (scope) may sit in the table unconfirmed —
/// admitted by a peering hash, but no data frame accepted from them yet.
///
/// `TASK-204` (AUTOIFACE-PEER-TABLE-SPOOF): the peering hash proves only
/// knowledge of the group id, public by default, so a LAN neighbour can name
/// any number of spoofed link-local sources. Before this quota such a flood
/// took all [`MAX_PEERS`] slots and every later real peer was refused. Now
/// spoofed entries compete only for this quota of their own interface, a
/// newcomer replaces the oldest unconfirmed entry there, and a peer whose
/// traffic was accepted leaves the quota and cannot be displaced.
///
/// The value is policy, not measurement: a quarter of the table keeps three
/// quarters for confirmed peers, and more than 64 Min nodes appearing on one
/// segment within one confirmation window is not the case worth designing for.
pub const MAX_UNCONFIRMED_PER_SCOPE: usize = MAX_PEERS / 4;

/// Unicast link-local, `fe80::/10`.
///
/// Своего `Ipv6Addr::is_unicast_link_local` в stable-std нет (feature `ip`),
/// поэтому предикат местный; проверка та же — старшие 10 бит.
pub fn is_unicast_link_local(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

/// Может ли датаграмма с этого источника вообще быть от соседа по L2.
///
/// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: все три UDP-сокета слушают `[::]`,
/// тогда как эталон биндит каждый на link-local с областью интерфейса
/// (`AutoInterface.py:292-296`, `:268-269`, `:333-337`). Бинд менять нельзя —
/// наш link-local меняется под нами (`IFACE-AUTO-LIMITS` п.3), и сокет,
/// прибитый к адресу, после смены оглох бы молча (причина записана в
/// `discovery::build_unicast_socket`). Поэтому граница переносится на приём.
///
/// Loopback пропускается намеренно: он не достижим извне хоста по
/// определению, а два процесса Min на одной машине — заявленный сценарий
/// (`SO_REUSEPORT` в обоих `build_*_socket`, `IPV6_MULTICAST_LOOP=1`).
/// Отсекается ровно то, что назвала запись: VPN/tun/тетеринг/docker-мост и
/// маршрутизируемый IPv6 извне — у них источник ни link-local, ни loopback.
pub fn is_link_neighbour_source(addr: Ipv6Addr) -> bool {
    is_unicast_link_local(addr) || addr.is_loopback()
}

/// Пришла ли датаграмма с того самого интерфейса, на котором мы работаем.
///
/// Вторая половина [`is_link_neighbour_source`]: адрес `fe80::1` существует на
/// каждом L2 одновременно, и без сверки области один и тот же сосед,
/// пришедший с docker-моста, неотличим от соседа по Wi-Fi. Ядро кладёт
/// `sin6_scope_id` = ifindex приёмного интерфейса ровно для link-local
/// источников — на этом уже стоит `data::recv_loop` (BUG-2).
///
/// У не-link-local источника (loopback) области нет, и требовать её нечего:
/// такой источник по определению локален для хоста.
pub fn scope_matches_interface(addr: Ipv6Addr, scope_id: u32, own_ifindex: u32) -> bool {
    !is_unicast_link_local(addr) || scope_id == own_ifindex
}

pub const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(1600);
pub const PEER_JOB_INTERVAL: Duration = Duration::from_secs(4);
pub const PEERING_TIMEOUT: Duration = Duration::from_secs(22);

/// `AutoInterface.MCAST_ECHO_TIMEOUT = 6.5` (`AutoInterface.py:63`).
///
/// `IFACE-AUTO-LIMITS` п.4: сколько ждём СВОЙ multicast обратно, прежде чем
/// счесть несущую потерянной. Не путать с [`PEERING_TIMEOUT`] — тот про
/// чужие пакеты («сосед замолчал»), этот про свои («нас самих не слышно»).
pub const MCAST_ECHO_TIMEOUT: Duration = Duration::from_millis(6500);
/// `announce_interval × 3.25 ≈ 5200 ms`.
pub const REVERSE_PEERING_INTERVAL: Duration = Duration::from_millis(5200);

/// Multicast address type, первый nibble после `ff`.
/// `MULTICAST_PERMANENT_ADDRESS_TYPE = "0"`, `TEMPORARY = "1"` (default).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MulticastAddressType {
    Permanent = 0,
    Temporary = 1,
}

impl MulticastAddressType {
    pub fn as_nibble(self) -> u8 {
        self as u8
    }
}

/// Multicast scope, второй nibble после `ff`. Default = `Link`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MulticastScope {
    Link = 0x2,
    Admin = 0x4,
    Site = 0x5,
    Organisation = 0x8,
    Global = 0xe,
}

impl MulticastScope {
    pub fn as_nibble(self) -> u8 {
        self as u8
    }
}

/// Вычислить multicast group address.
///
/// Алгоритм (зеркало `AutoInterface.__init__` строки 202-212):
/// 1. `g = SHA-256(group_id)` (32 байта).
/// 2. Сформировать 6 u16-групп из bytes `g[2..14]` big-endian: `(g[2*i+2]<<8)|g[2*i+3]`.
/// 3. Адрес = `ff{type}{scope}:0:G0:G1:G2:G3:G4:G5`.
///
/// Bytes `g[0..2]` и `g[14..32]` не используются — это by-design в reference RNS.
pub fn compute_multicast_group(
    group_id: &[u8],
    addr_type: MulticastAddressType,
    scope: MulticastScope,
) -> Ipv6Addr {
    let g = Sha256::digest(group_id);
    let first_segment: u16 =
        0xff00 | ((addr_type.as_nibble() as u16) << 4) | (scope.as_nibble() as u16);
    let second_segment: u16 = 0; // соответствует `gt = "0"` в reference.
    let group_segments: [u16; 6] = [
        u16::from_be_bytes([g[2], g[3]]),
        u16::from_be_bytes([g[4], g[5]]),
        u16::from_be_bytes([g[6], g[7]]),
        u16::from_be_bytes([g[8], g[9]]),
        u16::from_be_bytes([g[10], g[11]]),
        u16::from_be_bytes([g[12], g[13]]),
    ];
    Ipv6Addr::new(
        first_segment,
        second_segment,
        group_segments[0],
        group_segments[1],
        group_segments[2],
        group_segments[3],
        group_segments[4],
        group_segments[5],
    )
}

/// "Descope" link-local address как делает reference RNS перед хешированием:
/// 1. Strip `%ifname` suffix (Linux/macOS zone-id).
/// 2. `fe80:N::` → `fe80::` (BSD embedded scope replacement).
///
/// Это критично: peering hash считается над STRING формой, и одинаковый адрес
/// в разных формах даст разные hash'и.
pub fn descope_link_local(addr: &str) -> String {
    // (1) strip everything after '%'
    let without_zone = match addr.find('%') {
        Some(i) => &addr[..i],
        None => addr,
    };
    // (2) replace "fe80:<hex>::" with "fe80::" — но ТОЛЬКО если есть префикс fe80:
    //     и затем последовательность hex chars + `::`. Не трогаем `fe80::*` (нет hex до `::`).
    if let Some(rest) = without_zone.strip_prefix("fe80:") {
        // rest начинается с hex+'::' или сразу с ':' (т.е. `fe80::...`).
        if rest.starts_with(':') {
            return without_zone.to_string(); // уже `fe80::*`, не трогаем.
        }
        // Найти первый `::` в rest.
        if let Some(idx) = rest.find("::") {
            // Проверить что rest[..idx] — это hex chars (0-9a-f).
            let prefix = &rest[..idx];
            if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_hexdigit()) {
                let suffix = &rest[idx + 2..]; // часть после `::`
                return format!("fe80::{suffix}");
            }
        }
    }
    without_zone.to_string()
}

/// Peering hash: `SHA-256(group_id || ipv6_addr_str.utf8)`. 32 байта.
///
/// `ipv6_addr_str` должен уже быть descoped (`descope_link_local`). Wire-compat —
/// receiver вычисляет тот же hash из адреса отправителя.
pub fn peering_hash(group_id: &[u8], ipv6_addr_str: &str) -> [u8; PEERING_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(group_id);
    hasher.update(ipv6_addr_str.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; PEERING_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Трипвайр на ЧИСЛО. Отдельная рука нужна потому, что боевая проверка
    /// («реверс уходит туда, где слушает unicast-сокет») привязана к смещению
    /// ПО ИМЕНИ: смени `+1` на `+2` — и отправка, и приём уедут вместе, а
    /// связь с эталоном порвётся молча. Здесь стоит литерал, и он краснеет.
    #[test]
    fn the_unicast_discovery_port_is_pinned_to_the_reference_number() {
        assert_eq!(
            unicast_discovery_port(DEFAULT_DISCOVERY_PORT),
            Some(29717),
            "эталон слушает реверс на 29717 (`AutoInterface.py:173,256-269,482`); \
             если число меняется — оно перестаёт сходиться с rnsd"
        );
        assert_eq!(unicast_discovery_port(u16::MAX), None, "за 65535 порта нет");
    }

    /// Golden — sha256("reticulum")[:32 hex] = первые 16 байт = eac4d70bfb1c16e45e39485e31e1f5cc.
    /// Сверено с `python-rns` при разборе 3d wire-format.
    #[test]
    fn multicast_group_link_temporary_default() {
        let g = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        );
        let expected: Ipv6Addr = "ff12:0:d70b:fb1c:16e4:5e39:485e:31e1".parse().unwrap();
        assert_eq!(g, expected, "expected {expected}, got {g}");
    }

    #[test]
    fn multicast_group_link_permanent() {
        let g = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Permanent,
            MulticastScope::Link,
        );
        let expected: Ipv6Addr = "ff02:0:d70b:fb1c:16e4:5e39:485e:31e1".parse().unwrap();
        assert_eq!(g, expected);
    }

    #[test]
    fn multicast_group_admin_temporary() {
        let g = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Admin,
        );
        let expected: Ipv6Addr = "ff14:0:d70b:fb1c:16e4:5e39:485e:31e1".parse().unwrap();
        assert_eq!(g, expected);
    }

    #[test]
    fn descope_strips_zone_id() {
        assert_eq!(descope_link_local("fe80::1%eth0"), "fe80::1");
        assert_eq!(descope_link_local("fe80::a:b%wlan0"), "fe80::a:b");
    }

    #[test]
    fn descope_replaces_embedded_scope() {
        // BSD embedded scope: `fe80:N::` → `fe80::`.
        assert_eq!(descope_link_local("fe80:0::1"), "fe80::1");
        // Многосимвольный hex.
        assert_eq!(descope_link_local("fe80:a1f::42"), "fe80::42");
    }

    #[test]
    fn descope_leaves_clean_addresses_alone() {
        assert_eq!(descope_link_local("fe80::1"), "fe80::1");
        assert_eq!(descope_link_local("::1"), "::1");
        // Без `fe80:` префикса — ничего не трогаем.
        assert_eq!(descope_link_local("2001:db8::1"), "2001:db8::1");
    }

    /// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: перечисление сцены, а не пример.
    ///
    /// Каждый адрес назван вместе с тем, чем он приезжает на сокет `[::]`:
    /// именно эти источники запись назвала достижимыми вне своего L2.
    #[test]
    fn only_link_local_and_loopback_pass_as_neighbours() {
        let accepted = [
            "fe80::1",         // сосед по L2
            "fe80::ff:fe00:1", // он же по EUI-64
            "febf::1",         // верхняя граница fe80::/10
            "::1",             // второй процесс Min на этой машине
        ];
        let refused = [
            "2001:db8::1", // маршрутизируемый глобальный — «извне»
            "fd00::1",     // ULA: docker-мост, тетеринг
            "fec0::1",     // site-local, ниже границы fe80::/10
            "fe7f::1",     // на один бит мимо префикса
            "::",          // unspecified
            "ff02::1",     // multicast как ИСТОЧНИК законным не бывает
        ];
        for a in accepted {
            let addr: Ipv6Addr = a.parse().unwrap();
            assert!(is_link_neighbour_source(addr), "{a} обязан приниматься");
        }
        for a in refused {
            let addr: Ipv6Addr = a.parse().unwrap();
            assert!(!is_link_neighbour_source(addr), "{a} обязан отвергаться");
        }
        assert_eq!(
            accepted.len() + refused.len(),
            10,
            "рассмотрено 10 источников: расхождение значит, что сцену урезали"
        );
    }

    #[test]
    fn peering_hash_default_group_fe80_1() {
        let h = peering_hash(DEFAULT_GROUP_ID, "fe80::1");
        // Golden из reference RNS:
        //   SHA-256(b"reticulum" + b"fe80::1") = 97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163
        let expected = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163";
        assert_eq!(hex::encode(h), expected);
    }

    #[test]
    fn peering_hash_default_group_fe80_abcd() {
        let h = peering_hash(DEFAULT_GROUP_ID, "fe80::abcd");
        let expected = "6baf1d796fef3f836a2c27b79d57f745633d6b38ad50d0d5d3a2db92d7d3a823";
        assert_eq!(hex::encode(h), expected);
    }
}
