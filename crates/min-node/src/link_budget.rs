// SPDX-License-Identifier: Apache-2.0
//! `PKT-F16`: бюджет времени на установление Link'а — **по расстоянию до
//! адресата, а не одной константой на всех**.
//!
//! Пакету, идущему через десять ретрансляторов, до адресата и обратно нужно
//! ровно вдесятеро больше времени, чем соседскому. Число хопов у нас лежит в
//! таблице путей с самого первого announce ([`min_path::PathEntry::hops`],
//! `known_destinations.hops`), но до `PKT-F16` ни один дедлайн его не читал:
//! `TIMEOUT_PER_HOP` давал ноль хитов по всему workspace. Отсюда отказ
//! `SecureSessionFailed{"ratchet Link handshake timeout (no LinkProof)"}` у
//! дальнего собеседника **по дедлайну, а не по потере**.
//!
//! Reference: `RNS/Link.py:282-284` — инициатор считает
//! `establishment_timeout = first_hop_timeout(dest) + ESTABLISHMENT_TIMEOUT_PER_HOP
//! × max(1, Transport.hops_to(dest))`, где `ESTABLISHMENT_TIMEOUT_PER_HOP =
//! RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT = 6` (`Link.py:75`,
//! `Reticulum.py:141`).
//!
//! **Три расхождения с RNS — осознанные, не недоделки.**
//!
//! 1. **Слагаемого `first_hop_timeout` нет.** В RNS оно выводится из битрейта
//!    интерфейса; у нас модели полосы нет вовсе (та же дыра заведена как G9 в
//!    `docs/rns-diff/transport-routing.md`). Складывать с нулём честнее, чем
//!    подставить выдуманное число.
//! 2. **Неизвестное расстояние НЕ равно `PATHFINDER_M`.** `Transport.hops_to`
//!    при отсутствии пути возвращает 128 (`Transport.py:2630-2638`), и RNS
//!    может себе это позволить: он LR **маршрутизирует** и без записи в таблице
//!    вообще не отправит. Мы LR флудим (`SIM-FIND-1`), поэтому «пути не знаю»
//!    у нас — рабочий режим, а не отказ, и 6 × 128 = 768 с ожидания были бы не
//!    щедростью, а зависанием. Не знаем расстояния — остаётся прежний плоский
//!    базис.
//! 3. **Потолок.** `hops` приходит из чужой визитки, то есть это ввод
//!    недоброжелателя: announce с `hops = 127` купил бы ему 762 с нашей RAM на
//!    каждую запись pending-Link'а. Потолок — [`LINK_PROOF_WAIT_MAX`].

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_path::PathTable;

/// Сколько времени добавляет один хоп к бюджету установления Link'а.
///
/// Reference: `RNS/Reticulum.py:141` `DEFAULT_PER_HOP_TIMEOUT = 6`, который
/// `RNS/Link.py:75` переименовывает в `ESTABLISHMENT_TIMEOUT_PER_HOP`, а
/// `RNS/Transport.py:1574` использует для транзитного `proof_timeout`.
pub(crate) const ESTABLISHMENT_TIMEOUT_PER_HOP: Duration = Duration::from_secs(6);

/// Потолок окна ожидания `LinkProof`.
///
/// Равен [`crate::ratchet_session::RATCHET_PENDING_TTL`], и это не совпадение:
/// весь handshake обязан уложиться в него, `gc_expired` снимает запись
/// реестра ровно на этом сроке. Ждать LP дольше, чем живёт сам handshake,
/// значит держать заведомо осиротевшую запись — инициатор бы получил LP,
/// которому уже некуда приехать.
///
/// Той же величиной ограничены и Link'и Resource-плеча, у которых реестра
/// сессий нет: там потолок стережёт не согласованность, а RAM — `hops` в него
/// приходит из чужой визитки (см. расхождение 3 в доке модуля).
pub(crate) const LINK_PROOF_WAIT_MAX: Duration = crate::ratchet_session::RATCHET_PENDING_TTL;

/// Расстояние до адресата в хопах — из таблицы путей в RAM, затем из строки
/// `known_destinations` на диске.
///
/// Mirror `RNS/Transport.py:2630-2638 hops_to`, но `None` вместо
/// `PATHFINDER_M` при неизвестном пути (расхождение 2 в доке модуля).
///
/// Порядок «RAM, потом диск» тот же, что у
/// [`crate::pq_bundle_session::pq_readiness`], и по той же причине: обе записи
/// пишет один и тот же приём announce (`handlers::handle_incoming_announce`),
/// но у RAM-таблицы есть cap `MAX_KNOWN_DESTINATIONS` — вытеснённый путь
/// остаётся только на диске. `path_table = None` — для вызывающих, у которых
/// под рукой лишь store (плечо Resource'а).
pub(crate) fn hops_to(
    dest: &[u8; ADDRESS_LEN],
    path_table: Option<&PathTable>,
    store: Option<&min_store::Store>,
) -> Option<u8> {
    path_table
        .and_then(|t| t.get(dest))
        .map(|e| e.hops)
        .or_else(|| {
            store
                .and_then(|s| s.known_dest_get(*dest).ok().flatten())
                .map(|kd| kd.hops)
        })
}

/// Сколько ждать `LinkProof` от адресата, до которого `hops` хопов.
///
/// `base` — прежний плоский TTL вызывающего; он остаётся **полом**, а не
/// заменяется. У RNS ретрансмита `LinkRequest` нет вовсе, у нас он есть
/// (`SIM-FIND-6`, расписание 1 с/2 с/4 с), и все попытки обязаны укладываться
/// в окно — иначе backoff тихо превратится в один-единственный выстрел. Ровно
/// поэтому близкий пир (`hops` 0 или 1) получает тот же бюджет, что и до
/// `PKT-F16`: 6 × 1 = 6 с оказалось бы КОРОЧЕ сегодняшних 10 с.
pub(crate) fn link_proof_wait(base: Duration, hops: Option<u8>) -> Duration {
    let scaled = ESTABLISHMENT_TIMEOUT_PER_HOP * u32::from(hops.unwrap_or(0).max(1));
    scaled.max(base).min(LINK_PROOF_WAIT_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    /// Базис вызывающих (оба плеча Link'а живут на 10 с).
    const BASE: Duration = Duration::from_secs(10);

    #[test]
    fn near_peer_budget_is_unchanged() {
        // Ни расстояния не знаем, ни хопа не прошли, ни один хоп — всё это
        // прежние 10 с. Правка не имеет права трогать соседа.
        for hops in [None, Some(0), Some(1)] {
            assert_eq!(link_proof_wait(BASE, hops), BASE, "hops = {hops:?}");
        }
    }

    #[test]
    fn far_peer_budget_grows_per_hop() {
        // 6 с/хоп начинают перебивать пол с двух хопов.
        assert_eq!(link_proof_wait(BASE, Some(2)), Duration::from_secs(12));
        assert_eq!(link_proof_wait(BASE, Some(3)), Duration::from_secs(18));
        assert_eq!(link_proof_wait(BASE, Some(4)), Duration::from_secs(24));
    }

    #[test]
    fn budget_never_outlives_the_handshake_window() {
        // Потолок держит ВСЕ значения, включая враждебные: `hops` приезжает
        // из чужой визитки.
        for hops in 0u8..=u8::MAX {
            assert!(
                link_proof_wait(BASE, Some(hops)) <= crate::ratchet_session::RATCHET_PENDING_TTL,
                "hops = {hops}"
            );
        }
        assert_eq!(link_proof_wait(BASE, Some(127)), LINK_PROOF_WAIT_MAX);
    }

    /// `SIM-FIND-6`-инвариант: весь backoff LR (1 + 2 + 4 = 7 с) обязан
    /// помещаться в окно при ЛЮБОМ расстоянии — иначе ретрансмит перестанет
    /// быть ретрансмитом.
    #[test]
    fn lr_retransmit_budget_fits_any_distance() {
        let backoff: Duration = crate::node::RATCHET_LR_RETRANSMIT_BASE * 7; // 1+2+4
        for hops in 0u8..=u8::MAX {
            assert!(
                link_proof_wait(BASE, Some(hops)) > backoff,
                "hops = {hops}: окно {:?} не вмещает backoff {backoff:?}",
                link_proof_wait(BASE, Some(hops))
            );
        }
    }

    #[test]
    fn hops_come_from_ram_first_then_disk() {
        let peer = PrivateIdentity::generate();
        let dest = peer.public().hash();
        let store = min_store::Store::open_in_memory().expect("store");
        let mut table = PathTable::new();

        // Ни там, ни там — расстояния нет (а не «0» и не 128).
        assert_eq!(hops_to(&dest, Some(&table), Some(&store)), None);

        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: dest,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 7,
                last_seen_ms: 0,
                prekey: None,
            })
            .expect("upsert");
        assert_eq!(hops_to(&dest, Some(&table), Some(&store)), Some(7));
        assert_eq!(hops_to(&dest, None, Some(&store)), Some(7));

        table.seed(
            dest,
            min_path::PathEntry {
                public_identity: peer.public(),
                hops: 3,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        assert_eq!(
            hops_to(&dest, Some(&table), Some(&store)),
            Some(3),
            "RAM свежее диска"
        );
    }
}
