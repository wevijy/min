// SPDX-License-Identifier: Apache-2.0
//! Бюджет размера пакета: MTU и производные от него MDU.
//!
//! Порт арифметики, которой у нас не было (`PKT-F12`). В RNS она живёт в двух
//! местах: `Reticulum.MDU/HEADER_MAXSIZE/IFAC_MIN_SIZE` (сколько влезет —
//! считается заранее) и `Packet.pack()` (`Packet.py:235`, `raise IOError` при
//! `len(raw) > MTU` — через это место проходит каждый исходящий пакет). У нас
//! не было ни того, ни другого: единственным потолком во всём проекте был
//! литерал `440` на одном пути отправки.
//!
//! # Почему числа НЕ равны RNS-овским
//!
//! RNS считает по 16-байтовому адресу (`TRUNCATED_HASHLENGTH = 128`) и по
//! AES-CBC-токену. У нас адрес 24 байта ([`min_identity::ADDRESS_LEN`]),
//! `link_id` остался 16-байтовым ([`crate::link::LINK_ID_LEN`]), а на проводе
//! XChaCha20-Poly1305 (WIRE-CRYPTO-2). Поэтому все константы здесь выведены из
//! наших ширин, а не транскрибированы: смена [`min_identity::ADDRESS_LEN`]
//! пересчитывает их сама, а тест `budget_numbers_of_today` заставляет автора
//! такой смены сверить новые числа глазами.
//!
//! # Что означает «влезает»
//!
//! Исходящий пакет originator'а — HEADER_1. Транзитный узел переписывает его в
//! HEADER_2, дописывая свой `transport_id` ([`RELAY_GROWTH`] байт,
//! `relay::prepare_relayed_data`). Значит бюджет originator'а — не `MTU`, а
//! [`ORIGINATOR_WIRE_MAX`]: пакет должен влезть ПОСЛЕ релея. Именно это
//! кодирует RNS-овский `MDU = MTU - HEADER_MAXSIZE - IFAC_MIN_SIZE`.
//!
//! # Чего эти константы НЕ обещают
//!
//! Что весь наш трафик в них укладывается — не обещают, и это замерено, а не
//! предположено (`sender::tests`, `ratchet_session::tests`):
//!
//! - opportunistic SINGLE-LXMF: накладные `100` Б (заголовок 27 + конверт 73),
//!   пустое тело LXMF — 127 Б ⇒ на текст остаётся ≈ 248 байт;
//! - secure-путь (MLS-over-Link): накладные **206** Б фиксированно
//!   (заголовок 19 + Link-seal 42 + MLS ≈ 145) ⇒ на текст остаётся ≈ 141 байт.
//!
//! Поэтому `ensure_*` здесь — арифметика и её проверка, а НЕ разрешение слать.
//! Кто именно роняет отправку, а кто только фиксирует превышение в логе,
//! решается на вызывающей стороне: см. `min_node::sender`.

use min_identity::ADDRESS_LEN;
use thiserror::Error;

use crate::link::{LINK_ID_LEN, RNS_MTU};

/// `Reticulum.MTU` — потолок одного пакета на проводе.
pub const MTU: usize = RNS_MTU as usize;

/// `Reticulum.IFAC_MIN_SIZE` — минимальный резерв под IFAC-обёртку
/// (`ifac::apply_outbound` на TCP-путях). Резервируется всегда: интерфейс
/// может быть поднят с IFAC уже после того, как пакет собран.
pub const IFAC_MIN_SIZE: usize = 1;

/// Байты заголовка до адресного поля: `flags(1) + hops(1)`.
/// Единственное объявление — `data`/`link`/`path` берут его отсюда.
pub const PRE_TARGET_LEN: usize = 2;
/// Байт `context` после адресного поля.
pub const CONTEXT_LEN: usize = 1;

/// Сколько байт дописывает транзитный узел, переписывая HEADER_1 → HEADER_2
/// (`transport_id`).
pub const RELAY_GROWTH: usize = ADDRESS_LEN;

/// HEADER_1 к SINGLE-адресату: `flags + hops + destination_hash + context`.
pub const HEADER_MINSIZE_SINGLE: usize = PRE_TARGET_LEN + ADDRESS_LEN + CONTEXT_LEN;
/// HEADER_2 к SINGLE-адресату (после релея).
pub const HEADER_MAXSIZE_SINGLE: usize = HEADER_MINSIZE_SINGLE + RELAY_GROWTH;
/// HEADER_1 к LINK-адресату: адресное поле — `link_id`, он уже 16-байтовый.
pub const HEADER_MINSIZE_LINK: usize = PRE_TARGET_LEN + LINK_ID_LEN + CONTEXT_LEN;
/// HEADER_2 к LINK-адресату (после релея).
pub const HEADER_MAXSIZE_LINK: usize = HEADER_MINSIZE_LINK + RELAY_GROWTH;

/// Минимальный AEAD-конверт на проводе: `suite_tag(1) + nonce(24) + tag(16)`.
/// Зеркало `min_crypto::aead::AEAD_MIN_WIRE_LEN` — литерал, потому что
/// `min-crypto` здесь лишь dev-dep (тот же приём, что `data::MIN_TOKEN_LEN`).
/// Равенство проверяется не глазами, а тестом `aead_overhead_matches_min_crypto`.
pub const AEAD_WIRE_OVERHEAD: usize = 1 + 24 + 16;

/// Masked pair hint of the v3 envelope (`min_crypto::pair_envelope`).
pub const PAIR_HINT_LEN: usize = 8;

/// An open pair ack, `pair_id(8) || tag(16)` (`min_crypto::pair_envelope::
/// PAIR_ACK_LEN`, TASK-170 §3.3) — the parse floor of its context. Checked
/// against min-crypto by `pair_ack_len_matches_min_crypto`.
pub const PAIR_ACK_LEN: usize = 8 + 16;

/// Накладные конверта к SINGLE-адресату — однопакетного конверта v3 под
/// парой (`min_crypto::pair_envelope::seal`, TASK-170 §4):
/// `ephemeral_x25519_pub(32) || pair_hint(8) || suite_tag(1) || nonce(24) ||
/// tag(16)`. Классический `min_crypto::encrypt` на 8 Б короче и до шага 6
/// укладывается в тот же бюджет.
pub const SINGLE_ENVELOPE_OVERHEAD: usize = 32 + PAIR_HINT_LEN + AEAD_WIRE_OVERHEAD;

/// Накладные конверта поверх Link (`min_crypto::seal_link`):
/// `flags(1) || suite_tag(1) || nonce(24) || tag(16)`.
pub const LINK_ENVELOPE_OVERHEAD: usize = 1 + AEAD_WIRE_OVERHEAD;

/// `Reticulum.MDU` — сколько остаётся под payload SINGLE-пакета, который
/// обязан пережить релей.
pub const MDU: usize = MTU - HEADER_MAXSIZE_SINGLE - IFAC_MIN_SIZE;

/// `Packet.ENCRYPTED_MDU` — сколько остаётся под открытый текст под конвертом
/// к SINGLE-адресату (LXMF-тело opportunistic-отправки).
pub const ENCRYPTED_MDU: usize = MDU - SINGLE_ENVELOPE_OVERHEAD;

/// `Link.MDU` — сколько остаётся под открытый текст в пакете, адресованном
/// `link_id` и пережившем релей. Якорь нарезки Resource-part'ов был бы этим
/// числом, если бы считался по нашим ширинам (сейчас `min_resource::consts::SDU`
/// = 431 выведен по RNS-овским 16 байт + AES-CBC — см. отчёт `PKT-F12`).
pub const LINK_MDU: usize = MTU - HEADER_MAXSIZE_LINK - IFAC_MIN_SIZE - LINK_ENVELOPE_OVERHEAD;

/// Потолок HEADER_1-пакета у originator'а: после релея он вырастет на
/// [`RELAY_GROWTH`], и с [`IFAC_MIN_SIZE`] обязан остаться в [`MTU`].
pub const ORIGINATOR_WIRE_MAX: usize = MTU - IFAC_MIN_SIZE - RELAY_GROWTH;

// Смена ширины адреса на «широкую» не должна тихо уводить бюджет в underflow:
// пусть падает компиляция, а не runtime.
const _: () = assert!(MTU > HEADER_MAXSIZE_SINGLE + IFAC_MIN_SIZE);
const _: () = assert!(MDU > SINGLE_ENVELOPE_OVERHEAD);
const _: () = assert!(MTU > HEADER_MAXSIZE_LINK + IFAC_MIN_SIZE + LINK_ENVELOPE_OVERHEAD);

/// Пакет не помещается в бюджет. Аналог RNS-овского
/// `IOError("Packet size ... exceeds MTU ...")` (`Packet.py:236`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("пакет {len} Б превышает бюджет {max} Б")]
pub struct OversizeError {
    /// Фактическая длина wire-буфера.
    pub len: usize,
    /// Потолок, который он превысил.
    pub max: usize,
}

/// Проверка для собственного (HEADER_1) пакета: влезет ли он ПОСЛЕ релея.
pub fn ensure_relayable(wire: &[u8]) -> Result<(), OversizeError> {
    check(wire.len(), ORIGINATOR_WIRE_MAX)
}

/// Потолок уже отрелеенного (HEADER_2) пакета: [`MTU`] минус резерв под IFAC.
///
/// Отдельной константой, потому что у числа два потребителя с разными
/// входами: [`ensure_within_mtu`] меряет готовый буфер, а релей обязан
/// решить ДО сериализации (`min_node::relay::prepare_relayed_data`,
/// `RELAY-DOES-NOT-CHECK-MTU`). Два места, считающие `MTU - IFAC_MIN_SIZE`
/// каждое по-своему, разъехались бы молча.
pub const RELAYED_WIRE_MAX: usize = MTU - IFAC_MIN_SIZE;

/// Проверка для уже отрелеенного (HEADER_2) пакета: влезает ли он в [`MTU`]
/// с резервом под IFAC.
pub fn ensure_within_mtu(wire: &[u8]) -> Result<(), OversizeError> {
    check(wire.len(), RELAYED_WIRE_MAX)
}

fn check(len: usize, max: usize) -> Result<(), OversizeError> {
    if len > max {
        return Err(OversizeError { len, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Числа сегодняшнего дня, выписанные явно. Тест не «проверяет
    /// арифметику» (это было бы кругом) — он ЛОМАЕТСЯ при смене ширины
    /// адреса или AEAD-сюиты и тем заставляет пересчитать бюджеты глазами,
    /// а не унаследовать литерал. Ровно этого не случилось с `440`, который
    /// пережил миграцию `ADDRESS_LEN` 16 → 24 молча.
    #[test]
    fn budget_numbers_of_today() {
        assert_eq!(ADDRESS_LEN, 24, "адрес сменил ширину — пересчитай ниже");
        assert_eq!(LINK_ID_LEN, 16, "link_id сменил ширину — пересчитай ниже");
        assert_eq!(MTU, 500);
        assert_eq!(HEADER_MINSIZE_SINGLE, 27);
        assert_eq!(HEADER_MAXSIZE_SINGLE, 51);
        assert_eq!(HEADER_MINSIZE_LINK, 19);
        assert_eq!(HEADER_MAXSIZE_LINK, 43);
        assert_eq!(AEAD_WIRE_OVERHEAD, 41);
        assert_eq!(SINGLE_ENVELOPE_OVERHEAD, 81);
        assert_eq!(LINK_ENVELOPE_OVERHEAD, 42);
        assert_eq!(MDU, 448);
        assert_eq!(ENCRYPTED_MDU, 367);
        assert_eq!(LINK_MDU, 414);
        assert_eq!(ORIGINATOR_WIRE_MAX, 475);
    }

    /// Бюджет originator'а — ровно тот, после которого релей выводит пакет за
    /// MTU. Проверяется сложением, а не повтором формулы.
    #[test]
    fn originator_budget_is_exactly_what_survives_relay() {
        assert_eq!(ORIGINATOR_WIRE_MAX + RELAY_GROWTH + IFAC_MIN_SIZE, MTU);
        assert!(ensure_relayable(&vec![0u8; ORIGINATOR_WIRE_MAX]).is_ok());
        assert_eq!(
            ensure_relayable(&vec![0u8; ORIGINATOR_WIRE_MAX + 1]),
            Err(OversizeError {
                len: ORIGINATOR_WIRE_MAX + 1,
                max: ORIGINATOR_WIRE_MAX,
            })
        );
    }

    #[test]
    fn relayed_packet_budget_leaves_room_for_ifac() {
        assert!(ensure_within_mtu(&vec![0u8; MTU - IFAC_MIN_SIZE]).is_ok());
        assert!(ensure_within_mtu(&vec![0u8; MTU]).is_err());
    }

    /// SINGLE-пакет ровно в бюджете, собранный не арифметикой, а сборщиком.
    #[test]
    fn single_packet_at_budget_fits_after_relay() {
        use crate::data::{DataPacket, CONTEXT_NONE};
        let token = vec![0xABu8; ENCRYPTED_MDU + SINGLE_ENVELOPE_OVERHEAD];
        let pkt = DataPacket::new([0x11; ADDRESS_LEN], token, CONTEXT_NONE);
        let wire = pkt.to_bytes();
        assert_eq!(wire.len(), ORIGINATOR_WIRE_MAX);
        assert!(ensure_relayable(&wire).is_ok());

        let mut relayed = pkt.clone();
        relayed.transport_id = Some([0x22; ADDRESS_LEN]);
        assert!(ensure_within_mtu(&relayed.to_bytes()).is_ok());
    }
}
