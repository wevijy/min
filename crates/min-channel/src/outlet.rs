// SPDX-License-Identifier: Apache-2.0
//! Транспортный seam Channel'а. Reference: `Channel.py::ChannelOutletBase`
//! (помечен upstream'ом *"DEPRECATED: created for testing; eventually
//! Channel will use Link directly"* — т.е. логика Channel намеренно
//! отделена от Link через этот trait; mock-реализация = штатный тест-seam).
//!
//! Sans-io отличие от python: вместо `set_packet_{delivered,timeout}_
//! callback` (callback-нити) — драйвер опрашивает `packet_state` на
//! `tick`. Контракт байт-в-байт тот же, нити убраны.
//!
//! `: Send` в bound — сейчас (S2a), не retro-fit: в S3 outlet живёт в
//! async `node_loop` (`.await` зовёт Channel-методы), иначе S3 потребует
//! слома публичного API.

/// Непрозрачный идентификатор отправленного пакета (выдаёт outlet из
/// `send`; драйвер опрашивает по нему `packet_state`). `Channel.py`:
/// `outlet.get_packet_id(packet)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketId(pub u64);

/// Состояние отправленного сообщения. Reference: `Channel.py::MessageState`
/// (`MSGSTATE_NEW=0/SENT=1/DELIVERED=2/FAILED=3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageState {
    New,
    Sent,
    Delivered,
    Failed,
}

/// Абстракция транспорта под Channel (`ChannelOutletBase`). S2a (receive-
/// only) методы не вызывает — но `Channel::new` хранит outlet (faithful к
/// `Channel.__init__(self, outlet)`; Buffer-слой S4 читает `_outlet`).
/// Полный набор методов = документированный RNS-контракт (не спекуляция);
/// реальная реализация (`LinkChannelOutlet`) = S3.
pub trait ChannelOutlet: Send {
    /// Отправить raw-кадр (станет `data` пакета `context=CHANNEL` поверх
    /// Link в S3). Возвращает трекинг-id. `ChannelOutletBase.send`.
    fn send(&mut self, raw: &[u8]) -> PacketId;

    /// Переотправить ранее отправленный пакет (retry). `.resend`.
    fn resend(&mut self, packet: PacketId);

    /// Maximum Data Unit Link'а (байт). `.mdu`.
    fn mdu(&self) -> usize;

    /// RTT Link'а в секундах (для adaptive window/timeout, S2b/c). `.rtt`.
    fn rtt(&self) -> f64;

    /// Пригоден ли транспорт к отправке прямо сейчас. `.is_usable`.
    fn is_usable(&self) -> bool;

    /// Состояние ранее отправленного пакета (sans-io: опрос вместо
    /// callback). `.get_packet_state`.
    fn packet_state(&self, packet: PacketId) -> MessageState;

    /// Сигнал «retry-бюджет исчерпан» → teardown Link. `.timed_out`.
    fn timed_out(&mut self);
}
