// SPDX-License-Identifier: Apache-2.0
//! Сообщения Channel'а. Reference: `Channel.py::MessageBase` (`MSGTYPE`
//! class-var + `pack()` + `unpack(raw)`).
//!
//! Расщеплено на два trait'а по Rust-идиоме «object-safe vs associated-
//! const»: [`ChannelMessage`] (dyn — летает в `rx_ring` как
//! `Box<dyn ChannelMessage>`), [`RegisterableMessage`] (Sized — даёт
//! `MSGTYPE`-const + конструктор `decode` для type-keyed registry).
//! Это НЕ user-контрибуция (registry HashMap-factory vs enum —
//! Rust-идиома, не feature-shaping; решено архитектурно).

use core::any::Any;

use crate::channel::ChannelError;

/// Объектная часть (dyn-dispatch на приёме). `MessageBase` без статики.
pub trait ChannelMessage: core::fmt::Debug + Send + 'static {
    /// MSGTYPE экземпляра (`MessageBase.MSGTYPE`).
    fn msgtype(&self) -> u16;

    /// Сериализация в тело Envelope (`MessageBase.pack`). Зовётся
    /// send-путём (S2b) — в trait сейчас, чтобы S2b не ломал API.
    fn pack(&self) -> Vec<u8>;

    /// Downcast-хук: потребитель `receive()` достаёт конкретный тип
    /// (Rust-аналог python `isinstance`).
    fn as_any(&self) -> &dyn Any;
}

/// Статическая часть: регистрируемый тип сообщения.
/// `Channel.register_message_type` требует от класса MSGTYPE + no-arg
/// конструируемость + `unpack`; здесь — `MSGTYPE`-const + `decode`.
pub trait RegisterableMessage: ChannelMessage + Sized {
    /// Уникальный идентификатор класса. `>= 0xF000` зарезервированы
    /// системой (`Channel._register_message_type`: гейт `is_system`).
    const MSGTYPE: u16;

    /// Сконструировать из тела Envelope (`MessageBase.unpack`).
    fn decode(raw: &[u8]) -> Result<Self, ChannelError>;
}
