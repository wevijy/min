// SPDX-License-Identifier: Apache-2.0
//! Channel messages. Reference: `Channel.py::MessageBase` (`MSGTYPE`
//! class-var + `pack()` + `unpack(raw)`).
//!
//! Split into two traits by the Rust idiom "object-safe vs associated
//! const": [`ChannelMessage`] (dyn — flies through `rx_ring` as
//! `Box<dyn ChannelMessage>`), [`RegisterableMessage`] (Sized — provides
//! the `MSGTYPE` const + the `decode` constructor for the type-keyed registry).
//! This is NOT a user contribution (a registry HashMap-factory vs an enum —
//! a Rust idiom, not feature-shaping; decided architecturally).

use core::any::Any;

use crate::channel::ChannelError;

/// Object part (dyn dispatch on receive). `MessageBase` without statics.
pub trait ChannelMessage: core::fmt::Debug + Send + 'static {
    /// The instance's MSGTYPE (`MessageBase.MSGTYPE`).
    fn msgtype(&self) -> u16;

    /// Serialization into the Envelope body (`MessageBase.pack`). Called by the
    /// send path (S2b) — in the trait now, so that S2b does not break the API.
    fn pack(&self) -> Vec<u8>;

    /// Downcast hook: the consumer of `receive()` takes out the concrete type
    /// (the Rust analogue of python `isinstance`).
    fn as_any(&self) -> &dyn Any;
}

/// Static part: a registrable message type.
/// `Channel.register_message_type` requires from the class MSGTYPE + a no-arg
/// constructibility + `unpack`; here — the `MSGTYPE` const + `decode`.
pub trait RegisterableMessage: ChannelMessage + Sized {
    /// A unique class identifier. `>= 0xF000` are reserved
    /// by the system (`Channel._register_message_type`: the `is_system` gate).
    const MSGTYPE: u16;

    /// Construct from the Envelope body (`MessageBase.unpack`).
    fn decode(raw: &[u8]) -> Result<Self, ChannelError>;
}
