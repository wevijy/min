// SPDX-License-Identifier: Apache-2.0
//! LXMF minimal wire-format. Reference: `LXMF/LXMessage.py::pack`/`unpack`.
//!
//! Wire bytes:
//! ```text
//! destination_hash (24) | source_hash (24) | signature (64) | msgpack_payload
//! ```
//!
//! `msgpack_payload = msgpack.packb([timestamp_f64, title_bin, content_bin, fields_map])`.
//!
//! Подпись: `signature = Ed25519.sign(source.priv, signed_part)` где
//! ```text
//! hashed_part = destination_hash || source_hash || msgpack_payload
//! message_hash = SHA-256(hashed_part)             # 32 bytes
//! signed_part  = hashed_part || message_hash
//! ```
//!
//! `msgpack_payload` в `hashed_part` — **4-элементный**. Отправитель может
//! приложить message-stamp пятым элементом уже ПОСЛЕ подписи, поэтому на
//! проводе payload бывает 5-элементным; перед проверкой подписи stamp
//! отрезается — см. [`signed_payload`] (PKT-F11).
//!
//! Ширина `destination_hash`/`source_hash` у Min — [`DESTINATION_LEN`] (24),
//! а не 16 как в RNS/LXMF (осознанное расхождение, see `min_identity::ADDRESS_LEN`).
//! Байтовая семантика payload'а от этого не зависит и сверяется с
//! реальным python-LXMF (`tests/interop/lxmf_message_stamp_vectors.json`).

use min_identity::ADDRESS_LEN;

pub const DESTINATION_LEN: usize = ADDRESS_LEN;

mod build;
mod consts;
mod decode;
mod encode;
mod fields;
mod group_catchup;
mod group_nack;
mod msgpack;
mod propagation;
mod types;
mod wire;

pub use build::*;
pub use consts::*;
pub(crate) use decode::*;
pub(crate) use encode::*;
pub(crate) use fields::*;
pub use group_catchup::*;
pub use group_nack::*;
pub(crate) use msgpack::*;
pub use propagation::*;
pub use types::*;
pub use wire::*;

#[cfg(test)]
mod tests;
