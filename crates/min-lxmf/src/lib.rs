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
//! Signature: `signature = Ed25519.sign(source.priv, signed_part)`, where
//! ```text
//! hashed_part = destination_hash || source_hash || msgpack_payload
//! message_hash = SHA-256(hashed_part)             # 32 bytes
//! signed_part  = hashed_part || message_hash
//! ```
//!
//! `msgpack_payload` in `hashed_part` is **4-element**. The sender may
//! attach a message-stamp as the fifth element AFTER signing, so on the
//! wire the payload can be 5-element; before the signature check the stamp
//! is cut off: see [`signed_payload`] (PKT-F11).
//!
//! Min's width of `destination_hash`/`source_hash` is [`DESTINATION_LEN`] (24),
//! not 16 as in RNS/LXMF (a deliberate divergence, see `min_identity::ADDRESS_LEN`).
//! The byte semantics of the payload do not depend on this and are checked against the
//! real python-LXMF (`tests/interop/lxmf_message_stamp_vectors.json`).

#![warn(missing_docs)]

use min_identity::ADDRESS_LEN;

/// Width of `destination_hash` and `source_hash` in the LXMF header, in
/// bytes: Min's address width, not the 16 of RNS/LXMF.
pub const DESTINATION_LEN: usize = ADDRESS_LEN;

mod build;
mod consts;
mod decode;
mod encode;
mod fields;
mod file_ref;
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
pub use file_ref::*;
pub use group_catchup::*;
pub use group_nack::*;
pub(crate) use msgpack::*;
pub use propagation::*;
pub use types::*;
pub use wire::*;

#[cfg(test)]
mod tests;
