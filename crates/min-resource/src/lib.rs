// SPDX-License-Identifier: Apache-2.0
//! `min-resource` — transfer of an arbitrary amount of data over a Link
//! (RNS `Resource`: chunked transfer, hashmap, advertisement, proof,
//! segmentation). Reference: `python-rns/RNS/Resource.py` (1.2.5).
//!
//! **Architecture — sans-io** (like `min-channel`): the core does NOT do I/O and
//! knows nothing about async/threading; it accepts bytes/events and returns
//! decisions + deadlines. `threading.Thread`/`Lock` in `Resource.py` are
//! a Python artifact, NOT copied.
//!
//! **Layer split** (mirrors `channel`↔`min-channel`): wire codec
//! (`ResourceAdvertisement`, REQ/HMU/PRF/ICL/RCL framing, context bytes,
//! `MAPHASH_LEN`/`OVERHEAD`/flag bits) — the layer below, in
//! [`min_packet::resource`]; here — the state machine (sender/receiver,
//! window-adapt, watchdog, segmentation) on top of it.
//!
//! Wire red-line (R1): `ResourceAdvertisement::{pack,unpack}` +
//! 5 small payloads byte-exact golden vs REAL python-rns 1.2.5.
//! Composition (R2/R3 close): internal round-trip 1 MB (Buffer pattern
//! 60 KB) — sender pipeline → receiver assemble → byte equality.
//!
//! State-machine constants live in [`consts`] (SDU, window and timeout
//! derivations written once, against drift).

#![warn(missing_docs)]

pub mod compress;
pub mod consts;
pub mod hash;
pub mod receiver;
pub mod sender;
