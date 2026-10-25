// SPDX-License-Identifier: Apache-2.0
//! BLE transport (Step 6) — a clean-room port of `torlando-tech/ble-reticulum`
//! (MIT) to Rust. Structural template = `auto_iface/`.
//!
//! Slices: **S1 `fragment`** (codec, byte-exact golden) → S2
//! `BleTransportHandle`+`Iface::Ble`+`MockBleTransport` → S3 FFI seam.
//! License boundary: the AGPL-3.0 `torlando-tech/columba` is read for ideas
//! only, never ported. GATT UUIDs live on the Android side (`BleRadioManager.kt`).

pub mod auth;
/// TASK-459: the desktop radio over BlueZ. Only `min-cli` enables the
/// feature, so the Android `.so` never links `bluer`.
#[cfg(all(feature = "bluez", target_os = "linux"))]
pub mod bluez;
pub mod central;
pub mod fragment;
pub mod handshake;
pub mod link_policy;
/// `BLE-MOCK-PAIR-IN-PRODUCTION-BUILD`: the mock pair is a test tool, not part of the
/// transport. Without a gate in the release library a public function remained that,
/// in one call, raised a pair of handles and emitted `PeerConnected` to both sides
/// with fixed identity hashes `MOCK_PEER_A`/`MOCK_PEER_B`, after which the relay task
/// delivered chunks on behalf of these identities. There were no production calls;
/// reachability was a developer error — but removing the surface is cheaper than
/// guarding it. `#[cfg(test)]` alone is not enough: the mock's users are the
/// integration tests of `min-node`, which are separate crates.
#[cfg(any(test, feature = "test-support"))]
pub mod mock;
/// TASK-459: two desktop radios joined by a mock GATT link (the real
/// handshake, no air). A test tool, gated like `mock`.
#[cfg(any(test, feature = "test-support"))]
pub mod mock_gatt;
pub mod peripheral;
pub mod profile;
pub mod radio;
pub mod transport_handle;

pub use fragment::{
    BleFragmenter, BleReassembler, FragError, SenderId, HEADER_SIZE, MAX_FRAGMENTS, TYPE_CONTINUE,
    TYPE_END, TYPE_START,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{mock_ble_pair, mock_ble_pair_with_mtu, MockBlePair, MOCK_PEER_A, MOCK_PEER_B};
pub use transport_handle::{
    start_ble_transport, BleInbound, BleOutbound, BleRadioPort, BleTransportHandle,
    DEFAULT_BLE_MTU, MAX_BLE_MTU, MAX_BLE_PEERS, MIN_BLE_MTU,
};
