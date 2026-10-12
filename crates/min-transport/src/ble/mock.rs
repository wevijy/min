// SPDX-License-Identifier: Apache-2.0
//! `mock_ble_pair` — two linked [`BleTransportHandle`] over tokio mpsc,
//! imitating a GATT chunk pipe (Step 6 S2, D8).
//!
//! CI "almost-e2e" layer: the emulator has no BLE radio (honest boundary), but the
//! fragment codec + Transport contract + node_loop driver over BLE can be checked
//! in-process. Mirror of `attachment_e2e.rs` two-node-
//! loopback, only the "wire" is mpsc instead of TCP. A real radio
//! integration is S6 (2 physical devices).
//!
//! `BLE-MOCK-PAIR-IN-PRODUCTION-BUILD`: the module is compiled only under
//! `cfg(any(test, feature = "test-support"))`. The previous revision of this doc block
//! described "not gating it by a feature" as a deliberate decision — and that left a
//! public function in the release library that, in one call, raises a pair of
//! handles, emits `PeerConnected` to both sides with fixed identity hashes and keeps
//! the relay on their behalf. There were no production calls (grep of callers: all in
//! `tests/`), i.e. reachability was a developer error, not an attack; the surface was
//! removed because that is cheaper than guarding it. The feature is enabled by
//! consumers' dev-dependencies (`min-node`).

use min_identity::ADDRESS_LEN;
use tokio::task::JoinHandle;

use crate::ble::transport_handle::{
    start_ble_transport, BleInbound, BleTransportHandle, DEFAULT_BLE_MTU,
};

/// Identities of the sides of the mock pair (identity hash, D2).
pub const MOCK_PEER_A: [u8; ADDRESS_LEN] = [0xAA; ADDRESS_LEN];
/// Identity hash of side B; side A sees B under it.
pub const MOCK_PEER_B: [u8; ADDRESS_LEN] = [0xBB; ADDRESS_LEN];

/// Linked mock BLE pair: A↔B. Each side sees the other as a
/// connected peer; outbound of one = inbound chunks of the other
/// (`from` = identity of the sender). The relay task is held by the
/// returned handle so that it is not dropped.
pub struct MockBlePair {
    /// Side A, identity [`MOCK_PEER_A`]; its peer is B.
    pub a: BleTransportHandle,
    /// Side B, identity [`MOCK_PEER_B`]; its peer is A.
    pub b: BleTransportHandle,
    _relay: JoinHandle<()>,
}

/// Raise a mock pair with the given MTU (fragmentation really works at a
/// small MTU). Immediately emits `PeerConnected` to both sides.
pub fn mock_ble_pair_with_mtu(mtu: u16) -> MockBlePair {
    let (a, port_a) = start_ble_transport();
    let (b, port_b) = start_ble_transport();

    let a_in = port_a.inbound_tx.clone();
    let b_in = port_b.inbound_tx.clone();
    let mut a_out = port_a.outbound_rx;
    let mut b_out = port_b.outbound_rx;
    let a_in_relay = port_a.inbound_tx;
    let b_in_relay = port_b.inbound_tx;

    let relay = tokio::spawn(async move {
        // handshake: each side "sees" the other.
        let _ = a_in
            .send(BleInbound::PeerConnected {
                peer: MOCK_PEER_B,
                mtu,
            })
            .await;
        let _ = b_in
            .send(BleInbound::PeerConnected {
                peer: MOCK_PEER_A,
                mtu,
            })
            .await;
        loop {
            tokio::select! {
                Some(o) = a_out.recv() => {
                    // A sent to peer B → B accepts the chunk "from A".
                    if b_in_relay
                        .send(BleInbound::Chunk { from: MOCK_PEER_A, chunk: o.chunk })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Some(o) = b_out.recv() => {
                    if a_in_relay
                        .send(BleInbound::Chunk { from: MOCK_PEER_B, chunk: o.chunk })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                else => return,
            }
        }
    });

    MockBlePair {
        a,
        b,
        _relay: relay,
    }
}

/// Mock pair with the default GATT MTU (185).
pub fn mock_ble_pair() -> MockBlePair {
    mock_ble_pair_with_mtu(DEFAULT_BLE_MTU)
}
