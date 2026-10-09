// SPDX-License-Identifier: Apache-2.0
//! `BLE-HANDLE-PEER-MAP-UNCAPPED`: the `peers` map in `BleTransportHandle` grew
//! on every `PeerConnected` with no ceiling and no eviction, and its key is the
//! **declared** identity hash of the neighbour.
//!
//! ⚠️ The premise about proof of ownership was PARTLY withdrawn on 2026-09-01
//! (`SEC-BLE-SYMMETRIC-AUTH` closed): the peripheral now verifies the central's
//! id-binding in a second round before `Authed`, so under a KNOWN id an impostor no
//! longer gets in here. For an UNKNOWN peer (`UNKNOWN_PEER`, the accepted compromise
//! "business-card rights") the key is still merely the declared one — so the ceiling below
//! stays needed, but filling the map with fictitious peers is now possible only without
//! posing as a known one.
//!
//! The consequence is not limited to memory (~48 B per record): `broadcast` walks the whole
//! snapshot of the map and calls `try_send_chunks_to` on each, which refuses as soon as there
//! are fewer free slots than fragments. The shared queue has 64 slots, the `HashMap` walk order
//! is randomized ⇒ with N fictitious peers an announce stops reaching the genuine
//! neighbour.
//!
//! The sibling class on the neighbouring transport is already closed by the ceiling
//! (`AUTOIFACE-PEER-TABLE-UNCAPPED`); the Rust side of BLE was the last place where
//! a ceiling could still have been missing.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, Transport, TransportEvent, DEFAULT_BLE_MTU, MAX_BLE_PEERS,
};
use std::time::Duration;

/// How far the neighbour goes past the ceiling.
const OVERSHOOT: usize = 8;

fn claimed_id(n: usize) -> [u8; ADDRESS_LEN] {
    let mut id = [0u8; ADDRESS_LEN];
    id[..std::mem::size_of::<usize>()].copy_from_slice(&n.to_be_bytes());
    id
}

/// Count the `PeerConnected` events while they are passing.
async fn drain_connected(handle: &mut min_transport::BleTransportHandle) -> usize {
    let mut seen = 0usize;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), handle.recv()).await {
        if matches!(ev, TransportEvent::PeerConnected(_)) {
            seen += 1;
        }
    }
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claimed_peer_ids_cannot_grow_the_map_past_the_cap() {
    let (mut handle, port) = start_ble_transport();

    let attempts = MAX_BLE_PEERS + OVERSHOOT;
    for n in 0..attempts {
        port.inbound_tx
            .send(BleInbound::PeerConnected {
                peer: claimed_id(n),
                mtu: DEFAULT_BLE_MTU,
            })
            .await
            .expect("inbound-канал обязан принять событие");
    }

    // Execution evidence: we count the events that actually PASSED, not "did not crash".
    let connected = drain_connected(&mut handle).await;
    assert_eq!(
        connected, MAX_BLE_PEERS,
        "наверх поднялось {connected} PeerConnected из {attempts} заявленных"
    );
    assert_eq!(
        handle.peer_count().await,
        MAX_BLE_PEERS,
        "карта пиров выросла за потолок"
    );

    // An already known peer is not cut off by the ceiling: it re-declares its MTU.
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer: claimed_id(0),
            mtu: DEFAULT_BLE_MTU + 1,
        })
        .await
        .unwrap();
    assert_eq!(
        drain_connected(&mut handle).await,
        1,
        "переподключение известного пира обязано доходить наверх"
    );
    assert_eq!(handle.peer_count().await, MAX_BLE_PEERS);

    // The freed slot is taken by the next one: the ceiling is not "closed for good".
    port.inbound_tx
        .send(BleInbound::PeerDisconnected {
            peer: claimed_id(0),
        })
        .await
        .unwrap();
    while handle.peer_count().await == MAX_BLE_PEERS {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = drain_connected(&mut handle).await;
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer: claimed_id(attempts),
            mtu: DEFAULT_BLE_MTU,
        })
        .await
        .unwrap();
    assert_eq!(
        drain_connected(&mut handle).await,
        1,
        "после дисконнекта место обязано освободиться"
    );
    assert_eq!(handle.peer_count().await, MAX_BLE_PEERS);
}
