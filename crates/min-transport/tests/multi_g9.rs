// SPDX-License-Identifier: Apache-2.0
//! Step 6 S2.5: G9 tunnel table — anti-loop on dual-transport relay.
//!
//! Checks at the boundary of `MultiTransport::broadcast_except`
//! (== the relay path node.rs:499/508/520):
//!  (1) N=1 ⇒ G9 is transparent (S0 invariant: the same packet is relayed
//!      every time — Reticulum anti-loops a single iface by itself);
//!  (2) N≥2 ⇒ the same packet again (a loop through another iface)
//!      is suppressed (return 0), a different one is relayed;
//!  (3) `broadcast` (the self-announce path) is NOT deduplicated even at
//!      N≥2 — legitimate retransmissions survive.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, BleTransportHandle, Iface, MultiTransport, Transport,
    TransportAddr,
};
use std::net::SocketAddr;
use std::time::Duration;

/// Bring up a BLE handle with one connected peer `peer`; outbound
/// is drained in the background (otherwise backpressure would stall the send).
async fn handle_with_peer(peer: [u8; ADDRESS_LEN]) -> BleTransportHandle {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    // keep inbound_tx alive + drain outbound.
    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    tokio::spawn(async move {
        let _keep = keep_tx;
        while out.recv().await.is_some() {}
    });
    // wait for the peer to be registered by the converter task.
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    h
}

/// A non-BLE address — does not match BLE peers ⇒ full fan-out over all ifaces
/// (models the relay of a packet that arrived over TCP/UDP onto the BLE ifaces).
fn other_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:9".parse::<SocketAddr>().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_transparent_at_n1() {
    let h = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h)]);

    // N=1: the same packet is relayed EVERY time (G9 is inactive).
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_dedups_relay_at_n2() {
    let h1 = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let h2 = handle_with_peer([0x22; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h1), Iface::Ble(h2)]);

    // First relay of the packet: fan-out to both ifaces (1 peer each) = 2.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"loop-pkt".to_vec())
            .await,
        2
    );
    // The same packet came back via a loop through another iface ⇒ G9 suppressed it.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"loop-pkt".to_vec())
            .await,
        0
    );
    assert_eq!(
        mt.broadcast_except(other_addr(), b"loop-pkt".to_vec())
            .await,
        0
    );
    // A different packet — relayed normally.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"other-pkt".to_vec())
            .await,
        2
    );
    // And it is now under dedup too.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"other-pkt".to_vec())
            .await,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_does_not_touch_broadcast_path() {
    let h1 = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let h2 = handle_with_peer([0x22; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h1), Iface::Ble(h2)]);

    // `broadcast` (the self-announce path, node.rs:269) — is NOT deduplicated
    // even at N≥2: an identical self-announce every second must
    // go out every time.
    assert_eq!(mt.broadcast(b"announce".to_vec()).await, 2);
    assert_eq!(mt.broadcast(b"announce".to_vec()).await, 2);
    assert_eq!(mt.broadcast(b"announce".to_vec()).await, 2);
}
