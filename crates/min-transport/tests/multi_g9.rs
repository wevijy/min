// SPDX-License-Identifier: Apache-2.0
//! Step 6 S2.5, revised by TASK-643: the relay fan-out of a node with two
//! interfaces repeats what it is given.
//!
//! The G9 loop table that sat here dropped any frame byte-identical to one
//! relayed in the last 30 s. A loop copy is never byte-identical (it has
//! travelled more hops), so all it dropped was the initiator's repeat of a
//! lost frame. Loops are cut by the node's `PacketDedup` on `hops`.
//!
//! Checks at the boundary of `MultiTransport::broadcast_except`:
//!  (1) N=1: the same packet is relayed every time;
//!  (2) N≥2: the same packet again is relayed again (TASK-643);
//!  (3) `broadcast` (the self-announce path) at N≥2 goes out every time.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, BleTransportHandle, Iface, InterfaceSet, MultiTransport,
    Transport, TransportAddr,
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
    assert_eq!(h.peer_count().await, 1, "peer did not register");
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

    // N=1: the same packet is relayed EVERY time.
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
}

/// TASK-643: the initiator heals a lost frame by sending it again, byte for
/// byte. A relay with two interfaces must carry the repeat on, as it
/// carried the first copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retransmit_crosses_a_two_interface_relay() {
    let h1 = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let h2 = handle_with_peer([0x22; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h1), Iface::Ble(h2)]);

    // First relay of the packet: fan-out to both ifaces (1 peer each) = 2.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"repeat-pkt".to_vec())
            .await,
        2
    );
    // The initiator's repeat, byte-identical: relayed again.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"repeat-pkt".to_vec())
            .await,
        2,
        "the repeat of a relayed frame must be relayed again"
    );
    // The narrowed relay path (power gate) carries it too.
    assert_eq!(
        mt.broadcast_except_over(other_addr(), b"repeat-pkt".to_vec(), InterfaceSet::ALL)
            .await,
        2,
        "the narrowed relay path must carry the repeat too"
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

/// TASK-743: a relayed frame from a neighbour on TCP and BLE goes back to
/// neither of its addresses; by address alone the TCP copy went back. The
/// control: a frame from another neighbour reaches both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_neighbour_on_two_interfaces_is_left_out_on_both() {
    let ble_peer = [0x11; ADDRESS_LEN];
    let ble = handle_with_peer(ble_peer).await;
    let server = min_transport::serve("127.0.0.1:0", None)
        .await
        .expect("serve");
    let client = tokio::net::TcpStream::connect(server.local_addr)
        .await
        .expect("connect");
    let tcp = TransportAddr::Tcp(client.local_addr().expect("client addr"));
    let mt = MultiTransport::new(vec![Iface::Server(server), Iface::Ble(ble)]);
    // Wait for the server to register the TCP peer.
    for _ in 0..200 {
        if mt.broadcast(b"probe".to_vec()).await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let all = InterfaceSet::ALL;
    assert_eq!(
        mt.broadcast_except_over(other_addr(), b"x".to_vec(), all)
            .await,
        2,
        "control: a frame from another neighbour reaches both addresses"
    );
    let from = TransportAddr::Ble(ble_peer);
    assert_eq!(
        mt.broadcast_except_over(from, b"x".to_vec(), all).await,
        1,
        "by address: the TCP copy goes back"
    );
    assert_eq!(
        mt.broadcast_except_neighbour_over(from, &[tcp], b"x".to_vec(), all)
            .await,
        0,
        "by neighbour: no copy goes back"
    );
    drop(client);
}
