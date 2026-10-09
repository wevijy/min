// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-CAP-BANDWIDTH`: the interface band as a transport answer.
//!
//! The announce limiter's budget is a percentage of the band, and until
//! [`Transport::capacity_bps`] appeared the band came ONLY from the node config
//! (default 1 Mbit/s). On a slow interface such a budget is overstated by
//! orders of magnitude, that is, there is effectively no limiter there.
//!
//! What is checked here is not the limiter's arithmetic (it lives in `min-node`), but the contract
//! of the transport layer: a production transport answers the question EXPLICITLY, and its
//! answer reaches through the `Iface`/`MultiTransport` wrappers without being replaced
//! by the trait default along the way.
//!
//! Today all production arms honestly answer "don't know" (`None`) — each with
//! its own explanation of the cause in the doc block. This is the acceptance of
//! "on the default nothing changes": while nobody measures the band, the value stays
//! configured.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Iface, MultiTransport,
    Transport,
};
use std::time::Duration;

async fn connected_ble(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, BleRadioPort) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer did not register");
    (h, port)
}

/// BLE knows the negotiated MTU but not the connection interval, and without it the band
/// of GATT notifications cannot be derived. The answer is `None`, and it is written in the `impl`
/// explicitly: "not implemented" and "measured: unknown" must be distinguishable.
#[tokio::test]
async fn ble_answers_unknown_explicitly() {
    let (h, _port) = connected_ble([0xB1; ADDRESS_LEN]).await;
    assert_eq!(
        h.capacity_bps(),
        None,
        "BLE does not know its bandwidth and must say so, not name a guess"
    );
}

/// The wrapper over the variants has no opinion of its own about the band — it only
/// delegates. The test holds exactly the chain: `MultiTransport` → `Iface` → arm.
/// Without it, a substitution by the trait default somewhere along the way would pass unnoticed,
/// just as it happened with `dropped_frames` (`QUEUE-2`).
#[tokio::test]
async fn the_wrappers_pass_the_answer_through() {
    let (h, _port) = connected_ble([0xB2; ADDRESS_LEN]).await;
    let iface = Iface::Ble(h);
    assert_eq!(
        iface.capacity_bps(),
        None,
        "Iface delegates, does not decide"
    );

    let multi = MultiTransport::new(vec![iface]);
    assert_eq!(
        multi.capacity_bps(),
        None,
        "the leg does not know the bandwidth ⇒ the node does not know it either; there is no source for inventing a number here"
    );
}
