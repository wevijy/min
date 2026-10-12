// SPDX-License-Identifier: Apache-2.0
//! TASK-269: `MultiTransport::recv` handed out the `None` of whichever
//! interface closed first, and `node_loop` ends on `None` — one interface
//! closing out of several stopped the node.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, Iface, MultiTransport, Transport, TransportAddr,
    TransportEvent,
};
use std::time::Duration;

const PEER: [u8; ADDRESS_LEN] = [0x33; ADDRESS_LEN];

#[tokio::test]
async fn a_closed_iface_does_not_end_the_others() {
    let (closing, closing_port) = start_ble_transport();
    let (live, live_port) = start_ble_transport();
    // The radio side going away ends the BLE converter, and with it the
    // interface's event stream.
    drop(closing_port);
    let mut multi = MultiTransport::new(vec![Iface::Ble(closing), Iface::Ble(live)]);
    live_port
        .inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: 185,
        })
        .await
        .unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(5), multi.recv())
        .await
        .expect("an event of the live interface within 5 s");
    assert!(
        matches!(ev, Some(TransportEvent::PeerConnected(TransportAddr::Ble(p))) if p == PEER),
        "the live interface's event, not the closed one's end"
    );

    // Execution proof for the other half: once every interface closed,
    // `recv` does end.
    drop(live_port);
    let end = tokio::time::timeout(Duration::from_secs(5), multi.recv())
        .await
        .expect("the end within 5 s");
    assert!(end.is_none(), "all interfaces closed — the stream ends");
}
