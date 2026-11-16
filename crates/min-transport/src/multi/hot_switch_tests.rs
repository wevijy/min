// SPDX-License-Identifier: Apache-2.0
//! TASK-477: an interface of a running [`MultiTransport`] goes and comes
//! back; its peers go down exactly once, and the other interface's link is
//! not touched.

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::MultiTransport;
use crate::ble::{start_ble_transport, BleInbound};
use crate::iface::Iface;
use crate::interface_kind::InterfaceKind;
use crate::tcp_server::serve;
use crate::transport::{Transport, TransportAddr, TransportEvent};

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];
const MTU: u16 = 185;
/// How long "nothing more came" is watched for.
const QUIET: Duration = Duration::from_millis(400);
const WAIT: Duration = Duration::from_secs(5);

async fn next(multi: &mut MultiTransport) -> TransportEvent {
    timeout(WAIT, multi.recv())
        .await
        .expect("no event within the window")
        .expect("the transport ended")
}

/// The peer events that arrive within [`QUIET`].
async fn drain(multi: &mut MultiTransport) -> Vec<TransportEvent> {
    let mut seen = Vec::new();
    while let Ok(Some(ev)) = timeout(QUIET, multi.recv()).await {
        seen.push(ev);
    }
    seen
}

fn ble_downs(events: &[TransportEvent]) -> usize {
    events
        .iter()
        .filter(
            |e| matches!(e, TransportEvent::PeerDisconnected(TransportAddr::Ble(p)) if *p == PEER),
        )
        .count()
}

fn tcp_downs(events: &[TransportEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, TransportEvent::PeerDisconnected(TransportAddr::Tcp(_))))
        .count()
}

/// Something reaches the raw TCP client within the window.
async fn tcp_gets_bytes(stream: &mut TcpStream) -> bool {
    let mut buf = [0u8; 256];
    matches!(timeout(WAIT, stream.read(&mut buf)).await, Ok(Ok(n)) if n > 0)
}

#[tokio::test]
async fn ble_goes_and_comes_back_while_tcp_stays_up() {
    let server = serve("127.0.0.1:0", None).await.expect("serve");
    let addr = server.local_addr;
    let (ble, port) = start_ble_transport();
    let mut multi = MultiTransport::new(vec![Iface::Server(server), Iface::Ble(ble)]);
    let switch = multi.switch();

    // Both links up.
    let mut tcp = TcpStream::connect(addr).await.expect("tcp connect");
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: MTU,
        })
        .await
        .unwrap();
    let mut ups = 0;
    while ups < 2 {
        if matches!(next(&mut multi).await, TransportEvent::PeerConnected(_)) {
            ups += 1;
        }
    }
    assert_eq!(
        multi.broadcast(vec![0u8; 32]).await,
        2,
        "scene: a frame reaches both links"
    );
    assert!(
        tcp_gets_bytes(&mut tcp).await,
        "scene: TCP carries the frame"
    );

    // BLE off.
    let (detached, first) =
        tokio::join!(switch.detach(InterfaceKind::Ble).wait(), next(&mut multi));
    detached.expect("detach");
    let mut after_off = vec![first];
    after_off.extend(drain(&mut multi).await);
    assert_eq!(
        ble_downs(&after_off),
        1,
        "the BLE peer goes down exactly once: {after_off:?}"
    );
    assert_eq!(tcp_downs(&after_off), 0, "the TCP link stays up");
    // The chunks of the scene's broadcast are still queued; after them the
    // channel ends, because the handle that fed it is gone.
    let mut outbound_rx = port.outbound_rx;
    let mut queued = 0;
    while timeout(WAIT, outbound_rx.recv())
        .await
        .expect("the BLE outbound channel closes with the interface")
        .is_some()
    {
        queued += 1;
    }
    assert!(queued > 0, "scene: the first broadcast went to BLE");
    assert_eq!(
        multi.broadcast(vec![1u8; 32]).await,
        1,
        "a frame goes to the TCP link only"
    );
    assert!(tcp_gets_bytes(&mut tcp).await, "TCP still carries traffic");

    // BLE on again: a fresh radio port, the peer comes back.
    let (ble2, port2) = start_ble_transport();
    let (attached, idle) = tokio::join!(
        switch.attach(Iface::Ble(ble2)).wait(),
        timeout(QUIET, multi.recv())
    );
    attached.expect("attach");
    assert!(idle.is_err(), "an attach alone reports nothing: {idle:?}");
    port2
        .inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: MTU,
        })
        .await
        .unwrap();
    let back = next(&mut multi).await;
    assert!(
        matches!(back, TransportEvent::PeerConnected(TransportAddr::Ble(p)) if p == PEER),
        "the peer comes back over the new BLE interface: {back:?}"
    );
    assert_eq!(multi.broadcast(vec![2u8; 32]).await, 2, "both links again");

    // TASK-473 order: the radio's stop reports the peer down, and the node
    // reads it, before BLE goes off. The detach has nothing left to report.
    port2
        .inbound_tx
        .send(BleInbound::PeerDisconnected { peer: PEER })
        .await
        .unwrap();
    let reported = next(&mut multi).await;
    assert_eq!(
        ble_downs(&[reported]),
        1,
        "scene: the radio's report goes up"
    );
    let (detached, idle) = tokio::join!(
        switch.detach(InterfaceKind::Ble).wait(),
        timeout(QUIET, multi.recv())
    );
    detached.expect("second detach");
    let mut after_second: Vec<TransportEvent> = idle.ok().flatten().into_iter().collect();
    after_second.extend(drain(&mut multi).await);
    assert_eq!(
        ble_downs(&after_second),
        0,
        "a peer the radio reported down is not reported again: {after_second:?}"
    );
    assert_eq!(tcp_downs(&after_second), 0, "the TCP link stays up");

    // The radio's report still queued when BLE goes off: once as well.
    let (ble3, port3) = start_ble_transport();
    let (attached, _) = tokio::join!(
        switch.attach(Iface::Ble(ble3)).wait(),
        timeout(QUIET, multi.recv())
    );
    attached.expect("third attach");
    port3
        .inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: MTU,
        })
        .await
        .unwrap();
    assert!(matches!(
        next(&mut multi).await,
        TransportEvent::PeerConnected(TransportAddr::Ble(p)) if p == PEER
    ));
    port3
        .inbound_tx
        .send(BleInbound::PeerDisconnected { peer: PEER })
        .await
        .unwrap();
    let (detached, first) =
        tokio::join!(switch.detach(InterfaceKind::Ble).wait(), next(&mut multi));
    detached.expect("third detach");
    let mut after_third = vec![first];
    after_third.extend(drain(&mut multi).await);
    assert_eq!(
        ble_downs(&after_third),
        1,
        "a queued radio report and a detach report the peer down once: {after_third:?}"
    );
    assert_eq!(tcp_downs(&after_third), 0, "the TCP link stays up");
}

/// The last interface can go: the transport waits for the next one instead
/// of ending, because a switch can still bring one.
#[tokio::test]
async fn no_interface_left_waits_for_an_attach() {
    let (ble, port) = start_ble_transport();
    let mut multi = MultiTransport::new(vec![Iface::Ble(ble)]);
    let switch = multi.switch();
    let (detached, idle) = tokio::join!(
        switch.detach(InterfaceKind::Ble).wait(),
        timeout(QUIET, multi.recv())
    );
    detached.expect("detach");
    assert!(
        idle.is_err(),
        "no interface must not end the transport: {idle:?}"
    );
    drop(port);

    let (ble2, port2) = start_ble_transport();
    let (attached, _) = tokio::join!(
        switch.attach(Iface::Ble(ble2)).wait(),
        timeout(QUIET, multi.recv())
    );
    attached.expect("attach");
    port2
        .inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: MTU,
        })
        .await
        .unwrap();
    assert!(matches!(
        next(&mut multi).await,
        TransportEvent::PeerConnected(TransportAddr::Ble(p)) if p == PEER
    ));
}

/// TASK-616: one TCP client of two goes by its address: its peer goes down
/// once and its node sees the connection close; the other client's link is
/// not touched. An address no client has changes nothing.
#[tokio::test]
async fn one_tcp_client_goes_and_the_other_stays() {
    use crate::tcp_server::ServerEvent;

    let mut kept_node = serve("127.0.0.1:0", None).await.expect("serve");
    let mut gone_node = serve("127.0.0.1:0", None).await.expect("serve");
    let (kept, gone) = (kept_node.local_addr, gone_node.local_addr);
    let mut ifaces = Vec::new();
    for addr in [kept, gone] {
        let client = crate::connect_supervised_obfs(&addr.to_string(), None, None)
            .await
            .expect("client");
        ifaces.push(Iface::Client(client));
    }
    let mut multi = MultiTransport::new(ifaces);
    let switch = multi.switch();
    let mut ups = 0;
    while ups < 2 {
        if matches!(next(&mut multi).await, TransportEvent::PeerConnected(_)) {
            ups += 1;
        }
    }
    assert_eq!(multi.broadcast(vec![0u8; 32]).await, 2, "scene: two links");

    let nobody: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (detached, idle) = tokio::join!(
        switch.detach_tcp_client(nobody).wait(),
        timeout(QUIET, multi.recv())
    );
    detached.expect("detach of no client");
    assert!(idle.is_err(), "no such client: nothing changes: {idle:?}");

    let (detached, first) = tokio::join!(switch.detach_tcp_client(gone).wait(), next(&mut multi));
    detached.expect("detach");
    let mut after = vec![first];
    after.extend(drain(&mut multi).await);
    let downs: Vec<_> = after
        .iter()
        .filter_map(|e| match e {
            TransportEvent::PeerDisconnected(addr) => Some(*addr),
            _ => None,
        })
        .collect();
    assert_eq!(downs, vec![TransportAddr::Tcp(gone)], "{after:?}");
    assert_eq!(multi.broadcast(vec![1u8; 32]).await, 1, "one link is left");

    let closed = timeout(WAIT, async {
        loop {
            match gone_node.events.recv().await {
                Some(ServerEvent::PeerDisconnected { .. }) | None => return,
                Some(_) => {}
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "the removed node still holds the connection"
    );
    let mut kept_saw = Vec::new();
    while let Ok(Some(ev)) = timeout(QUIET, kept_node.events.recv()).await {
        kept_saw.push(ev);
    }
    assert!(
        !kept_saw
            .iter()
            .any(|e| matches!(e, ServerEvent::PeerDisconnected { .. })),
        "the kept node lost its link: {kept_saw:?}"
    );
}
