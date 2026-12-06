// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Every node is a host of its own, so no per-host budget of a node is
/// shared by the crowd, and its address still names it.
#[test]
fn each_node_is_its_own_host_and_its_address_names_it() {
    let ids = [NodeId(0), NodeId(1), NodeId(255), NodeId(256)];
    for (i, a) in ids.iter().enumerate() {
        for kind in InterfaceKind::ALL {
            let addr = synth_addr_on(kind, *a);
            assert_eq!(id_of_addr(addr), Some(*a), "{kind:?}");
            // TASK-435: the node reads the edge's interface off the variant.
            assert_eq!(InterfaceKind::of(&addr), kind);
        }
        for b in &ids[i + 1..] {
            assert_ne!(synth_addr(*a).ip(), synth_addr(*b).ip());
        }
    }
}

/// A packet a node parses: the frames of these tests must reach the inbox.
fn data_frame() -> Vec<u8> {
    min_packet::PathRequest::new([0x5D; min_identity::ADDRESS_LEN], [0xA5; 16]).to_bytes()
}

/// The interfaces `iface` heard a packet over within a second, by kind.
async fn heard_over(iface: &mut crate::interface::SimInterface) -> Vec<InterfaceKind> {
    use min_transport::Transport;
    let mut kinds = Vec::new();
    let window = tokio::time::sleep(Duration::from_secs(1));
    tokio::pin!(window);
    loop {
        tokio::select! {
            _ = &mut window => break,
            ev = iface.recv() => match ev {
                Some(TransportEvent::Packet { from, .. }) => kinds.push(InterfaceKind::of(&from)),
                Some(_) => {}
                None => break,
            },
        }
    }
    kinds.sort_by_key(|k| format!("{k:?}"));
    kinds
}

/// TASK-652 p.1: a neighbour reached over BLE and over TCP at once is two
/// edges, as on a phone with both radios. A broadcast reaches it twice, once
/// under each address; leaving out the BLE address still reaches it over
/// TCP, as `MultiTransport::broadcast_except` does; dropping one interface
/// keeps the other.
#[tokio::test(start_paused = true)]
async fn a_neighbour_on_two_interfaces_hears_two_copies() {
    use min_transport::Transport;
    let net = SimNet::new(1);
    let (a, a_iface) = net.add_node();
    let (b, mut b_iface) = net.add_node();
    net.connect_via(a, b, LinkModel::ideal(), InterfaceKind::Ble);
    net.connect_via(a, b, LinkModel::ideal(), InterfaceKind::Tcp);

    assert_eq!(
        a_iface.broadcast(data_frame()).await,
        2,
        "two edges started"
    );
    assert_eq!(
        heard_over(&mut b_iface).await,
        vec![InterfaceKind::Ble, InterfaceKind::Tcp],
        "one copy over each interface"
    );

    let b_over_ble = synth_addr_on(InterfaceKind::Ble, b);
    a_iface.broadcast_except(b_over_ble, data_frame()).await;
    assert_eq!(heard_over(&mut b_iface).await, vec![InterfaceKind::Tcp]);

    a_iface
        .send_to(synth_addr_on(InterfaceKind::Ble, b), data_frame())
        .await
        .expect("send over BLE");
    assert_eq!(heard_over(&mut b_iface).await, vec![InterfaceKind::Ble]);

    net.disconnect_via(a, b, InterfaceKind::Ble);
    a_iface.broadcast(data_frame()).await;
    assert_eq!(heard_over(&mut b_iface).await, vec![InterfaceKind::Tcp]);
    assert!(
        a_iface
            .send_to(synth_addr_on(InterfaceKind::Ble, b), data_frame())
            .await
            .is_err(),
        "no BLE edge left"
    );
}
