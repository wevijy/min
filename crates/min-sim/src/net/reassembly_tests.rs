// SPDX-License-Identifier: Apache-2.0
//! TASK-652 p.7: the field's BLE reassembler on a simulated edge.
use super::*;

/// Three fragments of 180 B each, as a 499 B Resource part at GATT MTU 185.
const FRAG_PAYLOAD: usize = 180;

fn packet(tag: u8) -> Vec<u8> {
    (0..499).map(|i| (i as u8).wrapping_mul(7) ^ tag).collect()
}

/// P1 loses its first fragment; P2 and P3 cross whole. The field's
/// reassembler keeps P1's last two in the buffer of three-fragment packets,
/// so P2's first fragment completes it: the receiver gets a splice, not P2,
/// and P3 fares the same. A per-packet loss model would lose P1 and hand
/// over P2 and P3 whole. Red with the model in its place: `[None, Some(P2),
/// Some(P3)]`.
#[test]
fn a_lost_first_fragment_splices_the_next_packets() {
    let net = SimNet::new(652);
    let mut inner = net.inner.lock().expect("SimNet mutex poisoned");
    let edge = (NodeId(0), (NodeId(1), InterfaceKind::Ble));
    let sent: Vec<Vec<u8>> = (1..=3).map(packet).collect();
    let mut script = vec![true, false, false].into_iter();
    let mut got = Vec::new();
    for (i, p) in sent.iter().enumerate() {
        let lost = |s: &mut std::vec::IntoIter<bool>| s.next().unwrap_or(false);
        got.push(
            inner.reassemble_with(edge, p, FRAG_PAYLOAD, 1_000 * i as u64, || {
                lost(&mut script)
            }),
        );
    }
    assert_eq!(got[0], None, "P1 lost a fragment");
    for (i, out) in got.iter().enumerate().skip(1) {
        let out = out.as_ref().expect("something completes");
        assert_ne!(out, &sent[i], "P{} arrived whole", i + 1);
    }
}

/// Control: with no fragment lost every packet comes out as sent.
#[test]
fn whole_packets_cross_whole() {
    let net = SimNet::new(652);
    let mut inner = net.inner.lock().expect("SimNet mutex poisoned");
    let edge = (NodeId(0), (NodeId(1), InterfaceKind::Ble));
    for tag in 1..=3 {
        let p = packet(tag);
        let out = inner.reassemble_with(edge, &p, FRAG_PAYLOAD, 1_000 * tag as u64, || false);
        assert_eq!(out.as_ref(), Some(&p));
    }
}

/// What `b` got of `count` distinct data packets `a` sent it one by one over
/// a BLE edge with fragment loss: `(whole, other)` — packets equal to one
/// sent, and packets that are not (splices).
async fn deliveries(field_reassembly: bool, count: usize) -> (usize, usize) {
    use min_transport::tcp_client::IncomingPacket;
    use min_transport::Transport;
    let net = SimNet::new(652);
    net.set_medium(MediumModel {
        field_reassembly,
        ..MediumModel::preset_ble()
    });
    let (_a, a_iface) = net.add_node();
    let (b, mut b_iface) = net.add_node();
    let link = LinkModel {
        loss: LossModel::PerFragment {
            frag_payload: FRAG_PAYLOAD,
            p_frag: 0.05,
        },
        ..LinkModel::ideal()
    };
    net.connect_via(_a, b, link, InterfaceKind::Ble);
    let to_b = synth_addr_on(InterfaceKind::Ble, b);
    let mut sent = HashSet::new();
    for i in 0..count {
        let token: Vec<u8> = (0..470)
            .map(|j| (j as u8) ^ (i as u8) ^ (i >> 8) as u8)
            .collect();
        sent.insert(token.clone());
        let wire =
            min_packet::DataPacket::new([0x5D; min_identity::ADDRESS_LEN], token, 0).to_bytes();
        a_iface.send_to(to_b, wire).await.expect("edge a-b");
        // One frame on the air at a time: no queue drop, no collision.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (mut whole, mut other) = (0, 0);
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(1), b_iface.recv()).await {
        if let TransportEvent::Packet { packet, .. } = ev {
            match *packet {
                IncomingPacket::Data(d) if sent.contains(&d.encrypted_token) => whole += 1,
                _ => other += 1,
            }
        }
    }
    (whole, other)
}

/// TASK-652 p.7 through the delivery path: with `field_reassembly` a
/// medium hands the receiver splices after a lost first fragment; without
/// it every packet that arrives is one that was sent. Red with the
/// reassembler bypassed in `start_reception`: `other` 0.
#[tokio::test(start_paused = true)]
async fn a_medium_with_field_reassembly_delivers_splices() {
    let (whole, other) = deliveries(true, 300).await;
    assert!(whole > 0, "the edge carries: {whole} whole, {other} other");
    assert!(other > 0, "no splice reached b: {whole} whole");
    // Control: the per-packet model never splices.
    let (whole_off, other_off) = deliveries(false, 300).await;
    assert_eq!(other_off, 0, "{whole_off} whole without the key");
}
