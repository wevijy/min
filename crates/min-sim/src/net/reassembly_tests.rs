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
