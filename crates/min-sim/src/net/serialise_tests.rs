// SPDX-License-Identifier: Apache-2.0
//! TASK-738: an edge without a medium carries one packet at a time.
use super::*;
use crate::interface::SimInterface;

/// Packets in the burst.
const N: usize = 100;
/// Bytes per packet.
const L: usize = 500;
/// The edge's band.
const BPS: u64 = 4_000_000;
/// The edge's propagation delay.
const LATENCY_MS: u64 = 10;

/// `a`—`b` over a wired edge of [`BPS`] with no loss; the interfaces keep
/// the inboxes open.
fn wired() -> (SimNet, [NodeId; 2], Vec<SimInterface>) {
    let net = SimNet::new(738);
    let (a, a_iface) = net.add_node();
    let (b, b_iface) = net.add_node();
    let link = LinkModel {
        latency_ms: LATENCY_MS,
        bandwidth_bps: BPS,
        ..LinkModel::ideal()
    };
    net.connect(a, b, link);
    (net, [a, b], vec![a_iface, b_iface])
}

/// AC#1 of TASK-738: [`N`] packets of [`L`] bytes sent at once over a band
/// of [`BPS`] arrive no sooner than `N·L·8/B` after the first went, plus
/// the latency: 100 ms + 10 ms here. Each packet had the band to itself
/// before, so the burst arrived in 11 ms. Control: a second edge from the
/// same sender does not wait for this one's burst.
#[tokio::test(start_paused = true)]
async fn a_wired_edge_serialises_its_packets() {
    let (net, [a, b], _ifaces) = wired();
    let (c, _c_iface) = net.add_node();
    net.connect(
        a,
        c,
        LinkModel {
            latency_ms: LATENCY_MS,
            bandwidth_bps: BPS,
            ..LinkModel::ideal()
        },
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    net.set_trace(tx);
    let tcp = InterfaceKind::Tcp;
    for _ in 0..N {
        net.send_to(a, (b, tcp), vec![0xA5; L], Unicast::Wait)
            .await
            .expect("edge a-b");
    }
    net.send_to(a, (c, tcp), vec![0xA5; L], Unicast::Wait)
        .await
        .expect("edge a-c");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut last_to = [0u64; 3];
    let mut count = [0usize; 3];
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            to,
            outcome: PktOutcome::ParseDrop,
            ..
        } = rec.event
        {
            last_to[to as usize] = last_to[to as usize].max(rec.t);
            count[to as usize] += 1;
        }
    }
    let burst_ms = (N * L * 8) as u64 * 1_000 / BPS;
    assert_eq!(count[b.0 as usize], N, "execution note: the burst arrived");
    assert_eq!(
        (last_to[b.0 as usize], last_to[c.0 as usize]),
        (burst_ms + LATENCY_MS, 1 + LATENCY_MS),
        "(last arrival at b, arrival at c), ms"
    );
}
