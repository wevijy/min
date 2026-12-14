// SPDX-License-Identifier: Apache-2.0
//! TASK-705: an edge delivers in the order sent.
use super::*;
use crate::interface::SimInterface;

/// A narrow edge without loss: a 2000 B frame takes 17 ms more to serialise
/// than a 10 B one, so a per-packet delay alone lets the short one overtake.
fn narrow_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 900_000,
        ..LinkModel::ideal()
    }
}

/// `a` with edges to `b` and `c`; the interfaces keep the inboxes open.
fn fork(medium: Option<MediumModel>) -> (SimNet, [NodeId; 3], Vec<SimInterface>) {
    let net = SimNet::new(705);
    if let Some(model) = medium {
        net.set_medium(model);
    }
    let (a, a_iface) = net.add_node();
    let (b, b_iface) = net.add_node();
    let (c, c_iface) = net.add_node();
    net.connect(a, b, narrow_link());
    net.connect(a, c, narrow_link());
    (net, [a, b, c], vec![a_iface, b_iface, c_iface])
}

/// `(to, bytes)` of every frame that reached a receiver, in arrival order.
/// The frames are not packets, so an arrival ends as `ParseDrop`.
fn arrivals(rx: &mut tokio::sync::mpsc::UnboundedReceiver<TraceRecord>) -> Vec<(u32, u64)> {
    let mut seen = Vec::new();
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            to,
            bytes,
            outcome: PktOutcome::ParseDrop,
            ..
        } = rec.event
        {
            seen.push((to, bytes));
        }
    }
    seen
}

/// Send a long frame and then a short one; return what arrived, in order.
async fn long_then_short(medium: Option<MediumModel>, second_to_c: bool) -> Vec<(u32, u64)> {
    let (net, [a, b, c], _ifaces) = fork(medium);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    net.set_trace(tx);
    let tcp = InterfaceKind::Tcp;
    net.send_to(a, (b, tcp), vec![0xA5; 2_000], Unicast::Wait)
        .await
        .expect("edge a-b");
    let second = if second_to_c { c } else { b };
    net.send_to(a, (second, tcp), vec![0xA5; 10], Unicast::Wait)
        .await
        .expect("edge a-second");
    tokio::time::sleep(Duration::from_secs(5)).await;
    arrivals(&mut rx)
}

/// AC#1 of TASK-705: without a medium the short frame waits for the long one
/// sent before it on the same edge. Red without the edge queue: `[(1, 10),
/// (1, 2000)]`.
#[tokio::test(start_paused = true)]
async fn an_edge_delivers_in_the_order_sent() {
    let seen = long_then_short(None, false).await;
    assert_eq!(seen, vec![(1, 2_000), (1, 10)], "arrival order on a-b");
}

/// Control: the order is per edge, not per sender. A short frame to `c`
/// does not wait for a long one to `b`.
#[tokio::test(start_paused = true)]
async fn another_edge_does_not_wait() {
    let seen = long_then_short(None, true).await;
    assert_eq!(seen, vec![(2, 10), (1, 2_000)], "arrival order a-c vs a-b");
}

/// Control: with a medium the transmitter sends one frame at a time, so the
/// order held before the edge queue and still holds.
#[tokio::test(start_paused = true)]
async fn a_medium_edge_delivers_in_the_order_sent() {
    let seen = long_then_short(Some(MediumModel::preset_ble()), false).await;
    assert_eq!(seen, vec![(1, 2_000), (1, 10)], "arrival order on a-b");
}

/// The short frame held behind the long one reports the delay it really
/// had: it arrives with the long one, so its `delay_ms` is the long one's
/// (10 ms latency + 17 ms of 2000 B at 900 kbit/s), not its own 10 ms. The
/// queue alone keeps the order; the tail kept in the edge's books keeps
/// the reported delay and the base of a reordered packet's jitter true.
/// Red with `in_order = own`: `[(2000, 27), (10, 10)]`.
#[tokio::test(start_paused = true)]
async fn a_held_frame_reports_its_wait() {
    let (net, [a, b, _c], _ifaces) = fork(None);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    net.set_trace(tx);
    let tcp = InterfaceKind::Tcp;
    for len in [2_000, 10] {
        net.send_to(a, (b, tcp), vec![0xA5; len], Unicast::Wait)
            .await
            .expect("edge a-b");
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut seen = Vec::new();
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            bytes,
            delay_ms,
            outcome: PktOutcome::ParseDrop,
            ..
        } = rec.event
        {
            seen.push((bytes, delay_ms));
        }
    }
    assert_eq!(seen, vec![(2_000, 27), (10, 27)], "(bytes, delay_ms)");
}
