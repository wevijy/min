// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::interface::SimInterface;

/// Two nodes on an ideal edge whose `b → a` direction is blocked; the
/// interfaces are returned so the inboxes stay open.
fn one_way_pair(medium: Option<MediumModel>) -> (SimNet, NodeId, NodeId, Vec<SimInterface>) {
    let net = SimNet::new(1);
    if let Some(model) = medium {
        net.set_medium(model);
    }
    let (a, a_iface) = net.add_node();
    let (b, b_iface) = net.add_node();
    net.connect(a, b, LinkModel::ideal());
    net.block_direction(b, a);
    (net, a, b, vec![a_iface, b_iface])
}

/// The outcome of every frame the trace saw, by direction.
fn outcomes(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<TraceRecord>,
) -> Vec<(u32, u32, PktOutcome)> {
    let mut seen = Vec::new();
    while let Ok(rec) = rx.try_recv() {
        if let TraceEvent::Pkt {
            from, to, outcome, ..
        } = rec.event
        {
            seen.push((from, to, outcome));
        }
    }
    seen
}

/// TASK-382 AC#1: the open direction reaches the receiver, the blocked one
/// is lost on the way, on both delivery paths (with and without a shared
/// medium). The open direction is the live control: without it "lost" could
/// mean a dead edge. The frames are not valid packets, so one that arrives
/// ends as `ParseDrop` at the receiver; a blocked one never gets there.
async fn one_way_edge_carries_one_direction(medium: Option<MediumModel>) {
    let (net, a, b, _ifaces) = one_way_pair(medium);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    net.set_trace(tx);
    net.broadcast(a, None, vec![0xA5; 64]).await;
    net.broadcast(b, None, vec![0xA5; 64]).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let seen = outcomes(&mut rx);
    assert!(
        seen.contains(&(a.0, b.0, PktOutcome::ParseDrop)),
        "a → b reaches b: {seen:?}"
    );
    assert!(
        seen.contains(&(b.0, a.0, PktOutcome::Loss)),
        "b → a is lost: {seen:?}"
    );
    assert_eq!(seen.len(), 2, "{seen:?}");
}

#[tokio::test(start_paused = true)]
async fn one_way_edge_without_a_medium() {
    one_way_edge_carries_one_direction(None).await;
}

#[tokio::test(start_paused = true)]
async fn one_way_edge_on_a_shared_medium() {
    one_way_edge_carries_one_direction(Some(MediumModel::preset_ble())).await;
}
