// SPDX-License-Identifier: Apache-2.0
//! TASK-652 p.4: an addressed frame a full transmitter queue refuses.
use super::*;
use min_transport::Transport;

/// `a` and `b` on one edge over a medium whose queue holds one frame.
fn tight_pair() -> (SimNet, SimInterface, TransportAddr, SimInterface) {
    let net = SimNet::new(652);
    let mut model = MediumModel::preset_ble();
    model.queue_depth = 1;
    net.set_medium(model);
    let (_a, a_iface) = net.add_node();
    let (b, b_iface) = net.add_node();
    net.connect(_a, b, LinkModel::ideal());
    (net, a_iface, synth_addr_on(InterfaceKind::Tcp, b), b_iface)
}

/// The first frame takes the transmitter, the second the one queue slot,
/// the third finds the queue full: `try_send_to` says so, as a BLE or TCP
/// handle does. Red before: `Ok(())`, and the drop was told only by
/// `dropped_frames`.
#[tokio::test(start_paused = true)]
async fn a_full_queue_refuses_a_try_send() {
    let (net, a, to_b, _b) = tight_pair();
    let mut answers = Vec::new();
    for _ in 0..3 {
        answers.push(
            a.try_send_to(to_b, vec![0xA5; 400])
                .await
                .map_err(|e| e.kind()),
        );
    }
    assert_eq!(
        answers.last(),
        Some(&Err(io::ErrorKind::WouldBlock)),
        "{answers:?}"
    );
    assert!(answers[0].is_ok(), "the first frame is taken: {answers:?}");
    assert_eq!(net.unicast_refusals().tried, a.dropped_frames());
}

/// Control: `send_to` on the same full queue still answers `Ok` (the field
/// would wait; the measured scenes never got here), and is counted.
#[tokio::test(start_paused = true)]
async fn a_full_queue_counts_a_waiting_send() {
    let (net, a, to_b, _b) = tight_pair();
    for _ in 0..3 {
        a.send_to(to_b, vec![0xA5; 400]).await.expect("send_to");
    }
    let refused = net.unicast_refusals();
    assert_eq!((refused.tried, refused.waited), (0, a.dropped_frames()));
    assert!(refused.waited > 0, "the queue overflowed: {refused:?}");
}
