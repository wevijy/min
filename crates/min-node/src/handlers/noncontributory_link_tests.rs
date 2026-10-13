// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_identity::{Destination, PrivateIdentity};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct Count(AtomicUsize);
impl Transport for Count {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

/// Whether the responder took an LR, and how many LPs it sent.
async fn respond(low_order: bool) -> (bool, usize) {
    let me = PrivateIdentity::generate();
    let my_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut lr =
        crate::link::initiator::build_direct_link_request(my_dest.hash, me.public().to_bytes()).lr;
    if low_order {
        lr.initiator_x25519_pub = [0; 32];
    }
    let sent = Count::default();
    let taken = handle_incoming_link_request(
        Clock::real(),
        &lr,
        &me,
        &my_dest,
        None,
        &sent,
        TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
        &mut LinkRegistry::new(),
    )
    .await
    .is_some();
    (taken, sent.0.load(Ordering::Relaxed))
}

#[tokio::test]
async fn a_low_order_initiator_share_is_refused() {
    assert_eq!(
        respond(false).await,
        (true, 1),
        "control: an LR is answered"
    );
    assert_eq!(
        respond(true).await,
        (false, 0),
        "a low-order share was answered"
    );
}
