// SPDX-License-Identifier: Apache-2.0
//! SIM-FIND-4: a duplicate LinkRequest (flood in a loop topology) must NOT
//! re-key the responder session. Expectation: idempotence, i.e. a repeated LR with the
//! same link_id re-sends a byte-identical LP, derived_key does not change, and the initiator
//! (which committed to the first LP) converges with the responder on the key.
//!
//! Repro class: `crates/min-sim/scenarios/triangle3.toml` / `ring5_static.toml`
//! (0/60 secure establishment before the fix).

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::handle_incoming_link_request;
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::link::state::LinkRegistry;
use min_node::Clock;
use min_packet::link::LinkProof;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};

/// MockTransport — captures send_to payloads (the responder's LP).
struct MockTransport {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockTransport {
    fn new() -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (MockTransport { sent: log.clone() }, log)
    }
}

impl Transport for MockTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
        self.sent.lock().unwrap().push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

#[tokio::test]
async fn dup_lr_does_not_rekey_and_resends_identical_lp() {
    let clock = Clock::real();
    let responder = PrivateIdentity::generate();
    let responder_dest =
        Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();

    let built = build_direct_link_request(responder_dest.hash, responder.public().to_bytes());

    let (transport, sent) = MockTransport::new();
    let mut registry = LinkRegistry::new();

    // First LR — normal establishment.
    let outcome1 = handle_incoming_link_request(
        clock,
        &built.lr,
        &responder,
        &responder_dest,
        None,
        &transport,
        from_addr(),
        &mut registry,
    )
    .await;
    assert!(outcome1.is_some(), "the first LR establishes the session");
    assert_eq!(registry.len(), 1);
    let key_after_first = registry
        .derived_key(&built.pending.expected_link_id)
        .expect("session in the registry");

    // Duplicate of the same LR (flood copy).
    let outcome2 = handle_incoming_link_request(
        clock,
        &built.lr,
        &responder,
        &responder_dest,
        None,
        &transport,
        from_addr(),
        &mut registry,
    )
    .await;
    assert!(
        outcome2.is_none(),
        "a duplicate does not produce a new LinkOutcome"
    );
    assert_eq!(registry.len(), 1, "a duplicate does not multiply sessions");
    let key_after_dup = registry
        .derived_key(&built.pending.expected_link_id)
        .expect("the session is alive");
    assert_eq!(
        key_after_first, key_after_dup,
        "derived_key must NOT change on a duplicate LR (re-keying = divergence)"
    );

    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 2, "an LP was sent for both LRs");
    assert_eq!(
        sent[0], sent[1],
        "the repeated LP is byte-identical to the first"
    );
}

#[tokio::test]
async fn initiator_key_matches_responder_after_dup_lr() {
    let clock = Clock::real();
    let responder = PrivateIdentity::generate();
    let responder_dest =
        Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();

    let built = build_direct_link_request(responder_dest.hash, responder.public().to_bytes());

    let (transport, sent) = MockTransport::new();
    let mut registry = LinkRegistry::new();

    for _ in 0..2 {
        let _ = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &responder_dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await;
    }

    // The initiator accepts the FIRST LP (as in the real flow) and commits to the key.
    let first_lp_wire = sent.lock().unwrap()[0].clone();
    let lp = LinkProof::from_bytes(&first_lp_wire).expect("the LP parses");
    let initiator_key =
        complete_initiated_link(&built.pending, &lp).expect("the LP is valid for the initiator");

    let responder_key = registry
        .derived_key(&built.pending.expected_link_id)
        .expect("the responder's session");
    assert_eq!(
        initiator_key, *responder_key,
        "after a duplicate LR the parties' keys must converge"
    );
}
