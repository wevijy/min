// SPDX-License-Identifier: Apache-2.0
//! `LINK-COUNT-UNCAPPED`: the number of unsolicited Link sessions had no cap.
//!
//! `LinkRegistry` is a bare `HashMap`, and only the watchdog removed a session, via
//! `STALE_TIME + STALE_GRACE` = 725 s of silence. So the steady-state size
//! of the map was `LinkRequest rate × 725 s`: the remote side grew both
//! the registry and its companions in `node_loop` (`resource_links`, `bundle_served`),
//! simply by opening sessions. Measured: one session costs ~1.4 KB of resident
//! memory at 94 B per `LinkRequest` on the wire.
//!
//! Expected: the registry stops EXACTLY at the cap and does not grow further, and the node stays
//! reachable — a new LR is always served (we evict, we do not refuse).

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::handle_incoming_link_request;
use min_node::link::initiator::build_direct_link_request;
use min_node::link::state::{LinkRegistry, MAX_RESPONDER_LINKS};
use min_node::Clock;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};

struct MockTransport {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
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
async fn a_flood_of_link_requests_parks_the_registry_at_the_cap_instead_of_growing() {
    let clock = Clock::real();
    let responder = PrivateIdentity::generate();
    let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport { sent: sent.clone() };
    let mut registry = LinkRegistry::new();

    // Fill exactly up to the cap via the real responder path (each LR gets its own
    // ephemeral ⇒ its own link_id).
    let mut first_link_id = None;
    for n in 0..MAX_RESPONDER_LINKS {
        let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
        let outcome = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await
        .expect("LR addressed to us => session established");
        assert_eq!(
            outcome.evicted_link_id, None,
            "while there is room, there is nothing to evict (n={n})"
        );
        if n == 0 {
            first_link_id = Some(outcome.link_id);
        }
    }
    assert_eq!(registry.responder_len(), MAX_RESPONDER_LINKS);
    assert_eq!(registry.len(), MAX_RESPONDER_LINKS);

    // Ten more LRs: the registry does NOT grow by a single session.
    let mut evicted_ids = Vec::new();
    for _ in 0..10 {
        let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
        let outcome = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await
        .expect("the node must serve the LR even on a full registry");
        evicted_ids.push(outcome.evicted_link_id.expect("the cap must evict"));
        assert_eq!(
            registry.responder_len(),
            MAX_RESPONDER_LINKS,
            "the registry size is fixed by the ceiling"
        );
    }

    // The quietest one left first — the one that came up earliest.
    assert_eq!(evicted_ids[0], first_link_id.unwrap());
    assert!(
        registry.get(&first_link_id.unwrap()).is_none(),
        "the evicted session was removed from the registry"
    );

    // Availability: EVERY LR got a LinkProof. Refusing service would make
    // a flood a way to shut the node out for others for 725 s — exactly what the cap
    // must not allow.
    assert_eq!(
        sent.lock().unwrap().len(),
        MAX_RESPONDER_LINKS + 10,
        "no LR was left without an LP"
    );
}
