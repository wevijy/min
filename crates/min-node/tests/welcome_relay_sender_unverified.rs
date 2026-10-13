// SPDX-License-Identifier: Apache-2.0
//! `MLS-WELCOME-RELAY-UNVERIFIED` (TASK-304 node1-1): a stranger cannot
//! drive a member's relay.
//!
//! The relay arm (`node/group_meta_recv.rs`, arm 4b) used to check only
//! `am_member_of(group_id)` — the membership of the **relayer**, not of the
//! packet's sender. `group_id` travels in plain text in every relay frame, so
//! anyone who had seen one could send a member `min:mls_welcome_relay` with
//! arbitrary `welcome_bytes` and the member forwarded them to the named
//! victim. The recipient refused such a Welcome at join (owner binding, F1a),
//! so the cost was honest nodes used as a forwarding leg, not a breach.
//!
//! The arm now also requires the sender to be a member, as `mls_left` does.
//! The control — a relay from the owner is forwarded — is
//! `welcome_relay_handler_integ.rs::bob_member_forwards_welcome_relay_to_carol`.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_node::Metrics;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Counts EVERYTHING that went onto the air: the relay sends via `send_opportunistic`,
/// which picks `send_to` or broadcast — bypassing any single one of the two halves.
struct CountingTransport {
    sent: Arc<Mutex<usize>>,
}

impl CountingTransport {
    fn new() -> (Self, Arc<Mutex<usize>>) {
        let sent = Arc::new(Mutex::new(0usize));
        (CountingTransport { sent: sent.clone() }, sent)
    }
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        *self.sent.lock().unwrap() += 1;
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        *self.sent.lock().unwrap() += 1;
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        *self.sent.lock().unwrap() += 1;
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn seed_path(table: &mut PathTable, who: &PublicIdentity, dest: [u8; ADDRESS_LEN]) {
    table.seed(
        dest,
        PathEntry {
            public_identity: who.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

#[tokio::test]
async fn a_stranger_cannot_drive_a_members_relay() {
    // Bob is a member of the group (owner of his own): `am_member_of` is true for him.
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let mallory = PrivateIdentity::generate();

    let mut bob_store = min_store::Store::open_in_memory().expect("store");
    let mut bob_reg = GroupRegistry::new();
    let gid = bob_reg
        .create_group(&bob, &[], &mut bob_store, 1_000)
        .expect("create_group");

    let carol_dest = lxmf_dest(&carol);
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &carol.public(), carol_dest);
    seed_path(&mut bob_path, &mallory.public(), lxmf_dest(&mallory));

    // Mallory is not in the group and has no relation to it; the attacker knows the `group_id`
    // because it travels in plain text. The Welcome is arbitrary bytes.
    let welcome_bytes = b"not a welcome at all".to_vec();
    let wire = min_lxmf::build_mls_welcome_relay(
        &mallory,
        lxmf_dest(&bob),
        2.0,
        &carol_dest,
        &welcome_bytes,
        &gid,
        &[lxmf_dest(&bob); min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    min_lxmf::verify(&parsed, &mallory.public(), &wire).expect("verify relay");
    let outcome = LxmfOutcome::from_parsed(parsed, /* verified = */ true);

    let metrics = Arc::new(Metrics::default());
    let (transport, sent) = CountingTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        &mut bob_store,
        &bob,
        &transport,
        &bob_path,
        &mut bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "the relay arm must absorb the event");

    let n = *sent.lock().unwrap();
    // The counter, not only the air: this short Welcome waits for the
    // target's prekey and puts nothing on the air even when forwarded.
    assert_eq!(
        metrics.snapshot().welcome_relay_forwarded,
        0,
        "a member forwarded a stranger's relay"
    );
    assert_eq!(n, 0, "a stranger's relay reached the air");
}
