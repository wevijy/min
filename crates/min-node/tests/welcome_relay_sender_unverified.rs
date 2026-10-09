// SPDX-License-Identifier: Apache-2.0
//! `MLS-WELCOME-RELAY-UNVERIFIED`: a witness, not a fix.
//!
//! The line is marked `🔒 design` — "needs a design, not an edit", and no edit
//! is actually made here. The test exists so that the design decision has a
//! **number on the current tree**, not a paraphrase of the code.
//!
//! What is measured. The forge-protection gate on the relay (`node.rs`, arm 4b) checks
//! `am_member_of(group_id)` — i.e. it checks the membership of the **relayer**, not of the
//! packet's sender. `group_id` travels in plain text in every relay frame,
//! so it is known to anyone who has seen such a frame. Consequence: an outsider
//! (not a group member) sends a member `min:mls_welcome_relay` with arbitrary
//! `welcome_bytes` — and the member forwards them to the named victim.
//!
//! What does NOT break in this case: the recipient rejects such a Welcome at join
//! (`join_welcome`: an owner binding in GroupContext is mandatory, the signer must be
//! the owner the binding names, plus the TOFU pin). So the cost of the
//! defect is the use of honest nodes as a forwarding leg, not a breach of the
//! group.
//!
//! The test is marked `#[ignore]`, because it asserts the **defective** behaviour:
//! keeping it active would paint the defect green. When the design
//! arrives — invert the assert and remove `ignore`.
//! Run: `cargo test -p min-node --test welcome_relay_sender_unverified
//! -- --ignored`.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::handle_incoming_group_meta;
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
#[ignore = "witness of defect MLS-WELCOME-RELAY-UNVERIFIED: asserts the current \
            (defective) behavior; invert together with the design decision"]
async fn a_stranger_can_drive_a_members_relay() {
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

    let (transport, sent) = CountingTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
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
    assert_eq!(
        n, 1,
        "the number of forwards on a stranger's request (expected witness count — 1)",
    );
}
