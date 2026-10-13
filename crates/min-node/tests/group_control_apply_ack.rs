// SPDX-License-Identifier: Apache-2.0
//! `GROUP-CONTROL-NO-APPLY-ACK`: a member who decrypts+applies a Welcome or
//! Commit unicasts `min:group_ack` straight back to whoever delivered it
//! (decision 2026-09-14, a1) — not the group owner separately, not the
//! whole group. This drives the real receive path
//! (`handle_incoming_group_meta`) on both sides of the round trip, the same
//! way `welcome_owner_binding.rs` does for M1.
//!
//! The scene has three members — Alice (owner), Bob (already in the group),
//! Carol (invited second) — specifically so a second, un-acking member's
//! outstanding retry entry exists alongside the acking member's: the arm
//! this file is built to catch is the OLD `ack_outstanding_for_group`
//! behaviour (any decrypt at `epoch <= observed` clears the WHOLE group's
//! queue), which `ack_outstanding_for_target` narrows to one credential.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_node::NodeEvent;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

struct MockTransport {
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockTransport {
    fn new() -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            MockTransport {
                broadcasts: log.clone(),
            },
            log,
        )
    }
}

impl Transport for MockTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
        self.broadcasts.lock().unwrap().push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(public: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(public, "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// One node of a scene: identity, group registry, store and path table.
/// Mirrors `welcome_owner_binding.rs`'s `Node` — kept local because
/// integration test files are separate binaries and cannot import each
/// other's non-`pub` helpers.
struct Node {
    id: PrivateIdentity,
    reg: GroupRegistry,
    store: min_store::Store,
    path: PathTable,
}

impl Node {
    fn new() -> Self {
        Node {
            id: PrivateIdentity::generate(),
            reg: GroupRegistry::new(),
            store: min_store::Store::open_in_memory().unwrap(),
            path: PathTable::new(),
        }
    }

    fn dest(&self) -> [u8; ADDRESS_LEN] {
        lxmf_dest(&self.id.public())
    }

    fn public(&self) -> PublicIdentity {
        self.id.public()
    }

    fn knows(&mut self, other: &Node) {
        self.path.seed(
            other.dest(),
            PathEntry {
                public_identity: other.public(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    /// Feed one signed LXMF from `sender` to this node's group-meta handler.
    /// Returns the frames the node sent and the events it emitted.
    async fn receive(
        &mut self,
        wire: &[u8],
        sender: &PublicIdentity,
    ) -> (Vec<Vec<u8>>, Vec<NodeEvent>) {
        let parsed = min_lxmf::parse(wire).expect("parse");
        min_lxmf::verify(&parsed, sender, wire).expect("verify sender signature");
        let outcome = LxmfOutcome::from_parsed(parsed, true);
        let (transport, frames) = MockTransport::new();
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let handled = handle_incoming_group_meta_paired(
            min_node::Clock::real(),
            &Some(min_node::EventSink::test(events_tx)),
            &mut self.store,
            &self.id,
            &transport,
            &self.path,
            &mut self.reg,
            &mut common::scene_pairs(&self.id, &self.path),
            &outcome,
            &mut Default::default(),
        )
        .await;
        assert!(handled, "the group-meta handler consumed the message");
        let mut events = Vec::new();
        while let Ok(event) = events_rx.try_recv() {
            events.push(event);
        }
        let frames = frames.lock().unwrap().clone();
        (frames, events)
    }
}

/// Alice owns the group and invites Bob, then Carol, both over the wire
/// (kp_req/kp_resp handled locally the same way `welcome_owner_binding.rs`
/// does — only the response half needs modelling since the request carries
/// no state the response depends on).
struct Scene {
    alice: Node,
    bob: Node,
    carol: Node,
    gid: Vec<u8>,
}

async fn invite_over_the_wire(
    alice: &mut Node,
    newcomer: &mut Node,
    now_ms: i64,
    gid: &[u8],
) -> Vec<u8> {
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the newcomer here scanned
    // Alice's QR, so his Welcome joins on arrival and the ack this file
    // measures leaves from the receive path. Without a pin the Welcome would
    // instead become a question, and the ack would belong to the answer —
    // that path is measured in `group_unpinned_invite_consent.rs`, and
    // mixing the two would make this file's subject ambiguous.
    newcomer.reg.expect_welcome_owner(
        alice.dest(),
        alice.id.public().sign_pub_bytes(),
        gid.to_vec(),
        now_ms,
    );
    alice
        .reg
        .register_pending_invite(&alice.id, gid, newcomer.dest(), now_ms)
        .unwrap();
    let kp = newcomer
        .reg
        .handle_kp_request(&newcomer.id, alice.dest(), now_ms)
        .unwrap();
    min_lxmf::build_kp_response(&newcomer.id, alice.dest(), now_ms as f64, &kp)
}

fn scene() -> Scene {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();

    let gid = alice
        .reg
        .create_group(&alice.id, &[], &mut alice.store, 1_000)
        .unwrap();

    alice.knows(&bob);
    alice.knows(&carol);
    // The ack travels back over the wire (unlike `handle_welcome`'s
    // synchronous local join in `welcome_owner_binding.rs`'s scene), so the
    // newcomer needs Alice's path too — not just Alice needing theirs.
    bob.knows(&alice);
    carol.knows(&alice);

    Scene {
        alice,
        bob,
        carol,
        gid,
    }
}

/// Find, among `frames` (raw wire bytes pushed by a `MockTransport`), the
/// single one that decrypts for `recipient` into a `min:group_ack`.
fn group_ack_wire(
    frames: &[Vec<u8>],
    recipient: &PrivateIdentity,
    sender: &PublicIdentity,
) -> Vec<u8> {
    let msgs = common::group_meta_messages(frames, recipient, sender);
    let acks: Vec<Vec<u8>> = msgs
        .into_iter()
        .filter(|wire| {
            min_lxmf::parse(wire)
                .ok()
                .is_some_and(|p| p.group_ack.is_some())
        })
        .collect();
    assert_eq!(acks.len(), 1, "expected exactly one min:group_ack frame");
    acks.into_iter().next().unwrap()
}

fn join_confirmed(events: &[NodeEvent]) -> Option<&NodeEvent> {
    events
        .iter()
        .find(|e| matches!(e, NodeEvent::GroupMemberJoinConfirmed { .. }))
}

/// Bob joins first (no existing members yet ⇒ his add-burst carries only a
/// Welcome, no Commit fan-out to anyone else), acks, and Alice's outstanding
/// queue is empty again before Carol's invite starts.
#[tokio::test]
async fn newcomer_ack_round_trips_through_the_real_dispatcher() {
    let mut s = scene();

    // --- Bob joins ---
    let bob_pub = s.bob.public();
    let alice_pub = s.alice.public();
    let kp_resp = invite_over_the_wire(&mut s.alice, &mut s.bob, 1_000, &s.gid).await;
    let (frames, _) = s.alice.receive(&kp_resp, &bob_pub).await;
    assert_eq!(
        s.alice.reg.outstanding_count(),
        1,
        "Bob's Welcome is outstanding until he acks"
    );
    let burst_to_bob = common::group_meta_messages(&frames, &s.bob.id, &alice_pub);
    assert_eq!(burst_to_bob.len(), 1, "Alice's node sent one burst to Bob");
    let (bob_frames, bob_events) = s.bob.receive(&burst_to_bob[0], &alice_pub).await;
    assert!(
        s.bob.reg.am_member_of(&s.gid),
        "Bob applied the Welcome and joined"
    );
    assert!(
        join_confirmed(&bob_events).is_none(),
        "Bob himself never receives his own GroupMemberJoinConfirmed"
    );
    let bob_ack = group_ack_wire(&bob_frames, &s.alice.id, &bob_pub);
    let (_, alice_events) = s.alice.receive(&bob_ack, &bob_pub).await;
    match join_confirmed(&alice_events) {
        Some(NodeEvent::GroupMemberJoinConfirmed {
            group_id,
            member_dest_hash,
            ..
        }) => {
            assert_eq!(group_id, &s.gid);
            assert_eq!(*member_dest_hash, s.bob.dest());
        }
        other => panic!("expected GroupMemberJoinConfirmed for Bob, got {other:?}"),
    }
    assert_eq!(
        s.alice.reg.outstanding_count(),
        0,
        "Bob's ack cleared his own (only) outstanding entry"
    );

    // --- Carol is invited second: her Welcome AND Bob's re-fan Commit are
    // both outstanding at the same epoch. Only Carol acks; Bob stays
    // silent (never calls `.receive()` on his copy) to model an offline
    // member whose entry must NOT be cleared by someone else's ack. ---
    let carol_pub = s.carol.public();
    let kp_resp = invite_over_the_wire(&mut s.alice, &mut s.carol, 2_000, &s.gid).await;
    let (frames, _) = s.alice.receive(&kp_resp, &carol_pub).await;
    assert_eq!(
        s.alice.reg.outstanding_count(),
        2,
        "Carol's Welcome + Bob's re-fan Commit are both outstanding"
    );
    let burst_to_carol = common::group_meta_messages(&frames, &s.carol.id, &alice_pub);
    assert_eq!(
        burst_to_carol.len(),
        1,
        "Alice's node sent one burst to Carol"
    );
    let (carol_frames, carol_events) = s.carol.receive(&burst_to_carol[0], &alice_pub).await;
    assert!(
        s.carol.reg.am_member_of(&s.gid),
        "Carol applied the Welcome and joined"
    );
    assert!(join_confirmed(&carol_events).is_none());
    let carol_ack = group_ack_wire(&carol_frames, &s.alice.id, &carol_pub);
    let (_, alice_events) = s.alice.receive(&carol_ack, &carol_pub).await;
    match join_confirmed(&alice_events) {
        Some(NodeEvent::GroupMemberJoinConfirmed {
            group_id,
            member_dest_hash,
            ..
        }) => {
            assert_eq!(group_id, &s.gid);
            assert_eq!(*member_dest_hash, s.carol.dest());
        }
        other => panic!("expected GroupMemberJoinConfirmed for Carol, got {other:?}"),
    }

    // The fix under test: Carol's ack must clear ONLY her own entry, not
    // Bob's still-outstanding Commit re-fan. The old `ack_outstanding_for_group`
    // (any decrypt at `epoch <= observed` clears the whole group) would have
    // left this at 0.
    assert_eq!(
        s.alice.reg.outstanding_count(),
        1,
        "Bob's still-unacked Commit entry must survive Carol's ack"
    );
}

/// A Commit retried after its ack was lost reaches a member already past
/// its epoch. The member acks it again: otherwise the sender's entry stays
/// outstanding and the Commit goes again every `OUTSTANDING_RETRY_MIN_MS`
/// until it expires — on a group of a hundred that was a standing flood of
/// cut meta (TASK-259).
#[tokio::test]
async fn a_member_past_a_retried_commit_acks_it_again() {
    let mut s = scene();
    let bob_pub = s.bob.public();
    let alice_pub = s.alice.public();
    let kp_resp = invite_over_the_wire(&mut s.alice, &mut s.bob, 1_000, &s.gid).await;
    let (frames, _) = s.alice.receive(&kp_resp, &bob_pub).await;
    let burst_to_bob = common::group_meta_messages(&frames, &s.bob.id, &alice_pub);
    let (bob_frames, _) = s.bob.receive(&burst_to_bob[0], &alice_pub).await;
    let bob_ack = group_ack_wire(&bob_frames, &s.alice.id, &bob_pub);
    s.alice.receive(&bob_ack, &bob_pub).await;

    let carol_pub = s.carol.public();
    let kp_resp = invite_over_the_wire(&mut s.alice, &mut s.carol, 2_000, &s.gid).await;
    let (frames, _) = s.alice.receive(&kp_resp, &carol_pub).await;
    let burst_to_carol = common::group_meta_messages(&frames, &s.carol.id, &alice_pub);
    let (carol_frames, _) = s.carol.receive(&burst_to_carol[0], &alice_pub).await;
    let carol_ack = group_ack_wire(&carol_frames, &s.alice.id, &carol_pub);
    s.alice.receive(&carol_ack, &carol_pub).await;
    assert_eq!(s.alice.reg.outstanding_count(), 1, "Bob's Commit waits");

    let commit_to_bob = common::group_meta_messages(&frames, &s.bob.id, &alice_pub);
    let [commit] = &commit_to_bob[..] else {
        panic!("one Commit to Bob: {}", commit_to_bob.len())
    };
    let (first, _) = s.bob.receive(commit, &alice_pub).await;
    group_ack_wire(&first, &s.alice.id, &bob_pub);
    // The ack above is lost; Alice's retry brings the same Commit again.
    let (again, _) = s.bob.receive(commit, &alice_pub).await;
    let ack = group_ack_wire(&again, &s.alice.id, &bob_pub);
    s.alice.receive(&ack, &bob_pub).await;
    assert_eq!(
        s.alice.reg.outstanding_count(),
        0,
        "the repeated ack clears Bob's entry"
    );
}
