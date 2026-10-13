// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S5a: direct-call integ test for the S4 receiver welcome_relay
//! arm. Mock transport catches broadcasts; Bob (as an existing group member)
//! receives welcome_relay → forwards `min:mls_welcome` to the target.
//!
//! Closes the honest debt from S4 (the e2e through the node required AddGroupMember,
//! which does not work without Alice knowing Carol's path; here it is the
//! direct-call minimum of the scenario).

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

/// MockTransport — records all broadcasts for assertions.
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
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn seed_path(table: &mut PathTable, target_pub: &PublicIdentity, target_dest: [u8; ADDRESS_LEN]) {
    let entry = PathEntry {
        public_identity: target_pub.clone(),
        hops: 1,
        transport_id: None,
        app_data: Vec::new(),
        last_seen: std::time::Instant::now(),
        announce_wire: None,
    };
    table.seed(target_dest, entry);
}

/// Full fixture: Alice owner, Bob member (epoch=2 after Alice adds Carol),
/// Carol's welcome_bytes ready. Returns everything the tests need.
struct Fixture {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    bob_dest: [u8; ADDRESS_LEN],
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
    welcome_bytes_for_carol: Vec<u8>,
    commit_bytes_for_bob: Vec<u8>,
    bob_reg: GroupRegistry,
    bob_store: min_store::Store,
    /// Carol BEFORE joining: her pre-join identity is already spent on the KeyPackage,
    /// so the registry must be the same one, not a fresh one.
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    gid: Vec<u8>,
}

fn make_fixture() -> Fixture {
    make_fixture_inner(/* bob_applies_commit = */ true)
}

/// The same, but Bob has NOT yet applied Carol's add commit: the scene for
/// checking that both actions are done from ONE burst packet.
fn make_fixture_before_bob_commit() -> Fixture {
    make_fixture_inner(false)
}

fn make_fixture_inner(bob_applies_commit: bool) -> Fixture {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .unwrap();

    // Bob joins
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // The owner is pinned by LXMF dest, not by identity hash: production writes into
    // `owner_dest_hash` exactly `lxmf_dest_hash_of(owner_pubkey)`
    // (`accept_welcome`), and the incoming Commit is authorized by it too
    // (`source_hash` of LXMF = delivery dest). Pinning by identity hash made the scene
    // self-consistent but not wire-like.
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, Some(alice_dest), &mut bob_store)
        .unwrap();

    // Alice adds Carol → produces welcome_bytes_for_carol + commit for Bob.
    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // her Welcome joins on arrival. This file measures the relay path — who
    // forwards what to whom — and a question in the middle of it would move
    // the subject; consent is measured in `group_unpinned_invite_consent.rs`.
    carol_reg.expect_welcome_owner(
        alice_dest,
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Bob applies the commit → Bob is now at epoch=2 (current member).
    // HUNT-C2: actor = owner (alice) ⇒ owner-pin authorizes Add.
    let alice_owner = alice_dest;
    if bob_applies_commit {
        bob_reg
            .apply_commit_for_group(
                &bob,
                &out_c.commit_bytes,
                &alice_owner,
                &alice_owner,
                &alice.public().sign_pub_bytes(),
                &mut bob_store,
                0,
            )
            .unwrap()
            .unwrap();
    }
    assert!(bob_reg.am_member_of(&gid));

    Fixture {
        alice,
        bob,
        carol,
        bob_dest,
        carol_dest,
        alice_dest,
        welcome_bytes_for_carol: out_c.welcome_bytes,
        commit_bytes_for_bob: out_c.commit_bytes,
        bob_reg,
        bob_store,
        carol_reg,
        carol_store,
        gid,
    }
}

/// Welcome-relay from `sender` (the owner in every scene here). Since
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE the relay carries no owner field: the
/// Welcome bytes name their owner themselves, so the carrier adds nothing.
fn make_lxmf_outcome_with_relay(
    sender: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    verified: bool,
) -> LxmfOutcome {
    let wire = min_lxmf::build_mls_welcome_relay(
        sender,
        recipient,
        5.0,
        &target_dest,
        welcome_bytes,
        group_id,
        &[recipient; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    if verified {
        min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify");
    }
    LxmfOutcome::from_parsed(parsed, verified)
}

#[tokio::test]
async fn bob_member_forwards_welcome_relay_to_carol() {
    let mut fx = make_fixture();
    // Bob's PathTable: Carol + Alice direct peers.
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        /* verified = */ true,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm returned handled=true");

    let pkts = broadcasts.lock().unwrap();
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the Welcome does not fit into
    // `ORIGINATOR_WIRE_MAX` and goes out segmented, so "exactly one" now
    // refers to the MESSAGE, not the frame. An incomplete segmentation is not
    // delivered by gluing — an undelivered part turns red right here.
    assert_eq!(
        common::group_meta_messages(&pkts, &fx.carol, &fx.bob.public()).len(),
        1,
        "exactly one forward to Carol"
    );
    assert!(
        pkts.iter()
            .all(|p| p.windows(ADDRESS_LEN).any(|w| w == fx.carol_dest)),
        "DataPacket destination = Carol's dest_hash in EVERY frame of the split",
    );
    let _ = fx.gid;
}

/// TASK-234: a member the owner did not name among the forwarders forwards
/// nothing — only the named few spend the wire.
#[tokio::test]
async fn a_member_the_owner_did_not_name_does_not_forward() {
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let someone_else = [0x77u8; ADDRESS_LEN];
    let wire = min_lxmf::build_mls_welcome_relay(
        &fx.alice,
        fx.bob_dest,
        5.0,
        &fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        &[someone_else; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    min_lxmf::verify(&parsed, &fx.alice.public(), &wire).expect("verify");
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched");
    assert_eq!(
        common::group_meta_messages(&broadcasts.lock().unwrap(), &fx.carol, &fx.bob.public()).len(),
        0,
        "Bob is not named, so Carol gets no copy from him"
    );
}

/// D4a: the relayer forwards the owner's Welcome bytes unchanged as a plain
/// `min:mls_welcome`, with no owner field, no relay envelope and no Commit.
/// The newcomer reads the owner from the binding inside those bytes, so the
/// forward must not re-wrap or trim them.
#[tokio::test]
async fn forwarded_welcome_is_the_owners_bytes_unchanged() {
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        true,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched");

    let pkts = broadcasts.lock().unwrap();
    let messages = common::group_meta_messages(&pkts, &fx.carol, &fx.bob.public());
    assert_eq!(messages.len(), 1, "exactly one forward to Carol");
    let forward = min_lxmf::parse(&messages[0]).expect("parse forward");
    assert_eq!(
        forward.source_hash, fx.bob_dest,
        "the forward is signed by the carrier (Bob), not passed off as Alice"
    );
    assert_eq!(
        forward.mls_welcome.as_deref(),
        Some(fx.welcome_bytes_for_carol.as_slice()),
        "the forward carries the owner's Welcome bytes unchanged"
    );
    assert!(
        forward.welcome_relay.is_none() && forward.mls_commit.is_none(),
        "the forward is a plain `min:mls_welcome`, without a relay wrapper or Commit"
    );
}

#[tokio::test]
async fn nonmember_silently_drops_relay() {
    // Forge protection: Eve (NOT a member of the group) receives welcome_relay for
    // the group Alice+Bob. Eve's am_member_of = false → silent drop, zero
    // forwards.
    let fx = make_fixture(); // use Alice's welcome_bytes for a group Eve is not in
    let eve = PrivateIdentity::generate();
    let eve_dest = Destination::single_input(&eve.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let mut eve_store = min_store::Store::open_in_memory().unwrap();
    let mut eve_reg = GroupRegistry::new(); // EMPTY — Eve is a member of nothing
    let mut eve_path = PathTable::new();
    seed_path(&mut eve_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut eve_path, &fx.alice.public(), fx.alice_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        eve_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        true,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut eve_store,
        &eve,
        &transport,
        &eve_path,
        &mut eve_reg,
        &mut common::scene_pairs(&eve, &eve_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "matched relay arm (but silently dropped)");
    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "Eve (not a member) does NOT forward — forge-protection",
    );
}

#[tokio::test]
async fn unverified_relay_stripped_by_sec5() {
    // SEC-5 strip: unverified LxmfMessage → welcome_relay=None in from_parsed
    // ⇒ relay arm does not fire, zero forwards.
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        /* verified = */ false,
    );
    assert!(outcome.welcome_relay.is_none(), "SEC-5 strip → None");

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    // is_meta=true (title/content empty), but no arm matched
    // (since welcome_relay=None, kp_request=false, etc.) → false.
    assert!(!handled, "SEC-5 strip → no arm matched → false");
    assert!(broadcasts.lock().unwrap().is_empty(), "no forward");
}

#[tokio::test]
async fn unknown_group_id_in_wire_silently_dropped() {
    // Forge protection: the relay contains group_id on the wire. If group_id
    // is unknown (we are NOT a member of this group) — silent drop, zero forwards.
    // An attacker cannot force us to relay any (target, welcome):
    // the attacker must hit our group with its group_id.
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let unknown_gid = vec![0xDEu8; 32]; // not our group
    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &unknown_gid,
        true,
    );
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "arm matched (but silently dropped)");
    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "unknown group_id → forge-protection drop",
    );
}

/// The burst packet of an add-member: the same `min:mls_welcome_relay`, but in one LXMF with
/// `min:mls_commit`. No owner field rides along (owner binding).
fn make_add_burst_outcome(
    owner: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    commit_bytes: &[u8],
) -> LxmfOutcome {
    let wire = min_lxmf::build_mls_add_burst(
        owner,
        recipient,
        5.0,
        &target_dest,
        welcome_bytes,
        group_id,
        commit_bytes,
        &[recipient; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).expect("parse add-burst");
    min_lxmf::verify(&parsed, &owner.public(), &wire).expect("verify");
    LxmfOutcome::from_parsed(parsed, true)
}

/// `GROUP-BURST-SORTS-RECIPIENTS`, old-member side: ONE packet must
/// do both jobs — apply the Commit and forward the Welcome to the newcomer.
///
/// This is checked exactly because the commit arm sits in the dispatcher BEFORE the
/// relay arm: if it swallowed the packet whole, the newcomer would get nothing, and
/// on the length measurement the defect would look closed.
#[tokio::test]
async fn one_burst_packet_makes_bob_apply_commit_and_forward() {
    let mut fx = make_fixture_before_bob_commit();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, mut events_rx) = mpsc::channel(16);

    let outcome = make_add_burst_outcome(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        &fx.commit_bytes_for_bob,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(
        handled,
        "the burst packet was absorbed by the group-meta dispatcher"
    );

    let mut commit_applied = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, min_node::NodeEvent::GroupCommitApplied { .. }) {
            commit_applied = true;
        }
    }
    assert!(
        commit_applied,
        "the Commit from the burst packet was not applied — the old member will be stuck on the previous epoch"
    );

    let pkts = broadcasts.lock().unwrap();
    // The count by MESSAGES — see the analysis at this file's first arm.
    assert_eq!(
        common::group_meta_messages(&pkts, &fx.carol, &fx.bob.public()).len(),
        1,
        "exactly one forward to Carol must go out from the same packet"
    );
    // `GROUP-CONTROL-NO-APPLY-ACK`: Bob (existing member) also unicasts his
    // own "applied" ack for the Commit back to whoever delivered it — Alice
    // here (`make_add_burst_outcome` signs the burst as her). Checked by
    // reassembled message count, not frame count: the Welcome forward to
    // Carol already exceeds `ORIGINATOR_WIRE_MAX` on its own (see
    // `GROUP-WIRE-NO-SIZE-GATE` above) and rides several `min:group_meta_frag`
    // frames, while the ack's own bytes are far under that cap and need none.
    assert_eq!(
        common::group_meta_messages(&pkts, &fx.alice, &fx.bob.public()).len(),
        1,
        "Bob must unicast-confirm the applied Commit to whoever sent it",
    );
    assert!(
        pkts.iter().all(|p| {
            p.windows(ADDRESS_LEN).any(|w| w == fx.carol_dest)
                || p.windows(ADDRESS_LEN).any(|w| w == fx.alice_dest)
        }),
        "DataPacket destination = Carol's (forward) or Alice's (ack) dest_hash \
         in EVERY frame — there is no third addressee in this scene",
    );
}

/// `GROUP-BURST-SORTS-RECIPIENTS`, newcomer side: they join DIRECTLY from
/// the burst packet, without a relay in the scene.
///
/// Previously a separate `min:mls_welcome` went to them — the relay distinguished the
/// newcomer from the veteran by it. Now the packet is the same, and the newcomer reads the role
/// off it: `target_dest_hash` = themselves. Nothing to forward to oneself, so nothing
/// goes onto the air.
#[tokio::test]
async fn carol_joins_straight_from_the_burst_packet() {
    let mut fx = make_fixture_before_bob_commit();
    let carol_path = PathTable::new();

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, mut events_rx) = mpsc::channel(16);

    assert!(
        !fx.carol_reg.am_member_of(&fx.gid),
        "before Carol is accepted she is not in the group — otherwise the measurement shows nothing"
    );

    let outcome = make_add_burst_outcome(
        &fx.alice,
        fx.carol_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        &fx.commit_bytes_for_bob,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.carol_store,
        &fx.carol,
        &transport,
        &carol_path,
        &mut fx.carol_reg,
        &mut common::scene_pairs(&fx.carol, &carol_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(
        handled,
        "the burst packet was absorbed by the group-meta dispatcher"
    );

    assert!(
        fx.carol_reg.am_member_of(&fx.gid),
        "Carol did not join from the burst packet — the direct owner→newcomer path is cut"
    );
    let mut group_created = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, min_node::NodeEvent::GroupCreated { .. }) {
            group_created = true;
        }
    }
    assert!(
        group_created,
        "GroupCreated is not emitted — the group UI will not see it"
    );

    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "the newcomer does not forward the Welcome to itself"
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT` step 2, RECEIVING side: a burst that arrived
/// as segments and carrying a Welcome above the single-packet ceiling must be
/// assembled, parsed and forwarded to the newcomer byte-for-byte.
///
/// What exactly this arm guards: `handle_incoming_group_meta` parses the GLUED
/// fragments. If it parsed them against the single-packet ceilings, `welcome_relay`
/// would be cut and Bob would forward nothing, and from outside it would look
/// exactly like "the Welcome did not arrive". The discriminator is not "something went out",
/// but the same 12 000 bytes reassembled on Carol's side.
///
/// The Welcome here is synthetic, and this is not a corner cut: the relay arm does not
/// parse it at all — `group_id` is taken from the wire triple, not picked from the
/// Welcome (which encrypts `group_info`). The synthetic one gives an exact length, while a
/// real MLS artifact of that length would need a group of 40 people and add nothing
/// to the assertion.
#[tokio::test]
async fn a_carried_welcome_survives_the_fragment_carrier() {
    let mut fx = make_fixture_before_bob_commit();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);

    // Incompressible filler: a repeating byte would collapse in the carrier, and
    // the arm would pass the single-frame branch instead of the multi-frame one.
    let big_welcome: Vec<u8> = (0..12_000u32)
        .map(|i| {
            let mut x = i.wrapping_mul(2_654_435_761);
            x ^= x >> 13;
            x = x.wrapping_mul(1_274_126_177);
            (x >> 24) as u8
        })
        .collect();
    assert!(
        (big_welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
            && (big_welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
        "scene precondition: the Welcome must lie BETWEEN two ceilings",
    );

    let burst = min_lxmf::build_mls_add_burst(
        &fx.alice,
        fx.bob_dest,
        5.0,
        &fx.carol_dest,
        &big_welcome,
        &fx.gid,
        &fx.commit_bytes_for_bob,
        &[fx.bob_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("the burst must be assembled under the carried ceiling");
    // Instrument control: a strict parse of this same burst does NOT see the field — so
    // the green below says precisely something about the glued parse, not that the Welcome
    // would have squeezed through anyway.
    assert!(
        min_lxmf::parse(&burst)
            .expect("parse")
            .welcome_relay
            .is_none(),
        "control: the single-packet ceiling must cut the triple",
    );

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(256);
    let chunk_len = min_node::GROUP_META_FRAG_CHUNK_BYTES;
    let data: Vec<&[u8]> = burst.chunks(chunk_len).collect();
    // Parity — as in `send_group_meta_segmented`: XOR of the parts, padded
    // with zeros to full width. The rule "the last part of three or more is
    // parity" belongs to the product (`group::session::data_parts`), and
    // sending the segmentation without it would hand the receiver a truncated wire.
    let parity = {
        let mut acc = vec![0u8; chunk_len];
        for chunk in &data {
            for (o, b) in acc.iter_mut().zip(chunk.iter()) {
                *o ^= *b;
            }
        }
        acc
    };
    let total = data.len() + 1;
    assert!(
        total > 40,
        "scene precondition: the burst must be split into tens of parts, got {total}",
    );
    let blob_id = [0xA7u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    for (index, chunk) in data
        .iter()
        .copied()
        .chain(std::iter::once(parity.as_slice()))
        .enumerate()
    {
        let frag_wire = min_lxmf::build_group_meta_frag(
            &fx.alice,
            fx.bob_dest,
            6.0,
            &blob_id,
            index as u16,
            total as u16,
            chunk,
        );
        let parsed = min_lxmf::parse(&frag_wire).expect("parse fragment");
        min_lxmf::verify(&parsed, &fx.alice.public(), &frag_wire).expect("verify fragment");
        let outcome = LxmfOutcome::from_parsed(parsed, /* verified = */ true);
        let handled = handle_incoming_group_meta_paired(
            min_node::Clock::real(),
            &Some(min_node::EventSink::test(events_tx.clone())),
            &mut fx.bob_store,
            &fx.bob,
            &transport,
            &bob_path,
            &mut fx.bob_reg,
            &mut common::scene_pairs(&fx.bob, &bob_path),
            &outcome,
            &mut Default::default(),
        )
        .await;
        assert!(
            handled,
            "the fragment must be absorbed by the group-meta dispatcher"
        );
    }

    // Assemble back what Bob sent to Carol. The assembler is shared with the
    // other integration arms: segmentation has one rule for all of them.
    let frames = broadcasts.lock().unwrap().clone();
    let messages = common::group_meta_messages(&frames, &fx.carol, &fx.bob.public());
    // Execution proof: how many frames went out and how many messages were
    // assembled from them. Zero here would mean "the forward did not run", not "the Welcome
    // is not the right one".
    assert!(
        frames.len() > 40,
        "forward did not execute: frames in total {}",
        frames.len(),
    );
    assert_eq!(
        messages.len(),
        1,
        "exactly one message must assemble for Carol, assembled {}",
        messages.len(),
    );
    let got = min_lxmf::parse_carried(&messages[0]).expect("parse forwarded");
    assert_eq!(
        got.mls_welcome.as_deref(),
        Some(big_welcome.as_slice()),
        "the forwarded Welcome must match byte-for-byte",
    );
}
