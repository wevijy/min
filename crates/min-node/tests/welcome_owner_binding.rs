// SPDX-License-Identifier: Apache-2.0
//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`, stage M1: a newcomer learns the
//! group owner from the owner binding (`0xFF4D`) in the GroupContext of the
//! Welcome, and from nothing a carrier puts on the wire.
//!
//! Every arm drives the production receive path (`handle_incoming_group_meta`)
//! and, where the owner's or a relay's output is needed, takes it from the real
//! handler on the sending side instead of rebuilding it with a builder.
//!
//! Readings registered before the first run on the base (the tree of 2026-09-13
//! plus the behaviour-neutral gate extraction), where the owner is read from
//! the `min:welcome_owner_sig` anchor and checked against leaf 0:
//!
//! | arm | base | after M1 |
//! |---|---|---|
//! | T6 burst payload names no owner | RED: anchor carries the hybrid key | green |
//! | T8 relay forwards a plain Welcome naming no owner | RED: anchor + owner hint forwarded | green |
//! | T9a every carrier binds Alice | RED: a bare copy is dropped, the relay's `GroupCreated` omits Alice | green |
//! | T9b second copy is a duplicate | RED: bare copy first never joins | green |
//! | pinned newcomer, any carrier | RED: bare copy is dropped | green |
//! | pinned newcomer refuses a foreign binding | green: anchor TOFU | green: binding TOFU |
//! | unpinned newcomer accepts a fabricated group (R5) | green | green |
//! | T2 no drift after the creator is removed | RED: leaf 0 moves to Bob | green: the binding still names Alice |
//! | T-CF member issues a Welcome in his own name | green: leaf 0 | green: signer is not the owner |
//! | Welcome without a binding | RED: joined | green: refused |
//!
//! The green-on-base arms are the instruments of the counterfactuals: they
//! guard a property the old mechanism also held, so only switching off the
//! new check can show them red.

// Printing the measured sizes is the purpose of T6, not a debugging leftover.
#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_node::NodeEvent;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

/// Signed LXMF: destination, source, signature, then the msgpack payload.
const LXMF_HEADER_LEN: usize = 2 * ADDRESS_LEN + 64;

/// Owner burst on the wire for this 3-member scene, measured by T6's own
/// println. On the base of 2026-09-13 it was 4419 B (Welcome 1128 B, Commit 865 B).
/// The owner binding grew the Welcome by 64 B and the Commit by 4 B, and the
/// 2108 B anchor left the wire. The estimate made before the code also said
/// 2379 B, but from a 4407 B base and 80 B of growth: two 12 B errors cancel.
///
/// C2 (`GROUP-ROLE-CERTS-V2`) added 26 B: the GroupContext now
/// carries the required capabilities and an empty role registry, and every
/// leaf advertises a third extension type. Measured on this scene — Welcome
/// 1192 → 1214 B (+22 = 16 B fixed plus 2 B per leaf, n = 3) and Commit
/// 869 → 873 B (+4) — which is the design's own table to the byte.
///
/// C4 took the role-certificate type `0xFF4E` out of the leaf capabilities,
/// 2 B per leaf: Welcome 1214 → 1208 B (n = 3) and Commit 873 → 869 B (the
/// two leaves it carries), 10 B in all.
///
/// openmls 0.9 dropped X-Wing from the default leaf capabilities, the same
/// 2 B per leaf: 10 B in all again.
///
/// TASK-170 step 6d: the scene seals under a pair, as the send path has since
/// step 5: the pair hint adds 8 B (2385 → 2393).
///
/// TASK-234: the burst names its Welcome forwarders, 3 addresses of 24 B in
/// one bin with a 2 B header: +74 B (2393 → 2467).
///
/// TASK-348: a single packet leaves the LXMF destination to its header,
/// −24 B (2467 → 2443).
///
/// TASK-645, openmls 0.10: each leaf lists our one ciphersuite instead of
/// 0.9's default list, −20 B (2443 → 2423).
const OWNER_BURST_WIRE_B: usize = 2423;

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

fn lxmf_dest(public: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(public, "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// What `send_opportunistic` puts on the air for one signed LXMF — the same
/// formula as `on_the_wire` in `group_meta_wire_shape.rs`.
fn on_the_wire(recipient: &PublicIdentity, dest: [u8; ADDRESS_LEN], signed_lxmf: &[u8]) -> Vec<u8> {
    // TASK-348: without the destination the packet header names.
    let envelope = min_crypto::pair_envelope::seal(
        recipient,
        &[0x5E; 32],
        min_lxmf::opportunistic_body(signed_lxmf),
    );
    DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
}

/// One node of a scene: identity, group registry, store and path table.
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

/// The strongest claim a sender can put on the wire about who owns the group.
/// On the base of 2026-09-13 that was an owner anchor signed by the sender himself;
/// with the anchor gone from the wire it is the bare Welcome he signs.
fn self_asserted_welcome(
    sender: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    welcome: &[u8],
) -> Vec<u8> {
    min_lxmf::build_mls_welcome(sender, dest, 5.0, welcome).expect("fits the cap")
}

/// Owner identity found in the payload of a signed LXMF. The header is left
/// out on purpose: its source is the sender, and the owner may be the sender.
fn owner_identity_in_payload(wire: &[u8], owner: &PublicIdentity) -> Vec<&'static str> {
    let payload = &wire[LXMF_HEADER_LEN..];
    let hybrid = owner.hybrid_bytes().expect("owner identity is PQ-bound");
    let needles: [(&'static str, Vec<u8>); 8] = [
        ("hybrid public identity", hybrid.clone()),
        ("X25519 half", owner.encryption_pub_bytes().to_vec()),
        ("Ed25519 half", owner.sign_pub_bytes().to_vec()),
        ("ML-DSA-65 half", hybrid[CORE_PUBLIC_LEN..].to_vec()),
        ("LXMF delivery dest", lxmf_dest(owner).to_vec()),
        ("identity hash", owner.hash().to_vec()),
        (
            "key min:welcome_owner_sig",
            b"min:welcome_owner_sig".to_vec(),
        ),
        (
            "key min:mls_welcome_owner",
            b"min:mls_welcome_owner".to_vec(),
        ),
    ];
    needles
        .into_iter()
        .filter(|(_, needle)| {
            payload
                .windows(needle.len())
                .any(|w| w == needle.as_slice())
        })
        .map(|(what, _)| what)
        .collect()
}

fn welcome_of(burst: &[u8]) -> Vec<u8> {
    min_lxmf::parse(burst)
        .expect("parse burst")
        .welcome_relay
        .expect("the burst carries the Welcome")
        .welcome_bytes
}

fn group_created_members(events: &[NodeEvent]) -> Vec<Vec<[u8; ADDRESS_LEN]>> {
    events
        .iter()
        .filter_map(|event| match event {
            NodeEvent::GroupCreated { members, .. } => Some(members.clone()),
            _ => None,
        })
        .collect()
}

/// Alice owns the group, Bob is an ordinary member, Carol is being invited.
struct Scene {
    alice: Node,
    bob: Node,
    carol: Node,
    gid: Vec<u8>,
    /// Carol's `min:kp_resp` to Alice; nothing about the invite is sent yet.
    carol_kp_resp: Vec<u8>,
}

fn scene() -> Scene {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();

    let gid = alice
        .reg
        .create_group(&alice.id, &[bob.dest()], &mut alice.store, 1_000)
        .unwrap();
    let bob_kp = bob
        .reg
        .handle_kp_request(&bob.id, alice.dest(), 1_000)
        .unwrap();
    let out_b = alice
        .reg
        .handle_kp_response(bob.dest(), &bob_kp, &mut alice.store)
        .unwrap()
        .unwrap();
    bob.reg
        .handle_welcome(
            &bob.id,
            &out_b.welcome_bytes,
            Some(alice.dest()),
            &mut bob.store,
        )
        .unwrap();
    assert_eq!(
        bob.reg.group_owner_dest_hash(&gid),
        Some(alice.dest()),
        "scene: Bob is a member whose owner pin is Alice",
    );

    // Alice resolves fan-out targets and Carol's kp_resp through her path table.
    alice.knows(&bob);
    alice.knows(&carol);
    bob.knows(&carol);
    alice
        .reg
        .register_pending_invite(&alice.id, &gid, carol.dest(), 2_000)
        .unwrap();
    let carol_kp = carol
        .reg
        .handle_kp_request(&carol.id, alice.dest(), 1_000)
        .unwrap();
    let carol_kp_resp = min_lxmf::build_kp_response(&carol.id, alice.dest(), 2.0, &carol_kp);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // the Welcome joins on arrival. Every arm below asks who ends up recorded
    // as owner and which carrier is believed — questions that exist only once
    // a join happens. Consent itself is measured in
    // `group_unpinned_invite_consent.rs`.
    carol.reg.expect_welcome_owner(
        alice.dest(),
        alice.id.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );

    Scene {
        alice,
        bob,
        carol,
        gid,
        carol_kp_resp,
    }
}

/// Alice's node handles Carol's `kp_resp`. Returns the add-member burst as it
/// reached Carol and as it reached Bob, both as signed plaintext LXMF.
async fn alice_sends_the_add_burst(s: &mut Scene) -> (Vec<u8>, Vec<u8>) {
    let carol_pub = s.carol.public();
    let kp_resp = s.carol_kp_resp.clone();
    let (frames, _) = s.alice.receive(&kp_resp, &carol_pub).await;
    let alice_pub = s.alice.public();
    let mut to_carol = common::group_meta_messages(&frames, &s.carol.id, &alice_pub);
    let mut to_bob = common::group_meta_messages(&frames, &s.bob.id, &alice_pub);
    assert_eq!(
        (to_carol.len(), to_bob.len()),
        (1, 1),
        "scene: Alice's node sent one burst to Carol and one to Bob",
    );
    (to_carol.remove(0), to_bob.remove(0))
}

/// Bob's node handles Alice's burst. Returns his forward to Carol.
async fn bob_relays(s: &mut Scene, burst_to_bob: &[u8]) -> Vec<u8> {
    let alice_pub = s.alice.public();
    let (frames, _) = s.bob.receive(burst_to_bob, &alice_pub).await;
    let mut forwards = common::group_meta_messages(&frames, &s.carol.id, &s.bob.public());
    assert_eq!(
        forwards.len(),
        1,
        "scene: Bob's relay forwarded one message to Carol"
    );
    forwards.remove(0)
}

/// Control of the hunt: an LXMF that does carry Alice's key in its payload —
/// her `kp_resp`, whose KeyPackage holds her credential — is caught. Without it
/// an empty hunt below would not tell "absent" from "not looked for".
#[test]
fn the_hunt_finds_an_owner_key_that_is_on_the_wire() {
    let alice = Node::new();
    let kp = GroupRegistry::new()
        .handle_kp_request(&alice.id, [7u8; ADDRESS_LEN], 1_000)
        .unwrap();
    let wire = min_lxmf::build_kp_response(&alice.id, [7u8; ADDRESS_LEN], 2.0, &kp);
    let found = owner_identity_in_payload(&wire, &alice.public());
    assert!(
        found.contains(&"Ed25519 half"),
        "control: the hunt must see Alice's credential in her own KeyPackage, saw {found:?}",
    );
}

/// T6: the burst payload names no owner, the payload is the same for every
/// recipient, and its size on the wire is pinned to the measured value.
#[tokio::test]
async fn burst_plaintext_carries_no_owner_identity() {
    let mut s = scene();
    let (to_carol, to_bob) = alice_sends_the_add_burst(&mut s).await;

    let burst = min_lxmf::parse(&to_bob).expect("parse burst");
    let welcome_len = burst
        .welcome_relay
        .as_ref()
        .map_or(0, |r| r.welcome_bytes.len());
    let commit_len = burst.mls_commit.as_ref().map_or(0, Vec::len);
    let wire_len = on_the_wire(&s.bob.public(), s.bob.dest(), &to_bob).len();
    println!(
        "owner burst, 3 members: signed LXMF {} B (payload {} B), Welcome {welcome_len} B, \
         Commit {commit_len} B, on the wire {wire_len} B; pinned {OWNER_BURST_WIRE_B} B",
        to_bob.len(),
        to_bob.len() - LXMF_HEADER_LEN,
    );

    let found = owner_identity_in_payload(&to_carol, &s.alice.public());
    assert!(
        found.is_empty(),
        "the add-member burst still names the owner in its payload: {found:?}",
    );
    assert_eq!(
        to_carol[LXMF_HEADER_LEN..],
        to_bob[LXMF_HEADER_LEN..],
        "the burst payload differs between the newcomer and an old member",
    );
    assert_eq!(
        wire_len, OWNER_BURST_WIRE_B,
        "owner burst on the wire for a 3-member group",
    );
}

/// T8, D4a: Bob forwards the owner's Welcome as a plain `min:mls_welcome` —
/// no commit, no relay triple, no owner identity — and Carol still records Alice.
#[tokio::test]
async fn the_relay_forwards_a_plain_welcome_that_names_no_owner() {
    let mut s = scene();
    let (_, to_bob) = alice_sends_the_add_burst(&mut s).await;
    let forward = bob_relays(&mut s, &to_bob).await;

    let parsed = min_lxmf::parse(&forward).expect("parse forward");
    assert_eq!(
        (
            parsed.mls_welcome.is_some(),
            parsed.welcome_relay.is_some(),
            parsed.mls_commit.is_some()
        ),
        (true, false, false),
        "D4a: the relay's forward is a plain min:mls_welcome",
    );
    assert_eq!(
        parsed.mls_welcome.as_deref(),
        Some(welcome_of(&to_bob).as_slice()),
        "the relay forwards the owner's Welcome bytes unchanged",
    );
    let found = owner_identity_in_payload(&forward, &s.alice.public());
    assert!(
        found.is_empty(),
        "the relay's forward still names the owner on the wire: {found:?}",
    );

    let bob_pub = s.bob.public();
    s.carol.receive(&forward, &bob_pub).await;
    assert_eq!(
        s.carol.reg.group_owner_dest_hash(&s.gid),
        Some(s.alice.dest()),
        "Carol records Alice from the plain forward",
    );
}

#[derive(Clone, Copy, Debug)]
enum Carrier {
    /// Alice's own burst, addressed to Carol.
    OwnersBurst,
    /// Bob's relay forward of Alice's burst.
    RelayForward,
    /// The same Welcome bytes re-wrapped by Bob in a bare `min:mls_welcome`.
    BareCopyFromMember,
}

/// A copy of Carol's Welcome through `carrier`, with the key that signed it.
async fn copy_through(s: &mut Scene, carrier: Carrier) -> (Vec<u8>, PublicIdentity) {
    let (to_carol, to_bob) = alice_sends_the_add_burst(s).await;
    match carrier {
        Carrier::OwnersBurst => (to_carol, s.alice.public()),
        Carrier::RelayForward => (bob_relays(s, &to_bob).await, s.bob.public()),
        Carrier::BareCopyFromMember => (
            min_lxmf::build_mls_welcome(&s.bob.id, s.carol.dest(), 5.0, &welcome_of(&to_bob))
                .expect("fits the cap"),
            s.bob.public(),
        ),
    }
}

/// What Carol holds after one or more copies.
#[derive(Debug, PartialEq)]
struct AtCarol {
    member: bool,
    owner: Option<[u8; ADDRESS_LEN]>,
    /// `GroupCreated.members` of every emitted event so far.
    created: Vec<Vec<[u8; ADDRESS_LEN]>>,
}

/// T9a: whichever carrier brings the Welcome, Carol records the owner named
/// by the group, and her `GroupCreated` lists that owner. The carrier stays
/// first in that list: `min-sim/examples/welcome_relay_cost.rs` reads
/// `members[0]` as who delivered the Welcome.
#[tokio::test]
async fn every_carrier_of_the_welcome_binds_the_owner_named_in_the_group() {
    let mut report = Vec::new();
    let mut failed = Vec::new();
    for carrier in [
        Carrier::OwnersBurst,
        Carrier::RelayForward,
        Carrier::BareCopyFromMember,
    ] {
        let mut s = scene();
        let (wire, sender) = copy_through(&mut s, carrier).await;
        let (_, events) = s.carol.receive(&wire, &sender).await;
        let at_carol = AtCarol {
            member: s.carol.reg.am_member_of(&s.gid),
            owner: s.carol.reg.group_owner_dest_hash(&s.gid),
            created: group_created_members(&events),
        };
        let alice = s.alice.dest();
        let carrier_dest = lxmf_dest(&sender);
        let ok = at_carol.member
            && at_carol.owner == Some(alice)
            && at_carol.created.len() == 1
            && at_carol.created[0].contains(&alice)
            && at_carol.created[0].first() == Some(&carrier_dest);
        if !ok {
            failed.push(carrier);
        }
        report.push(format!(
            "{carrier:?}: alice={} {at_carol:?}",
            hex::encode(alice)
        ));
    }
    assert!(
        failed.is_empty(),
        "carriers that did not bind Alice or were not listed first: {failed:?}\n{}",
        report.join("\n"),
    );
}

/// T9b: the copy that comes second is a duplicate of the first, whichever
/// carrier came first: one group, one `GroupCreated`, owner Alice, one dedup
/// entry.
#[tokio::test]
async fn the_second_copy_is_a_duplicate_whichever_carrier_came_first() {
    let orders = [
        (Carrier::BareCopyFromMember, Carrier::OwnersBurst),
        (Carrier::OwnersBurst, Carrier::BareCopyFromMember),
    ];
    let mut report = Vec::new();
    let mut failed = Vec::new();
    for (first, second) in orders {
        let mut s = scene();
        let (to_carol, to_bob) = alice_sends_the_add_burst(&mut s).await;
        let copy = |carrier: Carrier| match carrier {
            Carrier::OwnersBurst => (to_carol.clone(), s.alice.public()),
            _ => (
                min_lxmf::build_mls_welcome(&s.bob.id, s.carol.dest(), 5.0, &welcome_of(&to_bob))
                    .expect("fits the cap"),
                s.bob.public(),
            ),
        };
        let (first_wire, first_sender) = copy(first);
        let (second_wire, second_sender) = copy(second);

        let (_, first_events) = s.carol.receive(&first_wire, &first_sender).await;
        let after_first = AtCarol {
            member: s.carol.reg.am_member_of(&s.gid),
            owner: s.carol.reg.group_owner_dest_hash(&s.gid),
            created: group_created_members(&first_events),
        };
        let epoch_after_first = s.carol.reg.session_mut(&s.gid).map(|g| g.current_epoch());

        let (_, second_events) = s.carol.receive(&second_wire, &second_sender).await;
        let after_second = AtCarol {
            member: s.carol.reg.am_member_of(&s.gid),
            owner: s.carol.reg.group_owner_dest_hash(&s.gid),
            created: group_created_members(&second_events),
        };
        let epoch_after_second = s.carol.reg.session_mut(&s.gid).map(|g| g.current_epoch());

        let alice = Some(s.alice.dest());
        let ok = after_first.member
            && after_first.owner == alice
            && after_first.created.len() == 1
            && after_second.owner == alice
            && after_second.created.is_empty()
            && epoch_after_second == epoch_after_first
            && s.carol.reg.group_count() == 1
            && s.carol.reg.welcome_dedup_count() == 1;
        if !ok {
            failed.push((first, second));
        }
        report.push(format!(
            "{first:?} then {second:?}: after first {after_first:?} epoch {epoch_after_first:?}; \
             after second {after_second:?} epoch {epoch_after_second:?}; groups {}, dedup {}",
            s.carol.reg.group_count(),
            s.carol.reg.welcome_dedup_count(),
        ));
    }
    assert!(
        failed.is_empty(),
        "orders where the second copy was not a clean duplicate: {failed:?}\n{}",
        report.join("\n"),
    );
}

/// TOFU by the binding, positive half: a newcomer who scanned Alice's QR
/// accepts Alice's Welcome whoever carries it, and the pin is consumed.
#[tokio::test]
async fn a_pinned_newcomer_accepts_the_owners_welcome_from_any_carrier() {
    let mut s = scene();
    let alice = s.alice.dest();
    let gid = s.gid.clone();
    s.carol
        .reg
        .expect_welcome_owner(alice, s.alice.public().sign_pub_bytes(), gid, 1_000);
    let (wire, sender) = copy_through(&mut s, Carrier::BareCopyFromMember).await;
    s.carol.receive(&wire, &sender).await;
    assert_eq!(
        (
            s.carol.reg.am_member_of(&s.gid),
            s.carol.reg.group_owner_dest_hash(&s.gid)
        ),
        (true, Some(alice)),
        "a newcomer pinned to Alice did not join Alice's group from a member's copy",
    );
    assert_eq!(
        s.carol.reg.expected_welcome_owner_count(),
        0,
        "the pin on Alice is consumed by the join",
    );
}

/// Mallory, holding Carol's KeyPackage, fabricates a group of his own and
/// invites Carol into it. Returns Carol and Mallory's self-asserted Welcome.
fn fabricated_group_for_carol() -> (Node, Node, Vec<u8>, Vec<u8>) {
    let mut mallory = Node::new();
    let mut carol = Node::new();
    let gid = mallory
        .reg
        .create_group(&mallory.id, &[carol.dest()], &mut mallory.store, 1_000)
        .unwrap();
    let carol_kp = carol
        .reg
        .handle_kp_request(&carol.id, mallory.dest(), 1_000)
        .unwrap();
    let out = mallory
        .reg
        .handle_kp_response(carol.dest(), &carol_kp, &mut mallory.store)
        .unwrap()
        .unwrap();
    let wire = self_asserted_welcome(&mallory.id, carol.dest(), &out.welcome_bytes);
    (mallory, carol, gid, wire)
}

/// TOFU by the binding, negative half: a newcomer pinned to Alice refuses a
/// group whose binding names Mallory.
#[tokio::test]
async fn a_pinned_newcomer_refuses_a_group_whose_binding_names_someone_else() {
    let alice = Node::new();
    let (mallory, mut carol, gid, wire) = fabricated_group_for_carol();
    // Pin on Alice with everything the QR of Alice carries. `gid` is taken as Mallory's on purpose:
    // then the refusal below sets exactly the binding, not a group_id mismatch.
    carol.reg.expect_welcome_owner(
        alice.dest(),
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
    carol.receive(&wire, &mallory.public()).await;
    assert!(
        !carol.reg.am_member_of(&gid),
        "a newcomer pinned to Alice joined a group whose owner is Mallory",
    );
    assert_eq!(
        carol.reg.expected_welcome_owner_count(),
        1,
        "the refused Welcome must not consume the pin on Alice",
    );
}

/// Residual R5 as it was, and as it is no longer: without a QR pin a
/// KeyPackage holder could bring a newcomer into a group he made, as its
/// owner, and the newcomer joined without a word
/// (`GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`).
///
/// The arm is kept and turned around rather than deleted: the same bytes, the
/// same unpinned Carol, and the difference is the verdict. Joining is now a
/// question; the group appears only if she answers it. Who may be named owner
/// is still the arm above.
#[tokio::test]
async fn an_unpinned_newcomer_is_asked_about_a_group_fabricated_by_a_keypackage_holder() {
    let (mallory, mut carol, gid, wire) = fabricated_group_for_carol();
    let (_, events) = carol.receive(&wire, &mallory.public()).await;
    assert!(
        !carol.reg.am_member_of(&gid),
        "an unpinned newcomer must not join on arrival — this is the defect itself",
    );
    assert_eq!(
        carol.reg.pending_invite_offer_count(),
        1,
        "exactly one question is waiting for her",
    );
    let offers: Vec<&NodeEvent> = events
        .iter()
        .filter(|e| matches!(e, NodeEvent::GroupInviteOffered { .. }))
        .collect();
    assert_eq!(offers.len(), 1, "and the UI was told about it once");
    let created = events
        .iter()
        .filter(|e| matches!(e, NodeEvent::GroupCreated { .. }))
        .count();
    assert_eq!(created, 0, "0 groups created out of 1 Welcome received");

    // And the answer is what joins: Mallory may still name himself owner of a
    // group of his own, which is the residual R5 the arm used to record.
    carol
        .reg
        .answer_group_invite(&carol.id, &mallory.dest(), true, &mut carol.store, 1_000)
        .expect("yes");
    assert_eq!(
        carol.reg.group_owner_dest_hash(&gid),
        Some(mallory.dest()),
        "R5 residual: having agreed, she is in Mallory's own group with Mallory as owner",
    );
    assert!(
        carol.reg.group_owner_unverified(&gid),
        "and its owner carries the unverified mark, because no pin ever backed it",
    );
}

/// T2: Alice creates the group and adds Bob and Carol; Bob removes Alice in
/// his own session and invites Dave. Dave must not record Bob as owner.
#[tokio::test]
async fn owner_pin_does_not_drift_after_creator_removal() {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();
    let mut dave = Node::new();

    let gid = alice
        .reg
        .create_group(&alice.id, &[bob.dest()], &mut alice.store, 1_000)
        .unwrap();
    let bob_kp = bob
        .reg
        .handle_kp_request(&bob.id, alice.dest(), 1_000)
        .unwrap();
    let out_b = alice
        .reg
        .handle_kp_response(bob.dest(), &bob_kp, &mut alice.store)
        .unwrap()
        .unwrap();
    bob.reg
        .handle_welcome(
            &bob.id,
            &out_b.welcome_bytes,
            Some(alice.dest()),
            &mut bob.store,
        )
        .unwrap();
    alice
        .reg
        .register_pending_invite(&alice.id, &gid, carol.dest(), 2_000)
        .unwrap();
    let carol_kp = carol
        .reg
        .handle_kp_request(&carol.id, alice.dest(), 1_000)
        .unwrap();
    let out_c = alice
        .reg
        .handle_kp_response(carol.dest(), &carol_kp, &mut alice.store)
        .unwrap()
        .unwrap();
    let alice_dest = alice.dest();
    bob.reg
        .apply_commit_for_group(
            &bob.id,
            &out_c.commit_bytes,
            &alice_dest,
            &alice_dest,
            &alice.id.public().sign_pub_bytes(),
            &mut bob.store,
            0,
        )
        .unwrap()
        .expect("scene: Bob applies Alice's Add of Carol");

    // Bob, running modified code, removes the creator and invites Dave.
    let bob_session = bob.reg.session_mut(&gid).expect("Bob's session");
    bob_session
        .remove_member_by_identity(alice.public().sign_pub_bytes().as_slice())
        .expect("scene: Bob removes Alice in his own session");
    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest(), 1_000)
        .unwrap();
    let artifacts = bob
        .reg
        .session_mut(&gid)
        .unwrap()
        .add_member(&dave_kp)
        .expect("scene: Bob adds Dave in his own session");

    let wire = self_asserted_welcome(&bob.id, dave.dest(), &artifacts.welcome);
    dave.receive(&wire, &bob.public()).await;
    let owner = dave.reg.group_owner_dest_hash(&gid);
    assert!(
        owner.is_none() || owner == Some(alice.dest()),
        "Dave's owner pin drifted: {:?}, Bob {}, Alice {}",
        owner.map(hex::encode),
        hex::encode(bob.dest()),
        hex::encode(alice.dest()),
    );
}

/// T-CF, "a member substitutes his own key": Bob, an ordinary member holding
/// Carol's KeyPackage, adds her in his own session and sends her the Welcome.
/// The GroupContext still names Alice, the Welcome is signed by Bob.
#[tokio::test]
async fn a_member_cannot_issue_a_welcome_in_his_own_name() {
    let mut s = scene();
    let carol_kp_for_bob = s
        .carol
        .reg
        .handle_kp_request(&s.carol.id, s.bob.dest(), 1_000)
        .unwrap();
    let artifacts = s
        .bob
        .reg
        .session_mut(&s.gid)
        .unwrap()
        .add_member(&carol_kp_for_bob)
        .expect("scene: Bob adds Carol in his own session");
    let wire = self_asserted_welcome(&s.bob.id, s.carol.dest(), &artifacts.welcome);
    let bob_pub = s.bob.public();
    s.carol.receive(&wire, &bob_pub).await;
    assert!(
        !s.carol.reg.am_member_of(&s.gid),
        "Carol joined from a Welcome that an ordinary member signed; owner {:?}",
        s.carol.reg.group_owner_dest_hash(&s.gid).map(hex::encode),
    );
}

/// A group created without an owner binding: Carol refuses its Welcome even
/// from its creator.
#[tokio::test]
async fn a_welcome_without_owner_binding_is_refused() {
    let alice = Node::new();
    let mut carol = Node::new();
    let carol_kp = carol
        .reg
        .handle_kp_request(&carol.id, alice.dest(), 1_000)
        .unwrap();
    let identity = min_ratchet::Identity::from_min_identity(&alice.id).unwrap();
    let mut unbound = min_ratchet::Session::create_group(identity).unwrap();
    let artifacts = unbound.add_member(&carol_kp).unwrap();
    let wire = self_asserted_welcome(&alice.id, carol.dest(), &artifacts.welcome);
    carol.receive(&wire, &alice.public()).await;
    assert!(
        !carol.reg.am_member_of(&unbound.group_id_bytes()),
        "Carol joined a group whose GroupContext carries no owner binding",
    );
    assert_eq!(
        carol.reg.group_count(),
        0,
        "no group entry for an unbound Welcome"
    );
}

/// `RELIABLE-LANE-REMOTE-SITES-REST`, measured: one sender's stream of
/// Welcomes keeps one question waiting, and raises one event per Welcome —
/// each later one `superseded`. The app keeps the last event per sender, so
/// the stream holds one slot of its parking (`EventFanout`).
#[tokio::test]
async fn one_senders_welcome_stream_keeps_one_question_and_one_event_each() {
    let mut mallory = Node::new();
    let mut carol = Node::new();
    let welcomes: u32 = 10;
    let mut superseded = Vec::new();
    for n in 0..welcomes {
        let now = 1_000 + i64::from(n);
        mallory
            .reg
            .create_group(&mallory.id, &[carol.dest()], &mut mallory.store, now)
            .unwrap();
        let kp = carol
            .reg
            .handle_kp_request(&carol.id, mallory.dest(), now)
            .unwrap();
        let out = mallory
            .reg
            .handle_kp_response(carol.dest(), &kp, &mut mallory.store)
            .unwrap()
            .unwrap();
        let wire = self_asserted_welcome(&mallory.id, carol.dest(), &out.welcome_bytes);
        let (_, events) = carol.receive(&wire, &mallory.public()).await;
        superseded.extend(events.iter().filter_map(|e| match e {
            NodeEvent::GroupInviteOffered { superseded, .. } => Some(*superseded),
            _ => None,
        }));
    }
    assert_eq!(
        carol.reg.pending_invite_offer_count(),
        1,
        "one question waits"
    );
    let expected: Vec<u32> = (0..welcomes).collect();
    assert_eq!(
        superseded, expected,
        "one event per Welcome, each counting the ones it replaced"
    );
}
