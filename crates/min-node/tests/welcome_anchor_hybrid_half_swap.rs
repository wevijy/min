// SPDX-License-Identifier: Apache-2.0
//! R1: hybrid half-swap of the owner identity carried next to a relayed
//! Welcome.
//!
//! Before `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` the relay forward carried the
//! `min:welcome_owner_sig` anchor: Alice's 2016-byte hybrid public identity
//! `X25519[0..32] ‖ Ed25519[32..64] ‖ ML-DSA-65[64..]` and an Ed25519 signature
//! that did not cover it. The owner pin hashed all three halves while the
//! checks looked at the Ed25519 half only, so a relayer could swap the other
//! two halves and keep the signature valid. On base this arm was green: the
//! leaf-0 comparison of the derived owner held.
//!
//! After M1 the question changes shape: the forward carries no owner identity
//! at all, so there are no halves to swap, and Carol takes the owner from the
//! owner binding inside the Welcome. The arms measure exactly that:
//! * the real relay forward, captured on Bob's transport, contains none of
//!   Alice's halves, her hybrid identity, her LXMF dest or her identity hash,
//!   and Carol joins it with owner dest(Alice) and applies Alice's Add commit;
//! * a forward rebuilt by Bob from the captured Welcome (what a relayer
//!   running modified code sends) binds Alice the same way;
//! * a flipped byte in the Welcome is refused at join, and the captured log
//!   shows the join refusal, so the instrument sees a rejection when one
//!   happens.
//!
//! Injection path. Bob's relay is driven for real: Alice's add-member burst
//! goes through Bob's `handle_incoming_group_meta` (arm 4 applies the commit,
//! arm 4b forwards), and the encrypted forward is captured on Bob's transport
//! and decrypted as Carol.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_node::roles::Role;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::io;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

/// Signed LXMF: destination, source, signature, then the msgpack payload.
const LXMF_HEADER_LEN: usize = 2 * ADDRESS_LEN + 64;

/// Log line of a refused join in `accept_welcome`.
// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the refusal is logged by the one
// place that now decides a Welcome's fate — read, then join or ask — so the
// marker follows that line rather than the old join-only one.
const JOIN_REJECT: &str = "welcome refused";

/// Substrings that mark the welcome/commit decisions worth quoting in a report.
const DECISION_MARKERS: &[&str] = &[
    "GROUP-ROLES S6b",
    "Welcome dedup",
    "welcome refused",
    "joined group via Welcome",
    "HUNT-C2",
    "commit applied",
    "commit from the future",
];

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

/// Every formatted log line emitted on this test's thread.
#[derive(Clone, Default)]
struct LogLines(Arc<Mutex<Vec<String>>>);

impl io::Write for LogLines {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(buf).into_owned());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogLines {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

impl LogLines {
    fn mark(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// Decision lines written since `mark`, trimmed for quoting.
    fn decisions_since(&self, mark: usize) -> Vec<String> {
        self.0.lock().unwrap()[mark..]
            .iter()
            .filter(|line| DECISION_MARKERS.iter().any(|m| line.contains(m)))
            .map(|line| line.trim_end().to_string())
            .collect()
    }

    fn contains_since(&self, mark: usize, needle: &str) -> bool {
        self.0.lock().unwrap()[mark..]
            .iter()
            .any(|line| line.contains(needle))
    }
}

/// Thread-local subscriber: `#[tokio::test]` runs the body on the test thread,
/// so parallel tests of this binary do not see each other's lines.
fn capture_logs() -> (LogLines, tracing::subscriber::DefaultGuard) {
    let sink = LogLines::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .with_writer(sink.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (sink, guard)
}

fn lxmf_dest(public: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(public, "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn seed_path(table: &mut PathTable, target_pub: &PublicIdentity, target_dest: [u8; ADDRESS_LEN]) {
    table.seed(
        target_dest,
        PathEntry {
            public_identity: target_pub.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

/// Alice owns the group, Bob is an ordinary member who relays, Carol is the
/// newcomer Alice has just added.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    gid: Vec<u8>,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    /// Bob's real arm-4b forward to Carol: plaintext LXMF signed by Bob.
    forwarded_wire: Vec<u8>,
}

async fn build_scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice.public());
    let bob_dest = lxmf_dest(&bob.public());
    let carol_dest = lxmf_dest(&carol.public());
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    // Bob joins; his owner pin is dest(Alice), taken from the owner binding.
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, Some(alice_dest), &mut bob_store)
        .unwrap();
    assert_eq!(
        bob_reg.role_of(&gid, &bob_dest),
        Some(Role::Member),
        "scene: Bob is an ordinary member, not owner or admin",
    );

    let mut carol_reg = GroupRegistry::new();
    let carol_store = min_store::Store::open_in_memory().unwrap();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    assert_eq!(
        carol_reg.expected_welcome_owner_count(),
        0,
        "scene: non-QR join, no TOFU pin; the owner binding is the only owner source",
    );

    // Alice's add-member burst reaches Bob: arm 4 applies the commit, arm 4b
    // forwards the Welcome to Carol.
    let burst = min_lxmf::build_mls_add_burst(
        &alice,
        bob_dest,
        5.0,
        &carol_dest,
        &out_c.welcome_bytes,
        &gid,
        &out_c.commit_bytes,
        &[bob_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&burst).expect("parse burst");
    min_lxmf::verify(&parsed, &alice.public(), &burst).expect("verify burst");
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &carol.public(), carol_dest);
    // A verified LXMF implies the sender's path entry (`handlers.rs` verifies
    // against it), and the commit gate binds the committer to that entry's
    // key.
    seed_path(&mut bob_path, &alice.public(), alice_dest);
    let (transport, frames) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let bob_epoch_before = bob_reg.session_mut(&gid).unwrap().current_epoch();
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut bob_store,
        &bob,
        &transport,
        &bob_path,
        &mut bob_reg,
        &mut common::scene_pairs(&bob, &bob_path),
        &LxmfOutcome::from_parsed(parsed, true),
        &mut Default::default(),
    )
    .await;
    assert!(
        handled,
        "scene: Bob's group-meta handler consumed the burst"
    );
    assert_eq!(
        bob_reg.session_mut(&gid).unwrap().current_epoch(),
        bob_epoch_before + 1,
        "scene: Bob applied Alice's commit, so he relays as a current member",
    );
    let frames = frames.lock().unwrap().clone();
    let msgs = common::group_meta_messages(&frames, &carol, &bob.public());
    assert_eq!(
        msgs.len(),
        1,
        "scene: Bob's relay forwarded exactly one message to Carol"
    );
    let forwarded_wire = msgs.into_iter().next().expect("one forward");

    Scene {
        alice,
        bob,
        carol,
        gid,
        alice_reg,
        alice_store,
        carol_reg,
        carol_store,
        forwarded_wire,
    }
}

fn forwarded_welcome(s: &Scene) -> Vec<u8> {
    min_lxmf::parse(&s.forwarded_wire)
        .expect("parse forward")
        .mls_welcome
        .expect("the real forward carries the Welcome")
}

/// A forward rebuilt and signed by Bob from `welcome`, with the builder arm
/// 4b uses: what a relayer running modified code puts on the wire.
fn rebuilt_forward(s: &Scene, welcome: &[u8]) -> Vec<u8> {
    min_lxmf::build_mls_welcome(&s.bob, lxmf_dest(&s.carol.public()), 5.0, welcome)
        .expect("fits the cap")
}

/// Every piece of `owner`'s identity found in the payload of a signed LXMF.
fn owner_identity_in_payload(wire: &[u8], owner: &PublicIdentity) -> Vec<&'static str> {
    let payload = &wire[LXMF_HEADER_LEN..];
    let hybrid = owner.hybrid_bytes().expect("owner identity is PQ-bound");
    let needles: [(&'static str, Vec<u8>); 6] = [
        ("hybrid public identity", hybrid.clone()),
        ("X25519 half", owner.encryption_pub_bytes().to_vec()),
        ("Ed25519 half", owner.sign_pub_bytes().to_vec()),
        ("ML-DSA-65 half", hybrid[CORE_PUBLIC_LEN..].to_vec()),
        ("LXMF delivery dest", lxmf_dest(owner).to_vec()),
        ("identity hash", owner.hash().to_vec()),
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

/// Feed one signed LXMF into Carol's group-meta handler.
async fn deliver_to_carol(s: &mut Scene, wire: &[u8], sender: &PublicIdentity) {
    let parsed = min_lxmf::parse(wire).expect("parse");
    min_lxmf::verify(&parsed, sender, wire).expect("verify sender signature");
    let outcome = LxmfOutcome::from_parsed(parsed, true);
    // `verified = true` above stands for the sender's path entry, which the
    // commit gate reads the committer's key from.
    let mut carol_path = PathTable::new();
    seed_path(&mut carol_path, sender, lxmf_dest(sender));
    let (transport, _frames) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut s.carol_store,
        &s.carol,
        &transport,
        &carol_path,
        &mut s.carol_reg,
        &mut common::scene_pairs(&s.carol, &carol_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "Carol's group-meta handler consumed the message");
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol pinned nobody (the scene
    // says so above), so a Welcome now reaches her as a question. This file
    // asks which owner the bytes bind, not whether she agreed, so she answers
    // yes and the arms below have a join to read. A message that raised no
    // question leaves this a no-op, and a Welcome that does not survive the
    // join fails here exactly as it failed on arrival before.
    let _ = s.carol_reg.answer_group_invite(
        &s.carol,
        &lxmf_dest(sender),
        true,
        &mut s.carol_store,
        5_000,
    );
}

/// Alice, the real owner, adds Dave; returns her commit addressed to Carol.
fn alice_add_commit_for_carol(s: &mut Scene) -> Vec<u8> {
    let dave = PrivateIdentity::generate();
    let dave_id: [u8; ADDRESS_LEN] = dave.public().hash();
    let mut dave_reg = GroupRegistry::new();
    s.alice_reg
        .register_pending_invite(&s.alice, &s.gid, dave_id, 2_000)
        .unwrap();
    let dave_kp = dave_reg
        .handle_kp_request(&dave, s.alice.public().hash(), 1_000)
        .unwrap();
    let out_d = s
        .alice_reg
        .handle_kp_response(dave_id, &dave_kp, &mut s.alice_store)
        .unwrap()
        .unwrap();
    let wire = min_lxmf::build_mls_commit(
        &s.alice,
        lxmf_dest(&s.carol.public()),
        6.0,
        &out_d.commit_bytes,
    )
    .expect("fits the cap");
    assert!(
        min_lxmf::parse(&wire).unwrap().mls_commit.is_some(),
        "scene: the Add commit fits the wire cap and actually rides the LXMF",
    );
    wire
}

fn carol_epoch(s: &mut Scene) -> Option<u64> {
    s.carol_reg
        .session_mut(&s.gid)
        .map(|session| session.current_epoch())
}

/// What Carol did with Alice's Add commit.
#[derive(Debug, PartialEq)]
struct CommitAtCarol {
    epoch_before: Option<u64>,
    epoch_after: Option<u64>,
    deferred: usize,
    log: Vec<String>,
}

impl CommitAtCarol {
    fn applied(&self) -> bool {
        self.epoch_before.is_some()
            && self.epoch_after == self.epoch_before.map(|e| e + 1)
            && self.deferred == 0
    }
}

async fn deliver_alice_commit(s: &mut Scene, logs: &LogLines) -> CommitAtCarol {
    let commit = alice_add_commit_for_carol(s);
    let epoch_before = carol_epoch(s);
    let mark = logs.mark();
    let alice_pub = s.alice.public();
    deliver_to_carol(s, &commit, &alice_pub).await;
    CommitAtCarol {
        epoch_before,
        epoch_after: carol_epoch(s),
        deferred: s.carol_reg.deferred_count_for_group(&s.gid),
        log: logs.decisions_since(mark),
    }
}

/// The R1 arm after M1: the real forward has no owner halves to swap, and the
/// owner binding gives Carol Alice. Every observation is collected before the
/// first assert so that a red run reports the whole chain.
#[tokio::test]
async fn the_forward_carries_no_owner_halves_to_swap_and_the_binding_names_alice() {
    let (logs, _guard) = capture_logs();
    let mut s = build_scene().await;
    let alice_dest = lxmf_dest(&s.alice.public());

    // 1. What a relayer could tamper with: Alice's identity in the forward.
    let alice_pub = s.alice.public();
    let found = owner_identity_in_payload(&s.forwarded_wire, &alice_pub);

    // 2. The untouched output of the real relay.
    let genuine = s.forwarded_wire.clone();
    let bob_pub = s.bob.public();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &genuine, &bob_pub).await;
    let owner_after_forward = s.carol_reg.group_owner_dest_hash(&s.gid);
    let log_forward = logs.decisions_since(mark);

    // 3. The real owner's Add commit.
    let commit = deliver_alice_commit(&mut s, &logs).await;

    let report = format!(
        "\n  alice_dest          = {}\
         \n  owner identity in the forward = {:?}\
         \n  owner after the forward = {:?}\
         \n  log (forward)       = {:#?}\
         \n  Alice's Add commit at Carol = {:#?}",
        hex::encode(alice_dest),
        found,
        owner_after_forward.map(hex::encode),
        log_forward,
        commit,
    );
    assert!(
        found.is_empty(),
        "R1: the relay forward still carries the owner's identity to swap{report}",
    );
    assert_eq!(
        owner_after_forward,
        Some(alice_dest),
        "R1: after the forward Carol's owner pin is not Alice{report}",
    );
    assert!(
        commit.applied(),
        "R1: Carol did not apply the real owner's Add commit{report}",
    );
}

/// Positive control: Bob rebuilds the forward from the captured Welcome under
/// his own signature; the binding still gives Alice and Alice's commit is
/// applied. Without it the arm above could hold only for the relay's own bytes.
#[tokio::test]
async fn a_rebuilt_forward_from_the_captured_welcome_binds_alice() {
    let (logs, _guard) = capture_logs();
    let mut s = build_scene().await;
    let alice_dest = lxmf_dest(&s.alice.public());

    let wire = rebuilt_forward(&s, &forwarded_welcome(&s));
    let bob_pub = s.bob.public();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &wire, &bob_pub).await;
    assert_eq!(
        s.carol_reg.group_owner_dest_hash(&s.gid),
        Some(alice_dest),
        "control: the rebuilt forward must bind Alice; log: {:#?}",
        logs.decisions_since(mark),
    );

    let commit = deliver_alice_commit(&mut s, &logs).await;
    assert!(
        commit.applied(),
        "control: with the correct owner pin Carol applies Alice's Add commit: {commit:#?}",
    );
}

/// Counterfactual control: a flipped byte in the Welcome is refused at join,
/// and the captured log shows the refusal. Proves the instrument sees a
/// rejection when one happens.
#[tokio::test]
async fn a_flipped_byte_in_the_welcome_is_rejected_by_the_join() {
    let (logs, _guard) = capture_logs();
    let mut s = build_scene().await;
    let mut welcome = forwarded_welcome(&s);
    let last = welcome.len() - 1;
    welcome[last] ^= 0x01;

    let wire = rebuilt_forward(&s, &welcome);
    let bob_pub = s.bob.public();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &wire, &bob_pub).await;
    assert!(
        !s.carol_reg.am_member_of(&s.gid),
        "counterfactual: a tampered Welcome must not join; log: {:#?}",
        logs.decisions_since(mark),
    );
    assert!(
        logs.contains_since(mark, JOIN_REJECT),
        "counterfactual: the rejection must come from the join; log: {:#?}",
        logs.decisions_since(mark),
    );
}
