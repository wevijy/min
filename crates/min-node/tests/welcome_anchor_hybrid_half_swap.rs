//! R1: hybrid half-swap in the Welcome owner-anchor.
//!
//! The anchor (`min:welcome_owner_sig`) carries `owner_pubkey`, the 2016-byte
//! hybrid public identity `X25519[0..32] ‖ Ed25519[32..64] ‖ ML-DSA-65[64..]`,
//! and `owner_sig`, an Ed25519 signature over `DOMAIN ‖ sha256(welcome)`
//! (`welcome_owner_anchor_msg`). The signature does not cover `owner_pubkey`,
//! `PublicIdentity::verify` checks the Ed25519 half only, and the leaf-0 check
//! in `join_welcome` compares the Ed25519 credential only. The owner pin,
//! however, is `lxmf_dest_hash_of(owner_pub)`, which hashes all three halves.
//!
//! Attack: Bob, an ordinary member relaying Alice's Welcome to newcomer Carol,
//! swaps the X25519 and ML-DSA halves for a stranger's and keeps Alice's
//! Ed25519 half and Alice's signature.
//!
//! Readings registered before the first run:
//! * RED: after the tampered copy Carol records an owner other than
//!   dest(Alice), and/or later defers Alice's Add commit as unauthorized.
//!   R1 confirmed.
//! * GREEN: Carol drops the tampered copy (the captured log names the check)
//!   and the genuine copy then joins with owner dest(Alice), or the tampered
//!   copy already records dest(Alice). R1 refuted.
//!
//! Injection path. Bob's relay is driven for real: Alice's add-member burst
//! goes through Bob's `handle_incoming_group_meta` (arm 4 applies the commit,
//! arm 4b forwards), and the encrypted forward is captured on Bob's transport
//! and decrypted as Carol. A relayer running modified code re-signs the
//! forwarded LXMF with his own key anyway, so the tampered copy is rebuilt from
//! the captured forward's fields with the builder arm 4b uses
//! (`build_mls_welcome_owner_proxy_anchored`); only the anchor pubkey changes.
//! The positive control goes through the very same rebuild, and the
//! counterfactual control shows the same instrument does see a rejection.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::roles::Role;
use min_node::{handle_incoming_group_meta, welcome_owner_anchor_msg};
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::io;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

/// X25519 half of the hybrid public identity.
const X25519_HALF: Range<usize> = 0..32;
/// Ed25519 half: the only one the anchor signature and leaf 0 look at.
const ED25519_HALF: Range<usize> = 32..CORE_PUBLIC_LEN;
/// ML-DSA-65 half, from the end of the core keys to the end of the identity.
const MLDSA_HALF_START: usize = CORE_PUBLIC_LEN;

/// Log line of the anchor signature gate in `accept_welcome`.
const SIG_GATE_REJECT: &str = "GROUP-ROLES S5: welcome owner-anchor подпись невалидна";

/// Substrings that mark the welcome/commit decisions worth quoting in a report.
const DECISION_MARKERS: &[&str] = &[
    "GROUP-ROLES S5",
    "GROUP-ROLES S6b",
    "SEC-1-P1b",
    "Welcome dedup",
    "handle_welcome failed",
    "joined group via Welcome",
    "HUNT-C2",
    "commit applied",
    "commit из будущего",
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

    // Bob joins through the anchored path, so his owner pin is dest(Alice),
    // exactly what `accept_welcome` records.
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
        .handle_welcome_from_creator(
            &bob,
            &out_b.welcome_bytes,
            &alice.public(),
            alice_dest,
            &mut bob_store,
        )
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
        "scene: non-QR join, no TOFU pin; leaf 0 is the only binding check",
    );

    // Alice's add-member burst reaches Bob: arm 4 applies the commit, arm 4b
    // forwards the Welcome to Carol with the anchor as received.
    let alice_sig = alice.sign(&welcome_owner_anchor_msg(&out_c.welcome_bytes));
    let burst = min_lxmf::build_mls_add_burst_anchored(
        &alice,
        bob_dest,
        5.0,
        &carol_dest,
        &out_c.welcome_bytes,
        &gid,
        &out_c.commit_bytes,
        &alice.public_hybrid_bytes(),
        &alice_sig,
    );
    let parsed = min_lxmf::parse(&burst).expect("parse burst");
    min_lxmf::verify(&parsed, &alice.public(), &burst).expect("verify burst");
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &carol.public(), carol_dest);
    let (transport, frames) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let bob_epoch_before = bob_reg.session_mut(&gid).unwrap().current_epoch();
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut bob_store,
        &bob,
        &transport,
        &bob_path,
        &mut bob_reg,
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
    let msgs = common::group_meta_messages(&frames, &carol);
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

/// Anchor pubkey and signature as the real relay forwarded them.
fn forwarded_anchor(s: &Scene) -> (Vec<u8>, [u8; 64]) {
    let fwd = min_lxmf::parse(&s.forwarded_wire).expect("parse forward");
    let anchor = fwd
        .welcome_owner_sig
        .expect("the real forward carries the owner-anchor");
    (anchor.owner_pubkey, anchor.owner_sig)
}

fn forwarded_welcome(s: &Scene) -> Vec<u8> {
    min_lxmf::parse(&s.forwarded_wire)
        .expect("parse forward")
        .mls_welcome
        .expect("the real forward carries the Welcome")
}

/// Bob's forward with the anchor pubkey replaced and re-signed by Bob: what a
/// relayer running modified code puts on the wire. Same builder as arm 4b.
fn rebuilt_forward(s: &Scene, owner_pubkey: &[u8]) -> Vec<u8> {
    let fwd = min_lxmf::parse(&s.forwarded_wire).expect("parse forward");
    let owner_hint = fwd
        .mls_welcome_owner_override
        .expect("Bob knows the owner, so arm 4b took the owner-proxy branch");
    let (_, owner_sig) = forwarded_anchor(s);
    min_lxmf::build_mls_welcome_owner_proxy_anchored(
        &s.bob,
        lxmf_dest(&s.carol.public()),
        5.0,
        &forwarded_welcome(s),
        &owner_hint,
        owner_pubkey,
        &owner_sig,
    )
}

/// Feed one signed LXMF into Carol's group-meta handler.
async fn deliver_to_carol(s: &mut Scene, wire: &[u8], sender: &PublicIdentity) {
    let parsed = min_lxmf::parse(wire).expect("parse");
    min_lxmf::verify(&parsed, sender, wire).expect("verify sender signature");
    let outcome = LxmfOutcome::from_parsed(parsed, true);
    let (transport, _frames) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut s.carol_store,
        &s.carol,
        &transport,
        &PathTable::new(),
        &mut s.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "Carol's group-meta handler consumed the message");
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
    );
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

/// The R1 arm: tampered copy, then the genuine copy, then Alice's Add commit.
/// Every observation is collected before the first assert so that a red run
/// reports the whole chain, not only its first broken link.
#[tokio::test]
#[ignore = "R1: hybrid half-swap in welcome owner-anchor misbinds owner; fixed by GROUP-BURST-ANCHOR-FROM-RATCHET-TREE"]
async fn welcome_anchor_hybrid_half_swap_cannot_misbind_owner() {
    let (logs, _guard) = capture_logs();
    let mut s = build_scene().await;
    let alice_dest = lxmf_dest(&s.alice.public());
    let (genuine_pubkey, owner_sig) = forwarded_anchor(&s);
    assert_eq!(
        genuine_pubkey,
        s.alice.public_hybrid_bytes(),
        "scene: the real relay carried Alice's anchor unchanged",
    );

    // Swap X25519 and ML-DSA halves for a stranger's; keep Alice's Ed25519
    // half and Alice's signature.
    let stranger = PrivateIdentity::generate().public_hybrid_bytes();
    let mut swapped = genuine_pubkey.clone();
    swapped[X25519_HALF].copy_from_slice(&stranger[X25519_HALF]);
    swapped[MLDSA_HALF_START..].copy_from_slice(&stranger[MLDSA_HALF_START..]);
    assert_eq!(
        swapped[ED25519_HALF], genuine_pubkey[ED25519_HALF],
        "premise: Ed25519 half untouched",
    );
    let swapped_pub = PublicIdentity::from_hybrid_bytes(&swapped).expect("swapped anchor parses");
    assert!(
        swapped_pub.verify(
            &welcome_owner_anchor_msg(&forwarded_welcome(&s)),
            &owner_sig
        ),
        "premise: Alice's anchor signature still verifies under the swapped pubkey",
    );
    let misbound_dest = lxmf_dest(&swapped_pub);
    assert_ne!(
        misbound_dest, alice_dest,
        "premise: the swapped halves change the derived owner dest",
    );

    // 1. Tampered copy from Bob.
    let tampered = rebuilt_forward(&s, &swapped);
    let bob_pub = s.bob.public();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &tampered, &bob_pub).await;
    let owner_after_tampered = s.carol_reg.group_owner_dest_hash(&s.gid);
    let log_tampered = logs.decisions_since(mark);

    // 2. Genuine copy: the untouched output of the real relay.
    let genuine = s.forwarded_wire.clone();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &genuine, &bob_pub).await;
    let owner_after_genuine = s.carol_reg.group_owner_dest_hash(&s.gid);
    let log_genuine = logs.decisions_since(mark);

    // 3. The real owner's Add commit.
    let commit = deliver_alice_commit(&mut s, &logs).await;

    let report = format!(
        "\n  alice_dest          = {}\
         \n  misbound_dest       = {}\
         \n  owner after tampered copy = {:?}\
         \n  log (tampered copy) = {:#?}\
         \n  owner after genuine copy  = {:?}\
         \n  log (genuine copy)  = {:#?}\
         \n  Alice's Add commit at Carol = {:#?}",
        hex::encode(alice_dest),
        hex::encode(misbound_dest),
        owner_after_tampered.map(hex::encode),
        log_tampered,
        owner_after_genuine.map(hex::encode),
        log_genuine,
        commit,
    );
    assert!(
        owner_after_tampered.is_none() || owner_after_tampered == Some(alice_dest),
        "R1: the half-swapped anchor bound Carol's owner pin to a dest that is not Alice's{report}",
    );
    assert_eq!(
        owner_after_genuine,
        Some(alice_dest),
        "R1: after the genuine copy Carol's owner pin is still not Alice{report}",
    );
    assert!(
        commit.applied(),
        "R1: Carol did not apply the real owner's Add commit{report}",
    );
}

/// Positive control: the untouched anchor through the same rebuild and the
/// same injection binds Alice, and Alice's commit is applied. Without it a red
/// arm above could be an artefact of the rebuild.
#[tokio::test]
async fn untouched_anchor_through_the_same_rebuild_binds_alice() {
    let (logs, _guard) = capture_logs();
    let mut s = build_scene().await;
    let alice_dest = lxmf_dest(&s.alice.public());
    let (genuine_pubkey, _) = forwarded_anchor(&s);

    let wire = rebuilt_forward(&s, &genuine_pubkey);
    let bob_pub = s.bob.public();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &wire, &bob_pub).await;
    assert_eq!(
        s.carol_reg.group_owner_dest_hash(&s.gid),
        Some(alice_dest),
        "control: untouched anchor must bind Alice; log: {:#?}",
        logs.decisions_since(mark),
    );

    let commit = deliver_alice_commit(&mut s, &logs).await;
    assert!(
        commit.applied(),
        "control: with the correct owner pin Carol applies Alice's Add commit: {commit:#?}",
    );
}

/// Counterfactual control: a flipped byte in the Ed25519 half is rejected by
/// the anchor signature gate, and the captured log shows that gate firing.
/// Proves the instrument sees a rejection when one happens.
#[tokio::test]
async fn ed25519_half_flip_is_rejected_by_the_anchor_signature_gate() {
    let (logs, _guard) = capture_logs();
    let mut s = build_scene().await;
    let (mut flipped, _) = forwarded_anchor(&s);
    flipped[ED25519_HALF.start] ^= 0x01;

    let wire = rebuilt_forward(&s, &flipped);
    let bob_pub = s.bob.public();
    let mark = logs.mark();
    deliver_to_carol(&mut s, &wire, &bob_pub).await;
    assert!(
        !s.carol_reg.am_member_of(&s.gid),
        "counterfactual: Ed25519-half tampering must not join; log: {:#?}",
        logs.decisions_since(mark),
    );
    assert!(
        logs.contains_since(mark, SIG_GATE_REJECT),
        "counterfactual: the rejection must come from the anchor signature gate; log: {:#?}",
        logs.decisions_since(mark),
    );
}
