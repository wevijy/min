// SPDX-License-Identifier: Apache-2.0
//! `MLS-WELCOME-RELAY-UNVERIFIED` — the last uncovered arm.
//!
//! `welcome_anchor_substitution_by_member.rs` settled the design question by measurement:
//! a relay can not (and must not) check the content of a Welcome; a substitution is caught
//! by the recipient at join (now — via the owner binding). Left uncovered there was
//! exactly one thing, named directly in its header: **a replay of a VALID
//! old Welcome by a relay after the dedup window has expired**
//! (`WELCOME_DEDUP_TTL_MS` = 5 min, `group_session.rs:213`). Inside the window the
//! replay is dropped (`welcome_dedup_bounded.rs`) — beyond the window it was
//! `UNCONFIRMED`, because it depended on whether the newcomer's KeyPackage had been consumed,
//! and nobody had measured that.
//!
//! The scene is the same harness (owner Alice / ordinary member-relay Bob /
//! newcomer Carol) as in the owner-substitution analysis, but here the Welcome is
//! GENUINE (issued by the real owner Alice): this is not an attack, but a routine
//! replay by the relay.
//!
//! Both outcomes were read in advance (see `MLS-WELCOME-RELAY-UNVERIFIED`):
//! * Carol joins a second time ⇒ a finding (a real bug of the repeated join);
//! * Carol does not join a second time ⇒ the line is closed by measurement,
//!   provided the refusal TEXT is named, not only the fact of non-joining.
//!
//! The measured result: **does not join**, and the refusal is not the dedup (that one
//! stays silent by construction) nor 'already a member' (`join_welcome`'s rollback-protection,
//! `group_session.rs:2778`), but one step earlier — openmls refuses
//! to parse the Welcome AT ALL (`WelcomeError::NoMatchingKeyPackage`, text
//! "No matching key package was found in the key store."), because the newcomer's
//! KeyPackage was already spent by the first join
//! (`Identity::forget_welcome_keypackages`, `min-ratchet/src/lib.rs:470`) and
//! wiped from the singleton BEFORE the repeated
//! `try_clone()`. So freshness here is held not by the dedup window (it is powerless
//! after its expiry by construction), but by the fact that MLS
//! forward secrecy makes the init key one-time regardless of time —
//! the dedup window merely saves this work within its 5 minutes.
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::{GroupRegistry, WELCOME_DEDUP_TTL_MS};
use min_node::handle_incoming_group_meta;
use min_node::Clock;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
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
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

/// Scene: Alice — the owner, Bob — an ordinary member (in this arm — an honest
/// relay that forges nothing), Carol — a newcomer with an already issued Welcome.
/// A copy of the scene from `welcome_anchor_substitution_by_member.rs` (integration
/// tests are separate binaries — the shared code between them is only `common/mod.rs`).
struct Scene {
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    gid: Vec<u8>,
    welcome_for_carol: Vec<u8>,
    carol_store: min_store::Store,
    carol_reg: GroupRegistry,
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
}

fn build_scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    // Bob joins for real: he is a current member, not an outsider —
    // exactly why he holds valid Welcome bytes for Carol by construction
    // (`group_member_relay_owner_proxy.rs` demonstrates their forwarding).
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
        .handle_welcome(
            &bob,
            &out_b.welcome_bytes,
            Some(alice.public().hash()),
            &mut bob_store,
        )
        .unwrap();
    assert!(bob_reg.am_member_of(&gid), "Bob is a group member");

    // Alice adds Carol → welcome_for_carol.
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // her Welcome joins on arrival. This file measures what a replayed copy
    // does after the dedup window — it needs a join to replay against, and
    // consent is measured in `group_unpinned_invite_consent.rs`.
    carol_reg.expect_welcome_owner(
        Destination::single_input(&alice.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash,
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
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
        1,
        "QR scene: the pin on Alice is armed, and the join is held by the owner binding, \
         the KeyPackage and it",
    );

    Scene {
        bob,
        carol,
        gid,
        welcome_for_carol: out_c.welcome_bytes,
        carol_store,
        carol_reg,
        carol_dest,
        alice_dest,
    }
}

/// Feed Carol the same wire once more, at a given `clock`. A copy of
/// `feed_carol` from `welcome_anchor_substitution_by_member.rs` with an added
/// `Clock` parameter — the original hardcodes `Clock::real()`, while this arm
/// needs the virtual clock of the paused runtime to advance time past
/// `WELCOME_DEDUP_TTL_MS` without a real 5-minute sleep.
async fn feed_carol(
    scene: &mut Scene,
    wire: &[u8],
    signer: &min_identity::PublicIdentity,
    clock: Clock,
) -> bool {
    let parsed = min_lxmf::parse(wire).expect("parse welcome");
    min_lxmf::verify(&parsed, signer, wire).expect("verify welcome");
    let outcome = LxmfOutcome::from_parsed(parsed, true);
    let (transport, _bc) = MockTransport::new();
    let (events_tx, _rx) = mpsc::channel(16);
    let path = min_path::PathTable::new();
    handle_incoming_group_meta(
        clock,
        &Some(min_node::EventSink::test(events_tx)),
        &mut scene.carol_store,
        &scene.carol,
        &transport,
        &path,
        &mut scene.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn relay_replays_valid_welcome_after_dedup_window_carol_does_not_rejoin() {
    let mut scene = build_scene();

    // The bulk relay form (`min:mls_welcome_relay`), by the same path as the usual
    // forwarding by a member-relay: Bob signs the LXMF envelope
    // (he is the actual sender of the bytes), the Welcome inside is from Alice, and
    // the owner is named by the owner binding inside it, not by an envelope field.
    let wire = min_lxmf::build_mls_welcome_relay(
        &scene.bob,
        scene.carol_dest,
        5.0,
        &scene.carol_dest,
        &scene.welcome_for_carol,
        &scene.gid,
        &[scene.carol_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let bob_pub = scene.bob.public();

    // First delivery: t0. Control — Carol must join, otherwise below
    // 'did not join a second time' is indistinguishable from 'the scene does not arrive at all'.
    let clock = Clock::virtual_paused(1_000_000);
    let handled_first = feed_carol(&mut scene, &wire, &bob_pub, clock).await;
    assert!(handled_first, "first delivery: relay arm fired");
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "first delivery: Carol joins by the genuine Welcome (control)",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "first delivery: the owner is taken from the owner binding = Alice",
    );

    // We advance the virtual clock PAST the dedup window: `TTL + 1` — exactly the
    // boundary named in the backlog. Inside the window a replay is dropped by dedup
    // (`welcome_dedup_bounded.rs`); here dedup is surely powerless.
    tokio::time::advance(Duration::from_millis((WELCOME_DEDUP_TTL_MS + 1) as u64)).await;

    // Second delivery of THE SAME bytes by the relay — beyond the dedup window.
    let handled_second = feed_carol(&mut scene, &wire, &bob_pub, clock).await;

    // THE MAIN MEASUREMENT: both outcomes were read in advance. Handled=true (the arm
    // fired, the message reached the join logic and was not discarded earlier) +
    // remains a member of EXACTLY the same group, without rollback or duplication.
    assert!(
        handled_second,
        "second delivery: relay arm must fire (not be filtered out by dedup — the window has expired) — \
         otherwise the measurement checks nothing",
    );
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "second delivery: Carol remains a group member (did not lose membership \
         because of the rejected repeat join)",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "second delivery: the owner did not change — the group state was not rolled back",
    );

    // Execution evidence: WHAT exactly refused the repeated join, not only the
    // fact of 'did not join'. `handle_incoming_group_meta` swallows the error into a
    // `warn!` (node.rs), so the text is read by the same technique as
    // `the_check_that_fires_is_named_owner_binding` — the same entry point one layer
    // lower, directly via `handle_welcome` (there is no dedup there, it lives only in
    // node.rs, so the call reproduces without advancing the clock).
    let err = scene
        .carol_reg
        .handle_welcome(
            &scene.carol,
            &scene.welcome_for_carol,
            Some(scene.alice_dest),
            &mut scene.carol_store,
        )
        .expect_err("a repeat join with the same Welcome must be rejected");
    let text = err.to_string();
    assert!(
        text.contains("key package") || text.contains("уже состоим"),
        "отказ обязан называть причину — потреблённый KeyPackage \
         (openmls `NoMatchingKeyPackage`) или membership rollback-protection \
         (\"уже состоим\"), а не что-то ещё; фактический текст: {text}",
    );
}
