// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 3 and
//! `MLS-WELCOME-RELAY-UNVERIFIED`: can an ordinary member who carries a
//! newcomer's Welcome make himself the group owner?
//!
//! A relay cannot check the content of a Welcome (`group_info` is encrypted),
//! and it does not need to: the newcomer checks at join. Part 3 assumed that
//! only the owner and admins should forward `min:mls_welcome_relay`, or else
//! authorisation would diverge from transport. The arms below measure that
//! premise; it does not hold.
//!
//! Since `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` nothing a carrier puts on the
//! wire names the owner. The owner binding (`0xFF4D`) in the Welcome's
//! GroupContext does, and `handle_welcome` refuses a Welcome whose signer is
//! not the owner the binding names (F1a). A member has two moves:
//! * carry the owner's bytes under his own LXMF signature — Carol joins and
//!   records Alice, because the carrier is not read;
//! * add Carol in his own session (he holds her KeyPackage) and send that
//!   Welcome — its GroupContext still names Alice, its signer is Bob, and
//!   Carol refuses it.
//!
//! The scene is deliberately non-QR: `expected_welcome_owner_count() == 0`,
//! so the TOFU pin allows any owner and the whole weight is on the binding
//! and the signer check. The positive control
//! (`the_owners_welcome_on_the_same_scene_joins`) tells "refused" apart from
//! "the scene never gets there". The replay of a valid old Welcome after the
//! dedup window is a separate arm (`welcome_relay_replay_after_dedup_window.rs`).
//!
//! `welcome_owner_binding.rs::a_member_cannot_issue_a_welcome_in_his_own_name`
//! drives the same own-session attack through a two-node scene.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::handle_incoming_group_meta;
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
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

/// Scene: Alice is the owner, Bob is an ordinary member, Carol is a newcomer,
/// for whom Alice has already issued a Welcome.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    gid: Vec<u8>,
    welcome_for_carol: Vec<u8>,
    /// Bob's own registry: he holds a session of the group and can add Carol
    /// in it once he has her KeyPackage.
    bob_reg: GroupRegistry,
    carol_store: min_store::Store,
    carol_reg: GroupRegistry,
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
    bob_dest: [u8; ADDRESS_LEN],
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
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    // Bob joins for real: he is a current member, not an outsider.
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
    assert_eq!(
        bob_reg.role_of(&gid, &bob_dest),
        Some(min_node::roles::Role::Member),
        "Bob is specifically a plain member (not owner, not admin)",
    );

    // Alice adds Carol → welcome_for_carol.
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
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

    // The named narrow path: a non-QR join has no active pin, so
    // `welcome_owner_allowed` allows any owner and TOFU takes no part.
    assert_eq!(
        carol_reg.expected_welcome_owner_count(),
        0,
        "non-QR scene: there are no TOFU expectations, only the binding and the signer hold",
    );

    Scene {
        alice,
        bob,
        carol,
        gid,
        welcome_for_carol: out_c.welcome_bytes,
        bob_reg,
        carol_store,
        carol_reg,
        carol_dest,
        alice_dest,
        bob_dest,
    }
}

async fn feed_carol(scene: &mut Scene, wire: &[u8], signer: &min_identity::PublicIdentity) -> bool {
    let parsed = min_lxmf::parse(wire).expect("parse welcome");
    min_lxmf::verify(&parsed, signer, wire).expect("verify welcome");
    let outcome = LxmfOutcome::from_parsed(parsed, true);
    let (transport, _bc) = MockTransport::new();
    let (events_tx, _rx) = mpsc::channel(16);
    let path = min_path::PathTable::new();
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut scene.carol_store,
        &scene.carol,
        &transport,
        &path,
        &mut scene.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol pinned nobody, so a
    // Welcome reaches her as a question. This file is about whom the bytes
    // bind, not about consent, so she answers yes; a message that raised no
    // question leaves this a no-op.
    let _ = scene.carol_reg.answer_group_invite(
        &scene.carol,
        &Destination::single_input(signer, "lxmf", &["delivery"])
            .expect("lxmf delivery destination")
            .hash,
        true,
        &mut scene.carol_store,
        5_000,
    );
    handled
}

/// Bob adds Carol in his own session of the group, with a KeyPackage Carol
/// issued to him. The Welcome's GroupContext names Alice; its signer is Bob.
fn welcome_from_bobs_own_session(scene: &mut Scene) -> Vec<u8> {
    let carol_kp_for_bob = scene
        .carol_reg
        .handle_kp_request(&scene.carol, scene.bob_dest, 1_000)
        .unwrap();
    scene
        .bob_reg
        .session_mut(&scene.gid)
        .expect("Bob holds a session of the group")
        .add_member(&carol_kp_for_bob)
        .expect("scene: Bob adds Carol in his own session")
        .welcome
}

#[tokio::test]
async fn a_member_carrying_the_owners_welcome_does_not_become_owner() {
    let mut scene = build_scene();

    // Bob sends Alice's Welcome bytes under his own LXMF signature, as a
    // relaying member does. The carrier is the only thing that changed.
    let wire =
        min_lxmf::build_mls_welcome(&scene.bob, scene.carol_dest, 5.0, &scene.welcome_for_carol)
            .expect("fits the cap");

    let bob_pub = scene.bob.public();
    let handled = feed_carol(&mut scene, &wire, &bob_pub).await;
    assert!(handled, "welcome arm fired (message consumed)");
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "Carol joins by the owner's bytes, whoever carries them",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "the owner is taken from the owner binding = Alice, not from the carrier",
    );
    assert_ne!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.bob_dest),
        "Bob did not become the owner by delivering a foreign Welcome",
    );
}

#[tokio::test]
async fn the_owners_welcome_on_the_same_scene_joins() {
    // Positive control: the same scene and path, sent by the real owner.
    // Without it the refusals below cannot be told apart from a scene that
    // does not get through for some other reason.
    let mut scene = build_scene();

    let wire = min_lxmf::build_mls_welcome(
        &scene.alice,
        scene.carol_dest,
        5.0,
        &scene.welcome_for_carol,
    )
    .expect("fits the cap");

    let alice_pub = scene.alice.public();
    let handled = feed_carol(&mut scene, &wire, &alice_pub).await;
    assert!(handled, "welcome arm fired");
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "control: the owner's Welcome is accepted",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "control: the owner from the owner binding = Alice",
    );
}

#[tokio::test]
async fn the_check_that_fires_is_named_owner_binding() {
    // Proof of execution: the arms show WHAT happened, not WHICH check
    // refused. Here Bob's own-session Welcome goes one layer down, straight
    // into `handle_welcome`, and the refusal text is read. Without it "not
    // joined" cannot be told apart from a refusal for another reason
    // (dedup, parsing, a missing KeyPackage).
    let mut scene = build_scene();
    let welcome = welcome_from_bobs_own_session(&mut scene);
    let err = scene
        .carol_reg
        .handle_welcome(&scene.carol, &welcome, None, &mut scene.carol_store)
        .expect_err("a Welcome signed by a non-owner must be rejected");
    let text = err.to_string();
    assert!(
        text.contains("owner binding"),
        "the refusal came SPECIFICALLY from checking the signer against the owner binding, not from \
         somewhere else; actual text: {text}",
    );
    assert!(
        !scene.carol_reg.am_member_of(&scene.gid),
        "after the refusal Carol is not in the group",
    );
}

#[tokio::test]
async fn relay_form_addressed_to_us_is_closed_by_the_same_check() {
    // `accept_welcome` has two production entries: a plain `min:mls_welcome`
    // (arm 3) and the burst form `min:mls_welcome_relay` with
    // `target_dest_hash` = us (arm 4b). The arm above covered the first
    // layer; this one feeds Bob's own-session Welcome through the second.
    let mut scene = build_scene();
    let welcome = welcome_from_bobs_own_session(&mut scene);

    let wire = min_lxmf::build_mls_welcome_relay(
        &scene.bob,
        scene.carol_dest,
        5.0,
        &scene.carol_dest,
        &welcome,
        &scene.gid,
        &[scene.carol_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");

    let bob_pub = scene.bob.public();
    let handled = feed_carol(&mut scene, &wire, &bob_pub).await;
    assert!(handled, "relay arm fired");
    assert!(
        !scene.carol_reg.am_member_of(&scene.gid),
        "the burst form is closed by the same signer check, not by a separate check",
    );

    // In-arm control: the same relay form carrying the owner's bytes joins,
    // so the refusal above is about the signer and not about the form.
    let owners = min_lxmf::build_mls_welcome_relay(
        &scene.bob,
        scene.carol_dest,
        6.0,
        &scene.carol_dest,
        &scene.welcome_for_carol,
        &scene.gid,
        &[scene.carol_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let handled = feed_carol(&mut scene, &owners, &bob_pub).await;
    assert!(handled, "relay arm fired (control)");
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "control: the same form with the owner's bytes joins, the owner is Alice",
    );
}
