// SPDX-License-Identifier: Apache-2.0
//! Welcome relay through an ordinary member: the newcomer records the real
//! owner, not the relayer (`owner-sig-welcome-relay`).
//!
//! Scene: Alice (owner) adds Bob (member), then adds Carol, producing
//! welcome_for_carol and commit_for_bob. Bob applies the commit and becomes a
//! current member. Alice sends `min:mls_welcome_relay`; Bob forwards the
//! Welcome to Carol.
//!
//! Since `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` (D4a) the forward is a plain
//! `min:mls_welcome` carrying the owner's Welcome bytes unchanged: no owner
//! anchor, no unsigned owner hint. Carol reads the owner from the owner
//! binding (`0xFF4D`) inside those bytes, which openmls verifies, so a
//! relayer cannot substitute the owner and fake F9 `mls_kicked` kicks.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_packet::DataPacket;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

/// MockTransport — records all of Bob's broadcasts, so as to extract the
/// forwarded `min:mls_welcome` to Carol.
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

fn make_welcome_relay_outcome(
    sender: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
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
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify relay");
    LxmfOutcome::from_parsed(parsed, true)
}

#[tokio::test]
async fn carol_records_alice_as_owner_after_bob_relay() {
    // --- Identities + dest_hashes ---
    // The owner is recorded as the LXMF delivery dest named by the owner
    // binding, the same value F9 `mls_kicked` compares the sender against.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    // --- Alice creates group(Bob); Bob handle_welcome → owner=alice_dest. ---
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // The owner comes from the binding; the carrier hint is not an input.
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, None, &mut bob_store)
        .unwrap();
    assert_eq!(
        bob_reg.group_owner_dest_hash(&gid),
        Some(alice_dest),
        "Bob recorded Alice (delivery-dest from the owner binding) as owner"
    );

    // --- Alice adds Carol → welcome_for_carol + commit_for_bob. ---
    // IMPORTANT: Carol's registry is created BEFORE handle_kp_request and reused
    // in handle_welcome (the openmls private init-key lives in the singleton Identity
    // inside the registry; a separate registry for the KP would destroy the keystore).
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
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
    // Bob applies the commit → now a current member at the new epoch.
    // HUNT-C2: actor = owner (alice_dest) ⇒ the owner pin authorizes the Add.
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out_c.commit_bytes,
            &alice_dest,
            &alice_dest,
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .unwrap()
        .unwrap();
    assert!(bob_reg.am_member_of(&gid));

    // --- Bob receives welcome_relay (from Alice, target=Carol). ---
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &carol.public(), carol_dest);
    seed_path(&mut bob_path, &alice.public(), alice_dest);

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome =
        make_welcome_relay_outcome(&alice, bob_dest, carol_dest, &out_c.welcome_bytes, &gid);
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut bob_store,
        &bob,
        &transport,
        &bob_path,
        &mut bob_reg,
        &mut common::scene_pairs(&bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched");

    // --- Extract Bob's forwarded packet and decrypt it as Carol. ---
    let pkts = broadcasts.lock().unwrap().clone();
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: a Welcome relay beyond
    // `ORIGINATOR_WIRE_MAX` goes out sliced, so 'exactly one' is counted
    // by MESSAGES, and the reassembly is what gets parsed. The frame `pkts[0]` now is only a
    // fragment — parsing it as LXMF would check the slicing shell, and not the
    // forwarded Welcome.
    let msgs = common::group_meta_messages(&pkts, &carol, &bob.public());
    assert_eq!(msgs.len(), 1, "exactly one forward to Carol");
    let dp = DataPacket::from_bytes(&pkts[0]).expect("DataPacket::from_bytes");
    assert_eq!(
        dp.target,
        min_packet::DataTarget::Single(carol_dest),
        "address = Carol"
    );
    let lxmf_wire = msgs.into_iter().next().expect("the glued message");
    let lxmf = min_lxmf::parse(&lxmf_wire).expect("parse forwarded LXMF");
    min_lxmf::verify(&lxmf, &bob.public(), &lxmf_wire)
        .expect("verify forwarded LXMF (signed by Bob = relayer)");

    // Wire level: source == Bob (the relayer, delivery dest); the payload is
    // the owner's Welcome unchanged and nothing else (D4a).
    assert_eq!(
        lxmf.source_hash, bob_dest,
        "wire-source = relayer Bob (delivery-dest)"
    );
    assert_eq!(
        lxmf.mls_welcome.as_deref(),
        Some(out_c.welcome_bytes.as_slice()),
        "the forward carries the owner's Welcome bytes unchanged"
    );
    assert!(
        lxmf.welcome_relay.is_none() && lxmf.mls_commit.is_none(),
        "the forward is a plain `min:mls_welcome`, with no relay wrapper and no Commit"
    );

    // --- Carol processes the welcome through the same handler family. ---
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // her Welcome joins on arrival. The pin is on Alice's signing key and her
    // group id, and the relayer cannot satisfy it — which is the point: this
    // file is about whom Carol records as owner, not about consent.
    carol_reg.expect_welcome_owner(
        alice_dest,
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
    let (transport_c, _broadcasts_c) = MockTransport::new();
    let (events_tx_c, _events_rx_c) = mpsc::channel(16);
    let carol_path = PathTable::new();

    let carol_outcome = LxmfOutcome::from_parsed(lxmf, true);
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx_c.clone())),
        &mut carol_store,
        &carol,
        &transport_c,
        &carol_path,
        &mut carol_reg,
        &mut common::scene_pairs(&carol, &carol_path),
        &carol_outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "Carol mls_welcome arm matched");

    // --- Main assert: Carol records Alice, read from the owner binding in
    // the verified Welcome, not the relayer Bob. This is the closure of
    // `owner-sig-welcome-relay`: the relayer carries bytes he cannot change. ---
    assert_eq!(
        carol_reg.group_owner_dest_hash(&gid),
        Some(alice_dest),
        "Carol recorded the REAL owner of Alice (delivery-dest from the owner binding)",
    );
    assert_ne!(
        carol_reg.group_owner_dest_hash(&gid),
        Some(bob_dest),
        "Carol did NOT record Bob (the relayer) as owner",
    );
}

#[tokio::test]
async fn carol_records_alice_from_the_owners_direct_welcome() {
    // The direct path owner → newcomer: a plain `min:mls_welcome`. Carol
    // takes Alice from the owner binding, not from the sender (a member
    // resending the same bytes is covered in `welcome_owner_anchor_strip.rs`).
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
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let _out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Carol's registry is persistent (openmls private init-key for the KP).
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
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

    // Direct Welcome from Alice to Carol: no owner field of any kind.
    let wire = min_lxmf::build_mls_welcome(&alice, carol_dest, 5.0, &out_c.welcome_bytes)
        .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).unwrap();
    min_lxmf::verify(&parsed, &alice.public(), &wire).unwrap();
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // her Welcome joins on arrival. The pin is on Alice's signing key and her
    // group id, and the relayer cannot satisfy it — which is the point: this
    // file is about whom Carol records as owner, not about consent.
    carol_reg.expect_welcome_owner(
        alice_dest,
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
    let (transport_c, _broadcasts_c) = MockTransport::new();
    let (events_tx_c, _events_rx_c) = mpsc::channel(16);
    let carol_path = PathTable::new();

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx_c.clone())),
        &mut carol_store,
        &carol,
        &transport_c,
        &carol_path,
        &mut carol_reg,
        &mut common::scene_pairs(&carol, &carol_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "direct welcome arm matched");
    assert_eq!(
        carol_reg.group_owner_dest_hash(&gid),
        Some(alice_dest),
        "owner taken from the owner binding = Alice's delivery-dest (direct path)",
    );
}

#[tokio::test]
async fn carol_drops_welcome_with_a_flipped_byte() {
    // Fail-closed: the Welcome bytes are damaged (a relayer tampering or
    // corruption). Carol must refuse the Welcome whole and must not fall back
    // to the carrier for the owner — that would be the forgery vector.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let _ = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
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

    // Welcome to Carol from Alice herself, with the last byte flipped: the
    // sender is the real owner, so only the content check can refuse it.
    let mut tampered = out_c.welcome_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let wire =
        min_lxmf::build_mls_welcome(&alice, carol_dest, 5.0, &tampered).expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).unwrap();
    min_lxmf::verify(&parsed, &alice.public(), &wire).unwrap();
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let (transport_c, _bc) = MockTransport::new();
    let (events_tx_c, _rx) = mpsc::channel(16);
    let carol_path = PathTable::new();
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx_c.clone())),
        &mut carol_store,
        &carol,
        &transport_c,
        &carol_path,
        &mut carol_reg,
        &mut common::scene_pairs(&carol, &carol_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "welcome arm matched (consumed)");

    // Fail-closed: Carol did NOT join the group (the signature did not pass).
    assert!(
        !carol_reg.am_member_of(&gid),
        "Carol rejected the corrupted Welcome (fail-closed, not joined)",
    );
    assert_eq!(
        carol_reg.group_owner_dest_hash(&gid),
        None,
        "Carol did not record ANY owner (group not created)",
    );
}
