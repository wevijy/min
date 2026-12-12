// SPDX-License-Identifier: Apache-2.0
//! Step 4.5 Phase 2b — propagation NODE ingestion path.
//!
//! Tests the real `handle_incoming_link_data` dispatch by `target_kind`
//! and the `0xC0`-batch ingestion into the queue, WITHOUT a full LR/LP handshake. The handshake
//! is covered separately for the delivery path; the `target_kind` logic is a plain equality
//! in `handle_incoming_link_request`. The session is constructed directly with a
//! known `derived_key`, the payload is Token-encrypted with this key — the exact
//! `node_loop` wire path for Link data.

mod common;

use min_identity::ADDRESS_LEN;
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::handlers::{
    build_self_announce, handle_incoming_data, handle_incoming_data_paired,
    handle_incoming_link_data,
};
use min_node::link::state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_node::{node_loop, NodeContext};
use min_packet::{AnnouncePacket, DataPacket, CONTEXT_NONE};
use min_path::PathTable;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// A node WITHOUT anti-spam (`enforce_stamps = false`) is a valid production configuration,
/// not a test loophole: these tests are about dispatch and replay, not about paying for
/// entry. `PKT-F10b` itself is verified in `propagation_stamp.rs`.
fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

/// `PKT-F18`: the live offline envelope is exactly one — PQ `ver=3`. The tests build it,
/// not a captured `ver=2`: otherwise they would prove the transport for a format that
/// production does not send.
fn pq_envelope_for(recipient: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (_dk, ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&recipient.mlkem_derivation_seed());
    min_ratchet::offline_envelope::seal_offline_envelope(
        &dest,
        &recipient.public().encryption_pub_bytes(),
        &ek,
        body,
    )
    .expect("seal ver=3 envelope")
}

fn session(kind: LinkTargetKind) -> LinkSession {
    let now = Instant::now();
    LinkSession {
        established_hops: None,
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: kind,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

/// An encrypted Link DataPacket with `0xC0 || msgpack([timebase,[m1,m2]])`.
/// The payload is sealed by `seal_link` (Link AEAD).
fn batch_datapacket(messages: &[Vec<u8>]) -> DataPacket {
    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages).unwrap());
    // WIRE-CRYPTO-2 S4: session role=Responder ⇒ peer (sender) dir = rx_dir =
    // LINK_DIR_INITIATOR. seal_link replaces the Token+WireToken wrapper.
    let encrypted = min_crypto::seal_link(
        &KEY,
        &LINK_ID,
        LinkRole::Responder.rx_dir(),
        CONTEXT_NONE,
        0,
        &plain,
    );
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

fn two_msgs_for(bob: &PrivateIdentity) -> ([u8; ADDRESS_LEN], Vec<Vec<u8>>) {
    let alice = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let m1 = min_lxmf::build(&alice, bob_dest, 1.0, b"queued-1");
    let m2 = min_lxmf::build(&alice, bob_dest, 2.0, b"queued-2");
    (bob_dest, vec![m1, m2])
}

/// **C-S2 SEC-3:** Link propagation arrives as an envelope (after `PKT-F18` —
/// only PQ `0xC0||ver=3||…`), and the node ingests it opaque, without parsing. The legacy
/// `0xC0`-batch is dropped under CC-1 (a separate test below).
fn envelope_link_datapacket(envelope: &[u8]) -> DataPacket {
    // WIRE-CRYPTO-2 S4: session role=Responder ⇒ peer (sender) dir = rx_dir =
    // LINK_DIR_INITIATOR. seal_link replaces the Token+WireToken wrapper.
    let encrypted = min_crypto::seal_link(
        &KEY,
        &LINK_ID,
        LinkRole::Responder.rx_dir(),
        CONTEXT_NONE,
        0,
        envelope,
    );
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

#[test]
fn propagation_link_envelope_ingests_opaque() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1.0, b"via-link-prop");
    let envelope = pq_envelope_for(&bob, bob_dest, &lxmf_raw);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(LinkTargetKind::Propagation));
    let mut nonce_tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &envelope_link_datapacket(&envelope),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        &no_stamp_gate(),
    );

    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q.len(), 1, "envelope ingested as an opaque payload");
    assert_eq!(
        q[0].payload, envelope,
        "stored payload = byte-identical envelope"
    );
    // Privacy invariant: the node holds it opaque — it has neither the recipient's X25519 priv nor
    // its ML-KEM dk, so with its own keys it cannot open the envelope.
    let node_pretend = PrivateIdentity::generate();
    let (node_dk, _ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&node_pretend.mlkem_derivation_seed());
    assert!(
        min_ratchet::offline_envelope::open_offline_envelope(
            &node_pretend,
            &node_dk,
            &q[0].payload
        )
        .is_err(),
        "a random node cannot open the envelope"
    );
}

#[test]
fn propagation_link_legacy_batch_dropped_under_cc1() {
    // Legacy plain `0xC0||msgpack` batch — the receive side drops it under CC-1
    // (the production sender no longer builds this format; there is no fallback).
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(LinkTargetKind::Propagation));
    let mut nonce_tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        &no_stamp_gate(),
    );

    assert!(
        store
            .propagation_list_for_dest(&bob_dest)
            .unwrap()
            .is_empty(),
        "a legacy plain-batch must not be ingested"
    );
}

/// Delivery Link (target_kind=Delivery): the same payload is NOT ingested —
/// the dispatch must distinguish the session's destination.
#[test]
fn delivery_link_data_does_not_ingest() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(LinkTargetKind::Delivery));

    let mut nonce_tracker = NonceTracker::new();
    handle_incoming_link_data(
        min_node::Clock::real(),
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        &no_stamp_gate(),
    );

    assert!(
        store
            .propagation_list_for_dest(&bob_dest)
            .unwrap()
            .is_empty(),
        "a delivery-link must not ingest into the propagation queue"
    );
}

// ─── [ARCH-2] Phase 3 Slice 1: plain-DataPacket propagation ingest ───

fn batch_plain(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![0xC0u8];
    p.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages).unwrap());
    p
}

// C-S2 SEC-3 (CC-1 clean break): legacy plain-DataPacket propagation
// (identity-encrypt-to-node + 0xC0-batch plaintext on the node) removed. Tests
// `plain_datapacket_to_propagation_dest_ingests_batch`,
// `plain_datapacket_wrong_prefix_dropped_but_proof_emitted` removed.
// The envelope path is covered by `tests/propagation_envelope_e2e.rs` (C-S5).

/// Without `my_propagation_dest_hash` (the node is not in propagation mode) a packet to
/// any dest = "not ours" → nothing is ingested, no PROOF is emitted.
#[test]
fn datapacket_not_our_dest_is_ignored() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    // The token is never opened: the destination is not ours.
    let pkt = DataPacket::new(node_prop.hash, batch_plain(&msgs), CONTEXT_NONE);
    let out = handle_incoming_data(
        min_node::Clock::real(),
        &pkt,
        &node,
        &node_lxmf.hash,
        None, // propagation disabled
        &PathTable::new(),
        Some(&store),
        true, // FT-net4: background_delivery (store is not locked)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
    );

    assert!(out.proofs.is_empty(), "not our dest → zero PROOFs");
    assert!(out.lxmf.is_none());
    assert!(store
        .propagation_list_for_dest(&bob_dest)
        .unwrap()
        .is_empty());
}

/// MSGR-EPHEMERAL E2-wire recipient: an incoming LXMF with `fields[0xFD]
/// ["min:ttl_s"]` → `handle_incoming_data` decodes the ttl (E2-codec) →
/// `inbox_set_expires(received_at + ttl)` (from-received) → sweep
/// (`purge_expired`, as in node_loop E1b-node-1) deletes exactly the
/// ephemeral row; the non-ephemeral (ttl=None) one survives. Pure-Rust
/// e2e (advisor: proportionate vs an unreliable two-node Compose).
#[test]
fn recipient_lxmf_ttl_sets_inbox_expiry_then_swept() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();

    // Sender Alice must be in PathTable, otherwise source_pub is not
    // found → verify is skipped and inbox_insert is not called.
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
        alice.public(),
    );
    let mut pairs = common::scene_inbound_pairs(&node, &[alice_lxmf.hash]);

    // Message 1: ttl=1s (disappearing). Message 2: ttl=None (regular).
    let eph = min_lxmf::build_with_ttl(&alice, node_lxmf.hash, 1.0, b"eph-hi", Some(1));
    let keep = min_lxmf::build_with_ttl(&alice, node_lxmf.hash, 2.0, b"keep-hi", None);

    let t0 = min_store::now_ms();
    for raw in [&eph, &keep] {
        let pkt = common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, raw);
        let out = handle_incoming_data_paired(
            min_node::Clock::real(),
            &pkt,
            &node,
            &node_lxmf.hash,
            None, // delivery dest (not propagation)
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store is not locked)
            &no_stamp_gate(),
            &mut min_node::nonce_cache::NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(out.proofs.len(), 1, "verified → one Lxmf-PROOF (TASK-351)");
        assert!(out.lxmf.is_some(), "delivery → LxmfReceived");
    }
    assert_eq!(
        store.inbox_list(10).unwrap().len(),
        2,
        "both rows in the inbox"
    );

    // Sweep in the "future" (t0 + 5s > received_at + ttl(1s); strict `<`,
    // E1a): the ephemeral row is deleted, the keep row (NULL expires) is intact.
    let removed = store.purge_expired(t0 + 5_000).unwrap();
    assert_eq!(removed, 1, "exactly the ephemeral row expired");
    let rest = store.inbox_list(10).unwrap();
    assert_eq!(rest.len(), 1, "the non-ephemeral one survived");
    assert_eq!(
        rest[0].content, b"keep-hi",
        "exactly the keep message survived"
    );
}

/// MSGR-REPLY R2 recipient: an incoming LXMF with `fields[0xFD]["min:reply"]`
/// → `handle_incoming_data` decodes the quote (R1 codec) → `LxmfOutcome
/// .reply_quote` (→ `NodeEvent::LxmfReceived` in node_loop). Pure-Rust
/// e2e (proportionate; a mirror of the E2-wire recipient test). A message without
/// reply ⇒ `None` (regression-safe).
#[test]
fn recipient_lxmf_reply_quote_propagates_to_outcome() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
        alice.public(),
    );
    let mut pairs = common::scene_inbound_pairs(&node, &[alice_lxmf.hash]);

    // A message with a quote + a control one without.
    let with_reply = min_lxmf::build_with_fields(
        &alice,
        node_lxmf.hash,
        1.0,
        b"my answer",
        None,
        Some("the quoted original"),
    );
    let plain = min_lxmf::build_with_fields(&alice, node_lxmf.hash, 2.0, b"hi", None, None);

    let out1 = handle_incoming_data_paired(
        min_node::Clock::real(),
        &common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, &with_reply),
        &node,
        &node_lxmf.hash,
        None,
        &table,
        Some(&store),
        true, // FT-net4: background_delivery (store is not locked)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
        Some(&mut pairs),
    );
    let lxmf1 = out1.lxmf.expect("delivery → LxmfReceived");
    assert_eq!(
        lxmf1.reply_quote.as_deref(),
        Some("the quoted original"),
        "the recipient decodes min:reply into LxmfOutcome (R2)"
    );
    assert_eq!(lxmf1.content, b"my answer");

    let out2 = handle_incoming_data_paired(
        min_node::Clock::real(),
        &common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, &plain),
        &node,
        &node_lxmf.hash,
        None,
        &table,
        Some(&store),
        true, // FT-net4: background_delivery (store is not locked)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
        Some(&mut pairs),
    );
    assert_eq!(
        out2.lxmf.expect("delivery").reply_quote,
        None,
        "a message without a quote ⇒ None (regression-safe)"
    );
}

/// PQ-BODY-1 **P2-A.2** (was: optimistic-delete `announce_flushes_
/// propagation_queue`): on the recipient's Announce the propagation node no longer
/// sends the envelope as a single packet with an immediate delete. Now it initiates a
/// **direct Link** (LinkRequest broadcast) and keeps the envelope until **Resource-
/// proof** (delete-on-proof). Here — the deterministic half: without an LP from the
/// recipient (`CapturingTransport` does not reply) the envelope REMAINS in the queue,
/// and among the broadcasts there is a LinkRequest. The full proof→delete round trip is
/// `propagation_resource_delivery_e2e.rs` (2 node_loops over TCP).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_initiates_delivery_link_and_retains_until_proof() {
    let dir = std::env::temp_dir().join(format!(
        "min-prop-deliv-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("messages.db");

    let node_id = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    // Pre-seed: an offline envelope alice→bob in the queue (opaque `0xC0`).
    let raw = min_lxmf::build(&alice, bob_lxmf.hash, 1.0, b"offline-msg");
    let envelope = pq_envelope_for(&bob, bob_lxmf.hash, &raw);
    let tid = min_lxmf::transient_id(&raw);
    {
        let s = Store::open(&db, None).unwrap();
        assert!(s
            .propagation_store(&tid, &bob_lxmf.hash, &envelope, 1000, None)
            .unwrap());
    }

    let node_lxmf = Destination::single_input(&node_id.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node_id.public(), "lxmf", &["propagation"]).unwrap();
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;

    let store = Store::open(&db, None).unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, _ev_rx) = mpsc::channel(64);
    let (tr_tx, tr_rx) = mpsc::channel(16);
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "node".to_string(),
        me: node_id,
        my_lxmf_dest: node_lxmf,
        my_propagation_dest: Some(node_prop),
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move {
        node_loop(
            CapturingTransport {
                rx: tr_rx,
                sent: sent_tx,
            },
            ctx,
        )
        .await
    });

    // Bob announces (self-signed → handle_incoming_announce verify + path_table).
    let ann = build_self_announce(&bob, b"bob", &bob_lxmf, min_node::Clock::real());
    tr_tx
        .send(TransportEvent::Packet {
            from: TransportAddr::Tcp("127.0.0.1:9".parse().unwrap()),
            packet: Box::new(IncomingPacket::Announce(ann)),
        })
        .await
        .unwrap();

    // `TEST-SLEEP-W2` (measurement 2026-08-10): without it 2 of 3 fail — it guards.
    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // Delete-on-proof: without the recipient's LP the envelope is NOT deleted.
    let s2 = Store::open(&db, None).unwrap();
    let q = s2.propagation_list_for_dest(&bob_lxmf.hash).unwrap();
    assert_eq!(
        q.len(),
        1,
        "the envelope stays until the Resource proof (not an optimistic delete)"
    );
    assert_eq!(q[0].payload, envelope, "the stored envelope is untouched");

    // Among the broadcasts there is a LinkRequest → delivery went Link+Resource,
    // not single-packet (announces do not parse as LinkRequests).
    let mut saw_link_request = false;
    while let Ok(raw) = sent_rx.try_recv() {
        if min_packet::LinkRequest::from_bytes(&raw).is_ok() {
            saw_link_request = true;
        }
    }
    assert!(
        saw_link_request,
        "P2-A.2: on Announce the node initiates a direct Link (LinkRequest broadcast)"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─── 2b-3d: the propagation node announces its own lxmf.propagation dest (discovery) ───

/// Capturing transport: `broadcast` accumulates wire bytes into an unbounded channel
/// (the test drains and parses them). `recv` parks until cancel.
struct CapturingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    sent: mpsc::UnboundedSender<Vec<u8>>,
}
impl Transport for CapturingTransport {
    async fn broadcast(&self, b: Vec<u8>) -> usize {
        let _ = self.sent.send(b);
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, b: Vec<u8>) -> usize {
        let _ = self.sent.send(b);
        1
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn propagation_node_announces_both_delivery_and_propagation_dests() {
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let lxmf_hash = node_lxmf.hash;
    let prop_hash = node_prop.hash;

    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    config.announce.self_interval_secs = 1; // fast tick for the test

    let store = Store::open_in_memory().unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, _ev_rx) = mpsc::channel(64);
    let (_tr_tx, tr_rx) = mpsc::channel(8);
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "node".to_string(),
        me: node,
        my_lxmf_dest: node_lxmf,
        my_propagation_dest: Some(node_prop),
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move {
        node_loop(
            CapturingTransport {
                rx: tr_rx,
                sent: sent_tx,
            },
            ctx,
        )
        .await
    });

    // The first announce goes at a random moment of a 2 s window (TASK-369),
    // so wait for both cards rather than a fixed sleep: 1.3 s, sized for an
    // immediate first tick, missed it in 7 of 20 runs.
    let mut saw_delivery = false;
    let mut saw_propagation = false;
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(raw) = sent_rx.recv().await {
            if let Ok(ann) = AnnouncePacket::from_bytes(&raw) {
                saw_delivery |= ann.destination_hash == lxmf_hash;
                saw_propagation |= ann.destination_hash == prop_hash;
            }
            if saw_delivery && saw_propagation {
                break;
            }
        }
    })
    .await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;
    assert!(saw_delivery, "the node must announce lxmf.delivery");
    assert!(
        saw_propagation,
        "2b-3d: the propagation node must announce lxmf.propagation (discovery)"
    );
}
