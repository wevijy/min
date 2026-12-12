// SPDX-License-Identifier: Apache-2.0
//! TASK-197 `NONCE-CACHED-BEFORE-AEAD`: a nonce is spent only by a packet
//! that opened.
//!
//! The replay cache recorded the nonce before the AEAD open. The nonce sits
//! in clear on the wire, so anyone who saw a genuine packet could send a
//! garbage copy carrying the same nonce first; the copy failed to open, but
//! its nonce was already cached, and the genuine packet was dropped as a
//! replay for the whole TTL. The same order also cost a sender its delivery
//! when the proof was lost: its byte-identical resend was a replay, got no
//! proof, and was resent in vain. A proven single packet is now proven again.

mod common;

use std::cell::RefCell;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::events::DataOutcome;
use min_node::handlers::{
    build_self_announce, handle_incoming_data_paired, handle_incoming_link_data,
};
use min_node::link::state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_path::PathTable;
use min_ratchet::pair_registry::PairRegistry;
use min_store::Store;
use std::time::Instant;
use zeroize::Zeroizing;

fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// The same bytes with the AEAD tag broken: the nonce stays, the open fails.
fn garbage_copy(pkt: &DataPacket) -> DataPacket {
    let mut forged = pkt.clone();
    let last = forged.encrypted_token.len() - 1;
    forged.encrypted_token[last] ^= 0xFF;
    forged
}

struct Scene {
    store: Store,
    node: PrivateIdentity,
    node_lxmf: Destination,
    table: PathTable,
    /// The node's inbound pairs: a single packet opens only under one
    /// (TASK-170 §8).
    pairs: RefCell<PairRegistry>,
}

fn scene() -> Scene {
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    Scene {
        store: Store::open_in_memory().unwrap(),
        node,
        node_lxmf,
        table: PathTable::new(),
        pairs: RefCell::default(),
    }
}

impl Scene {
    /// A sender whose full card is heard, so its signature verifies.
    fn heard_sender(&mut self) -> PrivateIdentity {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        self.table.record(
            &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
            alice.public(),
        );
        alice
    }

    fn packet(&self, from: &PrivateIdentity, body: &[u8]) -> DataPacket {
        let raw = min_lxmf::build_with_ttl(from, self.node_lxmf.hash, 1700.0, body, None);
        let from_dest = common::lxmf_delivery(&from.public());
        common::hold_scene_pair(
            &mut self.pairs.borrow_mut(),
            &self.node.public(),
            &from_dest,
        );
        common::seal_under_scene_pair(&self.node.public(), &from_dest, &raw)
    }

    fn deliver(&self, pkt: &DataPacket, tracker: &mut NonceTracker) -> DataOutcome {
        handle_incoming_data_paired(
            min_node::Clock::real(),
            pkt,
            &self.node,
            &self.node_lxmf.hash,
            None,
            &self.table,
            Some(&self.store),
            true,
            &no_stamp_gate(),
            tracker,
            Some(&mut self.pairs.borrow_mut()),
        )
    }

    fn inbox_len(&self) -> usize {
        self.store.inbox_list(100).unwrap().len()
    }
}

#[test]
fn a_garbage_copy_first_does_not_spend_the_single_nonce() {
    let mut sc = scene();
    let alice = sc.heard_sender();
    let pkt = sc.packet(&alice, b"genuine");
    let mut tracker = NonceTracker::new();

    let forged = sc.deliver(&garbage_copy(&pkt), &mut tracker);
    assert!(forged.proofs.is_empty(), "the garbage copy did not open");
    assert_eq!(sc.inbox_len(), 0);

    let genuine = sc.deliver(&pkt, &mut tracker);
    assert_eq!(sc.inbox_len(), 1, "the genuine packet is not a replay");
    assert_eq!(genuine.proofs.len(), 1, "one LXMF proof (TASK-351)");
}

#[test]
fn a_resend_of_a_proven_packet_is_proven_again() {
    let mut sc = scene();
    let alice = sc.heard_sender();
    let pkt = sc.packet(&alice, b"proof lost");
    let mut tracker = NonceTracker::new();

    let first = sc.deliver(&pkt, &mut tracker);
    assert_eq!(
        first.proofs.len(),
        1,
        "execution proof: delivered and proven by one LXMF proof (TASK-351)"
    );
    assert_eq!(sc.inbox_len(), 1);

    let resend = sc.deliver(&pkt, &mut tracker);
    assert_eq!(resend.proofs, first.proofs, "the same proofs, sent again");
    assert!(resend.lxmf.is_none(), "the resend is not processed twice");
    assert_eq!(sc.inbox_len(), 1);
}

#[test]
fn a_replay_of_an_unproven_packet_gets_no_proof() {
    // Control: the sender's card is unheard, so the first copy is held for
    // its bundle and never proven. Its replay stays a silent drop.
    let sc = scene();
    let stranger = PrivateIdentity::generate();
    let pkt = sc.packet(&stranger, b"unverified");
    let mut tracker = NonceTracker::new();

    let first = sc.deliver(&pkt, &mut tracker);
    assert!(first.proofs.is_empty());
    assert!(first.needs_bundle.is_some(), "execution proof: it opened");

    let replay = sc.deliver(&pkt, &mut tracker);
    assert!(replay.proofs.is_empty(), "no proof for an unproven packet");
    assert!(replay.needs_bundle.is_none(), "the replay is dropped");
}

const LINK_ID: [u8; 16] = [0x78; 16];
const KEY: [u8; 64] = [0xCE; 64];

fn session() -> LinkSession {
    let now = Instant::now();
    LinkSession {
        established_hops: None,
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: LinkTargetKind::Propagation,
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

#[test]
fn a_garbage_copy_first_does_not_spend_the_link_nonce() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let lxmf_raw = min_lxmf::build(&PrivateIdentity::generate(), bob_dest, 1.0, b"payload");
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &lxmf_raw,
    )
    .expect("seal envelope");
    let sealed = min_crypto::seal_link(
        &KEY,
        &LINK_ID,
        LinkRole::Responder.rx_dir(),
        CONTEXT_NONE,
        0,
        &envelope,
    );
    let pkt = DataPacket::new_for_link(LINK_ID, sealed, CONTEXT_NONE);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();
    for (packet, now_ms) in [(garbage_copy(&pkt), 1000), (pkt, 2000)] {
        handle_incoming_link_data(
            min_node::Clock::real(),
            &packet,
            &mut reg,
            Some(&store),
            &mut tracker,
            now_ms,
            &no_stamp_gate(),
        );
    }
    assert_eq!(
        store.propagation_list_for_dest(&bob_dest).unwrap().len(),
        1,
        "the genuine envelope is ingested after its garbage copy"
    );
}
