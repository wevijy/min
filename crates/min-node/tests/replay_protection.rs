// SPDX-License-Identifier: Apache-2.0
//! C-S3d (SEC-8): hook replay rejection into `handle_incoming_link_data`.
//!
//! A captured replay = a byte-identical DataPacket sent twice. The first
//! pass is allowed, the second is blocked BEFORE decrypt (by the HMAC-tag nonce).
//!
//! Under C-S2 SEC-3 (`498af31`) the Link-propagation arm accepts only an envelope,
//! and since `PKT-F18` the only live one is PQ `0xC0||ver=3||…`. Everything else
//! under this prefix (legacy plain-batch, burned `ver=2`) is dropped.

use min_identity::ADDRESS_LEN;
use std::time::Instant;

use min_crypto::link_nonce_of;
use min_identity::PrivateIdentity;
use min_node::config::PropagationConfig;
use min_node::handlers::handle_incoming_link_data;
use min_node::link::state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;
use zeroize::Zeroizing;

/// A node WITHOUT anti-spam (`enforce_stamps = false`) — a valid production configuration,
/// not a test loophole: these tests are about dispatching and replay, not about payment for
/// entry. `PKT-F10b` itself is checked in `propagation_stamp.rs`.
fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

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

fn link_datapacket(plain: &[u8]) -> DataPacket {
    // WIRE-CRYPTO-2 S4: session role=Responder ⇒ peer (sender) dir = rx_dir =
    // LINK_DIR_INITIATOR. seal_link replaces the Token+WireToken wrapper; the replay-id
    // is now the 24 B AEAD nonce (see the boot-replay test below).
    let encrypted = min_crypto::seal_link(
        &KEY,
        &LINK_ID,
        LinkRole::Responder.rx_dir(),
        CONTEXT_NONE,
        0,
        plain,
    );
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

fn envelope_for(bob: &PrivateIdentity) -> (Vec<u8>, [u8; ADDRESS_LEN]) {
    let bob_dest = min_identity::Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1.0, b"payload");
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &lxmf_raw,
    )
    .expect("seal ver=3 envelope");
    (envelope, bob_dest)
}

#[test]
fn replay_of_same_packet_is_dropped_before_decrypt() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (envelope, bob_dest) = envelope_for(&bob);
    let pkt = link_datapacket(&envelope);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        1000,
        &no_stamp_gate(),
    );
    let q1 = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q1.len(), 1, "first pass — the envelope ingested as opaque");

    // Repeat: a byte-identical DataPacket → the same HMAC-tag → replay-drop BEFORE decrypt.
    handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        2000,
        &no_stamp_gate(),
    );
    let q2 = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(
        q2.len(),
        1,
        "a replay must not get through to a second ingest"
    );
}

#[test]
fn legitimate_retransmit_with_fresh_iv_passes_both() {
    // The sender rebuilds the envelope (random eph-X25519 + IV) → different
    // envelope bytes → different nonce_id + different SHA-256(envelope) → both
    // pass the tracker AND both rows land in propagation_queue (the node has no
    // LXMF-level transient_id — under SEC-3 by design).
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (envelope1, bob_dest) = envelope_for(&bob);
    let (envelope2, _) = envelope_for(&bob);
    assert_ne!(
        envelope1, envelope2,
        "ephemeral keys → different envelope bytes"
    );

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &link_datapacket(&envelope1),
        &mut reg,
        Some(&store),
        &mut tracker,
        1000,
        &no_stamp_gate(),
    );
    handle_incoming_link_data(
        min_node::Clock::real(),
        &link_datapacket(&envelope2),
        &mut reg,
        Some(&store),
        &mut tracker,
        2000,
        &no_stamp_gate(),
    );

    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(
        q.len(),
        2,
        "two different envelope copies are stored opaque"
    );
    assert_eq!(
        tracker.len(),
        2,
        "the anti-replay cache saw two different nonce_ids"
    );
}

#[test]
fn boot_replay_from_nonce_journal_blocks_captured_packet() {
    let mut store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (envelope, bob_dest) = envelope_for(&bob);
    let pkt = link_datapacket(&envelope);

    // "First run": we see it, we record the nonce in the journal. S4: replay-id =
    // 24 B AEAD nonce padded to 32 B (mirror of handle_incoming_link_data).
    let nonce24 = link_nonce_of(&pkt.encrypted_token).expect("AEAD nonce");
    let mut nonce_id = [0u8; 32];
    nonce_id[..24].copy_from_slice(&nonce24);
    store
        .nonce_journal_append_batch(&[(nonce_id, 1000)], min_node::nonce_cache::DEFAULT_CAPACITY)
        .unwrap();

    // "Second run": load_recent + populate → the captured replay is blocked.
    let recent = store
        .nonce_journal_load_recent(
            2000,
            60 * 60 * 1000,
            min_node::nonce_cache::DEFAULT_CAPACITY,
        )
        .unwrap();
    let mut tracker = NonceTracker::new();
    tracker.populate_from(recent);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        2000,
        &no_stamp_gate(),
    );
    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert!(
        q.is_empty(),
        "a captured replay after a restart is blocked by the journal-restored cache"
    );
}
