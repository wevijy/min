// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10b`: payment for entry into the propagation queue, checked on the REAL
//! receive path — `handle_incoming_link_data` over a Link with `target_kind =
//! Propagation`.
//!
//! The unit tests in `min_node::propagation::ingest_policy_tests` check the policy
//! itself; here its wiring is checked, namely what a unit cannot see:
//! the decision "this uploader is admitted" is taken from the session registry, into which
//! the key gets only via `LINKIDENTIFY`. If these two halves came apart, the
//! node would either demand work from an admitted peer or (worse) let in for free
//! anyone who merely claimed a name.

use std::time::Instant;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::PropagationConfig;
use min_node::handlers::handle_incoming_link_data;
use min_node::link::state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x5A; 16];
const KEY: [u8; 64] = [0x3C; 64];
/// Cost for the tests: the search must fit into milliseconds.
/// The production cost (13) is measured separately — here the mechanism is checked.
const COST: u32 = 4;

/// A propagation-Link session. `verified_identity` = what `LINKIDENTIFY`
/// proved; `None` — the uploader is anonymous.
fn session(verified_identity: Option<[u8; 64]>) -> LinkSession {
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
        verified_identity,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

fn link_packet(envelope: &[u8]) -> DataPacket {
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

fn recipient() -> (PrivateIdentity, [u8; ADDRESS_LEN]) {
    let bob = PrivateIdentity::generate();
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    (bob, dest)
}

/// The recipient's static pre-keys — exactly what the sender learns from
/// the PQ bundle: a long-term X25519 + a deterministic ML-KEM ek.
fn prekeys_of(bob: &PrivateIdentity) -> ([u8; 32], [u8; 1568]) {
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    (bob.public().encryption_pub_bytes(), ek)
}

fn unstamped(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (x25519, ek) = prekeys_of(bob);
    min_ratchet::offline_envelope::seal_offline_envelope(&dest, &x25519, &ek, body)
        .expect("seal ver=3")
}

fn stamped(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (x25519, ek) = prekeys_of(bob);
    let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &dest, &x25519, &ek, body,
    )
    .expect("seal ver=4 body");
    let material = min_node::stamp::envelope_stamp_material(&envelope);
    envelope.extend_from_slice(&min_node::stamp::generate_envelope_stamp(&material, COST));
    envelope
}

fn enforcing_gate(allow: Vec<String>) -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enabled: true,
        enforce_stamps: true,
        stamp_cost: COST,
        allow_unstamped_from: allow,
        ..Default::default()
    })
}

/// Run an envelope over the Link path and return the recipient's queue length.
fn ingest_over_link(
    envelope: &[u8],
    verified_identity: Option<[u8; 64]>,
    gate: &PropagationGate,
    dest: &[u8; ADDRESS_LEN],
) -> usize {
    let store = Store::open_in_memory().unwrap();
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(verified_identity));
    let mut nonce_tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &link_packet(envelope),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        gate,
    );
    store.propagation_list_for_dest(dest).unwrap().len()
}

/// A stranger without a stamp — does not enter the queue. This is the whole of `PKT-F10b`:
/// before it the node accepted everything that arrived over a Link.
#[test]
fn anonymous_unstamped_upload_is_refused_over_link() {
    let (bob, dest) = recipient();
    let envelope = unstamped(&bob, dest, b"free ride over link");
    assert_eq!(
        ingest_over_link(&envelope, None, &enforcing_gate(Vec::new()), &dest),
        0,
        "an unpaid envelope from an anonymous sender must not take a place in the queue"
    );
}

/// The same path, the same anonymous uploader, but with payment — accepted. The pair with the test
/// above separates "the mechanism rejects the unpaid" from "the mechanism rejects everything".
#[test]
fn anonymous_stamped_upload_is_accepted_over_link() {
    let (bob, dest) = recipient();
    let envelope = stamped(&bob, dest, b"paid over link");
    assert_eq!(
        ingest_over_link(&envelope, None, &enforcing_gate(Vec::new()), &dest),
        1,
        "a paid envelope passes without any name"
    );
}

/// An operator-admitted key uploads without work — but only because it was
/// proved by `LINKIDENTIFY` and sits in the list.
#[test]
fn allow_listed_identified_uploader_skips_the_work() {
    let (bob, dest) = recipient();
    let envelope = unstamped(&bob, dest, b"listed uploader");

    let uploader = PrivateIdentity::generate();
    let pubkey64 = uploader.public_bytes();
    let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
        .unwrap()
        .hash();
    let gate = enforcing_gate(vec![hex::encode(core_hash)]);

    assert_eq!(
        ingest_over_link(&envelope, Some(pubkey64), &gate, &dest),
        1,
        "the key is proven and admitted => no work is required"
    );

    // The same key, but the list is empty — the name alone is not a pass.
    assert_eq!(
        ingest_over_link(
            &envelope,
            Some(pubkey64),
            &enforcing_gate(Vec::new()),
            &dest
        ),
        0,
        "anyone can claim a name; the list admits, not the fact of the name"
    );
}
