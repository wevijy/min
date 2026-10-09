// SPDX-License-Identifier: Apache-2.0
//! SEC-5: with `verified=false` the plaintext fields of LxmfOutcome (content/title/
//! reply_quote/image/files) are NOT passed up to the caller. Only the
//! metadata (source_hash/timestamp/verified=false) is kept — the caller sees
//! "unverified from X", but not its body. A defense against content injection
//! supposedly from a contact (an active MITM before the announce is encrypted).
//!
//! Scenario: the node HAS a verified key for the sender's address, but the signature
//! of the arriving message does not match it ⇒ `verified=false`. Without the SEC-5 fix
//! the content would go up.
//!
//! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: previously the scene was assembled as an EMPTY
//! `PathTable` — "sender unknown at all". Before SEC-5 this case no longer
//! reached the check: an unverifiable sender's intake **holds** the message until binding
//! (`handlers.rs`, the `needs_bundle` branch), otherwise a group message
//! was silently destroyed — measured: 3 failures out of 20. The subject of the test is not
//! shifted by this, but became more precise: SEC-5 protects against content injection supposedly
//! from a contact, that is, exactly the case "we have the key, the signature is foreign".

mod common;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::handlers::handle_incoming_data_paired;
use min_node::propagation::PropagationGate;
use min_path::PathTable;
use min_store::Store;

/// A node WITHOUT anti-spam (`enforce_stamps = false`) is a valid production configuration,
/// not a test loophole: these tests are about dispatch and replay, not about paying for
/// entry. `PKT-F10b` itself is verified in `propagation_stamp.rs`.
fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

#[test]
fn unverified_lxmf_strips_content_and_attachments() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();

    // Alice signs the message, while the PathTable has under ITS address a verified
    // key of mallory — the state "we have a key for this address, the signature does not
    // match it". This is exactly a contact forgery (for the verified=true path
    // see the recipient_lxmf_* tests in propagation_node.rs).
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mallory = PrivateIdentity::generate();
    let mut table = PathTable::new();
    table.record(
        &min_packet::AnnouncePacket::build(&alice, &alice_lxmf, [0x42; 10], b""),
        mallory.public(),
    );
    assert!(
        table
            .get(&alice_lxmf.hash)
            .is_some_and(|e| e.public_identity.is_pq_bound()),
        "test setup: the key must be bound, otherwise the hold fires instead of \
         SEC-5"
    );

    let raw = min_lxmf::build_with_ttl(
        &alice,
        node_lxmf.hash,
        1700.0,
        b"forged-content-bytes",
        None,
    );

    // The node holds a pair from Alice's address (TASK-170 §8): the forged
    // signature, not a missing pair, is what this scene measures.
    let mut pairs = common::scene_inbound_pairs(&node, &[alice_lxmf.hash]);
    let pkt = common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, &raw);
    let out = handle_incoming_data_paired(
        min_node::Clock::real(),
        &pkt,
        &node,
        &node_lxmf.hash,
        None, // delivery-dest, not propagation
        &table,
        Some(&store),
        true, // FT-net4: background_delivery (store is not locked in the test)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
        Some(&mut pairs),
    );

    let lxmf = out.lxmf.expect("LxmfOutcome is emitted for unverified too");
    assert!(
        !lxmf.verified,
        "the signature does not match the key ⇒ verified=false"
    );
    // Metadata is kept (caller-aware of what came from X). source_hash =
    // the sender's delivery-dest (python-LXMF compat), not the identity hash.
    assert_eq!(
        lxmf.source_hash,
        Destination::single_input(&alice.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash,
    );
    assert_eq!(lxmf.timestamp, 1700.0);
    // SEC-5 strip: the plaintext fields are empty.
    assert!(lxmf.content.is_empty(), "content stripped");
    assert!(lxmf.title.is_empty(), "title stripped");
    assert!(lxmf.reply_quote.is_none(), "reply_quote stripped");
    assert!(lxmf.image.is_none(), "image stripped");
    assert!(lxmf.files.is_empty(), "files stripped");
    // There is no inbox insert either (the unverified branch does not call inbox_insert).
    assert!(store.inbox_list(10).unwrap().is_empty());
}
