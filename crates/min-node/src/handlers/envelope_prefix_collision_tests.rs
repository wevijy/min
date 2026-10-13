// SPDX-License-Identifier: Apache-2.0
//! The envelope marker (`0xC0`) is a hint, not a discriminator.
//!
//! In a classic packet, `encrypted_token` starts with an ephemeral
//! X25519 key whose first byte is uniformly random. Previously every
//! 256-th such packet went into SEC-3 envelope parsing, did not open,
//! and was SILENTLY LOST, and the proof had already been sent to the sender, so the
//! loss looked like delivery. It surfaced only as an 'intermittent' failing test
//! (`sec5_unverified_strip`, 1 run out of 4 on a full `--workspace`).
//! on a full `--workspace` run).
use super::*;
use min_identity::{Destination, PrivateIdentity};

/// Build a single packet under the pair whose first envelope byte
/// matches the SEC-3 marker. Brute force is the only way: the byte comes from the
/// ephemeral key, which cannot be set.
fn paired_packet_with_envelope_prefix(
    recipient: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    sender: [u8; ADDRESS_LEN],
    plaintext: &[u8],
) -> (min_packet::DataPacket, PairRegistry) {
    for _ in 0..100_000 {
        let (data, pairs) = under_test_pair(recipient, dest_hash, sender, plaintext);
        if data.encrypted_token.first()
            == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
        {
            return (data, pairs);
        }
    }
    panic!("in 100k attempts the first byte 0xC0 did not come up — this is not 1/256");
}

#[test]
fn paired_packet_starting_with_envelope_prefix_is_not_lost() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();

    let body = "не потеряйся".as_bytes();
    let wire = min_lxmf::build_with_ttl(&alice, bob_lxmf.hash, 1700.0, body, None);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let (data, mut pairs) =
        paired_packet_with_envelope_prefix(&bob, bob_lxmf.hash, alice_lxmf.hash, &wire);
    assert_eq!(
        data.encrypted_token.first(),
        Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX),
        "test fixture: the packet must look like an envelope"
    );

    // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: Alice's card is put into the table
    // EXPLICITLY. Previously an empty `PathTable` stood here, and the test passed only
    // because a message from an unknown sender went on further (with the
    // SEC-5 body zeroed). The subject of the test is the first-byte collision, not
    // receiving from a stranger, so the scene is built the way the node
    // actually sees it: the author is known and verifiable.
    let mut table = PathTable::new();
    table.record(
        &min_packet::AnnouncePacket::build(
            &alice,
            &alice_lxmf,
            crate::handlers::past_stamp(0x11),
            b"",
        ),
        alice.public(),
    );

    let out = handle_incoming_data_paired(
        Clock::real(),
        &data,
        &bob,
        &bob_lxmf.hash,
        None,
        &table,
        Some(&store),
        true,
        &no_stamp_gate(),
        &mut NonceTracker::new(),
        Some(&mut pairs),
    );

    let lxmf = out
        .lxmf
        .expect("a packet under the pair must not be lost due to a first-byte match");
    assert_eq!(
        lxmf.source_hash,
        Destination::single_input(&alice.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    );
    assert_eq!(lxmf.timestamp, 1700.0);
}
