// SPDX-License-Identifier: Apache-2.0
//! Non-circular check of the overheads from `min_packet::mtu` against real envelopes
//! `min-crypto` (`PKT-F12`).
//!
//! The budget constants live in `min-packet`, while cryptography is a layer above it in
//! the dependency graph (`min-crypto` is only a dev-dep here), so inside the
//! module they are inevitably literals. A literal nobody checks is exactly
//! the mechanism by which `440` survived the `ADDRESS_LEN` 16 → 24 migration. Here
//! it is checked not against a formula but against the length of an ACTUALLY built envelope.

use min_crypto::aead::AEAD_MIN_WIRE_LEN;
use min_crypto::{pair_envelope, seal_link, LINK_DIR_INITIATOR};
use min_identity::PrivateIdentity;
use min_packet::mtu;

#[test]
fn aead_overhead_matches_min_crypto() {
    assert_eq!(mtu::AEAD_WIRE_OVERHEAD, AEAD_MIN_WIRE_LEN);
}

/// TASK-170 §3.3: the parse floor of an open pair ack is its real length.
#[test]
fn pair_ack_len_matches_min_crypto() {
    assert_eq!(mtu::PAIR_ACK_LEN, pair_envelope::PAIR_ACK_LEN);
    assert_eq!(
        pair_envelope::pair_ack(&[0x5E; 32]).len(),
        mtu::PAIR_ACK_LEN
    );
}

/// TASK-170 §4: the budget is the v3 one-packet envelope under a pair.
#[test]
fn single_envelope_overhead_matches_the_pair_envelope() {
    let recipient = PrivateIdentity::generate();
    for plain_len in [0usize, 1, 127, mtu::ENCRYPTED_MDU] {
        let plain = vec![0x5Au8; plain_len];
        let envelope = pair_envelope::seal(&recipient.public(), &[0x5E; 32], &plain);
        assert_eq!(
            envelope.len() - plain_len,
            mtu::SINGLE_ENVELOPE_OVERHEAD,
            "SINGLE envelope overhead diverged from mtu::SINGLE_ENVELOPE_OVERHEAD"
        );
    }
}

#[test]
fn link_envelope_overhead_matches_seal_link() {
    let base = [0x11u8; 64];
    let link_id = [0x22u8; 16];
    for plain_len in [0usize, 1, 431] {
        let plain = vec![0x5Au8; plain_len];
        let wire = seal_link(
            &base,
            &link_id,
            LINK_DIR_INITIATOR,
            min_packet::CONTEXT_NONE,
            0x00,
            &plain,
        );
        assert_eq!(
            wire.len() - plain_len,
            mtu::LINK_ENVELOPE_OVERHEAD,
            "Link envelope overhead diverged from mtu::LINK_ENVELOPE_OVERHEAD"
        );
    }
}
