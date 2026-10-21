// SPDX-License-Identifier: Apache-2.0
//! TASK-426: the "heard" receipt on the wire — one packet at the cap, and
//! only a signed one counts.
//!
//! `min_lxmf::MAX_HEARD_PER_RECEIPT` is set by the budget of ONE
//! opportunistic packet, as the avatar's cap (`avatar_mtu.rs`): if the MTU,
//! the LXMF header or the cap moves, this turns red instead of drifting.

use min_identity::PrivateIdentity;
use min_lxmf::MAX_HEARD_PER_RECEIPT;
use min_node::events::LxmfOutcome;
use min_packet::mtu::ENCRYPTED_MDU;

const DEST: [u8; min_identity::ADDRESS_LEN] = [3u8; min_identity::ADDRESS_LEN];

/// A wall-clock stamp of today's size; every f64 is 9 bytes on the wire anyway.
const STAMP: f64 = 1_761_000_000.125;

#[test]
fn heard_receipt_at_the_cap_fits_a_single_packet() {
    let alice = PrivateIdentity::generate();
    let wire = min_lxmf::build_heard_receipt(&alice, DEST, STAMP, &[STAMP; MAX_HEARD_PER_RECEIPT]);
    let parsed = min_lxmf::parse(&wire).expect("parse");
    assert_eq!(
        parsed.heard.len(),
        MAX_HEARD_PER_RECEIPT,
        "the key is written at the cap"
    );
    assert!(
        wire.len() <= ENCRYPTED_MDU,
        "a receipt at the cap is {} B of plaintext with a budget of {} B",
        wire.len(),
        ENCRYPTED_MDU
    );
}

/// The discriminator: twice the cap would not fit, so the first test does
/// not merely prove the number is small.
#[test]
fn twice_the_cap_would_not_fit() {
    let alice = PrivateIdentity::generate();
    let at_cap =
        min_lxmf::build_heard_receipt(&alice, DEST, STAMP, &[STAMP; MAX_HEARD_PER_RECEIPT]);
    // The builder writes no key past the cap, so add what the rest would
    // cost: 9 bytes an f64 (the array header is 3 bytes from 16 entries on,
    // the same at both lengths).
    let hypothetical = at_cap.len() + MAX_HEARD_PER_RECEIPT * 9;
    assert!(
        hypothetical > ENCRYPTED_MDU,
        "the discriminator arm must NOT fit: {hypothetical} B against {ENCRYPTED_MDU} B"
    );
}

/// SEC-5: an unverified receipt reaches no one; the signed one carries its
/// stamps up.
#[test]
fn only_a_signed_heard_receipt_counts() {
    let alice = PrivateIdentity::generate();
    let wire = min_lxmf::build_heard_receipt(&alice, DEST, STAMP, &[STAMP, STAMP + 1.0]);
    let parse = || min_lxmf::parse(&wire).expect("parse");
    assert_eq!(
        LxmfOutcome::from_parsed(parse(), true).heard,
        vec![STAMP, STAMP + 1.0]
    );
    assert!(LxmfOutcome::from_parsed(parse(), false).heard.is_empty());
}
