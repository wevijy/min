// SPDX-License-Identifier: Apache-2.0
//! Unit 16: the geometry of one packet for a micro-avatar.
//!
//! The ceiling `min_lxmf::MAX_AVATAR_BYTES` was chosen not by eye but from the budget
//! of a SINGLE packet: the avatar MUST go out as ONE opportunistic packet, because
//! the Resource path (multi-packet transfer) is not built yet in v1. This
//! test is a guard on the number: if the MTU, the LXMF header or the ceiling moves, the test
//! turns red instead of drifting silently.

use min_identity::PrivateIdentity;
use min_lxmf::MAX_AVATAR_BYTES;
use min_packet::mtu::ENCRYPTED_MDU;

const DEST: [u8; min_identity::ADDRESS_LEN] = [3u8; min_identity::ADDRESS_LEN];

#[test]
fn avatar_at_the_cap_fits_a_single_packet() {
    let alice = PrivateIdentity::generate();
    let avatar = vec![0xABu8; MAX_AVATAR_BYTES];
    let wire = min_lxmf::build_avatar(&alice, DEST, 1.0, &avatar);
    assert!(
        wire.len() <= ENCRYPTED_MDU,
        "an avatar at the ceiling gives {} B of plaintext with a budget of {} B — \
         either the ceiling is large or the MTU/header has changed",
        wire.len(),
        ENCRYPTED_MDU
    );
}

/// The instrument is checked for discrimination: an avatar twice the ceiling DOES break the budget.
/// Without this arm, the first assert would prove only that the number is small.
#[test]
fn twice_the_cap_would_not_fit() {
    let alice = PrivateIdentity::generate();
    let too_big = vec![0xABu8; MAX_AVATAR_BYTES * 2];
    // The builder will not write such an avatar onto the wire (a cap on encoding), so we
    // measure "how much it would be": the same packet + the missing bytes.
    let wire = min_lxmf::build_avatar(&alice, DEST, 1.0, &too_big);
    let hypothetical = wire.len() + too_big.len();
    assert!(
        hypothetical > ENCRYPTED_MDU,
        "the discriminator arm must NOT fit: {} B against a budget of {} B",
        hypothetical,
        ENCRYPTED_MDU
    );
}
