// SPDX-License-Identifier: Apache-2.0
//! TASK-619: the profile a contact is sent over the pair goes as ONE
//! opportunistic packet, as the avatar does (`avatar_mtu.rs`). The worst
//! case is the longest name with a status longer than what it leaves.

use min_identity::PrivateIdentity;
use min_lxmf::MAX_PROFILE_BYTES;
use min_packet::mtu::ENCRYPTED_MDU;

const DEST: [u8; min_identity::ADDRESS_LEN] = [3u8; min_identity::ADDRESS_LEN];

#[test]
fn profile_at_the_cap_fits_a_single_packet() {
    let alice = PrivateIdentity::generate();
    // Two-byte letters, so the cut lands inside a character.
    let name = "Я".repeat(64);
    let status = "ж".repeat(200);
    let profile = min_node::profile::encode_for_pair(&name, &status);
    assert!(profile.len() <= MAX_PROFILE_BYTES, "{} B", profile.len());
    let back = min_node::profile::decode(&profile);
    assert_eq!(back.name, name, "the name is kept whole");
    assert!(
        !back.status.is_empty() && status.starts_with(&back.status),
        "the status is cut at a character, not dropped: {:?}",
        back.status
    );
    let wire = min_lxmf::build_profile(&alice, DEST, 1.0, &profile);
    assert!(
        wire.len() <= ENCRYPTED_MDU,
        "a profile at the ceiling gives {} B of plaintext with a budget of {} B",
        wire.len(),
        ENCRYPTED_MDU
    );
    let parsed = min_lxmf::parse_carried(&wire).expect("parses");
    assert_eq!(
        parsed.profile.as_deref(),
        Some(profile.as_slice()),
        "the field rides whole"
    );
}

/// The instrument discriminates: a profile twice the ceiling would not fit.
#[test]
fn twice_the_profile_cap_would_not_fit() {
    let alice = PrivateIdentity::generate();
    let wire = min_lxmf::build_profile(&alice, DEST, 1.0, &[0x02; 8]);
    let hypothetical = wire.len() - 8 + 2 * MAX_PROFILE_BYTES;
    assert!(
        hypothetical > ENCRYPTED_MDU,
        "{hypothetical} B against a budget of {ENCRYPTED_MDU} B"
    );
}

/// SEC-5: a profile from a sender whose signature was not verified is
/// dropped before the node sees it — a forgery must not rename a contact.
/// The verified copy of the same message keeps it (control).
#[test]
fn an_unverified_profile_renames_nobody() {
    let mallory = PrivateIdentity::generate();
    let profile = min_node::profile::encode_for_pair("Мама", "");
    let wire = min_lxmf::build_profile(&mallory, DEST, 1.0, &profile);
    let parsed = min_lxmf::parse_carried(&wire).expect("parses");
    let verified = min_node::LxmfOutcome::from_parsed(parsed.clone(), true);
    assert_eq!(verified.profile.as_deref(), Some(profile.as_slice()));
    let forged = min_node::LxmfOutcome::from_parsed(parsed, false);
    assert_eq!(forged.profile, None);
}
