// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F12 wire-codec golden: byte-exact round-trip
//! `min:mls_welcome` over **a REAL MLS Welcome** through
//! `Session::add_member()`. Mirror commit_lxmf_golden / welcome_relay_golden
//! pattern, but for the direct Welcome-to-newcomer wire-key (min-key no. 14).
//!
//! Plan-canon F12 line 140: "Golden test for the LXMF wire formats
//! (`min:mls_welcome` / `min:mls_commit` / `min:mls_app_msg`)". This file
//! covers the Welcome part; commit and app_msg are already in their golden files.

use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build, build_mls_welcome, parse, verify, MAX_WELCOME_BYTES};
use min_node::group::session::GroupRegistry;

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

fn make_welcome_for_bob() -> (PrivateIdentity, [u8; ADDRESS_LEN], Vec<u8>) {
    // Alice creates the group {Bob}; after handle_kp_response we get the real
    // Welcome bytes for Bob under the ciphersuite
    // MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let bob_dest = lxmf_dest(&bob);
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let _gid = alice_reg
        .create_group(&alice, &[bob_src], &mut store, 1_000)
        .unwrap();
    let bob_kp = {
        let mut bob_reg = GroupRegistry::new();
        bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap()
    };
    let out = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut store)
        .unwrap()
        .unwrap();
    (alice, bob_dest, out.welcome_bytes)
}

#[test]
fn welcome_roundtrip_with_real_welcome_bytes() {
    let (alice, bob_dest, welcome_bytes) = make_welcome_for_bob();

    // Cap check: a real Welcome of ~1.5-2.5KB must fit into
    // MAX_WELCOME_BYTES (8KB). Guards against a regression on an OpenMLS upgrade /
    // extensions that inflate the Welcome framing.
    assert!(
        !welcome_bytes.is_empty() && (welcome_bytes.len() as u64) <= MAX_WELCOME_BYTES,
        "real MLS Welcome ({} B) must fit within the cap ({})",
        welcome_bytes.len(),
        MAX_WELCOME_BYTES,
    );

    // Wire round-trip (Alice → Bob): the codec does not corrupt welcome_bytes.
    let wire = build_mls_welcome(&alice, bob_dest, 42.0, &welcome_bytes).expect("fits the cap");
    let parsed = parse(&wire).expect("parse welcome");
    verify(&parsed, &alice.public(), &wire).expect("alice sig verifies");

    // The plaintext fields are empty (the welcome travels in fields[0xFD], not in content).
    assert!(parsed.title.is_empty(), "title is empty");
    assert!(parsed.content.is_empty(), "content is empty");
    assert!(!parsed.kp_request);
    assert!(parsed.kp_response.is_none());
    assert!(parsed.mls_commit.is_none());
    assert!(parsed.group_msg.is_none());
    assert!(parsed.welcome_relay.is_none());

    let got = parsed.mls_welcome.as_ref().expect("mls_welcome present");
    assert_eq!(got, &welcome_bytes, "byte-exact welcome roundtrip");
}

#[test]
fn welcome_signed_part_covers_field() {
    // Tamper detection: we flip a bit in welcome_bytes already on the wire →
    // verify must fail (signed_part covers the min:mls_welcome payload).
    let (alice, bob_dest, welcome_bytes) = make_welcome_for_bob();
    let mut wire = build_mls_welcome(&alice, bob_dest, 42.0, &welcome_bytes).expect("fits the cap");
    // XOR the last wire byte — it is guaranteed to be inside the welcome bytes
    // (the last min-key in the meta map, payload at the end of the buffer before the signature).
    // the signature comes before the payload (HEADER → signature → payload), so
    // the last byte = the last byte of the payload = certainly inside min:mls_welcome.
    let last_idx = wire.len() - 1;
    wire[last_idx] ^= 0x01;
    let parsed = parse(&wire).expect("parse does not fail (forward-compat)");
    assert!(
        verify(&parsed, &alice.public(), &wire).is_err(),
        "tampered wire → verify FAIL (signed_part covers welcome payload)",
    );
}

/// Mirror of `commit_oversized_is_refused_with_its_numbers`
/// (`GROUP-SIZE-CEILING-IS-SILENT`): the same inversion of the requirement.
#[test]
fn welcome_oversized_is_refused_with_its_numbers() {
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let huge = vec![0xABu8; (min_lxmf::MAX_WELCOME_CARRIED_BYTES + 1) as usize];
    let err = build_mls_welcome(&me, peer_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        min_lxmf::GroupMetaTooLarge::Welcome {
            len: huge.len(),
            cap: min_lxmf::MAX_WELCOME_CARRIED_BYTES,
        },
    );
}

#[test]
fn builds_without_welcome_remain_byte_identical() {
    // Regression: builders without mls_welcome stay byte-identical — the wire
    // must NOT contain the key if the field was not requested (forward-compat).
    let alice = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&PrivateIdentity::generate());
    let wire = build(&alice, bob_dest, 1.0, b"hello");
    assert!(
        !wire.windows(15).any(|s| s == b"min:mls_welcome"),
        "regular build() must not include min:mls_welcome",
    );
}
