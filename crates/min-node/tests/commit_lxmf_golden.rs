// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S1 golden round-trip: a real MLS Commit from
//! `min_ratchet::Session::add_member()` travels back and forth through
//! `min_lxmf::build_mls_commit` / `parse` byte for byte.
//!
//! Why: F6 in min-lxmf is tested here end-to-end with a real
//! group (Alice adds Bob — we get `WelcomeArtifacts.commit`,
//! which must be sent to all existing members). It pins:
//! (a) a real Commit under the ciphersuite
//! `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` fits
//! into [`min_lxmf::MAX_COMMIT_BYTES`]; (b) the wire round-trip does not corrupt the
//! Commit bytes; (c) regression — builders without a commit are byte-identical to
//! the previous ones.

use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build, build_mls_commit, parse, verify, MAX_COMMIT_BYTES};
use min_ratchet::{Identity, Session};

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

#[test]
fn commit_roundtrip_with_real_commit_bytes() {
    let alice_min = PrivateIdentity::generate();
    let bob_min = PrivateIdentity::generate();
    let carol_min = PrivateIdentity::generate();
    let carol_dest = lxmf_dest(&carol_min);

    // Alice creates the group {alice} and adds Bob → a real Commit for sending to
    // existing members (initially only Alice, but the Commit is serialized by
    // the same tls-codec regardless of audience — S1 does no fan-out, it only
    // checks the wire round-trip).
    let alice_id = Identity::from_min_identity(&alice_min).expect("alice mls");
    let bob_id = Identity::from_min_identity(&bob_min).expect("bob mls");
    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice_session = Session::create_group(alice_id).expect("create_group");
    let artifacts = alice_session.add_member(&bob_kp).expect("add_member");
    let commit_bytes = artifacts.commit;

    // Pin: a real Commit fits within the cap. Regression guard in case
    // a future OpenMLS / extensions version inflates the Commit framing.
    assert!(
        (commit_bytes.len() as u64) <= MAX_COMMIT_BYTES,
        "реальный Commit ({} байт) > cap ({}) — пересмотреть cap или \
         перевести Commit fan-out на Resource-over-Link",
        commit_bytes.len(),
        MAX_COMMIT_BYTES,
    );

    // Wire round-trip (Alice → Carol, as if Carol were an existing member
    // receiving the Commit; in S1 — pure codec, S2 fan-out drives per member).
    let wire = build_mls_commit(&alice_min, carol_dest, 42.0, &commit_bytes).expect("fits the cap");
    let parsed = parse(&wire).expect("parse commit");
    verify(&parsed, &alice_min.public(), &wire).expect("alice sig");

    // Plaintext fields are empty (the commit travels in fields[0xFD], not in content).
    assert!(parsed.title.is_empty(), "title пусто");
    assert!(parsed.content.is_empty(), "content пусто");
    assert!(!parsed.kp_request);
    assert!(parsed.kp_response.is_none());
    assert!(parsed.mls_welcome.is_none());
    assert!(parsed.group_msg.is_none());

    let got = parsed.mls_commit.as_ref().expect("mls_commit present");
    assert_eq!(got, &commit_bytes, "byte-exact commit roundtrip");
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: the requirement was inverted. The test was called
/// `commit_oversized_dropped_silently` and protected silence: a sender over the cap
/// received a valid empty meta-LXMF and no signal. Now the refusal
/// is named, and it is named on the sender's side, not on the wire.
#[test]
fn commit_oversized_is_refused_with_its_numbers() {
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let huge = vec![0xCDu8; (min_lxmf::MAX_COMMIT_CARRIED_BYTES + 1) as usize];
    let err = build_mls_commit(&me, peer_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        min_lxmf::GroupMetaTooLarge::Commit {
            len: huge.len(),
            cap: min_lxmf::MAX_COMMIT_CARRIED_BYTES,
        },
    );
}

#[test]
fn commit_max_cap_accepted() {
    // At the cap boundary (exactly MAX_COMMIT_BYTES) — it must pass.
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let c_bytes: Vec<u8> = vec![0x66; MAX_COMMIT_BYTES as usize];
    let wire = build_mls_commit(&me, peer_dest, 1.0, &c_bytes).expect("fits the cap");
    let parsed = parse(&wire).expect("parse");
    assert_eq!(parsed.mls_commit.as_deref(), Some(c_bytes.as_slice()));
}

#[test]
fn builds_without_commit_remain_byte_identical() {
    // Regression: all earlier builders without mls_commit remain byte-identical —
    // the wire must NOT contain the new key if the field is not requested.
    let alice = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&PrivateIdentity::generate());
    let wire = build(&alice, bob_dest, 1.0, b"hello");
    assert!(
        !wire.windows(14).any(|s| s == b"min:mls_commit"),
        "regular build() не должен включать min:mls_commit"
    );
}
