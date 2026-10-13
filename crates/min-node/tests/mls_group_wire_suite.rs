// SPDX-License-Identifier: Apache-2.0
//! A-S4-group-wire S1 golden + canary: pin that the group MLS path
//! (`min:mls_*` + app-msg) travels on the wire under the WIRE-CRYPTO-2 suite
//! (XChaCha20-Poly1305, suite-tag `0x02`) and that downgrade/tamper is cut
//! fail-closed.
//!
//! Since TASK-170 step 6d an `min:mls_*` message on the single-packet path
//! goes only under a pair (`pair::send::seal_for_peer`,
//! `plans/pq-pair-envelope.md` §8). These tests pin that the group path
//! inherits the same suite and hard cutover. Golden here is structural
//! (suite-tag + layout) plus a send→wire→receive round-trip; a byte-exact
//! KAT is impossible (ephemeral X25519 + random 192-bit nonce per message).
//!
//! Mirrors the real send path:
//!   build_mls_* → signed_lxmf → pair_envelope::seal(recipient_pub, seed, ·)
//!     → DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
//!   ── wire ──
//!   DataPacket::from_bytes → pair_envelope::open(me, encrypted_token, seed_for)

use min_crypto::pair_envelope::{self, PAIR_ID_LEN, PAIR_SEED_LEN};
use min_crypto::suite::{SUITE_TAG_CLASSIC_RNS_CBC, SUITE_TAG_XCHACHA_PQ_HYBRID};
use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_mls_app_msg, build_mls_commit, build_mls_welcome, parse, verify};
use min_packet::{DataPacket, CONTEXT_NONE};
use zeroize::Zeroizing;

/// Length of the ephemeral X25519 pub prefix of the pair envelope.
const EPHEMERAL_PUB_LEN: usize = 32;
/// Offset of the suite-tag byte (`eph_pub(32) || hint(8) || suite_tag(1) || …`).
const SUITE_TAG_OFFSET: usize = EPHEMERAL_PUB_LEN + PAIR_ID_LEN;
/// Minimum: eph_pub(32) + hint(8) + suite(1) + nonce(24) + tag(16).
const MIN_GROUP_ENVELOPE_LEN: usize = SUITE_TAG_OFFSET + 1 + 24 + 16;
/// The pair the scene's sender and recipient share.
const PAIR_SEED: [u8; PAIR_SEED_LEN] = [0x5E; PAIR_SEED_LEN];

fn open_under_pair(
    me: &PrivateIdentity,
    envelope: &[u8],
) -> Result<Vec<u8>, pair_envelope::PairEnvelopeError> {
    pair_envelope::open(me, envelope, |_| Some(Zeroizing::new(PAIR_SEED))).map(|o| o.plaintext)
}

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Pin that `signed_lxmf` (a ready `min:mls_*` message) after a real
/// send→wire→receive cycle: (a) is sealed under suite-tag `0x02`;
/// (b) has the expected envelope layout; (c) decrypts byte-exact.
/// Returns the recovered plaintext for additional checks.
fn assert_group_wire_on_new_suite(
    sender: &PrivateIdentity,
    recipient: &PrivateIdentity,
    signed_lxmf: &[u8],
    label: &str,
) -> Vec<u8> {
    let recipient_dest = lxmf_dest(recipient);

    // send-path seal (mirror of `pair::send::seal_for_peer`).
    let envelope = pair_envelope::seal(&recipient.public(), &PAIR_SEED, signed_lxmf);

    // (a) golden wire format: suite-tag = XChaCha (NOT legacy AES-CBC).
    assert!(
        envelope.len() >= MIN_GROUP_ENVELOPE_LEN,
        "{label}: envelope {} < minimum {MIN_GROUP_ENVELOPE_LEN}",
        envelope.len(),
    );
    assert_eq!(
        envelope[SUITE_TAG_OFFSET], SUITE_TAG_XCHACHA_PQ_HYBRID,
        "{label}: the group wire MUST carry suite-tag 0x02 (XChaCha20-Poly1305), \
         not the residual AES-256-CBC",
    );

    // (b) full DataPacket wire round-trip (send → receive).
    let pkt = DataPacket::new(recipient_dest, envelope, CONTEXT_NONE);
    let wire = pkt.to_bytes();
    let parsed_pkt = DataPacket::from_bytes(&wire).expect("DataPacket parse");

    // (c) receive-path open: byte-exact recovery of signed_lxmf.
    let plain = open_under_pair(recipient, &parsed_pkt.encrypted_token)
        .unwrap_or_else(|e| panic!("{label}: decrypt after the wire round-trip failed: {e}"));
    assert_eq!(
        plain, signed_lxmf,
        "{label}: signed_lxmf byte-exact after send→wire→receive",
    );

    // The recovered message is still validly signed by the sender.
    let reparsed = parse(&plain).unwrap_or_else(|e| panic!("{label}: re-parse: {e:?}"));
    verify(&reparsed, &sender.public(), &plain)
        .unwrap_or_else(|e| panic!("{label}: the sender's signature does not verify: {e:?}"));

    plain
}

#[test]
fn mls_app_msg_wire_on_xchacha_suite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let group_id = [0x11u8; 32];
    let ciphertext = vec![0xABu8; 200]; // synthetic MLS PrivateMessage
    let signed = build_mls_app_msg(&alice, bob_dest, 42.0, &group_id, &ciphertext);

    let plain = assert_group_wire_on_new_suite(&alice, &bob, &signed, "mls_app_msg");

    // app-msg specifics: group_msg travels byte-exact inside the envelope.
    let parsed = parse(&plain).expect("parse");
    let app = parsed.group_msg.as_ref().expect("group_msg present");
    assert_eq!(app.group_id, group_id, "gid byte-exact through the wire");
    assert_eq!(app.ciphertext, ciphertext, "ct byte-exact through the wire");
}

#[test]
fn mls_welcome_wire_on_xchacha_suite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let welcome_bytes = vec![0xC3u8; 512]; // synthetic MLS Welcome
    let signed = build_mls_welcome(&alice, bob_dest, 7.0, &welcome_bytes).expect("fits the cap");

    let plain = assert_group_wire_on_new_suite(&alice, &bob, &signed, "mls_welcome");
    let parsed = parse(&plain).expect("parse");
    assert!(
        parsed.mls_welcome.is_some(),
        "welcome arrives through the wire"
    );
}

#[test]
fn mls_commit_wire_on_xchacha_suite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let commit_bytes = vec![0x5Au8; 256]; // synthetic MLS Commit
    let signed = build_mls_commit(&alice, bob_dest, 9.0, &commit_bytes).expect("fits the cap");

    // commit travels by the same sealed path; pin = suite + round-trip.
    assert_group_wire_on_new_suite(&alice, &bob, &signed, "mls_commit");
}

/// Canary/cutover: the group wire inherits the hard cutover of S3 — a downgrade to
/// legacy `0x01`, an unknown suite-tag and tamper are cut fail-closed (Err, not
/// a panic, not plaintext).
#[test]
fn mls_group_wire_rejects_downgrade_and_tamper() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);

    let signed = build_mls_app_msg(&alice, bob_dest, 3.0, &[0x09u8; 32], &[0xCDu8; 80]);
    let envelope = pair_envelope::seal(&bob.public(), &PAIR_SEED, &signed);

    // Sanity: a clean envelope decrypts.
    assert!(
        open_under_pair(&bob, &envelope).is_ok(),
        "a clean group envelope must decrypt",
    );

    // (1) downgrade to the legacy AES-CBC suite-tag 0x01 → fail-closed.
    let mut legacy = envelope.clone();
    legacy[SUITE_TAG_OFFSET] = SUITE_TAG_CLASSIC_RNS_CBC;
    assert!(
        open_under_pair(&bob, &legacy).is_err(),
        "legacy suite-tag 0x01 MUST be rejected fail-closed (anti-downgrade)",
    );

    // (2) unknown suite-tag → fail-closed.
    let mut unknown = envelope.clone();
    unknown[SUITE_TAG_OFFSET] = 0x7F;
    assert!(
        open_under_pair(&bob, &unknown).is_err(),
        "an unknown suite-tag MUST be rejected fail-closed",
    );

    // (3) tamper of the last byte (Poly1305 tag) → AEAD reject.
    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        open_under_pair(&bob, &tampered).is_err(),
        "tampered group ciphertext MUST be rejected (Poly1305)",
    );

    // (4) a foreign recipient will not decrypt it (binding to the key).
    let mallory = PrivateIdentity::generate();
    assert!(
        open_under_pair(&mallory, &envelope).is_err(),
        "a foreign identity must not decrypt the group envelope",
    );
}
