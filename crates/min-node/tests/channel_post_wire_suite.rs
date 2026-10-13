// SPDX-License-Identifier: Apache-2.0
//! A-S4-group-wire S2 golden + canary: pin that the channel path
//! (model A — `min:channel` fan-out / owner-relay) inherits the same
//! WIRE-CRYPTO-2 suite (XChaCha20-Poly1305, suite-tag `0x02`) as
//! the group MLS path (S1), and that downgrade/tamper is cut fail-closed.
//!
//! Since TASK-170 step 6d a channel post on the single-packet path goes
//! only under a pair (`pair::send::seal_for_peer`, `plans/pq-pair-envelope.md`
//! §8): the same `pair_envelope::seal` as a 1-1 letter, so the channel
//! inherits the suite without a fork of its own. This test pins that on the
//! wire.
//!
//! Mirrors the real send path:
//!   build_channel_post[_relayed] → pair_envelope::seal(recipient_pub, seed, ·)
//!     → DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
//!   ── wire ──
//!   DataPacket::from_bytes → pair_envelope::open(me, encrypted_token, seed_for)

use min_crypto::pair_envelope::{self, PAIR_ID_LEN, PAIR_SEED_LEN};
use min_crypto::suite::{SUITE_TAG_CLASSIC_RNS_CBC, SUITE_TAG_XCHACHA_PQ_HYBRID};
use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build_channel_post, build_channel_post_relayed, parse, verify};
use min_packet::{DataPacket, CONTEXT_NONE};
use zeroize::Zeroizing;

/// Length of the ephemeral X25519 pub prefix of the pair envelope.
const EPHEMERAL_PUB_LEN: usize = 32;
/// Offset of the suite-tag byte (`eph_pub(32) || hint(8) || suite_tag(1) || …`).
const SUITE_TAG_OFFSET: usize = EPHEMERAL_PUB_LEN + PAIR_ID_LEN;
/// Minimum: eph_pub(32) + hint(8) + suite(1) + nonce(24) + tag(16).
const MIN_CHANNEL_ENVELOPE_LEN: usize = SUITE_TAG_OFFSET + 1 + 24 + 16;
/// The pair the scene's sender and recipient share.
const PAIR_SEED: [u8; PAIR_SEED_LEN] = [0x5E; PAIR_SEED_LEN];

fn open_under_pair(
    me: &PrivateIdentity,
    envelope: &[u8],
) -> Result<Vec<u8>, pair_envelope::PairEnvelopeError> {
    pair_envelope::open(me, envelope, |_| Some(Zeroizing::new(PAIR_SEED))).map(|o| o.plaintext)
}

/// roster_id in hex — exactly `ROSTER_ID_HEX_LEN`=32 hex characters (16B id),
/// as `roster_create` returns it to the UI; any other length ⇒ parse drops min:channel.
const ROSTER_ID_HEX: &str = "11223344556677889900aabbccddeeff";

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Pin that the signed channel post `signed_lxmf`, after a real
/// send→wire→receive cycle: (a) is sealed under suite-tag `0x02`; (b) has the
/// expected envelope layout; (c) decrypts byte-exact; (d) the sender's
/// signature verifies. Returns the recovered plaintext.
fn assert_channel_wire_on_new_suite(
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
        envelope.len() >= MIN_CHANNEL_ENVELOPE_LEN,
        "{label}: envelope {} < minimum {MIN_CHANNEL_ENVELOPE_LEN}",
        envelope.len(),
    );
    assert_eq!(
        envelope[SUITE_TAG_OFFSET], SUITE_TAG_XCHACHA_PQ_HYBRID,
        "{label}: the channel wire MUST carry suite-tag 0x02 (XChaCha20-Poly1305), \
         inheriting the same suite as the group path — not the residual AES-256-CBC",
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

    // (d) the recovered post is still validly signed by the sender
    //     (C-S2 receive side requires source == roster.owner; the signature is the base).
    let reparsed = parse(&plain).unwrap_or_else(|e| panic!("{label}: re-parse: {e:?}"));
    verify(&reparsed, &sender.public(), &plain)
        .unwrap_or_else(|e| panic!("{label}: the sender's signature does not verify: {e:?}"));

    plain
}

#[test]
fn channel_post_wire_on_xchacha_suite() {
    let owner = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let member_dest = lxmf_dest(&member);

    let content = b"hello channel under new suite";
    let signed = build_channel_post(&owner, member_dest, 17.0, content, ROSTER_ID_HEX);

    let plain = assert_channel_wire_on_new_suite(&owner, &member, &signed, "channel_post");

    // channel specifics: the roster tag + content arrive byte-exact inside the envelope.
    let parsed = parse(&plain).expect("parse");
    assert_eq!(
        parsed.channel_id.as_deref(),
        Some(ROSTER_ID_HEX),
        "roster_id_hex (min:channel) byte-exact through the wire",
    );
    assert_eq!(
        parsed.content, content,
        "content byte-exact through the wire"
    );
}

#[test]
fn channel_post_relayed_wire_on_xchacha_suite() {
    // owner re-fanout: a post by the author `author`, forwarded by the owner to a member.
    let owner = PrivateIdentity::generate();
    let author = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let member_dest = lxmf_dest(&member);
    // rel_from = Ed25519 pubkey hex (exactly REL_FROM_HEX_LEN=64 hex);
    // the builder drops min:rel_from for any other length ⇒ we take the 32B sign-pub.
    let author_hex = hex::encode(author.public().sign_pub_bytes());

    let content = b"relayed post under new suite";
    let signed = build_channel_post_relayed(
        &owner,
        member_dest,
        18.0,
        content,
        ROSTER_ID_HEX,
        &author_hex,
    );

    let plain = assert_channel_wire_on_new_suite(&owner, &member, &signed, "channel_post_relayed");

    let parsed = parse(&plain).expect("parse");
    assert_eq!(
        parsed.channel_id.as_deref(),
        Some(ROSTER_ID_HEX),
        "roster_id_hex (min:channel) byte-exact through the wire (relayed)",
    );
    assert_eq!(
        parsed.relayed_from.as_deref(),
        Some(author_hex.as_str()),
        "rel_from attribution byte-exact through the wire",
    );
    assert_eq!(
        parsed.content, content,
        "content byte-exact through the wire (relayed)"
    );
}

/// Canary/cutover: the channel wire inherits the S3 hard cutover — a downgrade to
/// legacy `0x01`, an unknown suite-tag and tamper are cut fail-closed (Err, not
/// a panic, not plaintext).
#[test]
fn channel_post_wire_rejects_downgrade_and_tamper() {
    let owner = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let member_dest = lxmf_dest(&member);

    let signed = build_channel_post(&owner, member_dest, 4.0, b"canary", ROSTER_ID_HEX);
    let envelope = pair_envelope::seal(&member.public(), &PAIR_SEED, &signed);

    // Sanity: a clean envelope decrypts.
    assert!(
        open_under_pair(&member, &envelope).is_ok(),
        "a clean channel envelope must decrypt",
    );

    // (1) downgrade to legacy AES-CBC suite-tag 0x01 → fail-closed.
    let mut legacy = envelope.clone();
    legacy[SUITE_TAG_OFFSET] = SUITE_TAG_CLASSIC_RNS_CBC;
    assert!(
        open_under_pair(&member, &legacy).is_err(),
        "legacy suite-tag 0x01 MUST be rejected fail-closed (anti-downgrade)",
    );

    // (2) unknown suite-tag → fail-closed.
    let mut unknown = envelope.clone();
    unknown[SUITE_TAG_OFFSET] = 0x7F;
    assert!(
        open_under_pair(&member, &unknown).is_err(),
        "an unknown suite-tag MUST be rejected fail-closed",
    );

    // (3) tamper with the last byte (Poly1305 tag) → AEAD reject.
    let mut tampered = envelope.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        open_under_pair(&member, &tampered).is_err(),
        "tampered channel ciphertext MUST be rejected (Poly1305)",
    );

    // (4) a foreign recipient does not decrypt (binding to the key).
    let mallory = PrivateIdentity::generate();
    assert!(
        open_under_pair(&mallory, &envelope).is_err(),
        "a foreign identity must not decrypt the channel envelope",
    );
}
