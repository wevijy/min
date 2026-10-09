// SPDX-License-Identifier: Apache-2.0
//! S-CH4: pure-Rust e2e of the thin "Channels" slice (read-only broadcast).
//!
//! Ties together S-CH2 (`Destination::group_input` + `GroupSecret`) and S-CH3
//! (author signature, Variant B — inside the `Token(psk)` payload, app-
//! level, NOT wire ⇒ the python-rns golden does not apply; the check is the invariants).
//!
//! Honest boundary: pure-Rust e2e fully covers the crypto/auth logic
//! (no transport needed). On-device for channels is NOT an honest boundary right now —
//! the channel FFI/UI does not exist yet (a separate later slice); a fake
//! on-device step would add no evidential value.

use min_crypto::{open_channel_message, seal_channel_message, ChannelMsgError, GroupSecret};
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};

fn channel_fixture() -> (PrivateIdentity, GroupSecret, [u8; ADDRESS_LEN]) {
    let channel_id = PrivateIdentity::generate();
    let dest = Destination::group_input(&channel_id.public(), "min", &["channel", "news"])
        .expect("group_input");
    let secret = GroupSecret::from_bytes(&[0x5Au8; 64]).expect("64B PSK");
    (channel_id, secret, dest.hash)
}

#[test]
fn author_publish_subscriber_receive_roundtrip() {
    let (channel_id, secret, dh) = channel_fixture();
    let author_pub = channel_id.public();

    for payload in [&b""[..], &b"first post"[..], &vec![0xABu8; 4096][..]] {
        let wire = seal_channel_message(&secret, &channel_id, &dh, payload);
        let got = open_channel_message(&secret, &author_pub, &dh, &wire)
            .expect("subscriber must open a valid message from the author");
        assert_eq!(got, payload, "payload round-trip");
    }
}

#[test]
fn wrong_psk_fails_at_aead_layer() {
    let (channel_id, secret, dh) = channel_fixture();
    let wire = seal_channel_message(&secret, &channel_id, &dh, b"secret");

    let other = GroupSecret::from_bytes(&[0x01u8; 64]).unwrap();
    assert!(matches!(
        open_channel_message(&other, &channel_id.public(), &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

/// Core of S-CH3: knowing the PSK does NOT grant the right to write "on behalf of the channel".
/// The attacker knows the correct PSK but signs with a FOREIGN key —
/// the subscriber checks against the channel's real pubkey ⇒ rejection.
#[test]
fn psk_knowledge_does_not_grant_authorship() {
    let (channel_id, secret, dh) = channel_fixture();
    let attacker = PrivateIdentity::generate();

    // The attacker seals with the correct PSK but signs with their own key.
    let forged = seal_channel_message(&secret, &attacker, &dh, b"fake announcement");

    // The subscriber knows only the channel's real pubkey.
    assert!(
        matches!(
            open_channel_message(&secret, &channel_id.public(), &dh, &forged),
            Err(ChannelMsgError::BadAuthorSignature)
        ),
        "message without the channel's private key must be rejected"
    );
}

#[test]
fn tampered_ciphertext_rejected() {
    let (channel_id, secret, dh) = channel_fixture();
    let mut wire = seal_channel_message(&secret, &channel_id, &dh, b"payload");
    let n = wire.len();
    wire[n - 1] ^= 0x01; // corrupt the Poly1305 tag

    assert!(matches!(
        open_channel_message(&secret, &channel_id.public(), &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

/// dest_hash binding: a message signed for channel A is not
/// accepted as a message of channel B (cross-channel replay).
#[test]
fn cross_channel_replay_rejected() {
    let (channel_id, secret, dh_a) = channel_fixture();
    let dh_b = Destination::group_input(&channel_id.public(), "min", &["channel", "other"])
        .unwrap()
        .hash;
    assert_ne!(dh_a, dh_b, "different aspects ⇒ different dest_hash");

    let wire = seal_channel_message(&secret, &channel_id, &dh_a, b"post for A");
    // The same identity and PSK, but opened in the context of channel B. S5: dest_hash
    // is now in the AEAD AAD ⇒ rejection at the AEAD layer (before: at the signature; both bindings
    // remain, AEAD fires first).
    assert!(
        matches!(
            open_channel_message(&secret, &channel_id.public(), &dh_b, &wire),
            Err(ChannelMsgError::Aead(_))
        ),
        "replay from another channel must be rejected (dest_hash binding in AAD)"
    );
}
