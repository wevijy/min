// SPDX-License-Identifier: Apache-2.0
//! S-GRP1: pure-Rust e2e of the "cheap path" of groups — a MULTI-AUTHOR
//! message on a static PSK (without forward secrecy). FS for real
//! groups is set up separately — MLS in `min-ratchet`, and this path is not
//! called in production. A generalization of the single-author channel (S-CH3): any
//! participant sends, every message is cryptographically attributed.
//!
//! App-level (NOT wire) ⇒ the python-rns golden does not apply; the check is
//! the invariants. UX (invite/QR, contact book "who is it", "stranger" label)
//! = a later Android/FFI slice; here only the crypto/auth core.

use min_crypto::{open_group_message, seal_group_message, ChannelMsgError, GroupSecret};
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};

fn group_fixture() -> (GroupSecret, [u8; ADDRESS_LEN]) {
    let owner = PrivateIdentity::generate();
    let dest =
        Destination::group_input(&owner.public(), "min", &["group", "yard"]).expect("group_input");
    let secret = GroupSecret::from_bytes(&[0x7Cu8; 64]).expect("64B PSK");
    (secret, dest.hash)
}

#[test]
fn multi_author_messages_are_attributed_to_sender() {
    let (secret, dh) = group_fixture();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    for (member, text) in [(&alice, &b"alice here"[..]), (&bob, &b"bob too"[..])] {
        let wire = seal_group_message(&secret, member, &dh, text);
        let msg = open_group_message(&secret, &dh, &wire).expect("участник открыл");
        assert_eq!(msg.payload, text);
        // S8c: the group message carries the 64B core sender (ML-DSA is not needed in a group —
        // attribution is by Ed25519/X25519) ⇒ msg.sender is unbound; we compare the core bytes,
        // not the binding hash (the address is not computed here).
        assert_eq!(
            msg.sender.to_bytes(),
            member.public().to_bytes(),
            "получатель обязан узнать РЕАЛЬНОГО отправителя"
        );
    }
    // Different participants ⇒ different identities on output.
    let wa = seal_group_message(&secret, &alice, &dh, b"x");
    let wb = seal_group_message(&secret, &bob, &dh, b"x");
    let sa = open_group_message(&secret, &dh, &wa).unwrap().sender.hash();
    let sb = open_group_message(&secret, &dh, &wb).unwrap().sender.hash();
    assert_ne!(sa, sb);
}

#[test]
fn empty_and_large_payload_roundtrip() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    for payload in [&b""[..], &vec![0x42u8; 8192][..]] {
        let wire = seal_group_message(&secret, &m, &dh, payload);
        assert_eq!(
            open_group_message(&secret, &dh, &wire).unwrap().payload,
            payload
        );
    }
}

#[test]
fn non_member_wrong_psk_cannot_decrypt() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    let wire = seal_group_message(&secret, &m, &dh, b"members only");

    let outsider = GroupSecret::from_bytes(&[0x00u8; 64]).unwrap();
    assert!(matches!(
        open_group_message(&outsider, &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

// `cannot_impersonate_another_member` and `truncated_inner_rejected` (forgeries
// of a raw blob under a valid PSK) were moved to the `group.rs` unit tests
// (`aead_forge_tests`): after the S5 cutover the raw AEAD seal under the group
// key is reachable only via the private `aead_key` (the public `token()`
// was removed).

#[test]
fn tampered_ciphertext_rejected() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    let mut wire = seal_group_message(&secret, &m, &dh, b"payload");
    let n = wire.len();
    wire[n - 1] ^= 0x01;
    assert!(matches!(
        open_group_message(&secret, &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

#[test]
fn cross_group_replay_rejected() {
    let (secret, dh_a) = group_fixture();
    let other_owner = PrivateIdentity::generate();
    let dh_b = Destination::group_input(&other_owner.public(), "min", &["group", "other"])
        .unwrap()
        .hash;
    assert_ne!(dh_a, dh_b);

    let m = PrivateIdentity::generate();
    let wire = seal_group_message(&secret, &m, &dh_a, b"post for group A");
    // S5: dest_hash in the AEAD AAD ⇒ a cross-group replay is rejected at the AEAD layer
    // (before: at the signature; both bindings remain, AEAD fires first).
    assert!(
        matches!(
            open_group_message(&secret, &dh_b, &wire),
            Err(ChannelMsgError::Aead(_))
        ),
        "реплей сообщения в другую группу обязан быть отвергнут (dest_hash binding в AAD)"
    );
}
