// SPDX-License-Identifier: Apache-2.0
//! Integration test: the full chain of Step 2d **without the network layer**.
//!
//! Alice builds LXMF → seals it under the pair with Bob → DataPacket → wire bytes.
//! Bob parses the wire bytes → DataPacket → opens it under the pair → parses LXMF →
//! verify Ed25519. Since TASK-170 §8 a single packet opens only under a pair;
//! the pair itself is a fixture seed here.
//!
//! This covers all cryptographic and wire-format layers of Step 2 without depending
//! on the forwarding behaviour of an external rnsd relay (a separate story for Step 3).

use min_crypto::pair_envelope::{self, PairEnvelopeError, PAIR_SEED_LEN};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_lxmf::{build as lxmf_build, parse as lxmf_parse, verify as lxmf_verify};
use min_packet::DataPacket;

const LXMF_APP: &str = "lxmf";
const LXMF_ASPECT: &str = "delivery";
/// The pair Alice and Bob share in these scenes.
const PAIR_SEED: [u8; PAIR_SEED_LEN] = [0x5E; PAIR_SEED_LEN];

fn encrypt(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    pair_envelope::seal(recipient, &PAIR_SEED, plaintext)
}

fn decrypt(me: &PrivateIdentity, envelope: &[u8]) -> Result<Vec<u8>, PairEnvelopeError> {
    pair_envelope::open(me, envelope, |_| Some(PAIR_SEED.into())).map(|o| o.plaintext)
}

#[test]
fn alice_to_bob_full_stack() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    let bob_dest = Destination::single_input(&bob.public(), LXMF_APP, &[LXMF_ASPECT]).unwrap();

    // -- Alice side --
    let timestamp = 1_700_000_001.5;
    let content = "Привет, Bob! From Alice через полный стек.".as_bytes();
    let lxmf_bytes = lxmf_build(&alice, bob_dest.hash, timestamp, content);

    let envelope = encrypt(&bob.public(), &lxmf_bytes);
    let packet = DataPacket::new(bob_dest.hash, envelope, 0x00);
    let wire = packet.to_bytes();

    // -- Bob side --
    let parsed_packet = DataPacket::from_bytes(&wire).expect("parse DataPacket");
    assert_eq!(
        parsed_packet.target,
        min_packet::DataTarget::Single(bob_dest.hash)
    );

    let lxmf_bytes_decoded = decrypt(&bob, &parsed_packet.encrypted_token).expect("decrypt");
    assert_eq!(lxmf_bytes_decoded, lxmf_bytes);

    let msg = lxmf_parse(&lxmf_bytes_decoded).expect("lxmf parse");
    assert_eq!(msg.destination_hash, bob_dest.hash);
    // source_hash = the sender's delivery dest (python-LXMF compat), not the identity hash.
    assert_eq!(
        msg.source_hash,
        Destination::single_input(&alice.public(), LXMF_APP, &[LXMF_ASPECT])
            .unwrap()
            .hash,
    );
    assert_eq!(msg.content, content);
    assert!((msg.timestamp - timestamp).abs() < 1e-6);

    // Verify needs to know the source public key — in real life Bob would get it
    // from an earlier accepted announce and store it in PathTable. Here we pass it directly.
    lxmf_verify(&msg, &alice.public(), &lxmf_bytes_decoded).expect("verify Ed25519");
}

#[test]
fn bob_replies_to_alice_full_stack() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    let alice_dest = Destination::single_input(&alice.public(), LXMF_APP, &[LXMF_ASPECT]).unwrap();

    // -- Bob side --
    let timestamp = 1_700_000_002.0;
    let content = "Reply from Bob".as_bytes();
    let lxmf_bytes = lxmf_build(&bob, alice_dest.hash, timestamp, content);
    let envelope = encrypt(&alice.public(), &lxmf_bytes);
    let packet = DataPacket::new(alice_dest.hash, envelope, 0x00);
    let wire = packet.to_bytes();

    // -- Alice side --
    let parsed_packet = DataPacket::from_bytes(&wire).unwrap();
    let lxmf_bytes_decoded = decrypt(&alice, &parsed_packet.encrypted_token).unwrap();
    let msg = lxmf_parse(&lxmf_bytes_decoded).unwrap();
    assert_eq!(msg.content, content);
    lxmf_verify(&msg, &bob.public(), &lxmf_bytes_decoded).unwrap();
}

#[test]
fn tampered_ciphertext_is_caught() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), LXMF_APP, &[LXMF_ASPECT]).unwrap();

    let lxmf_bytes = lxmf_build(&alice, bob_dest.hash, 1.0, b"sensitive");
    let mut envelope = encrypt(&bob.public(), &lxmf_bytes);
    envelope[50] ^= 0x01;
    let packet = DataPacket::new(bob_dest.hash, envelope, 0x00);
    let wire = packet.to_bytes();
    let parsed = DataPacket::from_bytes(&wire).unwrap();
    assert!(decrypt(&bob, &parsed.encrypted_token).is_err());
}

#[test]
fn wrong_recipient_cannot_decrypt() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let eve = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), LXMF_APP, &[LXMF_ASPECT]).unwrap();

    let lxmf_bytes = lxmf_build(&alice, bob_dest.hash, 1.0, b"only for bob");
    let envelope = encrypt(&bob.public(), &lxmf_bytes);
    let packet = DataPacket::new(bob_dest.hash, envelope, 0x00);
    let wire = packet.to_bytes();
    let parsed = DataPacket::from_bytes(&wire).unwrap();
    assert!(decrypt(&eve, &parsed.encrypted_token).is_err());
}
