// SPDX-License-Identifier: Apache-2.0
//! The handshake against the shared corpus and in both RX-label orders.

use std::collections::VecDeque;

use min_identity::PrivateIdentity;

use super::*;
use crate::ble::auth::{sig_payload, NONCE_LEN, PUB_LEN, SIG_DOMAIN, SIG_LEN};
use crate::ble::profile;

/// The corpus the Kotlin side reads too (`BleHandshakeVectorsTest`).
const VECTORS: &str = include_str!("../handshake_vectors.txt");

fn value(key: &str) -> &'static str {
    let mut found = VECTORS
        .lines()
        .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='));
    let v = found
        .next()
        .unwrap_or_else(|| panic!("no `{key}=` in the corpus"));
    assert!(found.next().is_none(), "`{key}=` twice in the corpus");
    v
}

fn values(key: &str) -> Vec<&'static str> {
    VECTORS
        .lines()
        .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .collect()
}

fn bytes(key: &str) -> Vec<u8> {
    hex::decode(value(key)).unwrap_or_else(|e| panic!("`{key}` is not hex: {e}"))
}

fn arr<const N: usize>(key: &str) -> [u8; N] {
    <[u8; N]>::try_from(bytes(key)).unwrap_or_else(|_| panic!("`{key}` is not {N} B"))
}

fn uuid(key: &str) -> u128 {
    u128::from_str_radix(&value(key).replace('-', ""), 16).expect("uuid")
}

/// Replays fixed nonces and signs with a pair from fixed seeds, so a run
/// reproduces the corpus byte for byte (Ed25519 is deterministic).
struct FixedCrypto {
    nonces: VecDeque<[u8; NONCE_LEN]>,
    seed: u8,
}

impl FixedCrypto {
    fn new(seed: u8, nonces: &[[u8; NONCE_LEN]]) -> Self {
        Self {
            nonces: nonces.iter().copied().collect(),
            seed,
        }
    }
}

fn seeded_sign(seed: u8, nonce: &[u8; NONCE_LEN]) -> EphemeralSignature {
    let id = PrivateIdentity::from_seeds([seed; 32], [seed.wrapping_add(1); 32]);
    let public = id.public();
    let ed_pub = public.sign_pub_bytes();
    let x25519_pub = public.encryption_pub_bytes();
    let sig = id.sign(&sig_payload(&ed_pub, &x25519_pub, nonce));
    EphemeralSignature {
        ed_pub,
        x25519_pub,
        sig,
    }
}

impl HandshakeCrypto for FixedCrypto {
    fn nonce(&mut self) -> [u8; NONCE_LEN] {
        self.nonces.pop_front().expect("the test ran out of nonces")
    }

    fn sign(&mut self, nonce: &[u8; NONCE_LEN]) -> EphemeralSignature {
        seeded_sign(self.seed, nonce)
    }
}

const PERIPHERAL_SEED: u8 = 0x11;
const CENTRAL_SEED: u8 = 0x21;

fn central_crypto() -> FixedCrypto {
    FixedCrypto::new(CENTRAL_SEED, &[arr("nonce.central")])
}

fn peripheral_crypto() -> FixedCrypto {
    FixedCrypto::new(PERIPHERAL_SEED, &[arr("nonce.peripheral")])
}

fn label() -> Label {
    arr("label")
}

#[test]
fn the_profile_matches_the_corpus() {
    assert_eq!(uuid("uuid.service"), profile::SERVICE_UUID);
    assert_eq!(uuid("uuid.tx"), profile::TX_CHAR_UUID);
    assert_eq!(uuid("uuid.rx"), profile::RX_CHAR_UUID);
    assert_eq!(uuid("uuid.identity"), profile::IDENTITY_CHAR_UUID);
    assert_eq!(
        uuid("uuid.auth_challenge"),
        profile::AUTH_CHALLENGE_CHAR_UUID
    );
    assert_eq!(uuid("uuid.auth_response"), profile::AUTH_RESPONSE_CHAR_UUID);
    assert_eq!(
        uuid("uuid.auth_peer_response"),
        profile::AUTH_PEER_RESPONSE_CHAR_UUID
    );
    assert_eq!(uuid("uuid.cccd"), profile::CCCD_UUID);
    let len = |k: &str| value(k).parse::<usize>().expect("a length");
    assert_eq!(len("len.label"), profile::LABEL_LEN);
    assert_eq!(len("len.nonce"), NONCE_LEN);
    assert_eq!(len("len.sig"), SIG_LEN);
    assert_eq!(len("len.pub"), PUB_LEN);
    assert_eq!(len("len.proof"), PROOF_LEN);
    assert_eq!(len("len.response"), COMBINED_RESPONSE_LEN);
    assert_eq!(bytes("sig.domain"), SIG_DOMAIN);
}

#[test]
fn the_corpus_signatures_are_real_and_ours() {
    let response = bytes("response");
    let proof = bytes("proof");
    let theirs = EphemeralSignature::from_proof(&response).unwrap();
    let ours = EphemeralSignature::from_proof(&proof).unwrap();
    let n_c: [u8; NONCE_LEN] = arr("nonce.central");
    let n_p: [u8; NONCE_LEN] = arr("nonce.peripheral");
    assert_eq!(
        auth::verify(&theirs.ed_pub, &theirs.x25519_pub, &n_c, &theirs.sig),
        Ok(true)
    );
    assert_eq!(
        auth::verify(&ours.ed_pub, &ours.x25519_pub, &n_p, &ours.sig),
        Ok(true)
    );
    assert_eq!(&response[PROOF_LEN..], &n_p);
    assert_eq!(theirs, seeded_sign(PERIPHERAL_SEED, &n_c));
    assert_eq!(ours, seeded_sign(CENTRAL_SEED, &n_p));
}

/// The two machines in the corpus's transcript produce the corpus's bytes.
#[test]
fn a_full_exchange_reproduces_the_corpus() {
    let mut c_crypto = central_crypto();
    let mut p_crypto = peripheral_crypto();
    let mut p = PeripheralHandshake::new(label());
    let (mut c, nonce) = CentralHandshake::start(&label(), &mut c_crypto).unwrap();
    assert_eq!(nonce.to_vec(), bytes("nonce.central"));
    assert_eq!(p.on_rx_write(&label()), RxWrite::Label);
    let response = p.on_challenge(&nonce, &mut p_crypto).unwrap();
    assert_eq!(response.to_vec(), bytes("response"));
    let proof = c.on_response(&response, &mut c_crypto).unwrap();
    assert_eq!(proof.to_vec(), bytes("proof"));
    assert_eq!(c.authed_label(), Some(label()));
    p.on_peer_proof(&proof).unwrap();
    assert!(p.is_authed());
    assert_eq!(p.on_rx_write(&[1, 2, 3]), RxWrite::Data(label()));
}

/// One transcript line: `order:step,step,…:outcome,outcome,…`.
fn run_transcript(steps: &str) -> Vec<String> {
    let mut c_crypto = central_crypto();
    let mut p_crypto = peripheral_crypto();
    let mut p = PeripheralHandshake::new(label());
    let (mut c, nonce) = CentralHandshake::start(&label(), &mut c_crypto).unwrap();
    let mut response = None;
    let mut proof = None;
    let mut out = Vec::new();
    for step in steps.split(',') {
        let outcome = match step {
            "rx_label" => p.on_rx_write(&label()).to_string(),
            "challenge" => match p.on_challenge(&nonce, &mut p_crypto) {
                Ok(r) => {
                    response = Some(r);
                    "respond".to_string()
                }
                Err(_) => "reject".to_string(),
            },
            "peer_proof" => {
                let r = response.expect("transcript: proof before a response");
                let pr = *proof.get_or_insert_with(|| c.on_response(&r, &mut c_crypto).unwrap());
                match p.on_peer_proof(&pr) {
                    Ok(()) => "authed".to_string(),
                    Err(_) => "reject".to_string(),
                }
            }
            "rx_data" => p.on_rx_write(&[0u8; 7]).to_string(),
            "rx_data_label_len" => p.on_rx_write(&[0u8; profile::LABEL_LEN]).to_string(),
            other => panic!("unknown step `{other}`"),
        };
        out.push(outcome);
    }
    out
}

/// TASK-461: the desktop peripheral passes both orders of the RX label; the
/// lines are shared with the Kotlin test, which runs the Android machine
/// over the ones it passes today.
#[test]
fn both_label_orders_reach_authed_on_the_desktop_peripheral() {
    let lines = values("transcript");
    assert_eq!(lines.len(), 3, "the corpus lost a transcript");
    for line in lines {
        let mut parts = line.split(':');
        let (name, steps, expect) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let got = run_transcript(steps).join(",");
        assert_eq!(got, expect, "transcript `{name}`");
    }
}

#[test]
fn data_before_authed_is_dropped_and_a_second_label_is_data() {
    let mut p = PeripheralHandshake::new(label());
    assert_eq!(p.on_rx_write(&[9u8; 30]), RxWrite::DropPreAuth);
    assert_eq!(p.on_rx_write(&label()), RxWrite::Label);
    assert_eq!(p.on_rx_write(&label()), RxWrite::DropPreAuth);
}

#[test]
fn a_tampered_response_fails_the_central() {
    let mut c_crypto = central_crypto();
    let (mut c, _) = CentralHandshake::start(&label(), &mut c_crypto).unwrap();
    let mut response = bytes("response");
    response[3] ^= 0x80;
    assert_eq!(
        c.on_response(&response, &mut c_crypto),
        Err(HandshakeError::BadSignature)
    );
    assert_eq!(c.authed_label(), None);
    // Failed is final: the genuine response no longer passes.
    assert!(matches!(
        c.on_response(&bytes("response"), &mut c_crypto),
        Err(HandshakeError::OutOfOrder { .. })
    ));
}

#[test]
fn widths_are_checked_at_every_step() {
    let mut crypto = central_crypto();
    assert_eq!(
        CentralHandshake::start(&[0u8; 16], &mut crypto).unwrap_err(),
        HandshakeError::LabelLen { got: 16 }
    );
    let (mut c, _) = CentralHandshake::start(&label(), &mut crypto).unwrap();
    assert_eq!(
        c.on_response(&[0u8; 128], &mut crypto),
        Err(HandshakeError::ResponseLen { got: 128 })
    );
    let mut p = PeripheralHandshake::new(label());
    assert_eq!(
        p.on_challenge(&[0u8; 31], &mut peripheral_crypto()),
        Err(HandshakeError::NonceLen { got: 31 })
    );
    let mut p = PeripheralHandshake::new(label());
    p.on_challenge(&[0u8; 32], &mut peripheral_crypto())
        .unwrap();
    assert_eq!(
        p.on_peer_proof(&[0u8; 127]),
        Err(HandshakeError::ProofLen { got: 127 })
    );
    assert!(!p.is_authed());
}

/// `SEC-BLE-SYMMETRIC-AUTH`: a proof by the wrong pair, or over the wrong
/// nonce, does not authenticate the central.
#[test]
fn a_proof_over_another_nonce_is_refused() {
    let mut p = PeripheralHandshake::new(label());
    p.on_challenge(&[0u8; 32], &mut peripheral_crypto())
        .unwrap();
    let wrong = seeded_sign(CENTRAL_SEED, &[0xEE; NONCE_LEN]).to_proof();
    assert_eq!(p.on_peer_proof(&wrong), Err(HandshakeError::BadSignature));
    assert!(!p.is_authed());
    assert_eq!(p.on_rx_write(&[1, 2, 3]), RxWrite::DropPreAuth);
}

#[test]
fn a_second_challenge_does_not_restart_the_handshake() {
    let mut p = PeripheralHandshake::new(label());
    p.on_challenge(&[0u8; 32], &mut peripheral_crypto())
        .unwrap();
    assert!(matches!(
        p.on_challenge(&[0u8; 32], &mut peripheral_crypto()),
        Err(HandshakeError::OutOfOrder {
            step: "challenge",
            state: "AwaitingPeerProof"
        })
    ));
}

/// The production crypto signs with a fresh pair every time.
#[test]
fn system_crypto_signs_with_one_off_pairs() {
    let mut crypto = SystemCrypto;
    let n = crypto.nonce();
    let a = crypto.sign(&n);
    let b = crypto.sign(&n);
    assert_ne!(a.ed_pub, b.ed_pub);
    assert_eq!(auth::verify(&a.ed_pub, &a.x25519_pub, &n, &a.sig), Ok(true));
}
