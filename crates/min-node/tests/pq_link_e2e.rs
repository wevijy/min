// SPDX-License-Identifier: Apache-2.0
//! S6-A capstone: the whole PQ-Link pipeline in composition, deterministically
//! (no sockets/async). Proves that A1 (fragmenter) + A2 (guard +
//! cookie) + A3 (transcript-KDF) + A4a (PQ-LR/LP wire) + A4b (handshake
//! compute) fit together end-to-end: both sides derive an identical
//! session-base via a fragmented exchange with an anti-amplification cookie.
//!
//! Honest boundary: the real async node-loop wiring (dispatch hook in
//! transport recv, real sockets) = A4c; here — protocol logic on
//! real primitives via an in-memory byte exchange.

use min_identity::ADDRESS_LEN;
use std::time::Instant;

use min_crypto::cookie;
use min_identity::PrivateIdentity;
use min_node::pq_link::{build_pq_link_request, finish_pq_link, respond_pq_link};
use min_packet::link::{LinkProof, LinkRequest};
use min_transport::preauth_frag::PreauthFragmenter;
use min_transport::preauth_guard::{GuardOutcome, PreauthGuard};
use min_transport::transport::TransportAddr;

const HS_ID: [u8; 16] = [0x77; 16];
const COOKIE_SECRET: [u8; 32] = [0xC0; 32];
const RNS_MTU: usize = 500;

/// `TransportAddr` of the initiator, as the responder observes it (anti-amplification
/// cookie binding — R2: to the transport-observed source, not to the payload address).
fn initiator_addr() -> TransportAddr {
    TransportAddr::Ble([0x1A; ADDRESS_LEN])
}

/// Serialize addr to bytes for the cookie MAC (in reality — what the
/// responder actually sends the reply to).
fn addr_bytes(a: &TransportAddr) -> Vec<u8> {
    match a {
        TransportAddr::Ble(id) => id.to_vec(),
        TransportAddr::Tcp(s) => s.to_string().into_bytes(),
        TransportAddr::Udp { addr, scope_id } => {
            let mut v = addr.octets().to_vec();
            v.extend_from_slice(&scope_id.to_be_bytes());
            v
        }
    }
}

/// Run a set of fragments through the guard, return the assembled packet.
fn reassemble(
    guard: &mut PreauthGuard,
    frags: &[Vec<u8>],
    src: TransportAddr,
    now: Instant,
) -> Vec<u8> {
    let mut out = None;
    for f in frags {
        match guard.receive(f, src, now).expect("guard accept fragment") {
            GuardOutcome::Complete(p) => out = Some(p),
            GuardOutcome::Pending => {}
        }
    }
    out.expect("the packet was assembled in full")
}

#[test]
fn pq_link_full_pipeline_matching_base() {
    let now = Instant::now();
    let fr = PreauthFragmenter::new(RNS_MTU);
    let init_addr = initiator_addr();
    let init_src = addr_bytes(&init_addr);

    // ── Initiator: build PQ-LR ────────────────────────────────────────
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let lr_wire = built.lr.to_bytes();
    // PQ-LR is larger than the MTU ⇒ it really fragments (ML-KEM EK 1568B).
    assert!(lr_wire.len() > RNS_MTU, "the PQ-LR must exceed the MTU");

    // ── A2 anti-amplification: cookie round-trip BEFORE reassembly ──────────
    let ts = 1000u64;
    let issued = cookie::mint(&COOKIE_SECRET, &init_src, ts);
    // responder verifies the echoed cookie before committing the buffer
    assert!(
        cookie::verify(&COOKIE_SECRET, &init_src, &issued, ts, 5),
        "a valid cookie must pass"
    );
    // a spoofed-source cookie will neither be obtained nor forged
    assert!(!cookie::verify(&COOKIE_SECRET, b"spoofed", &issued, ts, 5));

    // ── A1 fragmentation LR → A2 guard reassembly at the responder ──────────
    let lr_frags = fr.fragment(HS_ID, &lr_wire);
    assert!(lr_frags.len() >= 4, "EK-LR ≈ 4 fragments at MTU 500");
    let mut resp_guard = PreauthGuard::new();
    let lr_bytes = reassemble(&mut resp_guard, &lr_frags, init_addr, now);
    assert_eq!(lr_bytes, lr_wire, "LR byte-for-byte after reassembly");
    let lr = LinkRequest::from_bytes(&lr_bytes).expect("parse LR");
    assert!(
        lr.initiator_mlkem_ek.is_some(),
        "the reassembled LR carries the EK"
    );

    // ── Responder: PQ-handshake compute → PQ-LP + base ──────────────────
    let (lp, resp_base) =
        respond_pq_link(&lr, &responder, min_packet::RNS_MTU).expect("respond_pq_link");
    let lp_wire = lp.to_bytes();
    assert!(
        lp_wire.len() > RNS_MTU,
        "the PQ-LP (CT 1568B) is also fragmented"
    );

    // ── A1 fragmentation LP → A2 guard reassembly at the initiator ───────────
    let lp_frags = fr.fragment(HS_ID, &lp_wire);
    let mut init_guard = PreauthGuard::new();
    let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
    let lp_bytes = reassemble(&mut init_guard, &lp_frags, resp_addr, now);
    let lp_parsed = LinkProof::from_bytes(&lp_bytes).expect("parse LP");
    assert!(
        lp_parsed.responder_mlkem_ct.is_some(),
        "the reassembled LP carries the CT"
    );

    // ── Initiator: verify signature-over-CT → finish → base ────────────────
    let init_base = finish_pq_link(built.pending, &lp_parsed).expect("finish_pq_link");

    // ── S6-A goal: both sides derived an identical quantum-resistant base ──
    assert_eq!(
        &init_base[..],
        &resp_base[..],
        "initiator and responder derive an identical 64B session-base"
    );
}

/// Tamper in a LP fragment (after reassembly yields a broken CT) ⇒ the signature-over-CT
/// will not match ⇒ finish rejects (integrity pre-auth is closed by Ed25519, not
/// by the reassembler).
#[test]
fn tampered_lp_fragment_rejected_at_finish() {
    let now = Instant::now();
    let fr = PreauthFragmenter::new(RNS_MTU);
    let responder = PrivateIdentity::generate();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder.public().to_bytes(),
        Some(Box::new(responder.mldsa_public_bytes())),
    );

    let lr = LinkRequest::from_bytes(&built.lr.to_bytes()).unwrap();
    let (lp, _) = respond_pq_link(&lr, &responder, min_packet::RNS_MTU).expect("respond");
    let mut lp_wire = lp.to_bytes();
    // S8c-6: the payload tail is now the ML-DSA-65 signature (3309B, the last
    // optional component of the wire order). Corrupting the last byte ⇒ ML-DSA
    // verify against the bound key will fail.
    let n = lp_wire.len();
    lp_wire[n - 1] ^= 0xFF;

    let lp_frags = fr.fragment(HS_ID, &lp_wire);
    let mut init_guard = PreauthGuard::new();
    let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
    let lp_bytes = reassemble(&mut init_guard, &lp_frags, resp_addr, now);
    let lp_parsed = LinkProof::from_bytes(&lp_bytes).expect("parse LP");
    // ML-DSA signature corrupted ⇒ verify against the bound ML-DSA pub does not pass.
    assert!(finish_pq_link(built.pending, &lp_parsed).is_none());
}
