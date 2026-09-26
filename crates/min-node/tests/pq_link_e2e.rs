// SPDX-License-Identifier: Apache-2.0
//! S6-A capstone: весь PQ-Link pipeline в композиции, детерминированно
//! (без сокетов/async). Доказывает, что A1 (фрагментер) + A2 (guard +
//! cookie) + A3 (transcript-KDF) + A4a (PQ-LR/LP wire) + A4b (handshake
//! compute) складываются end-to-end: обе стороны выводят идентичный
//! session-base через фрагментированный обмен с анти-amplification cookie.
//!
//! Honest-boundary: реальная async node-loop проводка (dispatch-hook в
//! transport recv, реальные сокеты) = A4c; здесь — протокол-логика на
//! реальных примитивах через in-memory обмен байтами.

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

/// `TransportAddr` инициатора, как его наблюдает responder (anti-amplification
/// привязка cookie — R2: к transport-observed source, не к payload-addr).
fn initiator_addr() -> TransportAddr {
    TransportAddr::Ble([0x1A; ADDRESS_LEN])
}

/// Сериализовать addr в байты для cookie-MAC (в реале — то, по чему
/// responder реально шлёт ответ).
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

/// Прогнать набор фрагментов через guard, вернуть собранный пакет.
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
    out.expect("пакет собран целиком")
}

#[test]
fn pq_link_full_pipeline_matching_base() {
    let now = Instant::now();
    let fr = PreauthFragmenter::new(RNS_MTU);
    let init_addr = initiator_addr();
    let init_src = addr_bytes(&init_addr);

    // ── Initiator: строим PQ-LR ────────────────────────────────────────
    let responder = PrivateIdentity::generate();
    let responder_lt_pub = responder.public().to_bytes();
    let built = build_pq_link_request(
        [0x42; ADDRESS_LEN],
        responder_lt_pub,
        Some(Box::new(responder.mldsa_public_bytes())),
    );
    let lr_wire = built.lr.to_bytes();
    // PQ-LR крупнее MTU ⇒ реально фрагментируется (ML-KEM EK 1568B).
    assert!(lr_wire.len() > RNS_MTU, "PQ-LR должен превышать MTU");

    // ── A2 anti-amplification: cookie round-trip ДО reassembly ──────────
    let ts = 1000u64;
    let issued = cookie::mint(&COOKIE_SECRET, &init_src, ts);
    // responder верифицирует эхо-нутый cookie перед тем как коммитить буфер
    assert!(
        cookie::verify(&COOKIE_SECRET, &init_src, &issued, ts, 5),
        "валидный cookie должен пройти"
    );
    // спуфнутый источник cookie не получит/не подделает
    assert!(!cookie::verify(&COOKIE_SECRET, b"spoofed", &issued, ts, 5));

    // ── A1 фрагментация LR → A2 guard reassembly у responder'а ──────────
    let lr_frags = fr.fragment(HS_ID, &lr_wire);
    assert!(lr_frags.len() >= 4, "EK-LR ≈ 4 фрага при MTU 500");
    let mut resp_guard = PreauthGuard::new();
    let lr_bytes = reassemble(&mut resp_guard, &lr_frags, init_addr, now);
    assert_eq!(lr_bytes, lr_wire, "LR байт-в-байт после reassembly");
    let lr = LinkRequest::from_bytes(&lr_bytes).expect("parse LR");
    assert!(lr.initiator_mlkem_ek.is_some(), "reassembled LR несёт EK");

    // ── Responder: PQ-handshake compute → PQ-LP + base ──────────────────
    let (lp, resp_base) = respond_pq_link(&lr, &responder).expect("respond_pq_link");
    let lp_wire = lp.to_bytes();
    assert!(
        lp_wire.len() > RNS_MTU,
        "PQ-LP (CT 1568B) тоже фрагментируется"
    );

    // ── A1 фрагментация LP → A2 guard reassembly у инициатора ───────────
    let lp_frags = fr.fragment(HS_ID, &lp_wire);
    let mut init_guard = PreauthGuard::new();
    let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
    let lp_bytes = reassemble(&mut init_guard, &lp_frags, resp_addr, now);
    let lp_parsed = LinkProof::from_bytes(&lp_bytes).expect("parse LP");
    assert!(
        lp_parsed.responder_mlkem_ct.is_some(),
        "reassembled LP несёт CT"
    );

    // ── Initiator: verify-подпись-над-CT → finish → base ────────────────
    let init_base = finish_pq_link(built.pending, &lp_parsed).expect("finish_pq_link");

    // ── Цель S6-A: обе стороны вывели идентичный quantum-resistant base ──
    assert_eq!(
        &init_base[..],
        &resp_base[..],
        "initiator и responder выводят идентичный 64B session-base"
    );
}

/// Tamper во фрагменте LP (после reassembly даёт битый CT) ⇒ подпись-над-CT
/// не сойдётся ⇒ finish отвергает (integrity pre-auth закрыт Ed25519, не
/// reassembler'ом).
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
    let (lp, _) = respond_pq_link(&lr, &responder).expect("respond");
    let mut lp_wire = lp.to_bytes();
    // S8c-6: хвост payload'а теперь = ML-DSA-65 подпись (3309B, последний
    // опциональный компонент wire-порядка). Порча последнего байта ⇒ ML-DSA
    // verify против bound-ключа провалится.
    let n = lp_wire.len();
    lp_wire[n - 1] ^= 0xFF;

    let lp_frags = fr.fragment(HS_ID, &lp_wire);
    let mut init_guard = PreauthGuard::new();
    let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
    let lp_bytes = reassemble(&mut init_guard, &lp_frags, resp_addr, now);
    let lp_parsed = LinkProof::from_bytes(&lp_bytes).expect("parse LP");
    // ML-DSA подпись испорчена ⇒ verify против bound ML-DSA pub не проходит.
    assert!(finish_pq_link(built.pending, &lp_parsed).is_none());
}
