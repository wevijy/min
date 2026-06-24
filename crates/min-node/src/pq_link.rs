//! PQ-Link handshake compute (S6-A4b) — чистые функции, зеркало
//! classical [`crate::link_initiator`] / [`crate::handlers::
//! handle_incoming_link_request`], но session-key = hybrid X25519+ML-KEM-1024.
//!
//! Чистый маппинг на pqxdh (advisor-checkpoint S6-A): LR-поля
//! `(initiator_x25519_pub, initiator_mlkem_ek)` = `pqxdh::InitiatorBundle`;
//! LP-поля `(responder_x25519_pub, responder_mlkem_ct)` =
//! `pqxdh::ResponderResponse`. X25519 НЕ дублируется — он внутри pqxdh
//! (`X25519_ss` гибрида = DH этих самых эфемералов).
//!
//! Session-key (advisor R3/R4): `pqxdh` выдаёт 32B hybrid под
//! transcript-context `link_handshake_context(link_id, suite_tag, lr_wire)`
//! (крипто-привязка KEM-обмена к ЭТОМУ Link); 32B расширяется HKDF'ом в 64B
//! base под существующий [`LinkSession::derived_key`]. CT аутентифицируется
//! Ed25519-подписью LP над `signed_data_for_proof_pq` (целостность PQ-половины
//! — link_id её НЕ покрывает).
//!
//! Async-проводка (фрагментация A1 + guard A2 + cookie round-trip + dispatch
//! + suite-tag cutover) = A4c; здесь — только crypto-compute.

use min_crypto::suite::SUITE_TAG_XCHACHA_PQ_HYBRID;
use min_identity::{PrivateIdentity, PublicIdentity};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof_pq, LinkProof, LinkRequest,
    MODE_AES256_CBC, RNS_MTU,
};
use min_ratchet::pqxdh::{
    initiator_finish, initiator_start, link_handshake_context, responder_complete,
    InitiatorBundle, InitiatorEphemeral, ResponderResponse,
};
use zeroize::Zeroizing;

/// Pending-инициированный PQ-Link: ждём PQ-`LRPROOF` (`link_id`-match).
pub struct PqPendingLink {
    /// `compute_link_id(lr)` — ожидаемый id.
    pub expected_link_id: [u8; 16],
    /// pqxdh-эфемерал инициатора (X25519-priv + ML-KEM-dk); `finish`
    /// потребляет его по значению.
    pub ephemeral: InitiatorEphemeral,
    /// Long-term 64B pub пира (x25519‖ed25519) для verify LP-подписи.
    pub responder_long_term_pub: [u8; 64],
    /// Кому инициируем.
    pub dest_hash: [u8; 16],
    /// Байт-точный wire-образ нашего LR — для transcript-context на finish
    /// (обе стороны хэшируют идентичный LR-wire).
    pub lr_wire: Vec<u8>,
}

/// Результат [`build_pq_link_request`].
pub struct BuiltPqLinkRequest {
    pub lr: LinkRequest,
    pub pending: PqPendingLink,
}

/// Расширить 32B hybrid-секрет pqxdh в 64B Link session-base (HKDF-SHA256).
/// 64B нужны под существующий `LinkSession::derived_key: [u8; 64]`; из base
/// S4-слой выводит 32B XChaCha-ключ.
fn pq_session_base(hybrid: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let v = min_crypto::hkdf_kdf::derive(hybrid, None, b"min-link-pq-base-v1", 64);
    let mut base = Zeroizing::new([0u8; 64]);
    base.copy_from_slice(&v);
    base
}

/// Инициатор шаги 1-2: pqxdh-эфемерал + PQ-`LinkRequest` к `dest_hash`.
/// `initiator_x25519_pub` = pqxdh-bundle X25519; `initiator_ed25519_pub` =
/// независимый эфемерал (только для link_id-binding — инициатор не подписывает).
pub fn build_pq_link_request(
    dest_hash: [u8; 16],
    responder_long_term_pub: [u8; 64],
) -> BuiltPqLinkRequest {
    let (ephemeral, bundle) = initiator_start();
    // Эфемерный Ed25519 для поля initiator_ed25519_pub (link_id-binding).
    let ed_eph = PrivateIdentity::generate();
    let mut initiator_ed25519_pub = [0u8; 32];
    initiator_ed25519_pub.copy_from_slice(&ed_eph.public().to_bytes()[32..]);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: bundle.x25519_pub,
        initiator_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        restore_marker: None,
        initiator_mlkem_ek: Some(Box::new(bundle.mlkem_ek)),
    };
    let expected_link_id = compute_link_id(&lr);
    let lr_wire = lr.to_bytes();
    BuiltPqLinkRequest {
        lr,
        pending: PqPendingLink {
            expected_link_id,
            ephemeral,
            responder_long_term_pub,
            dest_hash,
            lr_wire,
        },
    }
}

/// Responder: по PQ-LR построить PQ-LP (CT + подпись над CT) и вывести 64B
/// Link session-base. `None` — LR без ML-KEM EK (PQ-incapable, fail-closed)
/// либо KEM-decode упал. Адресацию/registry проверяет caller (A4c).
pub fn respond_pq_link(
    lr: &LinkRequest,
    me: &PrivateIdentity,
) -> Option<(LinkProof, Zeroizing<[u8; 64]>)> {
    let ek = lr.initiator_mlkem_ek.as_ref()?; // fail-closed: нет PQ ⇒ нет Link
    let link_id = compute_link_id(lr);
    let bundle = InitiatorBundle {
        x25519_pub: lr.initiator_x25519_pub,
        mlkem_ek: **ek,
    };
    let context = link_handshake_context(&link_id, SUITE_TAG_XCHACHA_PQ_HYBRID, &lr.to_bytes());
    let (hybrid, response) = responder_complete(&bundle, &context).ok()?;
    let base = pq_session_base(&hybrid);

    let my_long_term_pub = me.public().to_bytes();
    let mut my_long_term_ed25519_pub = [0u8; 32];
    my_long_term_ed25519_pub.copy_from_slice(&my_long_term_pub[32..]);
    let signalling = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
    let signed = signed_data_for_proof_pq(
        &link_id,
        &response.x25519_pub,
        &my_long_term_ed25519_pub,
        Some(&signalling),
        &response.mlkem_ct,
    );
    let signature = me.sign(&signed);
    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: response.x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: Some(Box::new(response.mlkem_ct)),
    };
    Some((lp, base))
}

/// Инициатор шаги 4-5: verify PQ-LP-подписи (над CT) + `initiator_finish` →
/// 64B Link session-base. `None` — чужой link_id / нет CT / нет signalling /
/// подпись невалидна / KEM-decap упал. Потребляет `pending` (move pqxdh-эфемерала).
pub fn finish_pq_link(pending: PqPendingLink, lp: &LinkProof) -> Option<Zeroizing<[u8; 64]>> {
    if lp.link_id != pending.expected_link_id {
        return None;
    }
    let signalling = lp.signalling?;
    let ct = lp.responder_mlkem_ct.as_ref()?; // fail-closed: PQ-LP обязан нести CT
    let mut responder_ed25519_pub = [0u8; 32];
    responder_ed25519_pub.copy_from_slice(&pending.responder_long_term_pub[32..]);

    let signed = signed_data_for_proof_pq(
        &pending.expected_link_id,
        &lp.responder_x25519_pub,
        &responder_ed25519_pub,
        Some(&signalling),
        ct,
    );
    let responder_pub = PublicIdentity::from_bytes(&pending.responder_long_term_pub).ok()?;
    if !responder_pub.verify(&signed, &lp.signature) {
        return None;
    }
    let response = ResponderResponse {
        x25519_pub: lp.responder_x25519_pub,
        mlkem_ct: **ct,
    };
    let context = link_handshake_context(
        &pending.expected_link_id,
        SUITE_TAG_XCHACHA_PQ_HYBRID,
        &pending.lr_wire,
    );
    let hybrid = initiator_finish(pending.ephemeral, &response, &context).ok()?;
    Some(pq_session_base(&hybrid))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Полный PQ-handshake: build → respond → finish ⇒ обе стороны выводят
    /// идентичный 64B session-base.
    #[test]
    fn pq_handshake_roundtrip_matching_base() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built = build_pq_link_request([0x42; 16], responder_lt_pub);

        let (lp, resp_base) = respond_pq_link(&built.lr, &responder).expect("respond");
        let init_base = finish_pq_link(built.pending, &lp).expect("finish");
        assert_eq!(&init_base[..], &resp_base[..], "session-base должен совпасть");
    }

    /// Подпись над CT: tamper в CT ⇒ initiator verify падает ⇒ None.
    #[test]
    fn tampered_ct_fails_signature() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built = build_pq_link_request([0x42; 16], responder_lt_pub);
        let (mut lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        // портим CT — подпись над signed_data_for_proof_pq не сойдётся
        if let Some(ct) = lp.responder_mlkem_ct.as_mut() {
            ct[0] ^= 0xFF;
        }
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// Чужой responder long-term key ⇒ verify падает ⇒ None.
    #[test]
    fn wrong_responder_identity_rejected() {
        let responder = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        // pending ждёт ATTACKER'а, а LP подписан RESPONDER'ом
        let built = build_pq_link_request([0x42; 16], attacker.public().to_bytes());
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// Non-PQ LR (без ML-KEM EK) ⇒ respond fail-closed (None).
    #[test]
    fn non_pq_lr_rejected_fail_closed() {
        let responder = PrivateIdentity::generate();
        let mut built = build_pq_link_request([0x42; 16], responder.public().to_bytes());
        built.lr.initiator_mlkem_ek = None; // classical LR
        assert!(respond_pq_link(&built.lr, &responder).is_none());
    }

    /// Splice: LP от handshake-A нельзя применить к pending-B (link_id-mismatch).
    #[test]
    fn lp_link_id_mismatch_rejected() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built_a = build_pq_link_request([0x11; 16], responder_lt_pub);
        let built_b = build_pq_link_request([0x22; 16], responder_lt_pub);
        let (lp_a, _) = respond_pq_link(&built_a.lr, &responder).expect("respond A");
        // pending B + LP A ⇒ link_id не совпадёт
        assert!(finish_pq_link(built_b.pending, &lp_a).is_none());
    }
}
