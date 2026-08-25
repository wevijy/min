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
//!
//! # ⚠️ Этот модуль НЕ на автопути (`PKT-F4`, решение 2026-07-31)
//!
//! Единственный отправитель [`crate::events::NodeCommand::InitiatePqLink`] —
//! тест; автоматический путь (secure-establish, подтяжка бандла) строит
//! классический [`crate::link_initiator::build_direct_link_request`]. Значит
//! **живой handshake сегодня аутентифицируется классикой** (Ed25519-подпись
//! LP + Ed25519 в MLS identity-binding), а ML-DSA-65 проверяется только на
//! СТАТИКЕ — визитка и PQ-бандл. Код здесь реализован, покрыт тестами и
//! сохранён намеренно; см. `docs/memo-pq-link-unwired.md` (цена проводки:
//! handshake ×33 по байтам, изменение wire-формата pre-auth фрагментов).
//!
//! Оговорка, без которой формулировка снова станет ложью: opt-in PQ-Link —
//! **не режим безопасности**. Пока классический путь включён, активный
//! противник просто ведёт обмен по нему; ценность появляется только когда
//! PQ-Link станет обязательным и fail-closed.

use min_crypto::suite::SUITE_TAG_XCHACHA_PQ_HYBRID;
use min_identity::ADDRESS_LEN;
use min_identity::{mldsa_verify, PrivateIdentity, PublicIdentity, ML_DSA_65_PUB_LEN};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof_pq, LinkProof, LinkRequest,
    MODE_AES256_CBC, RNS_MTU,
};
use min_packet::LINK_ID_LEN;
use min_ratchet::pqxdh::{
    initiator_finish, initiator_start, link_handshake_context, responder_complete, InitiatorBundle,
    InitiatorEphemeral, ResponderResponse,
};
use zeroize::Zeroizing;

/// Pending-инициированный PQ-Link: ждём PQ-`LRPROOF` (`link_id`-match).
pub struct PqPendingLink {
    /// `compute_link_id(lr)` — ожидаемый id.
    pub expected_link_id: [u8; 16],
    /// pqxdh-эфемерал инициатора (X25519-priv + ML-KEM-dk); `finish`
    /// потребляет его по значению.
    pub ephemeral: InitiatorEphemeral,
    /// Long-term 64B pub пира (x25519‖ed25519) для verify Ed25519 LP-подписи.
    pub responder_long_term_pub: [u8; 64],
    /// S8c-6: bound ML-DSA-65 pub пира (1952B) — вшит в его dest_hash через
    /// S8c-биндинг; берётся инициатором из ЛОКАЛЬНЫХ данных, не из LP.
    /// `Some(_)` ⇒ `finish_pq_link` ОБЯЗАН проверить ML-DSA подпись LP против
    /// этого ключа (fail-closed: нет валидной PQ-подписи ⇒ нет сессии); `None`
    /// ⇒ classical-only verify (pre-bind/тест-режим, downgrade невозможен —
    /// решение локальное на доверенных данных, не атакуемо с wire).
    ///
    /// **Резолва из path-table сегодня НЕТ** (`PKT-F4`): единственный, кто
    /// заполняет это поле, — тест, поэтому в реальных прогонах оно всегда
    /// `None`, а ветка ML-DSA-verify в `finish_pq_link` не исполняется. Прежний
    /// текст «резолвится инициатором из path-table/announce» описывал
    /// намерение, а не код.
    pub responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
    /// Кому инициируем.
    pub dest_hash: [u8; ADDRESS_LEN],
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
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
    responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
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
            responder_mldsa_pub,
            dest_hash,
            lr_wire,
        },
    }
}

/// S6-A4c restore-leg (P2-1/R6): вариант [`build_pq_link_request`] с
/// persisted-state `restore_marker` — несёт И свежий ML-KEM EK, И marker
/// для MLS-resume без BUNDLE. Restore PQ-Link = свежий X25519+ML-KEM
/// handshake (P0-A инвариант: никогда не reattach старый key) + marker как
/// post-LP-семантика (не trust-anchor; не contributes в link_id, mirror
/// classical). Responder реассемблит как обычный PQ-LR; marker резолвится
/// тем же `resolve_restore_marker`-путём после установления сессии.
pub fn build_pq_restore_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
    responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
    fingerprint: min_ratchet::StateFingerprint,
) -> BuiltPqLinkRequest {
    let (ephemeral, bundle) = initiator_start();
    let ed_eph = PrivateIdentity::generate();
    let mut initiator_ed25519_pub = [0u8; 32];
    initiator_ed25519_pub.copy_from_slice(&ed_eph.public().to_bytes()[32..]);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: bundle.x25519_pub,
        initiator_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        restore_marker: Some(min_packet::link::RestoreMarker {
            epoch: fingerprint.epoch,
            fingerprint: fingerprint.fingerprint,
        }),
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
            responder_mldsa_pub,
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
    // S8c-6: ML-DSA-65 подпись над тем же transcript'ом. Адрес responder'а
    // вшит в его ML-DSA pub (S8c) ⇒ инициатор verify'ит это против привязанного
    // ключа. Ed25519 один = PQ-театр: квантовый forge подменил бы Link.
    let mldsa_signature = me.mldsa_sign(&signed);
    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: response.x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: Some(Box::new(response.mlkem_ct)),
        responder_mldsa_sig: Some(Box::new(mldsa_signature)),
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
    // S8c-6: если ML-DSA pub пира известен (bound в его dest_hash через S8c) —
    // ОБЯЗАТЕЛЬНО verify ML-DSA подпись LP против него. fail-closed: нет подписи
    // в LP ⇒ None; невалидна ⇒ None. Verify против ПРИВЯЗАННОГО ключа (из path-
    // table/announce), НЕ против ключа в самом LP ⇒ квантовый forge Ed25519 без
    // ML-DSA-секрета привязанного адреса не проходит (anti-PQ-театр).
    if let Some(mldsa_pub) = &pending.responder_mldsa_pub {
        let mldsa_sig = lp.responder_mldsa_sig.as_ref()?;
        if !mldsa_verify(mldsa_pub, &signed, mldsa_sig) {
            return None;
        }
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

// ─────────────────────────────────────────────────────────────────────────
// S6-A4c: async node-loop glue. Чистые (sync) helper'ы — node.rs делает
// только I/O (transport.broadcast/send_to). Состояние pre-Link handshake'а
// (guard + cookie-secret + pending-таблицы) держится в [`PqLinkState`].
// ─────────────────────────────────────────────────────────────────────────

use std::time::Instant;

use min_packet::link::{compute_link_id as compute_lr_id, RNS_MTU as LINK_RNS_MTU};
use min_transport::preauth_frag::{peek_hs_id, HandshakeId, PreauthFragmenter};
use min_transport::preauth_guard::{GuardOutcome, PreauthGuard};
use min_transport::transport::TransportAddr;
use min_transport::PREAUTH_FRAG_MARKER;

/// MTU фрагментации pre-Link handshake'а на wire. Берём RNS-MTU (наихудший
/// для TCP/UDP велик, но дробить корректно — BLE-транспорт ниже сам режёт на
/// GATT-чанки, double-fragment безопасен: внешний слой = generic-codec,
/// внутренний = BLE-codec).
const PREAUTH_FRAG_MTU: usize = LINK_RNS_MTU as usize;

/// Префиксовать generic-фрагмент marker-байтом [`PREAUTH_FRAG_MARKER`] для
/// отправки в транспорт (распознаётся `try_parse_packet`).
fn frame_fragment(frag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + frag.len());
    out.push(PREAUTH_FRAG_MARKER);
    out.extend_from_slice(frag);
    out
}

/// Результат инициации PQ-Link: framed-фрагменты LR (caller broadcast'ит) +
/// `expected_link_id` (caller трекает pending-сессию по нему).
pub struct PqInitiation {
    /// Готовые к отправке framed-фрагменты PQ-`LinkRequest` (marker уже есть).
    pub framed_fragments: Vec<Vec<u8>>,
    /// `compute_link_id(lr)` — ожидаемый id для LP-match.
    pub expected_link_id: [u8; 16],
}

/// Что node.rs должен сделать после reassembly целого pre-Link-пакета.
pub enum PqDispatch {
    /// Reassembled LR обработан как responder: установить эту сессию
    /// (`link_id`, 64B base) и отправить framed-фрагменты LP обратно.
    RespondAndEstablish {
        link_id: [u8; 16],
        base: Zeroizing<[u8; 64]>,
        framed_lp_fragments: Vec<Vec<u8>>,
        /// `lr.destination_hash` — к какому нашему destination адресован LR.
        /// Caller сверяет с propagation-hash, чтобы пометить сессию
        /// `Propagation` vs `Delivery` (A4c-followup: link-data демукс).
        matched_dest: [u8; ADDRESS_LEN],
    },
    /// Reassembled LP завершил инициированный handshake: установить сессию
    /// (`link_id`, 64B base) на стороне инициатора.
    FinishAndEstablish {
        link_id: [u8; 16],
        dest_hash: [u8; ADDRESS_LEN],
        base: Zeroizing<[u8; 64]>,
        /// RNS-C2-S3b: измеренный handshake-RTT (сек) = `now − LR_sent`, если
        /// `initiate` записал отметку времени. Caller шлёт его LRRTT-пакетом.
        rtt: Option<f64>,
    },
    /// Фрагмент принят, ждём ещё / пакет нерелевантен (no-op для caller'а).
    Pending,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: фрагмент ОТВЕРГНУТ DoS-guard'ом
    /// (per-source cap / TTL / dedup). Для caller'а — такой же no-op, как
    /// [`Self::Pending`]: поведение дропа не меняется, отделён только исход,
    /// чтобы его можно было посчитать. Зеркало `AnnounceRelay::HopLimit`,
    /// где отказ релея давно назван отдельным вариантом.
    GuardRejected,
}

/// Состояние pre-Link PQ-handshake'а одного узла. Держит DoS-guard
/// (per-source cap + TTL + dedup — R2 primary-defense на mesh), ротируемый
/// cookie-secret (anti-amplification, A4c-followup для полного echo) и
/// pending-таблицу инициированных handshake'ов (по `expected_link_id`).
pub struct PqLinkState {
    guard: PreauthGuard,
    fragmenter: PreauthFragmenter,
    /// Инициированные нами PQ-Link'и: link_id → (hs_id, pending). hs_id
    /// нужен, чтобы не реассемблить собственные LP-фрагменты обратно.
    /// Ключ — `expected_link_id` (не адрес).
    initiated: std::collections::HashMap<[u8; LINK_ID_LEN], PqPendingLink>,
    /// RNS-C2-S3b: момент отправки LR по link_id — для измерения handshake-RTT
    /// на finish (`now − sent`). Снимается вместе с pending.
    /// Ключ — `link_id` (не адрес).
    sent_at: std::collections::HashMap<[u8; LINK_ID_LEN], Instant>,
    /// S6-A4c R2: ротируемый 32B cookie-secret (anti-amplification).
    /// Полный round-trip echo = A4c-followup; на mesh primary = guard
    /// per-source cap + TTL (см. doc cookie.rs).
    #[allow(dead_code)]
    cookie_secret: [u8; min_crypto::cookie::COOKIE_SECRET_LEN],
}

impl PqLinkState {
    /// Новое состояние с заданным cookie-secret (узел ротирует его извне).
    pub fn new(cookie_secret: [u8; min_crypto::cookie::COOKIE_SECRET_LEN]) -> Self {
        Self {
            guard: PreauthGuard::new(),
            fragmenter: PreauthFragmenter::new(PREAUTH_FRAG_MTU),
            initiated: std::collections::HashMap::new(),
            sent_at: std::collections::HashMap::new(),
            cookie_secret,
        }
    }

    /// Инициатор: построить PQ-`LinkRequest` к `dest_hash`, нарезать на
    /// framed-фрагменты (hs_id = `hs_id`), запомнить pending по link_id.
    /// Caller broadcast'ит `framed_fragments`.
    pub fn initiate(
        &mut self,
        dest_hash: [u8; ADDRESS_LEN],
        responder_long_term_pub: [u8; 64],
        responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
        hs_id: HandshakeId,
        now: Instant,
    ) -> PqInitiation {
        let built = build_pq_link_request(dest_hash, responder_long_term_pub, responder_mldsa_pub);
        let expected_link_id = built.pending.expected_link_id;
        let lr_wire = built.lr.to_bytes();
        let framed_fragments = self
            .fragmenter
            .fragment(hs_id, &lr_wire)
            .iter()
            .map(|f| frame_fragment(f))
            .collect();
        self.initiated.insert(expected_link_id, built.pending);
        // RNS-C2-S3b: запомнить момент отправки LR для измерения RTT на finish.
        self.sent_at.insert(expected_link_id, now);
        PqInitiation {
            framed_fragments,
            expected_link_id,
        }
    }

    /// Приём одного pre-Link-фрагмента от `from`. `frag` = сырой
    /// `[hs_id|seq|total|payload]` (marker уже снят парсером). Реассемблит
    /// через guard; на Complete парсит LR/LP и возвращает [`PqDispatch`].
    ///
    /// `me` — наша long-term identity (для подписи LP responder'ом /
    /// адресной проверки). `is_for_me` — предикат «LR адресован нам?»
    /// (caller сверяет `lr.destination_hash` со своими destination'ами —
    /// делегируем, т.к. node знает delivery/propagation hash'и).
    pub fn on_fragment<F: Fn(&LinkRequest) -> bool>(
        &mut self,
        frag: &[u8],
        from: TransportAddr,
        now: Instant,
        me: &PrivateIdentity,
        is_for_me: F,
    ) -> PqDispatch {
        let Some(hs_id) = peek_hs_id(frag) else {
            return PqDispatch::Pending;
        };
        let bytes = match self.guard.receive(frag, from, now) {
            Ok(GuardOutcome::Complete(b)) => b,
            Ok(GuardOutcome::Pending) => return PqDispatch::Pending,
            Err(e) => {
                tracing::trace!(error = %e, ?from, "preauth guard отверг фрагмент");
                return PqDispatch::GuardRejected;
            }
        };

        // Reassembled пакет — это LR (responder-сторона) либо LP (initiator).
        // Различаем по flags-байту через типизированные парсеры: LR =
        // LinkRequest+Single, LP = Proof+Link (оба from_bytes валидируют flags).
        if let Ok(lr) = LinkRequest::from_bytes(&bytes) {
            if lr.initiator_mlkem_ek.is_none() {
                tracing::debug!(?from, "PQ pre-Link LR без ML-KEM EK — fail-closed");
                return PqDispatch::Pending;
            }
            if !is_for_me(&lr) {
                tracing::debug!(?from, "PQ LR не к нашему destination — игнор");
                return PqDispatch::Pending;
            }
            let Some((lp, base)) = respond_pq_link(&lr, me) else {
                tracing::debug!(?from, "respond_pq_link fail-closed");
                return PqDispatch::Pending;
            };
            let link_id = compute_lr_id(&lr);
            // Echo тот же hs_id на LP-фрагментах ⇒ инициатор коррелирует.
            let framed_lp_fragments = self
                .fragmenter
                .fragment(hs_id, &lp.to_bytes())
                .iter()
                .map(|f| frame_fragment(f))
                .collect();
            return PqDispatch::RespondAndEstablish {
                link_id,
                base,
                framed_lp_fragments,
                matched_dest: lr.destination_hash,
            };
        }

        if let Ok(lp) = LinkProof::from_bytes(&bytes) {
            let Some(pending) = self.initiated.remove(&lp.link_id) else {
                tracing::debug!(?from, "PQ LP без матчинг pending — игнор");
                return PqDispatch::Pending;
            };
            let dest_hash = pending.dest_hash;
            let link_id = pending.expected_link_id;
            // RNS-C2-S3b: handshake-RTT = now − момент отправки LR.
            let rtt = self
                .sent_at
                .remove(&link_id)
                .map(|t| now.saturating_duration_since(t).as_secs_f64());
            let Some(base) = finish_pq_link(pending, &lp) else {
                tracing::debug!(?from, "finish_pq_link отверг LP (verify/CT)");
                return PqDispatch::Pending;
            };
            return PqDispatch::FinishAndEstablish {
                link_id,
                dest_hash,
                base,
                rtt,
            };
        }

        tracing::trace!(?from, len = bytes.len(), "reassembled пакет не LR и не LP");
        PqDispatch::Pending
    }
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
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );

        let (lp, resp_base) = respond_pq_link(&built.lr, &responder).expect("respond");
        let init_base = finish_pq_link(built.pending, &lp).expect("finish");
        assert_eq!(
            &init_base[..],
            &resp_base[..],
            "session-base должен совпасть"
        );
    }

    /// Подпись над CT: tamper в CT ⇒ initiator verify падает ⇒ None.
    #[test]
    fn tampered_ct_fails_signature() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );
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
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            attacker.public().to_bytes(),
            Some(Box::new(attacker.mldsa_public_bytes())),
        );
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// Non-PQ LR (без ML-KEM EK) ⇒ respond fail-closed (None).
    #[test]
    fn non_pq_lr_rejected_fail_closed() {
        let responder = PrivateIdentity::generate();
        let mut built =
            build_pq_link_request([0x42; ADDRESS_LEN], responder.public().to_bytes(), None);
        built.lr.initiator_mlkem_ek = None; // classical LR
        assert!(respond_pq_link(&built.lr, &responder).is_none());
    }

    /// Splice: LP от handshake-A нельзя применить к pending-B (link_id-mismatch).
    #[test]
    fn lp_link_id_mismatch_rejected() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built_a = build_pq_link_request(
            [0x11; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let built_b = build_pq_link_request(
            [0x22; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (lp_a, _) = respond_pq_link(&built_a.lr, &responder).expect("respond A");
        // pending B + LP A ⇒ link_id не совпадёт
        assert!(finish_pq_link(built_b.pending, &lp_a).is_none());
    }

    /// A4c glue: PqLinkState прогоняет полный handshake через framed-фрагменты
    /// (initiate → responder.on_fragment → initiator.on_fragment) ⇒ обе
    /// стороны выводят идентичный 64B session-base, link_id совпадает.
    #[test]
    fn pq_link_state_full_glue_roundtrip() {
        let now = Instant::now();
        let init_addr = TransportAddr::Ble([0x1A; ADDRESS_LEN]);
        let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let dest = [0x42; ADDRESS_LEN];

        let mut init_state = PqLinkState::new([0xC0; 32]);
        let mut resp_state = PqLinkState::new([0xC1; 32]);

        // Initiator строит PQ-LR + framed-фрагменты.
        let hs_id: HandshakeId = [0x77; 16];
        let init = init_state.initiate(
            dest,
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
            hs_id,
            now,
        );
        assert!(init.framed_fragments.len() >= 4, "PQ-LR > MTU ⇒ ≥4 фрага");
        // marker присутствует на каждом фрагменте.
        assert!(init
            .framed_fragments
            .iter()
            .all(|f| f[0] == PREAUTH_FRAG_MARKER));

        // Responder реассемблит LR (marker снимаем, как парсер транспорта).
        let mut resp_out = None;
        for framed in &init.framed_fragments {
            let frag = &framed[1..];
            match resp_state.on_fragment(frag, init_addr, now, &responder, |_| true) {
                PqDispatch::RespondAndEstablish {
                    link_id,
                    base,
                    framed_lp_fragments,
                    matched_dest,
                } => {
                    assert_eq!(link_id, init.expected_link_id);
                    assert_eq!(matched_dest, dest, "matched_dest = LR destination");
                    resp_out = Some((link_id, base, framed_lp_fragments));
                }
                PqDispatch::Pending => {}
                PqDispatch::GuardRejected => panic!("guard отверг собственный LR-фрагмент"),
                PqDispatch::FinishAndEstablish { .. } => panic!("responder не finish'ит"),
            }
        }
        let (resp_link_id, resp_base, lp_frags) = resp_out.expect("responder собрал LR + ответил");

        // Initiator реассемблит LP → finish.
        let mut init_out = None;
        let init_me = PrivateIdentity::generate(); // initiator long-term не нужен для LP-verify
        for framed in &lp_frags {
            let frag = &framed[1..];
            match init_state.on_fragment(frag, resp_addr, now, &init_me, |_| true) {
                PqDispatch::FinishAndEstablish {
                    link_id,
                    dest_hash,
                    base,
                    rtt,
                } => {
                    assert_eq!(link_id, init.expected_link_id);
                    assert_eq!(dest_hash, dest);
                    assert!(rtt.is_some(), "RTT измерен (initiate записал sent_at)");
                    init_out = Some((link_id, base));
                }
                PqDispatch::Pending => {}
                PqDispatch::GuardRejected => panic!("guard отверг собственный LP-фрагмент"),
                PqDispatch::RespondAndEstablish { .. } => panic!("initiator не respond'ит"),
            }
        }
        let (init_link_id, init_base) = init_out.expect("initiator собрал LP + finish'нул");

        assert_eq!(init_link_id, resp_link_id, "link_id совпадает");
        assert_eq!(&init_base[..], &resp_base[..], "session-base идентичен");
    }

    /// Restore-LR PQ (R6): несёт И ML-KEM EK И restore_marker; handshake
    /// крипто-симметричен (marker = post-LP semantic, не trust-anchor).
    #[test]
    fn pq_restore_lr_carries_ek_and_marker() {
        let responder = PrivateIdentity::generate();
        let fp = min_ratchet::StateFingerprint {
            epoch: 7,
            fingerprint: [0x99u8; 16],
        };
        let built = build_pq_restore_link_request(
            [0xCD; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
            fp,
        );
        assert!(
            built.lr.initiator_mlkem_ek.is_some(),
            "restore-LR несёт ML-KEM EK"
        );
        assert_eq!(
            built.lr.restore_marker.map(|m| (m.epoch, m.fingerprint)),
            Some((7, [0x99u8; 16])),
            "restore-marker на wire"
        );
        // Полный handshake над restore-LR ⇒ симметричный base.
        let (lp, resp_base) = respond_pq_link(&built.lr, &responder).expect("respond");
        let init_base = finish_pq_link(built.pending, &lp).expect("finish");
        assert_eq!(&init_base[..], &resp_base[..]);
    }

    /// S8c-6 ядро (anti-PQ-театр): Ed25519-подпись валидна, но ML-DSA pong
    /// привязан к ДРУГОМУ ключу (как при квантовом forge Ed25519 + подмене
    /// ML-DSA) ⇒ finish отвергает (verify против bound-ключа из path-table).
    #[test]
    fn bound_mldsa_mismatch_rejected_even_with_valid_ed25519() {
        let responder = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        // pending: core (Ed25519/x25519) responder'а ⇒ Ed25519 verify пройдёт;
        // но bound ML-DSA pub = attacker'а ⇒ ML-DSA verify провалится.
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(attacker.mldsa_public_bytes())),
        );
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(
            finish_pq_link(built.pending, &lp).is_none(),
            "Ed25519 ok, но bound ML-DSA ≠ подписавший ⇒ reject"
        );
    }

    /// S8c-6: tamper в ML-DSA подписи LP ⇒ finish отвергает (Ed25519 цел).
    #[test]
    fn tampered_mldsa_sig_rejected() {
        let responder = PrivateIdentity::generate();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (mut lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        if let Some(sig) = lp.responder_mldsa_sig.as_mut() {
            sig[0] ^= 0xFF;
        }
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// S8c-6 fail-closed: bound ML-DSA pub известен, но LP без ML-DSA подписи
    /// (downgrade-попытка) ⇒ finish отвергает.
    #[test]
    fn missing_mldsa_sig_rejected_when_bound() {
        let responder = PrivateIdentity::generate();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (mut lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        lp.responder_mldsa_sig = None; // strip PQ-proof
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }
}
