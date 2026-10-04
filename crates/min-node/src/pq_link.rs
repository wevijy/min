// SPDX-License-Identifier: Apache-2.0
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
//! base под существующий [`crate::link_state::LinkSession::derived_key`]. CT аутентифицируется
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
    blind_restore_fingerprint, compute_link_id, signalling_bytes, signed_data_for_proof_pq,
    LinkProof, LinkRequest, RNS_MTU, SIGNALLING_MODE,
};
use min_packet::LINK_ID_LEN;
use min_ratchet::pqxdh::{
    initiator_finish, initiator_start, link_handshake_context, responder_complete, InitiatorBundle,
    InitiatorEphemeral, ResponderResponse,
};
use rand::Rng;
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
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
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

    // RESTORE-MARKER-UNLINKABLE (волна 4 рука N): свежий salt на каждый
    // вызов — mirror classical `link_initiator::build_restore_link_request`.
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let blinded = blind_restore_fingerprint(&fingerprint.fingerprint, &salt);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: bundle.x25519_pub,
        initiator_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        restore_marker: Some(min_packet::link::RestoreMarker {
            epoch: fingerprint.epoch,
            salt,
            blinded,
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
    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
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
    // S8c-6 / `PQLINK-MLDSA-CHECK-CONDITIONAL`: ML-DSA-подпись LP обязательна
    // так же, как `signalling` и CT выше, — проверка стоит на `?`, а не под
    // `if let`. Условной она была ровно в ту сторону, которая понижает класс:
    // не знаем ML-DSA-ключ пира ⇒ Link открывается на ОДНОМ Ed25519, тогда как
    // гибрид по определению требует обеих половин, а PQ-гибрид в этом проекте
    // — база, не опция. Verify идёт против ПРИВЯЗАННОГО ключа (path-table /
    // announce, вшит в dest_hash через S8c), НЕ против ключа в самом LP ⇒
    // квантовый forge Ed25519 без ML-DSA-секрета привязанного адреса не
    // проходит (anti-PQ-театр).
    let mldsa_pub = pending.responder_mldsa_pub.as_ref()?;
    let mldsa_sig = lp.responder_mldsa_sig.as_ref()?;
    if !mldsa_verify(mldsa_pub, &signed, mldsa_sig) {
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

/// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: окно, в котором
/// считается бюджет pre-auth PQ-ответов.
const PQ_RESPOND_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

/// Сколько [`respond_pq_link`] разрешено отдать за [`PQ_RESPOND_WINDOW`].
///
/// Бюджет **глобальный, а не per-source**, и это решение, а не упрощение: на
/// UDP-ноге адрес источника выбирает атакующий
/// (`AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`), поэтому per-source ведро он снимает
/// ротацией адреса, ничего не платя. Глобальное ведро ротацией не снимается.
///
/// Откуда 8. Цена одной ML-DSA-65-подписи внутри `respond_pq_link` замерена
/// (6000 образцов, release): p50 900 мкс, p95 2.24-2.36 мс. Восемь ответов в
/// секунду ⇒ ≤7.2 мс/с (0.7% ядра) медианно и ≤19 мс/с (1.9%) по p95 —
/// и это НИЖНЯЯ граница цены пакета: сверху ML-KEM-1024-инкапсуляция, X25519,
/// HKDF и нарезка 11 фрагментов, то есть реальная доля ядра больше, а порядок
/// тот же. Отражение при этом ограничено 8 × 5226 Б ≈ 42 КБ/с — усиление
/// ×2.99 остаётся, но отражателем такой поток быть перестаёт.
///
/// Почему это НЕ закрывает вопрос целиком: структурная половина («кто вообще
/// платит PQ-подписью до аутентификации») снимается только объявленным
/// cookie-round-trip'ом — секрет для него уже лежит в поле
/// `PqLinkState::cookie_secret`, а echo меняет wire-формат pre-auth
/// фрагментов и требует инициаторской половины. Это дизайн, не правка;
/// бюджет — потолок ставки, который можно поставить сегодня.
const PQ_RESPOND_BUDGET_PER_WINDOW: u32 = 8;

/// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: сколько живёт наша неотвеченная
/// инициация PQ-Link'а.
///
/// Асимметрия, из которой взялась строка: ответная половина этого же файла
/// защищена [`PreauthGuard`] (per-source cap, TTL, dedup), а инициирующая не
/// имела ни одного из трёх — запись из `initiated` снималась ровно в одном
/// месте, приходом LP с совпавшим `link_id`. Пир молчит, LP потерян, пир не
/// поднят ⇒ запись бессмертна, а вместе с ней приватный X25519 и ML-KEM dk:
/// `Drop` у [`InitiatorEphemeral`] корректный, но не наступает.
///
/// 30 с — то же окно, что у ratchet-handshake'а (`RATCHET_PENDING_TTL`):
/// LP приходит внутри одного RTT, а не через минуту.
const PQ_INITIATED_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// Потолок одновременно висящих инициаций. Замерено: одна незакрытая попытка
/// стоит 6517 Б (RSS 4296 → 10660 КБ на 1000 инициаций), то есть 64 записи =
/// ~417 КБ — цена, которую можно назвать вслух. Порядок легитимного сценария
/// — единицы: столько Link'ов узел одновременно и поднимает.
const MAX_INITIATED_LINKS: usize = 64;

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
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: LR адресован нам
    /// и собран целиком, но бюджет pre-auth PQ-ответов в окне исчерпан —
    /// [`respond_pq_link`] НЕ звался. Отдельный вариант, а не
    /// [`Self::GuardRejected`]: у отказов разные причины, и счётчик,
    /// отвечающий на два вопроса, не отвечает ни на один.
    RespondBudgetExhausted,
    /// `LINK-PQ-UPGRADE` §10 (Q2): an LR addressed to us is reassembled, and
    /// the responder side of the pre-auth handshake is disabled — no PQ work,
    /// no LinkProof. Links are protected by the in-Link upgrade instead.
    ResponderDisabled,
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
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: начало текущего
    /// окна и число уже отданных в нём pre-auth PQ-ответов. `None` — ответов
    /// ещё не было. См. [`PQ_RESPOND_BUDGET_PER_WINDOW`].
    respond_window: Option<(Instant, u32)>,
    /// S6-A4c R2: ротируемый 32B cookie-secret (anti-amplification).
    /// Полный round-trip echo = A4c-followup; на mesh primary = guard
    /// per-source cap + TTL (см. doc cookie.rs).
    #[allow(dead_code)]
    cookie_secret: [u8; min_crypto::cookie::COOKIE_SECRET_LEN],
    /// `LINK-PQ-UPGRADE` §10 (Q2): whether this node answers a pre-auth PQ
    /// `LinkRequest`. `false` in the node; only this module's tests turn it on,
    /// until the pre-auth code is removed.
    responder_enabled: bool,
}

impl PqLinkState {
    /// Новое состояние с заданным cookie-secret (узел ротирует его извне).
    pub fn new(cookie_secret: [u8; min_crypto::cookie::COOKIE_SECRET_LEN]) -> Self {
        Self {
            guard: PreauthGuard::new(),
            fragmenter: PreauthFragmenter::new(PREAUTH_FRAG_MTU),
            initiated: std::collections::HashMap::new(),
            sent_at: std::collections::HashMap::new(),
            respond_window: None,
            cookie_secret,
            responder_enabled: false,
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
        // `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: чистим ДО вставки — рост
        // гонит именно этот вызов, и другого входа в таблицу нет.
        self.sweep_initiated(now);
        self.initiated.insert(expected_link_id, built.pending);
        // RNS-C2-S3b: запомнить момент отправки LR для измерения RTT на finish.
        self.sent_at.insert(expected_link_id, now);
        PqInitiation {
            framed_fragments,
            expected_link_id,
        }
    }

    /// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: снять протухшие инициации, а
    /// если и после этого таблица упирается в [`MAX_INITIATED_LINKS`] —
    /// самые старые. Снятие записи роняет [`PqPendingLink`], а вместе с ним
    /// срабатывает `Drop` `InitiatorEphemeral` (зануление X25519-priv и
    /// ML-KEM dk) — ровно то, чего без снятия не происходило никогда.
    ///
    /// Зовётся из [`Self::initiate`], то есть таблица бывает больше капа
    /// ровно между двумя инициациями и никогда — после. Отдельного тика для
    /// одинокой протухшей записи нет намеренно: её цена — одна запись, а
    /// приборов, которые пришлось бы завести под тик, три.
    fn sweep_initiated(&mut self, now: Instant) {
        let expired: Vec<[u8; LINK_ID_LEN]> = self
            .sent_at
            .iter()
            .filter(|(_, sent)| now.saturating_duration_since(**sent) > PQ_INITIATED_TTL)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.initiated.remove(&id);
            self.sent_at.remove(&id);
        }
        while self.initiated.len() >= MAX_INITIATED_LINKS {
            // Самая старая по `sent_at`; запись без отметки времени
            // невозможна (оба вставляются вместе), но если бы была — она и
            // есть первый кандидат.
            let Some(oldest) = self
                .initiated
                .keys()
                .min_by_key(|id| self.sent_at.get(*id).copied())
                .copied()
            else {
                break;
            };
            self.initiated.remove(&oldest);
            self.sent_at.remove(&oldest);
        }
    }

    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: списать один
    /// pre-auth PQ-ответ из бюджета окна. `false` ⇒ бюджет исчерпан, звать
    /// [`respond_pq_link`] нельзя.
    fn charge_respond_budget(&mut self, now: Instant) -> bool {
        let (started, used) = match self.respond_window {
            Some((started, used)) if now.saturating_duration_since(started) < PQ_RESPOND_WINDOW => {
                (started, used)
            }
            // Окно не начиналось либо истекло — начинаем новое ОТ `now`.
            _ => (now, 0),
        };
        if used >= PQ_RESPOND_BUDGET_PER_WINDOW {
            self.respond_window = Some((started, used));
            return false;
        }
        self.respond_window = Some((started, used + 1));
        true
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
            if !self.responder_enabled {
                tracing::debug!(?from, "PQ LR: the pre-auth responder is disabled");
                return PqDispatch::ResponderDisabled;
            }
            // `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: ниже
            // идут ML-KEM-1024-инкапсуляция, X25519, HKDF, Ed25519- и
            // ML-DSA-65-подпись — и всё это ДО всякой аутентификации, за
            // источник, который на UDP-ноге выбирает сам атакующий. Гейт
            // стоит между `is_for_me` и этой работой.
            if !self.charge_respond_budget(now) {
                tracing::debug!(?from, "PQ LR: бюджет pre-auth ответов в окне исчерпан");
                return PqDispatch::RespondBudgetExhausted;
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

    /// `PQLINK-MLDSA-CHECK-CONDITIONAL`: LP без ML-DSA-половины Link не
    /// открывает — даже когда ML-DSA-ключ пира нам неизвестен и сверять
    /// подпись не с чем.
    ///
    /// Красная рука на дереве ДО правки: `finish_pq_link` возвращал
    /// `Some(base)` — Ed25519-подпись сходилась, а ML-DSA-проверка под
    /// `if let Some(..)` просто не исполнялась. То есть незнание ключа пира
    /// молча понижало класс подписи до одного классического Ed25519, тогда
    /// как соседние поля того же кадра (`signalling`, ML-KEM CT) стоят на
    /// `?` и fail-closed.
    #[test]
    fn lp_without_a_bound_mldsa_key_is_rejected() {
        let responder = PrivateIdentity::generate();
        // Инициатор ML-DSA-ключа пира не знает; сам LP при этом честный —
        // responder подписал обе половины.
        let built = build_pq_link_request([0x42; ADDRESS_LEN], responder.public().to_bytes(), None);
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(
            lp.responder_mldsa_sig.is_some(),
            "предпосылка теста: LP несёт ML-DSA-подпись, сверять её не с чем"
        );
        assert!(
            finish_pq_link(built.pending, &lp).is_none(),
            "Link открылся на одном Ed25519 — гибрид требует обеих половин"
        );
    }

    /// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: инициации, на которые никто не
    /// ответил, не копятся.
    ///
    /// Числа: до правки таблица держала **200 из 200** записей (в замере
    /// строки — 1000 из 1000, RSS 4296 → 10660 КБ, 6517 Б на запись), после —
    /// ровно [`MAX_INITIATED_LINKS`]. Каждая снятая запись роняет
    /// `InitiatorEphemeral`, то есть зануляет приватный X25519 и ML-KEM dk;
    /// без снятия `Drop` не наступал никогда.
    #[test]
    fn unanswered_initiations_are_capped() {
        let now = Instant::now();
        let responder = PrivateIdentity::generate();
        let lt_pub = responder.public().to_bytes();
        let mldsa_pub = responder.mldsa_public_bytes();
        let mut st = PqLinkState::new([0xC0; 32]);
        const ATTEMPTS: u32 = 200;
        for i in 0..ATTEMPTS {
            let mut dest = [0u8; ADDRESS_LEN];
            dest[..4].copy_from_slice(&i.to_be_bytes());
            st.initiate(dest, lt_pub, Some(Box::new(mldsa_pub)), [0x77; 16], now);
        }
        assert_eq!(
            st.initiated.len(),
            MAX_INITIATED_LINKS,
            "{ATTEMPTS} инициаций без единого LP оставили таблицу без потолка"
        );
        assert_eq!(
            st.sent_at.len(),
            st.initiated.len(),
            "sent_at обязан ходить с initiated в паре — иначе TTL мерит не то"
        );
    }

    /// Та же строка, вторая половина: протухшая инициация снимается по TTL,
    /// а не только под давлением капа.
    #[test]
    fn stale_initiations_expire_by_ttl() {
        let now = Instant::now();
        let responder = PrivateIdentity::generate();
        let lt_pub = responder.public().to_bytes();
        let mldsa_pub = responder.mldsa_public_bytes();
        let mut st = PqLinkState::new([0xC0; 32]);
        st.initiate(
            [0x11; ADDRESS_LEN],
            lt_pub,
            Some(Box::new(mldsa_pub)),
            [0x77; 16],
            now,
        );
        assert_eq!(st.initiated.len(), 1, "первая инициация записана");
        let later = now + PQ_INITIATED_TTL + std::time::Duration::from_secs(1);
        st.initiate(
            [0x22; ADDRESS_LEN],
            lt_pub,
            Some(Box::new(mldsa_pub)),
            [0x78; 16],
            later,
        );
        assert_eq!(
            st.initiated.len(),
            1,
            "протухшая инициация осталась жить рядом со свежей"
        );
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

    /// `LINK-PQ-UPGRADE` §10: a node's `PqLinkState` does not answer a
    /// pre-auth PQ `LinkRequest` — the LR is reassembled and addressed to it,
    /// and nothing is sent back. Control: the same fragments with the responder
    /// on give a LinkProof (`pq_link_state_full_glue_roundtrip`).
    #[test]
    fn a_node_does_not_answer_a_preauth_pq_link_request() {
        let responder = PrivateIdentity::generate();
        let now = Instant::now();
        let mut init_state = PqLinkState::new([0xC0; 32]);
        let mut resp_state = PqLinkState::new([0xC1; 32]);
        let hs_id: HandshakeId = [0x42; 16];
        let init = init_state.initiate(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
            hs_id,
            now,
        );
        let from = TransportAddr::Ble([0x1A; ADDRESS_LEN]);
        let outcomes: Vec<_> = init
            .framed_fragments
            .iter()
            .map(|framed| resp_state.on_fragment(&framed[1..], from, now, &responder, |_| true))
            .collect();
        assert!(
            matches!(outcomes.last(), Some(PqDispatch::ResponderDisabled)),
            "the last fragment completes the LR and meets the disabled responder"
        );
        assert!(outcomes
            .iter()
            .all(|o| !matches!(o, PqDispatch::RespondAndEstablish { .. })));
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
        resp_state.responder_enabled = true;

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
                PqDispatch::RespondBudgetExhausted => panic!("бюджет ответов не мог кончиться"),
                PqDispatch::FinishAndEstablish { .. } => panic!("responder не finish'ит"),
                PqDispatch::ResponderDisabled => panic!("the responder is enabled here"),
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
                PqDispatch::RespondBudgetExhausted => panic!("initiator не тратит бюджет ответов"),
                PqDispatch::RespondAndEstablish { .. } => panic!("initiator не respond'ит"),
                PqDispatch::ResponderDisabled => panic!("initiator не respond'ит"),
            }
        }
        let (init_link_id, init_base) = init_out.expect("initiator собрал LP + finish'нул");

        assert_eq!(init_link_id, resp_link_id, "link_id совпадает");
        assert_eq!(&init_base[..], &resp_base[..], "session-base идентичен");
    }

    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: за окно
    /// responder платит PQ-работой не больше [`PQ_RESPOND_BUDGET_PER_WINDOW`]
    /// раз, сколько бы целых pre-auth LR ни пришло.
    ///
    /// Сцена подобрана так, чтобы **существующие** гейты флуд не резали и
    /// приборный ноль нельзя было спутать с их работой: у каждого LR свой
    /// `hs_id` (dedup `PreauthGuard` не при чём), LR скармливается целиком до
    /// следующего (per-source cap на 4 ОДНОВРЕМЕННЫХ буфера не при чём), все
    /// LR адресованы нам (`is_for_me` не при чём). Единственное, что их
    /// различает, — бюджет.
    ///
    /// Оба исхода прочитаны до прогона и оба посчитаны: 8 ответов и 3 отказа
    /// из 11 поданных LR. Счёт «сколько дошло до гейта» — отдельный ассерт:
    /// без него ноль ответов читался бы как «LR не собрались», а не как
    /// «бюджет сработал».
    #[test]
    fn respond_budget_caps_preauth_pq_work_per_window() {
        const EXTRA: u32 = 3;
        let t0 = Instant::now();
        let attacker = TransportAddr::Ble([0x9E; ADDRESS_LEN]);
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let dest = [0x42; ADDRESS_LEN];

        let mut resp_state = PqLinkState::new([0xC1; 32]);
        resp_state.responder_enabled = true;

        /// Скормить responder'у один ЦЕЛЫЙ pre-auth LR и вернуть его исход.
        /// `Pending` терминальным не считается: он значит «фрагменты ещё не
        /// кончились», и рука обязана довести LR до конца.
        fn feed_one_lr(
            resp_state: &mut PqLinkState,
            responder: &PrivateIdentity,
            responder_lt_pub: [u8; 64],
            dest: [u8; ADDRESS_LEN],
            from: TransportAddr,
            hs_seed: u8,
            now: Instant,
        ) -> PqDispatch {
            let mut init_state = PqLinkState::new([0xC0; 32]);
            let init = init_state.initiate(dest, responder_lt_pub, None, [hs_seed; 16], now);
            let mut outcome = PqDispatch::Pending;
            for framed in &init.framed_fragments {
                outcome = resp_state.on_fragment(&framed[1..], from, now, responder, |_| true);
            }
            outcome
        }

        let mut answered = 0u32;
        let mut refused = 0u32;
        let mut reached_gate = 0u32;
        let total = PQ_RESPOND_BUDGET_PER_WINDOW + EXTRA;
        for i in 0..total {
            let outcome = feed_one_lr(
                &mut resp_state,
                &responder,
                responder_lt_pub,
                dest,
                attacker,
                i as u8,
                t0,
            );
            match outcome {
                PqDispatch::RespondAndEstablish { .. } => {
                    answered += 1;
                    reached_gate += 1;
                }
                PqDispatch::RespondBudgetExhausted => {
                    refused += 1;
                    reached_gate += 1;
                }
                other => panic!(
                    "LR #{i} не дошёл до гейта: {}",
                    match other {
                        PqDispatch::Pending => "Pending (LR не собрался)",
                        PqDispatch::GuardRejected => "GuardRejected (сцена задевает DoS-guard)",
                        _ => "FinishAndEstablish (не тот конец)",
                    }
                ),
            }
        }
        assert_eq!(
            reached_gate, total,
            "справка об исполнении: все поданные LR обязаны дойти до гейта"
        );
        assert_eq!(
            answered, PQ_RESPOND_BUDGET_PER_WINDOW,
            "ответов ровно на бюджет окна"
        );
        assert_eq!(refused, EXTRA, "остальные LR остались без PQ-ответа");

        // Окно катится: за его границей бюджет снова полон.
        let after = t0 + PQ_RESPOND_WINDOW + std::time::Duration::from_millis(1);
        let outcome = feed_one_lr(
            &mut resp_state,
            &responder,
            responder_lt_pub,
            dest,
            attacker,
            0xF0,
            after,
        );
        assert!(
            matches!(outcome, PqDispatch::RespondAndEstablish { .. }),
            "за границей окна responder обязан отвечать снова — \
             иначе бюджет был бы не потолком ставки, а обрывом связи"
        );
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
        let marker = built
            .lr
            .restore_marker
            .expect("restore-marker должен попасть на wire");
        assert_eq!(marker.epoch, 7);
        assert_eq!(
            marker.blinded,
            blind_restore_fingerprint(&[0x99u8; 16], &marker.salt),
            "blinded = SHA-256(fingerprint‖salt)[:16] над правильным fingerprint'ом и salt'ом с wire"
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
