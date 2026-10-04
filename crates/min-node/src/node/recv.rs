// SPDX-License-Identifier: Apache-2.0
//! Handlers for the `Proof` and `PathRequest` packets of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::Proof`: resolves a delivery proof and emits `SendReceipt`.
pub(super) fn on_proof(
    proof: min_packet::ProofPacket,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // TASK-170 §7.3: a send under a pair may also be an outbox row (1-1), so
    // its proof goes on to the outbox match.
    super::prove_unproven(&proof, events_tx, state);
    if let Some(outcome) = handle_incoming_proof(&proof, &state.store, &state.path_table) {
        if let Some(send_id) = outcome.send_id {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Delivered { kind: outcome.kind },
                },
            );
        }
    }
}

/// `IncomingPacket::PathRequest`: answers requests for our own destinations with a path-response
/// announce and queues answers for foreign ones we have a path to.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_path_request<T: Transport>(
    pr: PathRequest,
    from: TransportAddr,
    clock: Clock,
    config: &Config,
    identity_name: &str,
    our_transport_id: [u8; ADDRESS_LEN],
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // FT-1: PathRequest на НАШ destination → отвечаем
    // self-announce'ом. RNS-семантика: запросивший
    // (напр. отправитель QR-инициированного контакта,
    // у которого нет нашего pub-identity) так узнаёт
    // наш ключ → может зашифровать/верифицировать.
    // Без этого ответа MISS-парк отправителя не
    // резолвится между периодическими announce-тиками.
    // Reuse `build_self_announce` ⇒ байт-идентично
    // тиковому announce (wire не меняется). Флуд-защита
    // = общий `state.announce_limiter` rate-cap (relay.tag_cache
    // тут НЕ использовать — relay-блок выше уже мог
    // consume'нуть тот же (target,tag) при mode≠Off).
    let now_pr = clock.now();
    let for_delivery = pr.target_hash == my_lxmf_dest.hash;
    let for_propagation = my_propagation_dest
        .as_ref()
        .is_some_and(|d| pr.target_hash == d.hash);
    // `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET`:
    // ведро ответов спрашиваем ДО сборки визитки —
    // подпись это самая дорогая часть ответа, и
    // раньше её покупал любой, кто прислал пакет.
    let answer_budget_ok = (for_delivery || for_propagation)
        && state.path_answer_rl.allow(from, pr.target_hash, now_pr);
    if (for_delivery || for_propagation) && !answer_budget_ok {
        tracing::debug!(
            ?from,
            target = %hex::encode(pr.target_hash),
            "PathRequest answer skipped (per-source answer cap)",
        );
    }
    if answer_budget_ok {
        // У path-request'а подписи нет вовсе, значит
        // ждать нечего: допуск и ЕСТЬ событие, и автор
        // зачитывается сразу. Расщепление
        // допуск/зачёт заведено ради визиток, где
        // проверка существует; здесь оно оставляет
        // поведение этой оси ровно прежним.
        state
            .path_answer_rl
            .charge_originator(pr.target_hash, now_pr);
        let dest = if for_delivery {
            my_lxmf_dest
        } else {
            my_propagation_dest
                .as_ref()
                .expect("for_propagation ⇒ Some")
        };
        // `PKT-F10d` G6: ответ на path-request
        // обязан нести ТЕ ЖЕ поля, что тиковый
        // announce того же адреса, — иначе визитка
        // узла зависела бы от того, каким путём
        // клиент её получил.
        let pr_app_data = if for_delivery {
            state.announce_app_data.clone()
        } else {
            propagation_app_data(&config.propagation, identity_name, clock)
        };
        // `PATH-RESPONSE-CONTEXT`: ответ помечается
        // контекстом `0x0B` (RNS
        // `announce(path_response=True)`,
        // `Transport.py:2930`). До этого ответ был
        // байт-идентичен тиковой визитке, и на
        // трассе «ответ на запрос пути» был
        // неотличим от периодического announce.
        let raw = crate::handlers::announce_wire_observed(
            &build_path_response_announce(me, &pr_app_data, dest, clock),
            "path-response",
        );
        let bytes = raw.len() as u64;
        if state.announce_limiter.can_send(now_pr, bytes) {
            let n = transport.broadcast(raw).await;
            state.announce_limiter.record_sent(now_pr, bytes);
            tracing::info!(
                ?from,
                target = %hex::encode(pr.target_hash),
                receivers = n,
                "PathRequest for own dest → self-announce reply",
            );
        } else {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            tracing::debug!(
                target = %hex::encode(pr.target_hash),
                "PathRequest answer skipped (announce rate-cap)",
            );
        }
    } else if !for_delivery && !for_propagation {
        // PKT-F15: чужой адрес — но путь к нему
        // можем знать мы. До этого ветка была
        // «not own — relay-only», и резолюция
        // работала только пока адресат сам в
        // эфире; соседи вокруг держали и путь, и
        // его identity, и не имели способа это
        // сообщить. Отвечаем не сразу: ставим в
        // очередь на `PATH_REQUEST_GRACE`, чтобы
        // не отвечать всей толпой сразу.
        match crate::relay::path_answer_from_table(
            &pr,
            state.path_table.get(&pr.target_hash),
            our_transport_id,
        ) {
            crate::relay::PathAnswer::Send(_) => {
                if state.pending_path_answers.len() < PATH_ANSWER_MAX_PENDING {
                    state
                        .pending_path_answers
                        .entry(pr.target_hash)
                        .or_insert(now_pr + crate::relay::PATH_REQUEST_GRACE);
                    tracing::debug!(
                        ?from,
                        target = %hex::encode(pr.target_hash),
                        "F15: путь знаем — ответим после grace",
                    );
                } else {
                    tracing::debug!(
                        target = %hex::encode(pr.target_hash),
                        "F15: очередь ответов заполнена, пропускаем",
                    );
                }
            }
            other => tracing::debug!(
                ?from,
                target = %hex::encode(pr.target_hash),
                tag = %hex::encode(pr.tag),
                reason = ?other,
                "PathRequest received (not own, ответить нечем)",
            ),
        }
    }
}
