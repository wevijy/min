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
    // FT-1: PathRequest for OUR destination → we answer
    // with a self-announce.
    // RNS semantics: the requester
    // (e.g. the sender of a QR-initiated contact, who has no
    // pub-identity of ours) learns our key this way → it can encrypt/verify.
    // Without this answer, the sender's MISS park is not
    // resolved between the periodic announce ticks.
    // Reuse `build_self_announce` ⇒ byte-identical to the periodic
    // announce (the wire does not change). Flood protection
    // = the shared `state.announce_limiter` rate-cap (do not use
    // relay.tag_cache here — the relay block above may already have
    // consumed the same (target,tag) when mode≠Off).
    let now_pr = clock.now();
    let for_delivery = pr.target_hash == my_lxmf_dest.hash;
    let for_propagation = my_propagation_dest
        .as_ref()
        .is_some_and(|d| pr.target_hash == d.hash);
    // `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET`:
    // the reply bucket is checked BEFORE the card is assembled —
    // the signature is the most expensive part of the reply, and
    // until now anyone who sent a packet could buy it.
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
        // A path request carries no signature at all, so
        // there is nothing to wait for: admission IS the event, and the originator
        // is credited at once. The split
        // between admission and credit was introduced for cards, where
        // a check exists; here it leaves
        // this axis's behaviour exactly as it was.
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
        // `PKT-F10d` G6: the reply to a path request
        // must carry the SAME fields as the periodic
        // announce of the same address — otherwise the card
        // of the node would depend on the route by which
        // the client got it.
        let pr_app_data = if for_delivery {
            state.announce_app_data.clone()
        } else {
            propagation_app_data(&config.propagation, identity_name, clock)
        };
        // `PATH-RESPONSE-CONTEXT`: the reply is marked
        // with context `0x0B` (RNS
        // `announce(path_response=True)`,
        // `Transport.py:2930`). Until now the reply was
        // byte-identical to the periodic card, and on the
        // trace, a "reply to a path request" was
        // indistinguishable from the periodic announce.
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
        // PKT-F15: a foreign address — but we may know a path to it
        // ourselves. Until now this branch was
        // "not own — relay-only", and resolution
        // worked only while the addressee itself was on
        // the air; neighbours around held both the path and
        // its identity, and had no way of
        // saying so. We do not answer at once: we queue it for
        // `PATH_REQUEST_GRACE`, so that
        // not everyone answers at the same moment.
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
                        "F15: path known — will answer after grace",
                    );
                } else {
                    tracing::debug!(
                        target = %hex::encode(pr.target_hash),
                        "F15: response queue full, skipping",
                    );
                }
            }
            other => tracing::debug!(
                ?from,
                target = %hex::encode(pr.target_hash),
                tag = %hex::encode(pr.tag),
                reason = ?other,
                "PathRequest received (not own, nothing to answer with)",
            ),
        }
    }
}
