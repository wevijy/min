//! Handlers for the Link-establishing packets of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::PreauthFragment`: reassembles the pre-Link PQ handshake and registers the
/// resulting Link session.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_preauth_fragment<T: Transport>(
    frag: Vec<u8>,
    from: TransportAddr,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // S6-A4c: pre-Link PQ-handshake. Реассемблим
    // через guard (DoS-cap+TTL); на Complete →
    // respond (responder) / finish (initiator) →
    // регистрируем 64B hybrid-base как Link-сессию.
    let now = clock.now();
    let my_delivery = my_lxmf_dest.hash;
    let my_prop = my_propagation_dest.as_ref().map(|d| d.hash);
    let dispatch = state.pq_link_state.on_fragment(&frag, from, now, me, |lr| {
        lr.destination_hash == my_delivery || my_prop == Some(lr.destination_hash)
    });
    match dispatch {
        crate::pq_link::PqDispatch::RespondAndEstablish {
            link_id,
            base,
            framed_lp_fragments,
            matched_dest,
        } => {
            // A4c-followup: тег сессии по тому, какой
            // наш destination matched в LR. Propagation-
            // Link демуксится иначе (handlers.rs:835 —
            // 0xC0-batch ingest vs delivery-decrypt),
            // потому хардкод Delivery ронял бы prop-трафик.
            let target_kind = if my_prop == Some(matched_dest) {
                link_state::LinkTargetKind::Propagation
            } else {
                link_state::LinkTargetKind::Delivery
            };
            let pq_evicted = state.link_registry.insert(link_state::LinkSession {
                link_id,
                derived_key: base,
                role: link_state::LinkRole::Responder,
                target_kind,
                state: link_state::LinkState::Active,
                activated_at: now,
                last_inbound: now,
                last_keepalive_sent: None,
                verified_identity: None,
                rtt: None,
                // PQ-Link: dup-защита LR живёт в
                // preauth_guard (Replayed), LP-wire
                // не храним.
                responder_lp_wire: None,
                // `LINK-CAP-PER-SOURCE`: единственная
                // responder-конструкция в node.rs —
                // отсюда и берётся `source`, который
                // потребляет `responder_victim`.
                source: Some(from),
            });
            // `LINK-COUNT-UNCAPPED`: PQ-preauth —
            // ВТОРАЯ дверь к непрошеной responder-
            // сессии, и она тоже неаутентифицирована.
            // Пропустить уборку здесь значило бы
            // оставить ровно ту же утечку
            // `state.resource_links`, что чинит слайс:
            // реестр стоял бы в потолке, а карта
            // росла бы дальше.
            if let Some(ev) = pq_evicted {
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_responder_link_evicted();
                }
                forget_link_satellites(
                    &ev.link_id,
                    &mut state.resource_links,
                    &mut state.resource_budget,
                    &mut state.bundle_served,
                    &mut state.sync_links,
                    &mut state.tracked_uploads,
                    &mut state.ratchet_registry,
                    &state.store,
                    events_tx,
                    "responder cap eviction",
                );
            }
            // R4b-integ symmetry: пир может слать
            // Resource поверх этого PQ-Link'а.
            if let Some(dk) = state.link_registry.derived_key(&link_id) {
                state.resource_links.entry(link_id).or_insert_with(|| {
                    ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder)
                });
            }
            for f in framed_lp_fragments {
                if let Err(e) = transport.send_to(from, f).await {
                    tracing::debug!(error = %e, ?from,
                                                "PQ-LP fragment send_to failed");
                }
            }
            info!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "S6-A4c: PQ-Link established (responder)"
            );
            emit(
                events_tx,
                NodeEvent::LinkEstablished {
                    link_id,
                    role: crate::events::LinkRole::Responder,
                },
            );
        }
        crate::pq_link::PqDispatch::FinishAndEstablish {
            link_id,
            dest_hash,
            base,
            rtt,
        } => {
            let _ = state.link_registry.insert(link_state::LinkSession {
                link_id,
                derived_key: base,
                role: link_state::LinkRole::Initiator,
                target_kind: link_state::LinkTargetKind::Delivery,
                state: link_state::LinkState::Active,
                activated_at: now,
                last_inbound: now,
                last_keepalive_sent: None,
                verified_identity: None,
                rtt,
                responder_lp_wire: None,
                source: None,
            });
            // RNS-C2-S3b (LRRTT, Link.py:440): initiator
            // знает handshake-RTT ⇒ шлёт его responder'у
            // (питает его Resource-ретрансмиссию). rtt
            // уже в нашей сессии (поле выше).
            // `PKT-F6b`: тот же хелпер, что у четырёх
            // классических сайтов — здесь он был
            // инлайном и оставался единственной живой
            // копией механизма на мёртвой ветке.
            if let Some(rtt) = rtt {
                note_and_send_link_rtt(transport, link_id, rtt, state).await;
            }
            if let Some(dk) = state.link_registry.derived_key(&link_id) {
                state.resource_links.entry(link_id).or_insert_with(|| {
                    ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator)
                });
            }
            info!(
                link_id = %hex::encode(link_id),
                dest = %hex::encode(dest_hash),
                "S6-A4c: PQ-Link established (initiator)"
            );
            emit(
                events_tx,
                NodeEvent::LinkEstablished {
                    link_id,
                    role: crate::events::LinkRole::Initiator,
                },
            );
        }
        crate::pq_link::PqDispatch::Pending => {}
        crate::pq_link::PqDispatch::RespondBudgetExhausted => {
            // `PQLINK-RESPOND-AMPLIFIES-TO-
            // UNAUTHENTICATED-SOURCE`: LR к нашему
            // destination'у собран, но PQ-ответ за
            // него в этом окне уже не платим.
            if let Some(sink) = &events_tx {
                sink.note_pq_respond_budget_exhausted();
            }
        }
        crate::pq_link::PqDispatch::GuardRejected => {
            // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
            // поведение то же, что у `Pending`
            // (no-op), считается только факт отказа.
            if let Some(sink) = &events_tx {
                sink.note_preauth_fragment_dropped_guard();
            }
        }
    }
}
