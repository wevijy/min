// SPDX-License-Identifier: Apache-2.0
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
                awaiting_reply_since: None,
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
                pq: Default::default(),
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
                    &mut state.link_pq,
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
                awaiting_reply_since: None,
                verified_identity: None,
                rtt,
                responder_lp_wire: None,
                source: None,
                pq: Default::default(),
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
        crate::pq_link::PqDispatch::ResponderDisabled => {
            // `LINK-PQ-UPGRADE` §10: no answer, counted.
            if let Some(sink) = &events_tx {
                sink.note_pq_link_responder_disabled();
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

/// `IncomingPacket::LinkRequest`: the restore-LR fast path and the responder side of Link
/// establishment for our destinations.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_link_request<T: Transport>(
    lr: min_packet::LinkRequest,
    from: TransportAddr,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    info!(?from,
                                link_id = %hex::encode(min_packet::compute_link_id(&lr)),
                                has_restore_marker = lr.restore_marker.is_some(),
                                "LR received");
    // A-S1 S3b: pre-dispatch для restore-LR. Match-
    // fast-path (resume без BUNDLE) = carry [A-S1-
    // resume-fast-path]; нет match'а — silent-drop.
    // Vanilla LR (marker=None) → существующий flow.
    //
    // A-S1-RESTORE-SCAN-PREAUTH: адресат проверяется
    // ЗДЕСЬ, до lookup'а. Раньше первой же работой на
    // неаутентифицированном LR был перебор mls_state, а
    // «этот LR вообще не к нам» выяснялось лишь внутри
    // handle_incoming_link_request — то есть после. Всё
    // это тело исполняется синхронно в арме `select!`:
    // пока оно считает, узел не обслуживает ничего.
    let addressed_to_us = lr.destination_hash == my_lxmf_dest.hash
        || my_propagation_dest
            .as_ref()
            .is_some_and(|d| d.hash == lr.destination_hash)
        || state.channels.hosts(&lr.destination_hash);
    if !addressed_to_us {
        tracing::debug!(?from,
                                    target_hash = %hex::encode(
                                        lr.destination_hash),
                                    "LR не к нашему destination — drop до \
                                     любого lookup'а");
        return;
    }
    if let Some(marker) = lr.restore_marker {
        use crate::link_restore::{resolve_restore_marker, RestoreOutcome};
        // Свести decision к Send-значению ДО любого
        // await: RestoreOutcome::Match держит
        // Box<Session> (min_ratchet::Session !Send) —
        // удержание через .await сделало бы node_loop
        // future !Send. peer_dest = Send.
        let (outcome, scan_cost) = resolve_restore_marker(&marker, &state.store);
        let resume_peer: Option<[u8; ADDRESS_LEN]> = match outcome {
            RestoreOutcome::Match {
                peer_credential_pk, ..
            } => {
                if peer_credential_pk.len() == ADDRESS_LEN {
                    let mut peer_dest = [0u8; ADDRESS_LEN];
                    peer_dest.copy_from_slice(&peer_credential_pk);
                    Some(peer_dest)
                } else {
                    tracing::debug!(
                        ?from,
                        "restore-LR match non-16B key \
                                                     — drop"
                    );
                    None
                }
            }
            RestoreOutcome::NoMatch => {
                // Никакого UI-события: маркер не
                // аутентифицирован, а совпадение
                // одного epoch'а раньше называло
                // произвольного пира и толкало
                // автора к ResetRatchet поверх
                // исправной сессии (см. модульную
                // документацию link_restore).
                tracing::debug!(
                    ?from,
                    "restore-LR no-match — silent drop \
                                                 (initiator falls back to vanilla)"
                );
                None
            }
        };
        tracing::trace!(
            rows_examined = scan_cost.rows_examined,
            blobs_unsealed = scan_cost.blobs_unsealed,
            sessions_decoded = scan_cost.sessions_decoded,
            "restore-LR lookup cost"
        );
        // RestoreOutcome (Box<Session>) уже dropped —
        // теперь безопасно await'ить.
        if let Some(peer_dest) = resume_peer {
            // A-S1 S3c: full resume. Reuse vanilla
            // responder-крипто (LP build+send+register),
            // затем resume session bound к Link'у — без
            // BUNDLE.
            if let Some(outcome) = handle_incoming_link_request(
                clock,
                &lr,
                me,
                my_lxmf_dest,
                my_propagation_dest.as_ref(),
                transport,
                from,
                &mut state.link_registry,
            )
            .await
            {
                // `LINK-COUNT-UNCAPPED`: см.
                // vanilla-арм ниже — restore-LR
                // поднимает такую же непрошеную
                // сессию и так же может выселить
                // чужую.
                if let Some(ev) = outcome.evicted_link_id {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_responder_link_evicted();
                    }
                    forget_link_satellites(
                        &ev,
                        &mut state.resource_links,
                        &mut state.resource_budget,
                        &mut state.bundle_served,
                        &mut state.sync_links,
                        &mut state.tracked_uploads,
                        &mut state.ratchet_registry,
                        &mut state.link_pq,
                        &state.store,
                        events_tx,
                        "responder cap eviction",
                    );
                }
                if let Some(dk) = state.link_registry.derived_key(&outcome.link_id) {
                    // R4b-integ symmetry: пир может
                    // слать Resource поверх Link'а.
                    state
                        .resource_links
                        .entry(outcome.link_id)
                        .or_insert_with(|| {
                            ResourceLinkContext::new(dk, outcome.link_id, outcome.role)
                        });
                    emit(
                        events_tx,
                        NodeEvent::LinkEstablished {
                            link_id: outcome.link_id,
                            role: outcome.role,
                        },
                    );
                    // §16.6 D6: nothing goes over this Link before its
                    // upgrade (I6), and the marker is not authenticated —
                    // the session waits for the address the upgrade proves
                    // (`pq_upgrade::on_m3`).
                    state
                        .link_registry
                        .defer_restore(&outcome.link_id, peer_dest);
                    info!(
                        peer = %hex::encode(peer_dest),
                        link_id = %hex::encode(outcome.link_id),
                        "A-S1 S3c: restore-LR match → resume waits for the upgrade (D6)"
                    );
                }
            }
        }
        return;
    }
    // `CHANNEL-S1`: a restore marker names a chat, never a channel, so only
    // the vanilla LR may reach a hosted channel.
    if let Some(outcome) = crate::handlers::handle_incoming_link_request_for(
        clock,
        &lr,
        me,
        my_lxmf_dest,
        my_propagation_dest.as_ref(),
        state.channels.key_for(&lr.destination_hash),
        transport,
        from,
        &mut state.link_registry,
    )
    .await
    {
        // `LINK-COUNT-UNCAPPED`: кап реестра
        // выселил чужую сессию ради этой —
        // снять её спутников ЗДЕСЬ. Иначе кап
        // не давал бы ничего: `state.link_registry`
        // держался бы в потолке, а
        // `state.resource_links` рос бы дальше.
        if let Some(ev) = outcome.evicted_link_id {
            if let Some(sink) = events_tx.as_ref() {
                sink.note_responder_link_evicted();
            }
            forget_link_satellites(
                &ev,
                &mut state.resource_links,
                &mut state.resource_budget,
                &mut state.bundle_served,
                &mut state.sync_links,
                &mut state.tracked_uploads,
                &mut state.ratchet_registry,
                &mut state.link_pq,
                &state.store,
                events_tx,
                "responder cap eviction",
            );
        }
        // R4b-integ: responder готов принять
        // Resource ADV поверх этого Link (тот
        // же router, что у initiator'а).
        if let Some(dk) = state.link_registry.derived_key(&outcome.link_id) {
            state
                .resource_links
                .entry(outcome.link_id)
                .or_insert_with(|| ResourceLinkContext::new(dk, outcome.link_id, outcome.role));
        }
        emit(
            events_tx,
            NodeEvent::LinkEstablished {
                link_id: outcome.link_id,
                role: outcome.role,
            },
        );
    }
}

/// §16.6 D6, R after `Upgraded`: the upgrade proved `peer_dest`, the peer
/// the restore marker named, so its persisted session binds to `link_id` and
/// the queue to it goes out.
pub(super) fn resume_restored_session(
    peer_dest: [u8; ADDRESS_LEN],
    link_id: [u8; 16],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Ok(Some(row)) = state.store.mls_state_load(&peer_dest) else {
        warn!(
            peer = %hex::encode(peer_dest),
            "restore-LR matched but mls_state row vanished — drop"
        );
        return;
    };
    match state.ratchet_registry.restore_established(
        peer_dest,
        &row.blob,
        link_id,
        crate::events::LinkRole::Responder,
        row.version,
    ) {
        Ok(()) => {
            // PKT-F19: см. Established на пути инициатора.
            redrive_after_session_up(&state.store, peer_dest, clock.unix_ms_i64());
            state.delivery_kick = true;
            emit(
                events_tx,
                NodeEvent::SecureSessionEstablished {
                    dest_hash: peer_dest,
                    role: crate::events::LinkRole::Responder,
                },
            );
            info!(
                peer = %hex::encode(peer_dest),
                link_id = %hex::encode(link_id),
                "A-S1 S3c: restore-LR match → resumed after the upgrade (responder, no BUNDLE)"
            );
        }
        Err(e) => warn!(error = %e, "restore_established (responder) failed"),
    }
}
