// SPDX-License-Identifier: Apache-2.0
//! Handlers for the Link-establishing packets of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;
use crate::own_addr::{OwnDests, OwnKind};

/// `IncomingPacket::PreauthFragment`: reassembles the pre-Link PQ handshake and registers the
/// resulting Link session.
pub(super) async fn on_preauth_fragment<T: Transport>(
    frag: Vec<u8>,
    from: TransportAddr,
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        events_tx,
        ..
    } = *env;
    // S6-A4c: pre-Link PQ handshake. We reassemble
    // through the guard (DoS cap + TTL); on Complete →
    // respond (responder) / finish (initiator) →
    // register the 64B hybrid base as a Link session.
    let now = clock.now();
    let own = OwnDests::of(my_lxmf_dest, my_propagation_dest.as_ref());
    let hop_mtu = transport.link_mtu_to(&from);
    let dispatch = state
        .pq_link_state
        .on_fragment(&frag, from, hop_mtu, now, me, |lr| {
            own.kind(&lr.destination_hash).is_some()
        });
    match dispatch {
        crate::pq_link::PqDispatch::RespondAndEstablish {
            link_id,
            base,
            framed_lp_fragments,
            matched_dest,
            mtu,
        } => {
            // A4c-followup: the session tag comes from which
            // of our destinations matched in the LR. A propagation
            // Link is demultiplexed differently (handlers.rs:835 —
            // 0xC0-batch ingest vs delivery-decrypt),
            // so a hardcoded Delivery would break prop traffic.
            let target_kind = match own.kind(&matched_dest) {
                Some(OwnKind::Propagation) => crate::link::state::LinkTargetKind::Propagation,
                _ => crate::link::state::LinkTargetKind::Delivery,
            };
            let pq_evicted = state.link_registry.insert(crate::link::state::LinkSession {
                established_hops: None,
                link_id,
                derived_key: base,
                role: crate::link::state::LinkRole::Responder,
                target_kind,
                state: crate::link::state::LinkState::Active,
                activated_at: now,
                last_inbound: now,
                last_keepalive_sent: None,
                awaiting_reply_since: None,
                verified_identity: None,
                rtt: None,
                // PQ Link: LR duplicate protection lives in
                // preauth_guard (Replayed), LP-wire
                // not stored.
                responder_lp_wire: None,
                // `LINK-CAP-PER-SOURCE`: the only
                // responder construction in node.rs —
                // this is where `source` is taken from, which
                // is consumed by `responder_victim`.
                source: Some(from),
                pq: Default::default(),
                mtu,
            });
            // `LINK-COUNT-UNCAPPED`: PQ-preauth —
            // A SECOND door to an unsolicited responder
            // session, and it is unauthenticated too.
            // Skipping the cleanup here would mean
            // leaving exactly the same leak of
            // `state.resource_links` that the slice fixes:
            // the registry would sit at the ceiling, and the map
            // would keep growing.
            if let Some(ev) = pq_evicted {
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_responder_link_evicted();
                }
                forget_link_satellites(
                    &ev.link_id,
                    &mut state.resources.resource_links,
                    &mut state.resources.resource_budget,
                    &mut state.bundles.bundle_served,
                    &mut state.propagation.sync_links,
                    &mut state.resources.tracked_uploads,
                    &mut state.ratchet_registry,
                    &mut state.link_pq,
                    &state.store,
                    events_tx,
                    "responder cap eviction",
                );
            }
            // R4b-integ symmetry: the peer may send
            // a Resource over this PQ Link.
            if let Some(dk) = state.link_registry.derived_key(&link_id) {
                state
                    .resources
                    .resource_links
                    .entry(link_id)
                    .or_insert_with(|| {
                        ResourceLinkContext::new(
                            dk,
                            link_id,
                            crate::events::LinkRole::Responder,
                            mtu,
                        )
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
            mtu,
        } => {
            let _ = state.link_registry.insert(crate::link::state::LinkSession {
                established_hops: None,
                link_id,
                derived_key: base,
                role: crate::link::state::LinkRole::Initiator,
                target_kind: crate::link::state::LinkTargetKind::Delivery,
                state: crate::link::state::LinkState::Active,
                activated_at: now,
                last_inbound: now,
                last_keepalive_sent: None,
                awaiting_reply_since: None,
                verified_identity: None,
                rtt,
                responder_lp_wire: None,
                source: None,
                pq: Default::default(),
                mtu,
            });
            // RNS-C2-S3b (LRRTT, Link.py:440): initiator
            // knows the handshake RTT ⇒ sends it to the responder
            // (feeding its Resource retransmission). The rtt
            // is already in our session (field above).
            // `PKT-F6b`: the same helper as for the four
            // classic sites — here it was
            // inline and remained the only live
            // copy of the mechanism on a dead branch.
            if let Some(rtt) = rtt {
                note_and_send_link_rtt(transport, link_id, rtt, state).await;
            }
            if let Some(dk) = state.link_registry.derived_key(&link_id) {
                state
                    .resources
                    .resource_links
                    .entry(link_id)
                    .or_insert_with(|| {
                        ResourceLinkContext::new(
                            dk,
                            link_id,
                            crate::events::LinkRole::Initiator,
                            mtu,
                        )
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
            // UNAUTHENTICATED-SOURCE`: the LR to our
            // destination is built, but we no longer pay the PQ reply
            // to it within this window.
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
            // the behaviour is the same as for `Pending`
            // (no-op); only the fact of the refusal is counted.
            if let Some(sink) = &events_tx {
                sink.note_preauth_fragment_dropped_guard();
            }
        }
    }
}

/// `IncomingPacket::LinkRequest`: the restore-LR fast path and the responder side of Link
/// establishment for our destinations.
pub(super) async fn on_link_request<T: Transport>(
    lr: min_packet::LinkRequest,
    from: TransportAddr,
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        events_tx,
        ..
    } = *env;
    info!(?from,
                                link_id = %hex::encode(min_packet::compute_link_id(&lr)),
                                has_restore_marker = lr.restore_marker.is_some(),
                                "LR received");
    // A-S1 S3b: pre-dispatch for restore-LR. The match
    // fast path (resume without BUNDLE) = carry [A-S1-
    // resume-fast-path]; no match — a refusal LP (TASK-469,
    // `link::restore` module docs).
    // Vanilla LR (marker=None) → the existing flow.
    //
    // A-S1-RESTORE-SCAN-PREAUTH: the addressee is checked
    // HERE, before the lookup. Previously the first piece of work on
    // an unauthenticated LR was a scan of mls_state, and
    // \"this LR is not for us at all\" was found out only inside
    // handle_incoming_link_request — that is, after. The whole
    // of this body runs synchronously in the `select!` arm:
    // while it computes, the node serves nothing.
    let addressed_to_us = OwnDests::of(my_lxmf_dest, my_propagation_dest.as_ref())
        .kind_among(&lr.destination_hash, &state.rendezvous, |d| {
            state.channels.hosts(d)
        })
        .is_some()
        || state
            .visible
            .answers(&lr.destination_hash, tokio::time::Instant::now())
            .is_some();
    // TASK-592: a `LinkProof` on the permanent address would tell whoever
    // holds the address and the key that their owner is in reach.
    let silent = !config.announce.answers_permanent
        && OwnDests::of(my_lxmf_dest, my_propagation_dest.as_ref()).kind(&lr.destination_hash)
            == Some(OwnKind::Delivery);
    if !addressed_to_us || silent {
        tracing::debug!(?from,
                                    target_hash = %hex::encode(
                                        lr.destination_hash),
                                    "LR not to our destination — drop before any lookup");
        return;
    }
    // TASK-598: an LR to a rendezvous address is answered with the key of
    // that address.
    let rendezvous_key = state.rendezvous.answer_key(&lr.destination_hash);
    let rendezvous_psk = state.rendezvous.link_psk(&lr.destination_hash);
    let rendezvous_answer = match (&rendezvous_key, &rendezvous_psk) {
        (Some(key), Some(psk)) => Some(crate::handlers::AnswerKey::Rendezvous { key, psk }),
        _ => None,
    };
    // TASK-599: the Link then serves that pair, and its upgrade is sealed
    // under the pair's secret.
    let pair = state.rendezvous.pair_listening(&lr.destination_hash);
    if let Some(marker) = lr.restore_marker {
        use crate::link::restore::{resolve_restore_marker, RestoreOutcome};
        // Reduce the decision to a Send value BEFORE any
        // await: RestoreOutcome::Match holds
        // Box<Session> (min_ratchet::Session !Send) —
        // holding across .await would make node_loop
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
                                                     — refused"
                    );
                    None
                }
            }
            RestoreOutcome::NoMatch => {
                // No UI event: the marker is not
                // authenticated, and a match from
                // one epoch earlier would name
                // an arbitrary peer and push the
                // user toward ResetRatchet over a
                // healthy session (see the module
                // docs of link::restore).
                tracing::debug!(
                    ?from,
                    "restore-LR no-match — refused in the LP \
                                                 (initiator runs the BUNDLE on this Link)"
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
        // RestoreOutcome (Box<Session>) is already dropped —
        // now it is safe to await.
        //
        // A-S1 S3c: full resume. Reuse vanilla responder crypto
        // (LP build+send+register), then the resume session bound to
        // the Link — without BUNDLE. TASK-469: without a match the
        // same Link comes up under a refusal LP, and the initiator
        // runs the BUNDLE on it instead of waiting out its LP window.
        if let Some(outcome) = crate::handlers::handle_incoming_restore_link_request(
            clock,
            &lr,
            me,
            my_lxmf_dest,
            my_propagation_dest.as_ref(),
            resume_peer.is_some(),
            rendezvous_answer,
            transport,
            from,
            &mut state.link_registry,
        )
        .await
        {
            // `LINK-COUNT-UNCAPPED`: see
            // the vanilla arm below — a restore-LR
            // raises the same unsolicited
            // session and likewise may evict
            // someone else's.
            if let Some(ev) = outcome.evicted_link_id {
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_responder_link_evicted();
                }
                forget_link_satellites(
                    &ev,
                    &mut state.resources.resource_links,
                    &mut state.resources.resource_budget,
                    &mut state.bundles.bundle_served,
                    &mut state.propagation.sync_links,
                    &mut state.resources.tracked_uploads,
                    &mut state.ratchet_registry,
                    &mut state.link_pq,
                    &state.store,
                    events_tx,
                    "responder cap eviction",
                );
            }
            if let Some(pair) = pair {
                state.link_registry.set_pair(&outcome.link_id, pair);
            }
            if let Some(dk) = state.link_registry.derived_key(&outcome.link_id) {
                // R4b-integ symmetry: the peer may
                // send a Resource over the Link.
                state
                    .resources
                    .resource_links
                    .entry(outcome.link_id)
                    .or_insert_with(|| {
                        ResourceLinkContext::new(
                            dk,
                            outcome.link_id,
                            outcome.role,
                            state.link_registry.mtu(&outcome.link_id),
                        )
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
                if let Some(peer_dest) = resume_peer {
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
        state
            .channels
            .key_for(&lr.destination_hash)
            .map(crate::handlers::AnswerKey::Channel)
            .or(rendezvous_answer)
            .or(state
                .visible
                .answers(&lr.destination_hash, tokio::time::Instant::now())
                .map(crate::handlers::AnswerKey::Visible)),
        transport,
        from,
        &mut state.link_registry,
    )
    .await
    {
        // `LINK-COUNT-UNCAPPED`: the registry cap
        // evicted someone else's session for this one —
        // clear its satellites HERE. Otherwise the cap
        // would give nothing: `state.link_registry`
        // would sit at the ceiling, and
        // `state.resource_links` would keep growing.
        if let Some(ev) = outcome.evicted_link_id {
            if let Some(sink) = events_tx.as_ref() {
                sink.note_responder_link_evicted();
            }
            forget_link_satellites(
                &ev,
                &mut state.resources.resource_links,
                &mut state.resources.resource_budget,
                &mut state.bundles.bundle_served,
                &mut state.propagation.sync_links,
                &mut state.resources.tracked_uploads,
                &mut state.ratchet_registry,
                &mut state.link_pq,
                &state.store,
                events_tx,
                "responder cap eviction",
            );
        }
        if let Some(pair) = pair {
            state.link_registry.set_pair(&outcome.link_id, pair);
        }
        // R4b-integ: the responder is ready to accept
        // a Resource ADV over this Link (the same
        // router as the initiator's).
        if let Some(dk) = state.link_registry.derived_key(&outcome.link_id) {
            state
                .resources
                .resource_links
                .entry(outcome.link_id)
                .or_insert_with(|| {
                    ResourceLinkContext::new(
                        dk,
                        outcome.link_id,
                        outcome.role,
                        state.link_registry.mtu(&outcome.link_id),
                    )
                });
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
    // TASK-753: of two crossing restore-Links, the session lives on the
    // lower one; ours is that one, so the peer's is left unbound.
    if let Some(ours) =
        super::ratchet_link::crossed_restore_winner(state, &peer_dest, link_id, false, clock.now())
    {
        info!(
            peer = %hex::encode(peer_dest),
            link_id = %hex::encode(link_id),
            kept = %hex::encode(ours),
            "TASK-753: restore-Links crossed — the session stays on the lower one (ours)"
        );
        return;
    }
    bind_restored_session(peer_dest, link_id, clock, events_tx, state);
}

/// TASK-907: the peer sends its session's frames on a restore-Link this node
/// left unbound for a crossing ([`super::ratchet_link::crossed_restore_winner`]).
/// The peer keeps the session there, so it was no crossing: it restarted, and
/// the Link kept here is one it no longer has. The session moves to the
/// peer's Link, unless the kept one was heard since that came up: then both
/// ends hold it, and the frame is one sent before they settled.
///
/// Call it only for a frame that opened under the Link's key.
pub(super) fn take_up_unbound_restore(
    link_id: [u8; 16],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state.ratchet_registry.dest_for_link(&link_id).is_some() {
        return;
    }
    let Some(theirs) = state.link_registry.get(&link_id) else {
        return;
    };
    let Some(peer) = theirs.pq.restore_peer else {
        return;
    };
    let proved = state
        .link_registry
        .verified_peer(&link_id)
        .is_some_and(|p| p.address == peer);
    let kept = state.ratchet_registry.established_link_id(&peer);
    let kept_heard = kept
        .and_then(|kept| state.link_registry.get(&kept))
        .is_some_and(|kept| kept.last_inbound > theirs.activated_at);
    if !proved || kept.is_none() || kept_heard {
        return;
    }
    info!(
        peer = %hex::encode(peer),
        link_id = %hex::encode(link_id),
        "TASK-907: the peer's session is on its restore-Link, the kept one is silent"
    );
    bind_restored_session(peer, link_id, clock, events_tx, state);
}

/// Bind the stored session with `peer_dest` to `link_id`, the peer's
/// restore-Link, and send the queue to it.
fn bind_restored_session(
    peer_dest: [u8; ADDRESS_LEN],
    link_id: [u8; 16],
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // TASK-712: the Link the session ran on here, if the peer's restore
    // replaces a live one.
    let replaced = state
        .ratchet_registry
        .established_link_id(&peer_dest)
        .filter(|old| *old != link_id);
    let row = match state.store.mls_state_load(&peer_dest) {
        Ok(Some(row)) => row,
        Ok(None) => {
            warn!(
                peer = %hex::encode(peer_dest),
                "restore-LR matched but mls_state row vanished — drop"
            );
            return;
        }
        Err(e) => {
            warn!(
                peer = %hex::encode(peer_dest),
                error = %e,
                "restore-LR matched but mls_state unreadable — drop"
            );
            return;
        }
    };
    match state
        .ratchet_registry
        .restore_established(peer_dest, &row.blob, link_id, row.version)
    {
        Ok(()) => {
            // PKT-F19: see Established on the initiator's path.
            redrive_after_session_up(&state.store, peer_dest, clock.unix_ms_i64());
            state.delivery.node_letters.note_session_up(peer_dest);
            if let Some(old) = replaced {
                redrive_sent_on_replaced_link(&state.store, peer_dest, &old, clock.unix_ms_i64());
            }
            state.delivery.delivery_kick = true;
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
