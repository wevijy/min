// SPDX-License-Identifier: Apache-2.0
//! The body of the `path_retry_tick` arm of `node_loop`: drives pending path
//! resolution and the queues waiting on it. Moved out of `ticks.rs` verbatim
//! (TASK-322); the other timer arms stay there. The pending-path state
//! machine it advances, `drive_pending_path`, joined it from `node.rs`
//! verbatim (TASK-322).

use super::*;

/// `path_retry_tick`: drives pending path resolution and the queues waiting on it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_path_retry<T: Transport>(
    clock: Clock,
    config: &Config,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    state: &mut NodeLoopState,
) {
    // `QUEUE-2`: take transport readings. We deliberately do not start
    // a separate timer — `ffi_lifecycle`
    // is sensitive to the length of the start-up path, and a frequency of
    // 500 ms for a monotonic counter is excessive anyway.
    if let Some(sink) = &events_tx {
        sink.note_transport_dropped_frames(transport.dropped_frames());
    }

    drive_pending_path(pathfinder_cfg, transport, events_tx, state).await;

    // PKT-F15: replies to others' path requests that arrived after the grace
    // are built HERE, not at receipt of the request: during the pause the table could
    // have been updated, and the freshest available should be given.
    // Airtime is limited by the same `state.announce_limiter` as
    // our own cards: a reply is the same kind of card on
    // the wire, and it must not have a separate budget.
    let now_pa = clock.now();
    let due: Vec<[u8; ADDRESS_LEN]> = state
        .paths
        .pending_path_answers
        .iter()
        .filter(|(_, owed)| now_pa >= owed.due)
        .map(|(t, _)| *t)
        .collect();
    for target in due {
        let Some(owed) = state.paths.pending_path_answers.remove(&target) else {
            continue;
        };
        // The gate "the requester = our next_hop" passed at receipt
        // (`recv.rs`), asker by asker.
        let answer =
            crate::relay::path_answer_from_table(state.paths.path_table.get(&target), false);
        let crate::relay::PathAnswer::Send(wire) = answer else {
            tracing::debug!(
                target = %hex::encode(target),
                "F15: during grace there is nothing left to answer with",
            );
            continue;
        };
        let bytes = wire.len() as u64;
        // TASK-609 (plan §0.1 П10): each neighbour that asked gets its own
        // copy, paid from the same budget; nobody else hears it.
        for via in owed.askers {
            if !state.announce.announce_limiter.can_send(now_pa, bytes) {
                if let Some(sink) = &events_tx {
                    sink.note_announce_tx_capped();
                }
                tracing::debug!(
                    target = %hex::encode(target),
                    "F15: the path-request response was eaten by the rate cap",
                );
                break;
            }
            // TASK-650: an answer to a stalled neighbour must not hold the loop.
            match transport.try_send_to(via, wire.clone()).await {
                Ok(()) => {
                    state.announce.announce_limiter.record_sent(now_pa, bytes);
                    tracing::debug!(
                        target = %hex::encode(target),
                        ?via,
                        "F15: answered a foreign path-request from our own table",
                    );
                }
                Err(e) => tracing::debug!(?via, error = %e, "F15: path answer send failed"),
            }
        }
    }

    let now = tokio::time::Instant::now();
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: top-up of the held messages beyond the cap
    // remainder. The slot is freed by the recipient's proof (the queue row is removed)
    // and by the failure of the delivery leg (the entry has left `client_legs`).
    //
    // The engine has to be its own: without it the remainder would wait for the next
    // announce of the addressee, and the cap would be not a cure but a
    // regression (measurement `prop_fanout_cap.rs`: at the production cadence of
    // announce 240 s, delivery 12/50 against 50/50 without the cap).
    if config.propagation.enabled && !state.delivery.delivery_backlog.is_empty() {
        let cap = config.propagation.max_concurrent_deliveries;
        let busy =
            delivery_in_flight_transient_ids(&state.client_legs, &state.resources.resource_links)
                .len();
        if cap == 0 || busy < cap {
            let dests: Vec<[u8; ADDRESS_LEN]> =
                state.delivery.delivery_backlog.iter().copied().collect();
            for dest in dests {
                // The path to the addressee may have gone stale while the queue waited:
                // then the envelope has nowhere to go, but the row is intact — it returns
                // on the addressee's next announce.
                if state.paths.path_table.get(&dest).is_none() {
                    // `DELIVERY-BACKLOG-ENTRY-NEVER-REMOVED`: the row
                    // leaves together with the path. It is not lost — the arm of the
                    // announce of the same addressee will return it;
                    // but without removal the set would grow by one for each peer that
                    // left with a non-empty queue, and never decrease.
                    state.delivery.delivery_backlog.remove(&dest);
                    state.delivery.delivery_retry.remove(&dest);
                    continue;
                }
                // §16.4 D4: a recipient whose last upgrade failed waits out
                // its pause; the first look at a fresh failure starts it.
                if state
                    .delivery
                    .delivery_retry
                    .get_mut(&dest)
                    .is_some_and(|retry| !retry.may_attempt(now))
                {
                    continue;
                }
                let in_flight = delivery_in_flight_transient_ids(
                    &state.client_legs,
                    &state.resources.resource_links,
                );
                let more = deliver_propagation_queue(
                    dest,
                    clock,
                    my_lxmf_dest,
                    transport,
                    in_flight,
                    &config.propagation,
                    events_tx,
                    state,
                )
                .await;
                if !more {
                    state.delivery.delivery_backlog.remove(&dest);
                }
            }
        }
    }
    // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: the Link came up,
    // the request went out — and the node went silent. The `awaiting` slot
    // was cleared ONLY by LINKCLOSE from it and by
    // a parsed reply, so the silence kept the
    // client in an unclosed sync forever: `Failed` was not
    // emitted, and the UI "fetch my mail" hung without
    // an outcome. A window of its own per phase, because there is still
    // nothing to bury (the mail stayed on the node) —
    // but it has to say so.
    let expired_sync_req: Vec<[u8; min_packet::LINK_ID_LEN]> = state
        .propagation
        .sync_links
        .iter()
        .filter(|(_, st)| now.duration_since(st.awaiting_since) > st.response_wait)
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired_sync_req {
        if let Some(st) = state.propagation.sync_links.remove(&link_id) {
            info!(
                link_id = %hex::encode(link_id),
                waited_s = st.response_wait.as_secs(),
                "PKT-F10d G1: node accepted the Link but did not answer the request"
            );
            // TASK-828: not a word on the Link since the request, not even to
            // a probe: the node no longer has it, and the next sync raises
            // its own. A node that is only slow answers the probe.
            if state.link_registry.is_unanswered(&link_id) {
                state.client_legs.forget_raised_link(&link_id);
            }
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: crate::events::PropagationSyncStatus::Failed {
                        reason: "node did not reply to the mail request".into(),
                    },
                },
            );
        }
    }
    super::channel::on_tick(now, clock.unix_secs(), transport, events_tx, state).await;
    // TASK-170 §3.1: the envelopes of a Link raised to carry them that got
    // no proof in time go to the storage node; a proved one that is gone is
    // forgotten.
    for carry in state.pairs.carry.expire(now) {
        state.rendezvous.unproved(&carry.dest);
        super::carry_via_node(
            carry.dest,
            carry.envelopes,
            None,
            clock,
            &config.propagation,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    super::raise_waiting_carries(
        transport,
        &mut state.pairs.carry,
        &mut state.rendezvous,
        events_tx,
    )
    .await;
    let links = &state.link_registry;
    state
        .pairs
        .carry
        .prune_open(|link_id| links.get(link_id).is_some());
    // TASK-170 §7.1: sends waiting for their peer's part B.
    super::drive_bundle_wait(me, transport, events_tx, clock.unix_ms_i64(), now, state).await;
    super::node_letters::drive(transport, events_tx, clock.unix_ms_i64(), now, state).await;
    super::bundle_relay::ask_members(now, clock, my_lxmf_dest, transport, events_tx, state).await;
    // TASK-170 §7.3: the dead-pair verdict and its resends.
    super::drive_proof_wait(me, transport, events_tx, clock.unix_ms_i64(), now, state).await;
    // TASK-245: group copies to a member with no life go to a storage node.
    super::park_on_node(
        me,
        clock,
        &config.propagation,
        my_lxmf_dest,
        transport,
        events_tx,
        now,
        state,
    )
    .await;
    // ANNOUNCE-A3b: the bundle pull did not fit into
    // PQ_BUNDLE_PULL_TTL (the LP did not arrive OR the bundle did not
    // arrive). One window for both phases: outwardly this is one
    // outcome — no keys. An honest Failed, so that A4 can
    // tell "not yet" from "will not be".
    let expired_bp: Vec<[u8; min_packet::LINK_ID_LEN]> = state
        .bundles
        .bundle_pulls
        .iter()
        .filter(|(_, p)| p.expired(now))
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired_bp {
        if let Some(p) = state.bundles.bundle_pulls.remove(&link_id) {
            // SIM-FIND-13-S3: what exactly the
            // death ended with — the Link did not come up OR the bundle did not
            // arrive, and in the second case how many
            // parts were thrown away. The premise "almost
            // assembled 7 KB" is verifiable only this way.
            let discarded = match p.phase {
                BundlePullPhase::AwaitingLinkProof(_) => {
                    state.rendezvous.unproved(&p.peer);
                    None
                }
                BundlePullPhase::AwaitingBundle { .. } => Some(
                    state
                        .resources
                        .resource_links
                        .get(&link_id)
                        .map(|r| r.incoming_parts())
                        .unwrap_or((0, 0)),
                ),
            };
            if let Some(sink) = events_tx.as_ref() {
                sink.note_pq_bundle_pull_timeout(discarded);
            }
            info!(
                peer = %hex::encode(p.peer),
                link_id = %hex::encode(link_id),
                discarded_parts = ?discarded,
                "A3b: PQ-bundle pull timeout"
            );
            emit(
                events_tx,
                NodeEvent::PqBundleFailed {
                    dest_hash: p.peer,
                    reason: "bundle pull timeout".to_string(),
                },
            );
        }
    }
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: the engine of
    // held INCOMING messages. It lives in this same tick, not in
    // its own: it catches up with another's binding and waits for another's
    // card — both come over the air, and half a second of
    // delay means nothing against them. Its own
    // arm is deliberately not made: at rest the map is empty, and
    // an extra timer would wake the node.
    //
    // Less often than the tick itself: each pass costs
    // a `pq_readiness` (a read of `known_dest`) for EACH
    // held sender, and we wait for the card at a 240 s
    // period — half-second precision buys nothing here.
    // The urgent case (the binding has already happened)
    // does not go here but to the `PqBundleBound` arm,
    // and that one is instant.
    if !state.holds.awaiting_sender_bundle.is_empty()
        && now.saturating_duration_since(state.holds.held_driven_at) >= HELD_INBOUND_DRIVE_INTERVAL
    {
        state.holds.held_driven_at = now;
        let background_delivery = state.device.background_delivery;
        drive_held_inbound(
            clock,
            me,
            transport,
            events_tx,
            background_delivery,
            now,
            state,
        )
        .await;
    }
    // SIM-FIND-13-S3: the retry of the bundle REQUEST with the same
    // backoff as the LR. The request is 26 B in one
    // Link packet, and it was one-shot: a measurement gave
    // 23% of sent requests not reaching the peer, and the price of each is a whole
    // silence window and a pull from scratch. The retry is safe by construction:
    // the responder hands the bundle out once per Link
    // (`state.bundle_served`), so a duplicate request is a no-op
    // (SIM-FIND-4), not a second Resource of 6.9 KB.
    // We retry ONLY while no ADV has arrived: once
    // the transfer has started, the holes are healed by the Resource's ARQ.
    // (see below)
    for (link_id, bp) in state.bundles.bundle_pulls.iter_mut() {
        let BundlePullPhase::AwaitingBundle {
            req_wire,
            last_req_sent,
            attempts,
        } = &mut bp.phase
        else {
            continue;
        };
        let adv_arrived = state
            .resources
            .resource_links
            .get(link_id)
            .map(|r| r.incoming_parts().1 > 0)
            .unwrap_or(false);
        if adv_arrived {
            continue;
        }
        // TASK-170 (e): a "busy" proves the request arrived; repeating it
        // would ask the owner again before the time it named.
        if state.bundles.bundle_relay.is_owner_busy(&bp.peer, now) {
            continue;
        }
        if lr_retransmit_due(now, *last_req_sent, *attempts) {
            let pkt = DataPacket::new_for_link(
                *link_id,
                req_wire.clone(),
                min_packet::CONTEXT_PQ_BUNDLE_REQ,
            );
            transport.broadcast(pkt.to_bytes()).await;
            *attempts += 1;
            *last_req_sent = now;
            tracing::debug!(
                peer = %hex::encode(bp.peer),
                attempt = *attempts,
                "SIM-FIND-13-S3: PQ-bundle request retransmit"
            );
        }
    }
    // SIM-FIND-6: LR retransmit with backoff 1 s / 2 s / 4 s
    // within RATCHET_LINK_TTL. It heals a dropped LR
    // directly and a dropped LP indirectly (a re-LR with the same
    // link_id → the idempotent responder re-sends the LP).
    for prl in state.pending_ratchet_links.values_mut() {
        if lr_retransmit_due(now, prl.last_lr_sent, prl.attempts) {
            transport.broadcast(prl.lr_wire.clone()).await;
            prl.attempts += 1;
            prl.last_lr_sent = now;
            tracing::debug!(
                dest = %hex::encode(prl.peer_dest_hash),
                attempt = prl.attempts,
                "SIM-FIND-6: LR retransmit"
            );
        }
    }
    // SIM-FIND-6: retransmit of handshake stages over
    // a live Link (BUNDLE/RESPONSE/WELCOME).
    for act in state.ratchet_registry.tick_retransmits(clock.now()) {
        let RatchetAction::SendOnLink {
            link_id,
            wrapper_flags,
            plain,
        } = act
        else {
            continue;
        };
        let (Some(link_key), Some(dir)) = (
            state.link_registry.derived_key(&link_id),
            state.link_registry.get(&link_id).map(|s| s.role.tx_dir()),
        ) else {
            continue;
        };
        // `RELAY-DOES-NOT-CHECK-MTU` (R): if a stage has already gone out as a Resource
        // (`send_ratchet_stage`) and the transfer is still in flight, the holes are healed by
        // its own ARQ — a blind backoff retry here would start a SECOND
        // competing Resource transfer of the same payload (a mirror of `adv_arrived`
        // in `bundle_pulls` above in this same tick).
        if oversized_handshake_stage(wrapper_flags, &plain)
            && state
                .resources
                .resource_links
                .get(&link_id)
                .is_some_and(|r| r.has_outgoing())
        {
            continue;
        }
        send_ratchet_stage(
            transport,
            &mut state.resources.resource_links,
            link_id,
            dir,
            wrapper_flags,
            &plain,
            &link_key,
        )
        .await;
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "SIM-FIND-6: handshake-stage retransmit"
        );
    }
    // A-S4c2: state.pending_ratchet_links TTL — the LP did not arrive
    // → SecureSessionFailed.
    let expired_rl: Vec<[u8; min_packet::LINK_ID_LEN]> = state
        .pending_ratchet_links
        .iter()
        .filter(|(_, prl)| now.duration_since(prl.created_at) > prl.lp_wait)
        .map(|(k, _)| *k)
        .collect();
    for link_id in expired_rl {
        if let Some(prl) = state.pending_ratchet_links.remove(&link_id) {
            if let Some(sink) = events_tx.as_ref() {
                sink.note_link_proof_timeout();
            }
            tracing::debug!(
                dest = %hex::encode(prl.peer_dest_hash),
                waited_s = prl.lp_wait.as_secs(),
                restore = prl.restore.is_some(),
                "PKT-F16: LinkProof wait window expired"
            );
            // TASK-595: a restore request and its vanilla repeat are one
            // try of the address; the verdict falls on the last.
            if let (Some(found), None) = (&prl.via, &prl.restore) {
                state.rendezvous.unanswered(&found.peer, &found.addr);
            }
            if prl.restore.is_some() {
                // A-S1 S3c: the restore-LR did not get an LP — lost, or the
                // responder predates the refusal LP (TASK-469) and dropped
                // it silently. Fallback to a fresh vanilla BUNDLE
                // (allow_restore=false ⇒ no repeated restore → no
                // loop; a vanilla timeout gives an honest Failed).
                match PublicIdentity::from_bytes(&prl.pending.responder_long_term_pub) {
                    Ok(recipient_pub) => {
                        info!(
                            dest = %hex::encode(prl.peer_dest_hash),
                            "A-S1 S3c: restore-LR timeout → vanilla BUNDLE fallback"
                        );
                        initiate_ratchet_link(
                            prl.peer_dest_hash,
                            recipient_pub,
                            me,
                            &mut state.ratchet_registry,
                            transport,
                            &mut state.pending_ratchet_links,
                            events_tx,
                            &mut state.store,
                            false,
                            &state.paths.path_table,
                            &state.client_legs,
                            prl.via,
                            prl.pending.pair_psk.clone(),
                        )
                        .await;
                    }
                    Err(e) => {
                        warn!(error = %e,
                                    "restore fallback: bad responder pub — Failed");
                        emit(
                            events_tx,
                            NodeEvent::SecureSessionFailed {
                                dest_hash: prl.peer_dest_hash,
                                reason: "ratchet Link handshake timeout (no LinkProof)".into(),
                            },
                        );
                    }
                }
            } else {
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash: prl.peer_dest_hash,
                        reason: "ratchet Link handshake timeout (no LinkProof)".into(),
                    },
                );
            }
        }
    }
    // A-S4c2-miss-resume: the path did not resolve within the TTL → an honest Failed
    // (instead of an endless wait for a resolve that will not come).
    let expired_se: Vec<[u8; ADDRESS_LEN]> = state
        .delivery
        .pending_secure_establish
        .iter()
        .filter(|(_, started)| now.duration_since(**started) > RATCHET_ESTABLISH_PATH_TTL)
        .map(|(k, _)| *k)
        .collect();
    for dest_hash in expired_se {
        state.delivery.pending_secure_establish.remove(&dest_hash);
        emit(
            events_tx,
            NodeEvent::SecureSessionFailed {
                dest_hash,
                reason: "no path to peer (PathRequest timeout)".into(),
            },
        );
    }
    // A-S4c2: gc_expired evicts Pending* older than RATCHET_PENDING_TTL
    // OR stages that exhausted their retransmits
    // (`COLD-START-STALL-UNDER-LOSS`).
    let now_std = clock.now();
    let expired_sessions = state.ratchet_registry.gc_expired(now_std);
    for (dest_hash, why) in expired_sessions {
        match why {
            crate::ratchet_session::ExpiredBy::Ttl => {
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash,
                        reason: "ratchet handshake timeout (>30s without completion)".into(),
                    },
                );
            }
            // `COLD-START-STALL-UNDER-LOSS`: the stage gave up, but that is
            // not a refusal — the queue will raise a new attempt right away.
            // `SecureSessionFailed` reaches Android and prints
            // a toast "Secure session: …", that is, the error would appear on screen
            // exactly where the reinstall succeeds.
            crate::ratchet_session::ExpiredBy::StageExhausted => {
                tracing::debug!(
                    dest = %hex::encode(dest_hash),
                    "COLD-START: handshake stage exhausted its retransmits — record dropped for \
                        a new attempt"
                );
            }
        }
    }
    // `COLD-START-STALL-UNDER-LOSS`: some of the entries removed above died
    // not by TTL but by exhaustion of the stage's retransmits.
    if let Some(sink) = events_tx.as_ref() {
        sink.set_ratchet_hs_exhausted(state.ratchet_registry.hs_exhausted());
    }
}

/// Advance the pending_path state machine on a tick wake-up.
/// AwaitingResponse expired → Grace (if retries remain) or removal with Failed.
/// Grace expired → the next PR attempt, AwaitingResponse.
async fn drive_pending_path<T: Transport>(
    pathfinder_cfg: &PathfinderConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let pending_path = &mut state.paths.pending_path;
    let retry_rng = &mut state.paths.retry_rng;
    let store = &mut state.store;
    if pending_path.is_empty() {
        return;
    }
    let now = tokio::time::Instant::now();
    let mut to_broadcast: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    let mut to_fail: Vec<[u8; ADDRESS_LEN]> = Vec::new();

    // TASK-767: the resolves in the order they were opened, not the map's:
    // the jitter draws and the requests of one tick hold from run to run.
    let mut resolves: Vec<_> = pending_path.iter_mut().collect();
    resolves.sort_unstable_by_key(|(_, wait)| wait.made);
    for (dest, wait) in resolves {
        match wait.phase {
            PathPhase::AwaitingResponse { deadline } if deadline <= now => {
                if wait.attempt < pathfinder_cfg.retries {
                    let jitter_ms = if pathfinder_cfg.retry_jitter_ms == 0 {
                        0
                    } else {
                        retry_rng.random_range(0..=pathfinder_cfg.retry_jitter_ms)
                    };
                    let grace = Duration::from_secs(pathfinder_cfg.retry_grace_secs)
                        + Duration::from_millis(jitter_ms);
                    wait.phase = PathPhase::Grace {
                        retry_at: now + grace,
                    };
                } else {
                    to_fail.push(*dest);
                }
            }
            PathPhase::Grace { retry_at } if retry_at <= now => {
                wait.attempt += 1;
                let new_deadline = now + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                wait.phase = PathPhase::AwaitingResponse {
                    deadline: new_deadline,
                };
                to_broadcast.push(*dest);
            }
            _ => {}
        }
    }

    for dest in to_broadcast {
        broadcast_path_request(dest, transport, &mut state.announce.neighbour_announces).await;
    }

    for dest in to_fail {
        if let Some(resolve) = pending_path.remove(&dest) {
            let attempt = resolve.attempt;
            // `PKT-F18`: here stood a classic fallback to the propagation node (an envelope
            // `ver=2`). It was REMOVED, not replaced: a 1-1 message does not reach here at all
            // (it is intercepted into secure MLS before the pathfinder), and whatever did reach
            // here was undeliverable by construction: the recipient opens only `ver=3` (the
            // delivery Resource, P3-D), and that is also the only envelope the live offline
            // path `try_pq_offline_propagation` can seal. There is no path to offline from
            // here any more, and there was none before either; only it did not say so.
            for waiter in resolve.waiters {
                if let Err(e) =
                    store.outbox_mark_dead(waiter.outbox_id, SendFailReason::NoPath.code())
                {
                    warn!(error = %e, outbox_id = waiter.outbox_id,
                        "outbox_mark_dead failed on pathfinder exhaustion");
                }
                info!(
                    send_id = %waiter.send_id,
                    dest = %hex::encode(dest),
                    attempts = attempt + 1,
                    "pathfinder exhausted — emitting Failed{{NoPath}}"
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: waiter.send_id,
                        status: SendStatus::Failed {
                            reason: SendFailReason::NoPath,
                        },
                    },
                );
            }
        }
    }
}
