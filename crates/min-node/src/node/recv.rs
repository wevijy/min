// SPDX-License-Identifier: Apache-2.0
//! Handlers for the `Proof` and `PathRequest` packets of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;
use crate::own_addr::{OwnDests, OwnKind};

/// `IncomingPacket::Proof`: resolves a delivery proof and emits `SendReceipt`.
pub(super) fn on_proof(
    proof: min_packet::ProofPacket,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // TASK-836: the proof of an owed service packet takes its rows; it is
    // no message's, so nothing below knows it.
    if super::owed::on_proof(&proof, state) {
        return;
    }
    // TASK-170 §7.3: a send under a pair may also be an outbox row (1-1), so
    // its proof goes on to the outbox match.
    super::prove_unproven(&proof, events_tx, state);
    if let Some(outcome) = handle_incoming_proof(
        &proof,
        &state.store,
        &state.paths.path_table,
        &state.rendezvous,
    ) {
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
pub(super) async fn on_path_request<T: Transport>(
    pr: PathRequest,
    from: TransportAddr,
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        identity_name,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        events_tx,
        ..
    } = *env;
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
    // TASK-395: the target's answer to this is not a hello.
    state
        .announce
        .neighbour_announces
        .note_path_request(pr.target_hash, tokio::time::Instant::now());
    state.rendezvous.refresh();
    let own = OwnDests::of(my_lxmf_dest, my_propagation_dest.as_ref())
        .kind_listening(&pr.target_hash, &state.rendezvous);
    if own == Some(OwnKind::Delivery) && !config.announce.answers_permanent {
        // TASK-592: the answer would be our card. Whoever holds the address
        // would learn that its owner is in reach.
        tracing::debug!(?from, "PathRequest for the permanent address → silent");
        return;
    }
    // TASK-657: the temporary address of an open visible window answers a
    // direct Wi-Fi or Bluetooth neighbour, and nobody once the window ends.
    if let Some(key) = state
        .visible
        .answers(&pr.target_hash, tokio::time::Instant::now())
    {
        if !super::nearby::takes(&from)
            || !state
                .announce
                .path_answer_rl
                .allow(from, pr.target_hash, now_pr)
        {
            tracing::debug!(?from, "TASK-657: visible path answer skipped");
            return;
        }
        let raw = crate::handlers::announce_wire_observed(
            &crate::handlers::build_rendezvous_path_response(
                key,
                pr.target_hash,
                my_lxmf_dest.name_hash,
                crate::rendezvous::clockless_stamp(clock),
            ),
            "path-response",
        );
        let bytes = raw.len() as u64;
        if state.announce.announce_limiter.can_send(now_pr, bytes) {
            match transport.send_to(from, raw).await {
                Ok(()) => {
                    state.announce.announce_limiter.record_sent(now_pr, bytes);
                    tracing::info!(
                        ?from,
                        "TASK-657: PathRequest for the visible address → answered"
                    );
                }
                Err(e) => {
                    tracing::debug!(?from, error = %e, "TASK-657: visible path answer send failed")
                }
            }
        }
        return;
    }
    let for_delivery = own == Some(OwnKind::Delivery);
    let for_propagation = own == Some(OwnKind::Propagation);
    // TASK-598: a contact looks for us on the address of our pair. The
    // answer is the key of that address, not our card.
    let rendezvous_key = state.rendezvous.answer_key(&pr.target_hash);
    if let Some(key) = rendezvous_key.filter(|_| own == Some(OwnKind::Rendezvous)) {
        if !state
            .announce
            .path_answer_rl
            .allow(from, pr.target_hash, now_pr)
        {
            tracing::debug!(
                ?from,
                "rendezvous path answer skipped (per-source answer cap)"
            );
            return;
        }
        state
            .announce
            .path_answer_rl
            .charge_originator(pr.target_hash, now_pr);
        let raw = crate::handlers::announce_wire_observed(
            &crate::handlers::build_rendezvous_path_response(
                &key,
                pr.target_hash,
                my_lxmf_dest.name_hash,
                state.rendezvous.answer_stamp(&pr.target_hash),
            ),
            "path-response",
        );
        let bytes = raw.len() as u64;
        if state.announce.announce_limiter.can_send(now_pr, bytes) {
            // TASK-609 (plan §0.1 П10): only the neighbour that asked hears
            // the answer. Broadcast, every neighbour learned that this node
            // answers on the address, and could recognise it until the
            // period turns.
            match transport.send_to(from, raw).await {
                Ok(()) => {
                    state.announce.announce_limiter.record_sent(now_pr, bytes);
                    tracing::info!(?from, "PathRequest for a rendezvous address → answered");
                }
                Err(e) => tracing::debug!(?from, error = %e,
                    "rendezvous path answer send failed"),
            }
        } else if let Some(sink) = &events_tx {
            sink.note_announce_tx_capped();
        }
        return;
    }
    // `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET`:
    // the reply bucket is checked BEFORE the card is assembled —
    // the signature is the most expensive part of the reply, and
    // until now anyone who sent a packet could buy it.
    let answer_budget_ok = (for_delivery || for_propagation)
        && state
            .announce
            .path_answer_rl
            .allow(from, pr.target_hash, now_pr);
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
            .announce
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
            state.announce.announce_app_data.clone()
        } else {
            propagation_app_data(&config.propagation, identity_name, clock, me)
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
        if state.announce.announce_limiter.can_send(now_pr, bytes) {
            let n = transport.broadcast(raw).await;
            state.announce.announce_limiter.record_sent(now_pr, bytes);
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
            state.paths.path_table.get(&pr.target_hash),
            state.relay.next_hop_is(&pr.target_hash, &from),
        ) {
            crate::relay::PathAnswer::Send(_) => {
                let owed = &mut state.paths.pending_path_answers;
                if owed.contains_key(&pr.target_hash) || owed.len() < PATH_ANSWER_MAX_PENDING {
                    // TASK-609: the answer goes to whoever asked, each.
                    let owed = owed.entry(pr.target_hash).or_insert_with(|| {
                        super::state::OwedPathAnswer {
                            due: now_pr + crate::relay::PATH_REQUEST_GRACE,
                            askers: Vec::new(),
                        }
                    });
                    if !owed.askers.contains(&from) && owed.askers.len() < PATH_ANSWER_MAX_ASKERS {
                        owed.askers.push(from);
                    }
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

/// TASK-487: this node's own ends, as the relay gate and the announce gate
/// ask for them.
struct NodeEnds<'a> {
    lxmf: [u8; ADDRESS_LEN],
    propagation: Option<[u8; ADDRESS_LEN]>,
    state: &'a NodeLoopState,
}

impl crate::relay::OwnEnds for NodeEnds<'_> {
    /// Our delivery and propagation addresses, the rendezvous addresses we
    /// listen on, the channels we host and the temporary address of an open
    /// visible window (TASK-657).
    fn is_our_address(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        OwnDests {
            delivery: self.lxmf,
            propagation: self.propagation,
        }
        .kind_among(dest, &self.state.rendezvous, |d| {
            self.state.channels.hosts(d)
        })
        .is_some()
            || self
                .state
                .visible
                .answers(dest, tokio::time::Instant::now())
                .is_some()
    }

    /// A Link in the registry, or one we are raising: the same pending
    /// records `lp_matches_pending_handshake` checks an LP against.
    fn is_our_link(&self, link_id: &[u8; min_packet::LINK_ID_LEN]) -> bool {
        let s = self.state;
        s.link_registry.get(link_id).is_some()
            || s.pending_ratchet_links.contains_key(link_id)
            || s.bundles.bundle_pulls.contains_key(link_id)
            || s.link_pq.pending.contains_key(link_id)
            || s.channels.awaits_fetch(link_id)
            || s.pairs.carry.awaiting(link_id).is_some()
    }
}

/// `TransportEvent::Packet` from `node_loop`: the announce gates, the relay,
/// then the dispatch by packet kind to the leaf handlers.
pub(super) async fn on_packet<T: Transport>(
    from: TransportAddr,
    packet: Box<IncomingPacket>,
    env: &LoopEnv<'_>,
    own_prekeys: &mut min_ratchet::prekey_rotation::OfflinePrekeyStore,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        delivery_policy,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        legacy_offline_dk,
        propagation_gate,
        events_tx,
        ..
    } = *env;
    let lxmf = my_lxmf_dest.hash;
    let propagation = my_propagation_dest.as_ref().map(|d| d.hash);
    // SEC-10: pre-verify rate limit on announces per transport source. It stops the
    // CPU vector (Ed25519 verify) and the IO vector (relay broadcast) before
    // dispatch.
    // It does not limit Data/PathRequest/Link*: those have their own defences
    // (proof_index, LinkRegistry, and for a path request since 2026-09-04
    // `relay.tag_cache` PLUS the burst detector `relay::PathRequestRelayLimiter`
    // inside `relay_packet`).
    if let IncomingPacket::Announce(a) = &*packet {
        // P0: count BEFORE the limiter, the basis of the share of service traffic.
        if let Some(sink) = events_tx {
            sink.note_announce_rx();
        }
        // `SELF-ANNOUNCE-RECORDED-AND-RELAYED`: an announce about OUR OWN address:
        // either
        // our own copy that came back round the loop, or a foreign reply to a path
        // request
        // about us. It may be neither written into the table nor relayed: the
        // record takes
        // a slot and puts on disk a row with a FOREIGN `next_hop` (a path "to self
        // via a
        // neighbour"), and the relay is wasted air.
        //
        // In RNS these are two independent gates (`Transport.py:1695-1700` on the
        // relay and
        // `:1736-1738` on the record). Here there is one, standing BEFORE both
        // consumers:
        // `relay_packet` below and `handle_incoming_announce` in the arm. The reply
        // to a
        // path request about our address is not affected by this: it lives in the
        // `PathRequest` arm, not here (checked by hand with
        // `path_request_answer_2node`).
        // TASK-487: the same addresses the relay gate below asks for.
        let ours = NodeEnds {
            lxmf,
            propagation,
            state,
        };
        if crate::relay::OwnEnds::is_our_address(&ours, &a.destination_hash) {
            tracing::debug!(
                ?from,
                destination = %hex::encode(a.destination_hash),
                "card about our address — not written and not relayed"
            );
            return;
        }
        // SIM-FIND-5: hybrid per-neighbour + per-originator (destination_hash is
        // parsed
        // pre-verify for free).
        if !state
            .announce
            .announce_per_source_rl
            .allow(from, a.destination_hash, clock.now())
        {
            tracing::trace!(?from, "SEC-10: announce rate-limited per-source");
            if let Some(sink) = events_tx {
                sink.note_announce_rx_rate_limited();
            }
            recv_announce::hold_refused_announce(a, from, state);
            return;
        }
        // `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`,
        // verify-budget remnant: the per-source gate above
        // has no node-wide axis, so an attacker presenting N
        // distinct transport addresses gets N ×
        // `PER_NEIGHBOR_ANNOUNCE_CAPACITY` worth of verify()
        // admitted. This checks a SECOND, keyless axis in
        // addition to (not instead of) the gate above; a
        // refusal here is held exactly the same way.
        if !state
            .announce
            .announce_verify_budget
            .try_consume(clock.now())
        {
            tracing::trace!(?from, "ANNOUNCE-VERIFY-BUDGET: node-wide budget spent");
            if let Some(sink) = events_tx {
                sink.note_announce_rx_rate_limited();
            }
            recv_announce::hold_refused_announce(a, from, state);
            return;
        }
        // TASK-743: an own announce (`hops` 0) whose signature holds is its
        // identity's claim on `from`: the relay fan-out and the path answer
        // go by neighbour, not by address. After both gates above, since
        // the check is an Ed25519 verify.
        if a.hops == 0 && a.verify(None).is_ok() {
            state
                .relay
                .aliases
                .note_own_announce(a.public_key, from, clock.now());
        }
    }
    // `TRANSPORT-BATTERY-AWARE`: `TransportMode::Off` still
    // wins outright; `On` additionally defers to the gentle-
    // relay power gate (every interface for `Platform::NoBattery`),
    // which since TASK-435 answers per egress interface.
    let egress = crate::power::relay_egress_noted(
        config.transport.mode,
        &mut state.device.power_state,
        Duration::from_secs(config.power.stale_after_mins * 60),
        clock.now(),
    );
    // TASK-487: what ends here is left to the handlers below.
    let ends_here = crate::relay::ends_here(
        &packet,
        &NodeEnds {
            lxmf,
            propagation,
            state,
        },
    );
    if ends_here {
        tracing::trace!(?from, "relay: the packet ends at this node, not relayed");
    } else if !egress.is_empty() {
        relay_packet(
            transport,
            events_tx,
            from,
            &packet,
            egress,
            clock.now(),
            state,
        )
        .await;
    }

    match *packet {
        IncomingPacket::Announce(announce) => {
            on_announce(
                announce,
                from,
                clock,
                config,
                delivery_policy,
                me,
                my_lxmf_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        IncomingPacket::Data(data) => {
            // TASK-357: one line per packet wiped the logcat ring during a
            // file transfer (12 904 lines in 6 s on the stand).
            tracing::trace!(?from, "data from peer");
            // TASK-812: what a message this packet delivers is stamped with.
            state.arrival = Some(super::state::arrival_of(&from, data.hops));
            if let Some(link_id) = data.target.as_link().copied() {
                // TASK-657: a Link to the temporary address carries its
                // own upkeep only, before any dispatch can answer for the
                // permanent identity. `LINK-PQ-UPGRADE`: the quarantine and
                // the upgrade's own `0x13` come before every other dispatch
                // (§3.6 I2).
                if !super::visible::link_admits(state, &link_id, data.context) {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        context = data.context,
                        "TASK-657: not the window's traffic on its Link, dropped"
                    );
                } else if pq_upgrade::intercept(&data, link_id, env, transport, state).await {
                    // Consumed by the upgrade.
                    // A-S4c2: RATCHET-context peek BEFORE the Resource
                    // (the new dedicated 0x10, which does not overlap).
                } else if is_ratchet_context(data.context) {
                    on_ratchet_data(data, link_id, env, transport, state).await;
                } else if is_resource_context(data.context)
                    && (state.resources.resource_links.contains_key(&link_id)
                        || (data.context == min_packet::resource::RESOURCE_ADV_CONTEXT
                            && ratchet_link::revive_resource_context(&link_id, state)))
                {
                    // TASK-791: a Resource arriving by this hop asks for no
                    // more parts at once than the hop's transmit queue holds.
                    if let Some(rctx) = state.resources.resource_links.get_mut(&link_id) {
                        rctx.set_hop_tx_queue(transport.tx_queue_to(&from));
                    }
                    on_resource_data(
                        data,
                        link_id,
                        clock,
                        config,
                        me,
                        my_propagation_dest,
                        legacy_offline_dk,
                        own_prekeys,
                        propagation_gate,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                } else {
                    on_link_data(
                        data,
                        from,
                        clock,
                        config,
                        me,
                        my_lxmf_dest,
                        my_propagation_dest,
                        own_prekeys,
                        propagation_gate,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
            } else if data.context == min_packet::CONTEXT_NEARBY {
                super::nearby::on_packet(
                    from,
                    &data.encrypted_token,
                    clock,
                    me,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            } else if !config.announce.answers_permanent
                && data.target.as_single().is_some_and(|dest| {
                    OwnDests::of(my_lxmf_dest, my_propagation_dest.as_ref()).kind(dest)
                        == Some(OwnKind::Delivery)
                })
            {
                // TASK-592: a proof of this packet would tell its sender
                // that the owner of the permanent address is in reach.
                if let Some(sink) = &events_tx {
                    sink.note_data_dropped_not_our_dest();
                }
            } else {
                on_nonlink_data(
                    data,
                    from,
                    clock,
                    me,
                    my_lxmf_dest,
                    my_propagation_dest,
                    propagation_gate,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            state.arrival = None;
        }
        IncomingPacket::LinkRequest(lr) => {
            on_link_request(lr, from, env, transport, state).await;
        }
        IncomingPacket::PathRequest(pr) => {
            on_path_request(pr, from, env, transport, state).await;
        }
        IncomingPacket::LinkProof(lp) => {
            on_link_proof(
                lp,
                from,
                clock,
                me,
                my_lxmf_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        IncomingPacket::Proof(proof) => {
            on_proof(proof, events_tx, state);
        }
        IncomingPacket::PreauthFragment(frag) => {
            on_preauth_fragment(frag, from, env, transport, state).await;
        }
    }
}
