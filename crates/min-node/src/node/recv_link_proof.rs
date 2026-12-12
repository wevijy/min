// SPDX-License-Identifier: Apache-2.0
//! Handler for the `LinkProof` packet of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// TASK-469: the responder refused the resume a restore-LR asked for, so the
/// Link it proved carries a fresh handshake instead. `false` when no
/// handshake may start on it: one is already in flight to `peer`, or the
/// registry refused.
fn start_vanilla_after_refusal(
    peer: [u8; ADDRESS_LEN],
    me: &Arc<PrivateIdentity>,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    info!(
        dest = %hex::encode(peer),
        "TASK-469: restore-LR refused by the responder → BUNDLE on the same Link"
    );
    // SIM-FIND-9, as `initiate_ratchet_link` does it: with no LR left in
    // flight to `peer`, a pre-LP `PendingInitiator` is an orphan.
    let lr_in_flight = state
        .pending_ratchet_links
        .values()
        .any(|p| p.peer_dest_hash == peer);
    if !lr_in_flight {
        state.ratchet_registry.clear_orphaned_initiator(&peer);
    }
    match state.ratchet_registry.start_initiator(peer, me) {
        Ok(crate::ratchet_session::StartInitiator::Started) => true,
        Ok(crate::ratchet_session::StartInitiator::AlreadyInFlight) => {
            tracing::debug!(
                dest = %hex::encode(peer),
                "handshake already in flight — the refused restore's Link is left unused"
            );
            false
        }
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash: peer,
                    reason: format!("start_initiator: {e}"),
                },
            );
            false
        }
    }
}

/// `IncomingPacket::LinkProof`: verifies the proof against a pending handshake and completes the
/// Link we initiated.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_link_proof<T: Transport>(
    lp: min_packet::LinkProof,
    from: TransportAddr,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `LP-FORGED-DROPS-PENDING-HANDSHAKE`: verify BEFORE
    // removing the record. `link_id` is computed by anyone who
    // heard the broadcast LR, so the five
    // `remove` sites below would burn someone else's handshake
    // with one packet carrying a garbage signature.
    if !lp_matches_pending_handshake(
        &lp,
        &state.pending_ratchet_links,
        &state.bundles.bundle_pulls,
        &state.link_pq.pending,
        &state.channels,
        &state.pairs.carry,
    ) {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_link_proof_verify_rejected();
        }
        tracing::debug!(?from,
                                    link_id = %hex::encode(lp.link_id),
                                    "LP did not match the pending record — ignored, record kept");
    // `LINK-PQ-UPGRADE`: a Link opened to be upgraded; it is in quarantine
    // from its LP (§3.6 I2).
    } else if let Some(pending) = state.link_pq.pending.remove(&lp.link_id) {
        super::pq_upgrade::on_link_proof(pending, &lp, clock, me, transport, events_tx, state)
            .await;
    // A-S4c2: ratchet-Link LP.
    } else if let Some(mut prl) = state.pending_ratchet_links.remove(&lp.link_id) {
        let mut proved = crate::link::initiator::complete_initiated_link(&prl.pending, &lp);
        if proved.is_none() && prl.restore.is_some() {
            // TASK-469: the responder came up on this Link but cannot resume
            // (no match, or its store is locked). The BUNDLE runs here and
            // now, not after the LP window.
            proved = crate::link::initiator::complete_refused_restore_link(&prl.pending, &lp);
            if proved.is_some() {
                if !start_vanilla_after_refusal(prl.peer_dest_hash, me, events_tx, state) {
                    return;
                }
                prl.restore = None;
            }
        }
        match proved {
            Some(dk) => {
                // §16.5 D5: the chat's Link is upgraded before it carries
                // anything. The BUNDLE (or restore's resume) is the leg's
                // deferred action and runs on `Upgraded`; held before the
                // upgrade starts, so every way it can fail finds it.
                let link_id = prl.pending.expected_link_id;
                state.ratchet_registry.note_link_proved(&prl.peer_dest_hash);
                // TASK-599: a Link opened on the pair's rendezvous address is
                // upgraded under the pair's secret.
                let pair = prl
                    .via
                    .as_ref()
                    .and_then(|found| state.rendezvous.pair_at(&found.peer, &found.addr));
                state.client_legs.hold(
                    link_id,
                    crate::client_channel::ClientLeg::Ratchet {
                        peer_dest: prl.peer_dest_hash,
                        restore: prl.restore,
                    },
                );
                // `PKT-F6b`: RTT is measured from the LAST LR sent, not from
                // `created_at`: a ratchet Link has a backoff retransmit
                // (SIM-FIND-6), and measuring from the record's creation would give
                // the wait window.
                super::pq_upgrade::start_on_proved_link(
                    &prl.pending,
                    &lp,
                    dk,
                    prl.key,
                    my_lxmf_dest.clone(),
                    false,
                    pair,
                    handshake_rtt_secs(prl.last_lr_sent),
                    clock,
                    me,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            None => {
                warn!(?from,
                                            link_id = %hex::encode(lp.link_id),
                                            "LP verify failed — ratchet Link rejected");
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed {
                        dest_hash: prl.peer_dest_hash,
                        reason: "Link handshake rejected (LP verify)".into(),
                    },
                );
            }
        }
    // TASK-170 §3.1: a classic Link raised to carry envelopes.
    } else if let Some(carry) = state.pairs.carry.take(&lp.link_id) {
        on_carry_proof(carry, &lp, clock, transport, events_tx, state).await;
        super::raise_waiting_carries(
            transport,
            &mut state.pairs.carry,
            &mut state.rendezvous,
            events_tx,
        )
        .await;
    } else if let Some(pull) = state.bundles.bundle_pulls.remove(&lp.link_id) {
        // ANNOUNCE-A3b: a Link for pulling the bundle
        // came up → we send the request and move into
        // waiting for the Resource with the reply.
        let peer = pull.peer;
        let want = pull.want;
        let created_at = pull.created_at;
        // A5: the LR moves into the new record — the phase
        // changed, but the peer is the same, and re-sending on its
        // announce stays meaningful exactly until
        // the bundle arrives.
        let lr_wire = pull.lr_wire;
        let challenge = pull.challenge;
        let last_lr_sent = pull.last_lr_sent;
        let part_a = pull.part_a;
        let last_progress = pull.last_progress;
        match pull.phase {
            // A duplicate LP on an already-up Link (the responder
            // is idempotent, SIM-FIND-4): the request has already
            // been sent — we return the record and wait for the reply.
            // The retry state of the request (S3) is carried over
            // as is: resetting it would mean starting the
            // backoff afresh on every duplicate LP. So is the silence count:
            // the gate lets this LP through unverified (TASK-304 node1-4).
            awaiting @ BundlePullPhase::AwaitingBundle { .. } => {
                state.bundles.bundle_pulls.insert(
                    lp.link_id,
                    BundlePull {
                        peer,
                        want,
                        created_at,
                        phase: awaiting,
                        lr_wire,
                        challenge,
                        last_lr_sent,
                        last_progress,
                        part_a,
                    },
                );
                tracing::debug!(
                    link_id = %hex::encode(lp.link_id),
                    "A3b: duplicate LP, request already in flight"
                );
            }
            BundlePullPhase::AwaitingLinkProof(pending) => {
                match crate::link::initiator::complete_initiated_link(&pending, &lp) {
                    Some(dk) => {
                        let link_id = pending.expected_link_id;
                        let now = clock.now();
                        let _ = state.link_registry.insert(crate::link::state::LinkSession {
                            established_hops: Some(lp.hops),
                            link_id,
                            derived_key: Zeroizing::new(dk),
                            role: crate::link::state::LinkRole::Initiator,
                            target_kind: crate::link::state::LinkTargetKind::Delivery,
                            state: crate::link::state::LinkState::Active,
                            activated_at: now,
                            last_inbound: now,
                            last_keepalive_sent: None,
                            awaiting_reply_since: None,
                            verified_identity: None,
                            rtt: None,
                            responder_lp_wire: None,
                            source: None,
                            pq: Default::default(),
                            mtu: crate::link::initiator::settled_mtu(&lp),
                        });
                        // `PKT-F6b`: for the bundle pull the LR
                        // is re-sent on the peer's announce (A5),
                        // so measuring from `created_at` would give
                        // the wait time, not the RTT.
                        note_and_send_link_rtt(
                            transport,
                            link_id,
                            handshake_rtt_secs(last_lr_sent),
                            state,
                        )
                        .await;
                        emit(
                            events_tx,
                            NodeEvent::LinkEstablished {
                                link_id,
                                role: crate::events::LinkRole::Initiator,
                            },
                        );
                        // The reply arrives as a Resource ⇒ the context
                        // is needed BEFORE the request is sent.
                        state
                            .resources
                            .resource_links
                            .entry(link_id)
                            .or_insert_with(|| {
                                ResourceLinkContext::new(
                                    dk,
                                    link_id,
                                    crate::events::LinkRole::Initiator,
                                    state.link_registry.mtu(&link_id),
                                )
                            });
                        // `BUNDLE-B-LAZY-PULL`: which part
                        // the first request asks for is decided at
                        // the start of the pull. `Prekey` is
                        // catching up on the pre-key of a peer whose
                        // identity is already verified.
                        let payload = seal_split_request(
                            &peer,
                            want,
                            &challenge,
                            &link_id,
                            crate::events::LinkRole::Initiator,
                            &dk,
                        );
                        let pkt = DataPacket::new_for_link(
                            link_id,
                            payload.clone(),
                            min_packet::CONTEXT_PQ_BUNDLE_REQ,
                        );
                        transport.broadcast(pkt.to_bytes()).await;
                        state.bundles.bundle_pulls.insert(
                            link_id,
                            BundlePull {
                                peer,
                                want,
                                created_at,
                                // S3: the request is kept for a retry
                                // (see `AwaitingBundle`).
                                phase: BundlePullPhase::AwaitingBundle {
                                    req_wire: payload,
                                    last_req_sent: tokio::time::Instant::now(),
                                    attempts: 0,
                                },
                                lr_wire,
                                challenge,
                                last_lr_sent,
                                // S3: a verified LP is a sign of life: the
                                // peer is online, and the silence counts afresh.
                                last_progress: tokio::time::Instant::now(),
                                part_a,
                            },
                        );
                        if let Some(sink) = events_tx.as_ref() {
                            sink.note_pq_bundle_pull_requested();
                        }
                        info!(
                            peer = %hex::encode(peer),
                            link_id = %hex::encode(link_id),
                            "A3b: Link up → PQ-bundle requested"
                        );
                    }
                    None => {
                        warn!(?from,
                                            link_id = %hex::encode(lp.link_id),
                                            "A3b: LP verify failed — bundle pull aborted");
                        emit(
                            events_tx,
                            NodeEvent::PqBundleFailed {
                                dest_hash: peer,
                                reason: "LP rejected".to_string(),
                            },
                        );
                    }
                }
            }
        }
    } else if state.channels.awaits_fetch(&lp.link_id) {
        super::channel::on_link_proof(&lp, clock, transport, events_tx, state).await;
    } else {
        tracing::debug!(?from, "LP without pending match, ignored");
    }
}

/// TASK-170 §3.1: the Link raised to carry `carry`'s envelopes proved. It
/// stays classic — each envelope protects what it carries — and every
/// envelope goes on it as a Resource; it carries the peer's later envelopes
/// while it lives.
async fn on_carry_proof<T: Transport>(
    carry: crate::pair::carry::PendingCarry,
    lp: &min_packet::LinkProof,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let note = |counter| {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_pair(counter);
        }
    };
    let Some(dk) = crate::link::initiator::complete_initiated_link(&carry.link, lp) else {
        for _ in &carry.envelopes {
            note(crate::pair::intake::PairCounter::CarryLost);
        }
        return;
    };
    let link_id = carry.link.expected_link_id;
    let now = clock.now();
    let _ = state.link_registry.insert(crate::link::state::LinkSession {
        established_hops: Some(lp.hops),
        link_id,
        derived_key: Zeroizing::new(dk),
        role: crate::link::state::LinkRole::Initiator,
        target_kind: crate::link::state::LinkTargetKind::Delivery,
        state: crate::link::state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: crate::link::initiator::settled_mtu(lp),
    });
    note_and_send_link_rtt(
        transport,
        link_id,
        handshake_rtt_secs(carry.raised_at),
        state,
    )
    .await;
    emit(
        events_tx,
        NodeEvent::LinkEstablished {
            link_id,
            role: crate::events::LinkRole::Initiator,
        },
    );
    state.pairs.carry.note_open(carry.dest, link_id);
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    for envelope in carry.envelopes {
        let sent = push_resource_on_link(
            transport,
            &mut push,
            link_id,
            carry.dest,
            &envelope,
            "pair-carry-direct",
        )
        .await;
        note(if sent {
            crate::pair::intake::PairCounter::CarrySentDirect
        } else {
            crate::pair::intake::PairCounter::CarryLost
        });
    }
}
