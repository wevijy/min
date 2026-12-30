// SPDX-License-Identifier: Apache-2.0
//! Handlers for the `Data` packets of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::Data` over a Link, outside the RATCHET and Resource contexts.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_link_data<T: Transport>(
    data: DataPacket,
    from: TransportAddr,
    clock: Clock,
    config: &Config,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    own_prekeys: &mut min_ratchet::prekey_rotation::OfflinePrekeyStore,
    propagation_gate: &crate::propagation::PropagationGate,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let ld_outcome = handle_incoming_link_data(
        clock,
        &data,
        &mut state.link_registry,
        Some(&state.store),
        &mut state.nonce_tracker,
        clock.unix_ms_i64(),
        propagation_gate,
    );
    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
    // the `handlers.rs` gate: "no live link". TASK-377: a Link we carry as a
    // relay is not ours to end; its packet was transit, not a drop.
    let carried = data
        .target
        .as_link()
        .is_some_and(|link_id| state.relay.link_paths.carries(link_id, clock.now()));
    if ld_outcome.no_live_link && !carried {
        if let Some(sink) = &events_tx {
            sink.note_link_data_dropped_no_session();
        }
    }
    // TASK-695: a context no arm decodes is counted, not only logged.
    if let (Some(_), Some(sink)) = (ld_outcome.unknown_context, events_tx.as_ref()) {
        sink.note_link_data_unknown_context();
    }
    if let Some(ack) = &ld_outcome.pair_ack {
        take_pair_ack(ack, events_tx, state);
    }
    if let Some(link_id) = ld_outcome.opened {
        super::note_link_life(&link_id, state);
    }
    if let Some((link_id, pubkey64)) = ld_outcome.identified {
        // `LINK-PQ-UPGRADE` rule E (§5.4): decided once, when the core is
        // bound. The next packet of this Link is routed after this line.
        let is_peer_core = state.propagation.peer_table.iter().any(|peer| {
            crate::pq_bundle_session::peer_cores(
                peer.dest_hash(),
                &state.paths.path_table,
                Some(&state.store),
            )
            .contains(&pubkey64)
        });
        if is_peer_core {
            state.link_registry.note_classic_peer_core(&link_id);
        }
        emit(events_tx, NodeEvent::LinkIdentified { link_id, pubkey64 });
    }
    if ld_outcome.peer_core_classic_withheld {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_link_pq(crate::link::pq::LinkPqCounter::IdentifyPeerCoreClassic);
        }
    }
    // A-S4c2-link-reuse lifetime-sync:
    // the peer closed the Link (LINKCLOSE) —
    // clear ALL satellites (mirror
    // STALE-teardown arm).
    //
    // `LINK-COUNT-UNCAPPED`: before this
    // fix the arm cleared `state.bundle_served`,
    // `state.sync_links` and the ratchet, but NOT
    // `state.resource_links` — and the session
    // `registry.close` had already removed. So the
    // Resource context kept hanging
    // forever: the watchdog walks
    // `state.link_registry`, and the evicted
    // link_id does not exist for it.
    // A leak with no upper bound and no
    // lifetime — one entry for each
    // Link closed by a peer, so the leak was
    // driven by anyone from outside.
    if let Some(closed) = ld_outcome.closed_link_id {
        forget_link_satellites(
            &closed,
            &mut state.resources.resource_links,
            &mut state.resources.resource_budget,
            &mut state.bundles.bundle_served,
            &mut state.propagation.sync_links,
            &mut state.resources.tracked_uploads,
            &mut state.ratchet_registry,
            &mut state.link_pq,
            &state.store,
            events_tx,
            "peer LINKCLOSE",
        );
    }
    // ANNOUNCE-A3b: we are asked for a PQ bundle, answered only for OUR OWN
    // addresses and once per Link (a repeat is healed by the Resource's ARQ,
    // not by a second request). `PROP-PEER-KEY-FROM-BUNDLE`: the delivery
    // address answers both parts, the propagation address part A only.
    if let Some((link_id, request)) = ld_outcome.pq_bundle_request {
        let min_ratchet::pq_bundle::PqBundleRequest {
            wanted,
            want,
            challenge,
        } = request;
        if let Some(sink) = events_tx.as_ref() {
            sink.note_pq_bundle_request_rx();
        }
        let own_dest = crate::pq_bundle_session::own_bundle_dest(
            &wanted,
            want,
            my_lxmf_dest,
            my_propagation_dest.as_ref(),
        );
        // TASK-170 §3.0 step 4b: a storage node answers from its cache about
        // its clients to anyone with a Link, a phone about members of its
        // groups to a member of the same group.
        let answer = match own_dest {
            Some(own_dest) => Some(BundleAnswer::Own(own_dest)),
            None if want == PqBundleWant::Cached => super::bundle_relay::foreign_answer(
                &wanted,
                link_id,
                config.propagation.enabled,
                clock.unix_secs(),
                state,
            ),
            None => None,
        };
        if answer.is_none() {
            tracing::debug!(
                wanted = %hex::encode(wanted),
                ?want,
                "A3b: bundle of a foreign address with no right to answer, or part B of our propagation address — ignored"
            );
        } else if !state
            .bundles
            .bundle_served
            .insert((link_id, wanted, want.to_wire()))
        {
            // `PROP-PEER-KEY-FROM-BUNDLE` tail: the key names the ADDRESS as
            // well, because one node answers for two of them (delivery and
            // propagation) over one Link. Keyed on the pair alone, the second
            // request — the one a peer session needs — was dropped in silence.
            tracing::debug!(
                link_id = %hex::encode(link_id),
                wanted = %hex::encode(wanted),
                "A3b: this bundle was already sent on this Link, duplicate ignored"
            );
        } else if let Some(retry_after) = answer.as_ref().and_then(|answer| {
            super::bundle_relay::serve_busy(
                answer,
                link_id,
                from,
                &config.bundle_serve,
                tokio::time::Instant::now(),
                state,
            )
        }) {
            // TASK-170 §3.0: within the right, past the share. Not served on
            // this Link, so the asker may repeat it when the window turns.
            state
                .bundles
                .bundle_served
                .remove(&(link_id, wanted, want.to_wire()));
            if let Some(pkt) =
                super::bundle_relay::busy_packet(link_id, retry_after, events_tx, state)
            {
                transport.broadcast(pkt).await;
            }
        } else if let (Some(answer), Some(rctx)) =
            (answer, state.resources.resource_links.get_mut(&link_id))
        {
            // S4: which part to hand over is said by the
            // request. Part A goes out on the first
            // contact, part B by a background
            // request, while the Link is still alive.
            // TASK-170 §3.0: part B about our own
            // address carries the asker's
            // challenge as `freshness` — the proof
            // it was issued by us after the request.
            let wire = match (answer, want) {
                (BundleAnswer::Client(wire) | BundleAnswer::Member(wire), _) => wire,
                (BundleAnswer::Own(own_dest), PqBundleWant::Verify) => {
                    build_own_part_a(me, own_dest)
                }
                (BundleAnswer::Own(own_dest), PqBundleWant::Prekey) => {
                    crate::pq_bundle_session::serve_own_part_b(
                        me,
                        own_dest,
                        own_prekeys,
                        &state.store,
                        clock.unix_secs(),
                        challenge,
                    )
                }
                (BundleAnswer::Own(own_dest), PqBundleWant::Cached) => {
                    crate::pq_bundle_session::serve_own_cached(
                        me,
                        own_dest,
                        own_prekeys,
                        &state.store,
                        clock.unix_secs(),
                        challenge,
                    )
                }
            };
            // `PKT-F6b`: refresh the RTT BEFORE
            // creating the sender. LRRTT arrives
            // right after the LP, and `set_rtt` otherwise
            // will happen only on the next
            // resource-watchdog tick (1 s) —
            // that is, only after the bundle transfer has been opened
            // with the
            // conservative ASSUMED_RTT.
            rctx.set_rtt(state.link_registry.rtt(&link_id));
            // Collision retry ≤2 s with a new
            // resource_random — as at the other
            // start_send sites.
            let mut adv: Option<(u8, Vec<u8>)> = None;
            for attempt in 0..3 {
                match rctx.start_send_untracked(&wire, &random4(), &random4()) {
                    Ok(Some(a)) => {
                        adv = Some(a);
                        break;
                    }
                    // RES-OUTGOING-NOT-SERIALIZED
                    // measurement, under
                    // serialize_outgoing —
                    // queued on
                    // this Link, not an error.
                    Ok(None) => break,
                    Err(e) if attempt < 2 => warn!(
                        error = %e, attempt,
                        "A3b: bundle start_send collision, retry"
                    ),
                    Err(e) => warn!(
                        error = %e,
                        "A3b: bundle start_send failed"
                    ),
                }
            }
            match adv {
                Some((ctx, payload)) => {
                    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
                    transport.broadcast(pkt.to_bytes()).await;
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_pq_bundle_request_served();
                    }
                    info!(
                        link_id = %hex::encode(link_id),
                        bytes = wire.len(),
                        "A3b: PQ-bundle answered via Resource"
                    );
                }
                None => {
                    // We could not deliver — we clear
                    // the mark; a repeat request
                    // on this Link is allowed.
                    state
                        .bundles
                        .bundle_served
                        .remove(&(link_id, wanted, want.to_wire()));
                }
            }
        } else {
            state
                .bundles
                .bundle_served
                .remove(&(link_id, wanted, want.to_wire()));
            warn!(
                link_id = %hex::encode(link_id),
                "A3b: bundle request on a Link without Resource context, drop"
            );
        }
    }
    if let Some((link_id, retry_after)) = ld_outcome.pq_bundle_busy {
        super::bundle_relay::take_busy(
            link_id,
            retry_after,
            tokio::time::Instant::now(),
            events_tx,
            state,
        );
    }
    // RNS-2: echo reply 0xFE to a probe —
    // otherwise the peer's initiator side
    // considers the live link dead (STALE
    // after 720 s). Mirror Link.py:1149-53.
    if let Some(link_id) = ld_outcome.keepalive_reply {
        if let Some(key) = state.link_registry.derived_key(&link_id) {
            let pkt = crate::link::state::build_keepalive_reply_packet(link_id, &key);
            if let Err(e) = transport.send_to(from, pkt.to_bytes()).await {
                tracing::debug!(error = %e, ?from, "keepalive reply send_to failed");
            }
        }
    }
    // TASK-22: prove a Channel frame back the way it came, as the keepalive
    // echo above. The delivered messages wait for their first consumer.
    if let (Some(link_id), Some(sequence)) = (ld_outcome.opened, ld_outcome.channel_proof) {
        if let Some(pkt) = state.link_registry.channel_proof_packet(&link_id, sequence) {
            if let Err(e) = transport.send_to(from, pkt.to_bytes()).await {
                tracing::debug!(error = %e, ?from, "channel proof send_to failed");
            }
        }
    }
    // `PKT-F10d` G1 (node): `/get` from a client.
    // The gate is triple: the node is declared a propagation
    // node, the Link arrived on exactly its
    // destination, and the request path is ours. Otherwise an
    // ordinary delivery Link would answer for a
    // store it does not have.
    if let Some((link_id, request_id, req)) = ld_outcome.request.as_ref() {
        let is_prop_link = state.link_registry.get(link_id).map(|s| s.target_kind)
            == Some(crate::link::state::LinkTargetKind::Propagation);
        // `CHANNEL-S1`: the card of a hosted channel.
        if super::channel::on_request(
            *link_id,
            req,
            config.propagation.enabled && is_prop_link,
            clock,
            transport,
            state,
        )
        .await
        {
            // Answered by the channel module.
        } else if config.propagation.enabled
            && is_prop_link
            && req.path_hash == crate::propagation::sync::sync_path_hash()
        {
            serve_sync_request(
                *link_id,
                *request_id,
                req,
                transport,
                propagation_gate,
                clock.unix_secs_f64(),
                state,
            )
            .await;
        } else if config.propagation.enabled
            && is_prop_link
            && req.path_hash == crate::propagation::offer::offer_path_hash()
        {
            // `PROP-OFFER-WIRE` (side B): the same three gates `/get` passes
            // — this node is a propagation node, the Link came to its
            // propagation destination, the path is ours — and then a fourth
            // that `/get` has no need of: the asker must be a peer on this
            // operator's own list. The mask is an oracle over everybody's
            // mail (risk R3), so admission to `/get` must not be admission to
            // it.
            super::prop_offer::serve_offer_request(
                *link_id,
                *request_id,
                req,
                transport,
                &state.link_registry,
                &state.propagation.peer_table,
                // `&Store` is not `Send`, and the arm `.await`s — see the signature
                // of `serve_offer_request` and `serve_sync_request` next to it.
                &mut state.store,
                &mut state.propagation.propagation_throttle,
                clock.unix_secs_f64(),
                events_tx,
            )
            .await;
        } else if config.propagation.enabled
            && is_prop_link
            && req.path_hash == crate::file_put::file_put_path_hash()
        {
            // TASK-336: a sender uploads a file for its recipient onto this
            // node; the same three gates as `/get`, and admission inside.
            super::pn_files::on_put(
                *link_id,
                *request_id,
                req.data.as_deref(),
                &config.propagation,
                propagation_gate,
                my_propagation_dest.as_ref(),
                clock,
                transport,
                state,
            )
            .await;
        } else if req.path_hash == super::photo::photo_path_hash() {
            // TASK-402: a contact pulls this node's photo; the rights are
            // checked inside.
            super::photo::serve(*link_id, req.data.as_deref(), transport, state).await;
        } else if req.path_hash == crate::file_pull::file_path_hash() {
            // TASK-333: a file this node sent, pulled by its recipient. The
            // rights are checked inside: the Link, the proved asker, the
            // message. TASK-336: or a file this node holds for its
            // recipient, on a Link to its propagation destination.
            super::file_pull::serve(
                *link_id,
                *request_id,
                req.data.as_deref(),
                clock,
                transport,
                events_tx,
                state,
            )
            .await;
        } else {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                enabled = config.propagation.enabled,
                is_prop_link,
                "REQUEST for an unserved path — drop"
            );
        }
    }
    // The reply to our REQUEST. Two halves, and the same ONE question separates them,
    // as the flood verdict below: whose Link this is.
    //
    // `PROP-OFFER-WIRE`: on a peer session this is the mask on our page, and
    // the client sync bookkeeping has nothing to do with it — a peer round has neither
    // `SyncLinkState`, nor the address of whose mail we take.
    // TASK-333: on a Link of this node's file pull, the sender's refusal.
    if let Some((link_id, resp)) = ld_outcome
        .response
        .as_ref()
        .filter(|(link_id, _)| state.file_pulls.carries(link_id))
    {
        super::file_pull::on_response(*link_id, resp.response.as_deref(), clock, events_tx, state);
    }
    // TASK-336: on a Link of this node's upload, the node's answer.
    if let Some((link_id, resp)) = ld_outcome
        .response
        .as_ref()
        .filter(|(link_id, _)| state.file_uploads.carries(link_id))
    {
        super::file_put::on_response(
            *link_id,
            resp.response.as_deref(),
            clock,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    if let Some((link_id, resp)) = ld_outcome.response.as_ref().filter(|(link_id, _)| {
        !state.file_pulls.carries(link_id) && !state.file_uploads.carries(link_id)
    }) {
        let peer = state
            .propagation
            .peer_channels
            .peer_of_session(link_id, &state.link_registry);
        match peer {
            Some(peer) => {
                super::prop_offer::on_peer_offer_response(
                    peer,
                    resp,
                    clock,
                    my_lxmf_dest,
                    my_propagation_dest,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            None => {
                advance_sync_response(*link_id, resp, transport, events_tx, clock, me, state).await;
            }
        }
    }
    // `PKT-F10b-UPLOAD-REJECT-SILENT` (node):
    // the upload as one link packet was rejected —
    // we name the reason on the same Link.
    if let Some((link_id, verdict)) = ld_outcome.upload_verdict_out {
        send_upload_verdict(&state.link_registry, transport, link_id, verdict).await;
    }
    // `PROP-PEER-SYNC-INSTRUMENT`: entry of the "link packet" receive.
    if let (Some(ingest), Some(sink)) = (ld_outcome.propagation_ingest, events_tx.as_ref()) {
        sink.note_propagation_ingest(ingest);
    }
    // The outcome of our upload, named by the receiving side. Two halves, and
    // the same ONE question separates them: whose Link this is.
    //
    // `PROP-PEER-SYNC-DRIVER`: if the Link is our session with a peer, the verdict
    // answers the body of the sync, and the client queue bookkeeping is not involved (the
    // forwarded envelope has no row in our outbox — it is someone else's). Otherwise this is
    // our client upload to the node.
    if let Some((link_id, verdict)) = ld_outcome.upload_verdict_in {
        let peer = state
            .propagation
            .peer_channels
            .peer_of_session(&link_id, &state.link_registry);
        match peer {
            Some(peer) => {
                super::peer_sync::on_peer_verdict(
                    peer,
                    verdict,
                    clock,
                    my_lxmf_dest,
                    my_propagation_dest,
                    transport,
                    events_tx,
                    state,
                )
                .await;
            }
            None => {
                let stored = apply_upload_verdict(
                    &state.store,
                    events_tx,
                    &mut state.resources.tracked_uploads,
                    link_id,
                    verdict,
                );
                // TASK-336: the message is on the node; its file follows.
                if let Some(outbox_id) = stored {
                    state.delivery.node_letters.note_stored();
                    super::file_put::on_message_stored(outbox_id, clock, events_tx, state);
                }
            }
        }
    }
}

/// TASK-170 §3.3 at A: an ack confirms the outbound pair it names, whoever
/// sent it — only the seed's holder can make its tag. TASK-236: the same
/// context carries B's receipt that the SPK of a transfer lives; it takes
/// that SPK's transfers off its misses and confirms nothing.
fn take_pair_ack(ack: &[u8], events_tx: &Option<EventSink>, state: &mut NodeLoopState) {
    use crate::pair::intake::PairCounter;
    let pairs = &mut state.pairs;
    let counter = if let Some(peer) = pairs.registry.confirm_ack(ack) {
        // §7.3: the resend backoff starts over on an ack.
        pairs.proofs.note_ack(&peer);
        PairCounter::AckConfirmed
    } else if let Some((peer, spk)) = pairs
        .registry
        .alive_spk(ack, |peer| pairs.proofs.transfer_spks(peer))
    {
        pairs.proofs.note_alive(&peer, &spk);
        PairCounter::AliveTaken
    } else {
        PairCounter::AckUnmatched
    };
    if let Some(sink) = events_tx {
        sink.note_pair(counter);
    }
}

/// `IncomingPacket::Data` addressed to a single destination, not a Link.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_nonlink_data<T: Transport>(
    data: DataPacket,
    from: TransportAddr,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    propagation_gate: &crate::propagation::PropagationGate,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // TASK-602: a packet on a rendezvous address of one of our pairs is a
    // delivery to us, proved with the key of that address.
    state.rendezvous.refresh();
    let outcome = crate::handlers::handle_incoming_data_at(
        clock,
        &data,
        me,
        &my_lxmf_dest.hash,
        my_propagation_dest.as_ref().map(|d| &d.hash),
        &state.paths.path_table,
        Some(&state.store),
        state.device.background_delivery,
        propagation_gate,
        &mut state.nonce_tracker,
        Some(&mut state.pairs.registry),
        Some(&state.rendezvous),
    );
    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
    // the addressed gate of `handlers.rs` — the packet is not for us.
    if outcome.not_our_destination {
        if let Some(sink) = &events_tx {
            sink.note_data_dropped_not_our_dest();
        }
    }
    // TASK-695: a context the single-packet path does not read.
    if let (Some(_), Some(sink)) = (outcome.unknown_context, events_tx.as_ref()) {
        sink.note_data_refused_unknown_context();
    }
    if let Some(ack) = &outcome.pair_ack {
        take_pair_ack(ack, events_tx, state);
    }
    if let (Some(counter), Some(sink)) = (outcome.pair_envelope, events_tx.as_ref()) {
        sink.note_pair(counter);
    }
    // `PROP-PEER-SYNC-INSTRUMENT`: entry of the "single packet" receive.
    if let (Some(ingest), Some(sink)) = (outcome.propagation_ingest, events_tx.as_ref()) {
        sink.note_propagation_ingest(ingest);
    }
    for p in outcome.proofs {
        if let Err(e) = transport.send_to(from, p).await {
            tracing::debug!(error = %e, ?from,
                                            "PROOF send_to failed");
        }
    }
    // ANNOUNCE-A5: the sender is unverifiable —
    // either core-only, or not known at all
    // (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`).
    // The message is not accepted and not acknowledged.
    // We pull the bundle only when there is WHAT to pull: a
    // core-only has an address and a core key, a
    // stranger has neither —
    // `pq_readiness` gives `Unknown`, and the record
    // waits for its card. Waiting for it and starting the
    // pull is the job of `drive_held_inbound`:
    // here there is ONE attempt, and for a stranger it is
    // certainly empty.
    if let Some((src, wire)) = outcome.needs_bundle {
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`:
        // the slicing is ONE message, and its slot
        // in the queue is one. See
        // `absorb_frag_before_hold`.
        let to_hold = absorb_frag_before_hold(
            &mut state.group_registry,
            events_tx,
            src,
            wire,
            clock.unix_ms_i64(),
        );
        if let Some(wire) = to_hold {
            // The copy is the price of `hold` taking
            // the body for itself, while the "did it fit" decision arrives
            // afterwards. It is bounded by `MAX_HELD_WIRE`
            // (8 KB) and is made only on the hold
            // path, not on receive in general.
            let mirror = wire.clone();
            // `HELD-INBOUND-KEYED-ON-UNVERIFIED-
            // SOURCE`: see the second hold site.
            let known = crate::held_inbound::sender_knowledge(&state.paths.path_table, &src, &wire);
            let held = state.holds.awaiting_sender_bundle.hold(
                src,
                wire,
                tokio::time::Instant::now(),
                known,
            );
            if held == crate::held_inbound::HoldOutcome::Held {
                mirror_held_inbound(me, &state.store, &src, &mirror, clock.unix_ms_i64());
            }
            if held != crate::held_inbound::HoldOutcome::Held {
                if let Some(sink) = &events_tx {
                    sink.note_held_inbound_refused(held);
                }
                warn!(
                    source = %hex::encode(src),
                    ?held,
                    senders = state.holds.awaiting_sender_bundle.len(),
                    "A5-HOLD: inbound NOT held — message LOST (this flow has no retry)"
                );
            }
        }
        if let PqReadiness::NeedsBundle(core_pub) =
            pq_readiness(&src, &state.paths.path_table, &state.store)
        {
            // An incoming letter from an unverified
            // sender: its signature is needed, not
            // its pre-key.
            let noted = note_prekey_intent(&state.store, src, PullIntent::ToVerify);
            initiate_bundle_pull(
                src,
                core_pub,
                PqBundleWant::Verify,
                noted,
                transport,
                &state.bundles.bundle_relay,
                &mut state.bundles.bundle_pulls,
                &mut state.rendezvous,
                events_tx,
            )
            .await;
        }
    }
    // FT-net4 bug-2/7 (M4): the incoming went into the sealed
    // spool (locked-DEK, background) ⇒ a content-less notify-
    // event. Mutually exclusive with outcome.lxmf (when a
    // spool is live, the live outcome is suppressed). The real insert
    // + LxmfReceived — on drain (unlock).
    if let Some(src) = outcome.spooled_sender {
        emit(
            events_tx,
            NodeEvent::BackgroundMessageSpooled { source_hash: src },
        );
    }
    if let Some(lxmf) = outcome.lxmf {
        // TASK-170 §7.3: a message B signed, heard live: B's sign of life.
        if lxmf.verified {
            state
                .pairs
                .proofs
                .note_life(&lxmf.source_hash, tokio::time::Instant::now());
        }
        let relay_copies = prepare_relay_copies(&lxmf, &state.store, me);
        let consumed = handle_incoming_group_meta_pushing(
            clock,
            events_tx,
            me,
            transport,
            &lxmf,
            &mut GroupMetaCtx {
                store: &mut state.store,
                path_table: &state.paths.path_table,
                group_registry: &mut state.group_registry,
                blocked_sends: &mut state.holds.blocked_sends,
                background_delivery: state.device.background_delivery,
                from_storage_node: false,
            },
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
                &mut state.rendezvous,
            ),
        )
        .await;
        if !consumed {
            // TASK-812: delivered by the packet being handled.
            let lxmf = crate::events::LxmfOutcome {
                arrival: state.arrival,
                ..lxmf
            };
            emit_lxmf_or_apply_receipt(clock, events_tx, &state.store, me, lxmf);
        }
        send_relay_copies(
            relay_copies,
            me,
            transport,
            events_tx,
            clock.unix_ms_i64(),
            &mut state.store,
            &mut state.holds.blocked_sends,
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
                &mut state.rendezvous,
            ),
        )
        .await;
    }
}

/// `IncomingPacket::Data` over a Link in the RATCHET context: MLS decrypt off the runtime, then the
/// resulting actions.
pub(super) async fn on_ratchet_data<T: Transport>(
    data: DataPacket,
    link_id: [u8; 16],
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        me,
        events_tx,
        ..
    } = *env;
    // §16.5 D5 (R): a ratchet session binds only to an upgraded Link. Without
    // this, a dishonest initiator's classical BUNDLE would bind R's session
    // to a classical Link, and R's own messages would ride it. It also closes
    // the Resource path of a handshake stage: its marker arms
    // `accepts_resource_handshake` only through `on_link_message` below.
    // Only our own Links: a shared medium delivers every Link's frames to
    // every neighbour, and a foreign Link is dropped below with no count.
    if state.link_registry.get(&link_id).is_some()
        && state.link_registry.verified_peer(&link_id).is_none()
    {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_link_pq(crate::link::pq::LinkPqCounter::ClassicRatchetDrop);
        }
        tracing::debug!(
            link = %hex::encode(link_id),
            "LINK-PQ-DELIVERY-LEGS: ratchet frame on a Link that is not upgraded, drop"
        );
        return;
    }
    if let Some(dk) = state.link_registry.derived_key(&link_id) {
        // TASK-907: a session frame on a Link no session is bound to.
        let rx_dir = state.link_registry.get(&link_id).map(|s| s.role.rx_dir());
        if state.ratchet_registry.dest_for_link(&link_id).is_none()
            && rx_dir.is_some_and(|dir| {
                crate::ratchet_session::is_session_frame(&data.encrypted_token, &link_id, dir, &dk)
            })
        {
            super::recv_link::take_up_unbound_restore(link_id, clock, events_tx, state);
        }
        // OPT-2-followup: on_link_message runs a sync MLS
        // decrypt + sync rusqlite save (persist_after_op →
        // mls_state_save_cas) — we move it into spawn_blocking
        // (block_in_place pinned the worker and would panic on
        // current_thread runtime). Store/registry move-and-
        // return via the blocking task; an inline await keeps
        // the save-before-send order (A-S1-persist S3).
        // peer_lookup cannot reference state.path_table from
        // a 'static closure — a snapshot is needed.
        // `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`:
        // the snapshot is now of ONE record, not of the whole
        // table, see `ratchet_peer_pub_snapshot`.
        let peer_pubs = ratchet_peer_pub_snapshot(
            &state.paths.path_table,
            &state.link_registry,
            state.ratchet_registry.dest_for_link(&link_id),
        );
        // A tripwire on the snapshot assumption: a foreign address
        // in the lookup means the assumption
        // has gone stale, and one must not stay silent about it —
        // `check_identity_binding` will read
        // `None` as a MITM.
        let peer_pub_misses = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let misses_bg = Arc::clone(&peer_pub_misses);
        // S4: the Link session's role → dir AAD
        // (anti-reflection). peer_dir for open
        // of an incoming message, my_dir for seal of replies.
        let Some(link_role) = state.link_registry.get(&link_id).map(|s| s.role) else {
            tracing::warn!(
                link = %hex::encode(link_id),
                "link session gone after dk fetch (TOCTOU); dropping packet"
            );
            return;
        };
        let peer_dir = link_role.rx_dir();
        let my_dir = link_role.tx_dir();
        let me_bg = Arc::clone(me);
        // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: the address the Link's upgrade
        // proved; a BUNDLE_REQUEST must name it.
        let link_peer = state
            .link_registry
            .verified_peer(&link_id)
            .map(|p| p.address);
        // TASK-344: Min sends a Link frame on every interface (TASK-345), so
        // with two paths to the peer each frame arrives twice. `on_link_data`
        // drops such a copy by its AEAD nonce; this branch opens the frame
        // inside `on_link_message` and had no such check, so the copy reached
        // MLS a second time and failed there as a `SecretReuseError` (stand:
        // 10 per side for 10 texts). The nonce is random per seal, so an honest
        // resend always carries a fresh one; it is recorded only once the
        // frame opened and decrypted, so a forgery cannot shadow a frame.
        let now_ms = clock.unix_ms_i64();
        let nonce_id = min_crypto::link_nonce_of(&data.encrypted_token).map(|nonce24| {
            let mut id = [0u8; 32];
            id[..24].copy_from_slice(&nonce24);
            id
        });
        if nonce_id.is_some_and(|id| state.nonce_tracker.is_replay(&id, now_ms)) {
            if let Some(sink) = events_tx.as_ref() {
                sink.note_ratchet_rx_copy();
            }
            tracing::debug!(
                link = %hex::encode(link_id),
                "ratchet frame already decrypted — a copy by a second path, drop"
            );
            return;
        }
        let token = data.encrypted_token;
        let mut st = std::mem::take(&mut state.store);
        let mut reg = std::mem::take(&mut state.ratchet_registry);
        let dk_bg = dk.clone();
        let (res, st_back, reg_back) = crate::blocking::join(crate::blocking::spawn(move || {
            // `RATCHET-RX-JOINERROR-KILLS-NODE-LOOP`:
            // the bytes inside the token are chosen by
            // the peer, openmls parses them, and a
            // panic there would take down the whole
            // `node_loop` via `JoinError`
            // below. A shield at the same level,
            // as in `min-ratchet`
            // (`apply_commit_gated` /
            // `decrypt`): panic → `Err`,
            // the Store and the registry return
            // to their owner intact.
            // ⚠️ Lives only under
            // `panic = "unwind"`; in the
            // shipped build the profile
            // `abort` makes it inert —
            // see `RELEASE-ABORT-MAKES-
            // CATCH-UNWIND-INERT`.
            let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                reg.on_link_message(
                    link_id,
                    dk_bg,
                    peer_dir,
                    &token,
                    link_peer,
                    &me_bg,
                    |dh| {
                        let got = peer_pubs.get(dh).copied();
                        if got.is_none() {
                            misses_bg.fetch_add(1, Ordering::Relaxed);
                        }
                        got
                    },
                    &mut st,
                )
            })) {
                Ok(r) => r,
                Err(_) => Err(crate::ratchet_session::RatchetSessionError::Ratchet(
                    "panic while parsing incoming \
                                                             RATCHET packet caught"
                        .into(),
                )),
            };
            (r, st, reg)
        }))
        .await;
        state.store = st_back;
        state.ratchet_registry = reg_back;
        let misses = peer_pub_misses.load(Ordering::Relaxed);
        if misses > 0 {
            tracing::warn!(
                link = %hex::encode(link_id),
                misses,
                "RATCHET-RX: identity binding asked for an address outside the snapshot — the \
                    snapshot send is stale"
            );
        }
        // ANNOUNCE-A4 (responder side) /
        // `RELAY-DOES-NOT-CHECK-MTU` (R): the common
        // gate with `on_resource_data`'s
        // handshake branch — see
        // `announce_a4_gate`.
        if announce_a4_gate(link_id, clock, transport, events_tx, state).await {
            return;
        }
        match res {
            Ok(actions) => {
                if let Some(id) = nonce_id {
                    state.nonce_tracker.record(id, now_ms);
                }
                state.link_registry.note_inbound(&link_id, clock.now());
                super::note_link_life(&link_id, state);
                apply_ratchet_actions(
                    actions, my_dir, &dk, None, clock, me, transport, events_tx, state,
                )
                .await;
            }
            Err(e) => {
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_ratchet_rx_failed();
                }
                warn!(error = %e,
                                                    link_id = %hex::encode(link_id),
                                                    "ratchet on_link_message failed");
            }
        }
    } else {
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "ratchet data on a Link without derived_key, ignored"
        );
    }
}

/// What a bundle request is answered with: our own address's bundle, built
/// per request, a client's cache answer as it was pushed, or a group
/// member's from the cache.
pub(super) enum BundleAnswer<'a> {
    Own(&'a Destination),
    Client(Vec<u8>),
    Member(Vec<u8>),
}
