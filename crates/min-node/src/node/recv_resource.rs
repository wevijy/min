// SPDX-License-Identifier: Apache-2.0
//! Handler for Resource-context Link `Data` of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `IncomingPacket::Data` over a Link in a Resource context, for a Link with a Resource session.
/// Whether a Resource on a delivery Link is a PQ offline envelope rather
/// than a signed LXMF. Both may start `0xC0` and a version byte, since an
/// LXMF starts with its recipient's address (TASK-223). An LXMF to us
/// starts with `me`; an envelope to us starts `0xC0 ‖ ver ‖ me[..14]`,
/// which equals `me` only for an address of the form `C0 v C0 v …`.
pub(super) fn is_offline_envelope_to(raw: &[u8], me: &[u8; ADDRESS_LEN]) -> bool {
    raw.get(..ADDRESS_LEN) != Some(&me[..])
        && raw.first() == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
        && raw
            .get(1)
            .is_some_and(|v| min_ratchet::offline_envelope::is_offline_envelope_version(*v))
}

/// What became of an offline envelope addressed to us (TASK-292).
pub(super) enum EnvelopeOpen {
    /// Opened for the first time; the ephemeral key it was recorded under.
    Opened(
        min_ratchet::prekey_rotation::OpenedOfflineEnvelope,
        [u8; 32],
    ),
    /// Opened before: a copy of an envelope already delivered. TASK-618: a
    /// mailbox envelope still gives its mailbox and delete key, so a copy
    /// taken again after a lost `MailboxDone` has the node erase it.
    Seen(
        Option<(
            [u8; ADDRESS_LEN],
            [u8; crate::propagation::sync::DELETE_KEY_LEN],
        )>,
    ),
    Failed(min_ratchet::RatchetError),
}

/// TASK-292: open an offline envelope addressed to us, once. The inbox row
/// was the only dedup on this path and went with the row (TTL, a deleted
/// conversation), so whoever kept the bytes brought the message back. The
/// envelope's ephemeral key goes into `pair_seen` for
/// [`crate::propagation::SEEN_TTL_MS`], the window the network itself
/// remembers an envelope for, and only once the envelope opens: a garbage
/// copy carrying the genuine key must not spend it (TASK-197). A store that
/// refuses the write leaves the inbox row alone on guard, as on the
/// single-packet path.
pub(super) fn open_offline_envelope_once(
    own_prekeys: &min_ratchet::prekey_rotation::OfflinePrekeyStore,
    legacy: min_ratchet::prekey_rotation::LegacyEpochZero<'_>,
    raw: &[u8],
    store: &min_store::Store,
    now_secs: u64,
) -> EnvelopeOpen {
    let opened = match own_prekeys.open_offline_envelope(legacy, raw) {
        Ok(opened) => opened,
        Err(e) => return EnvelopeOpen::Failed(e),
    };
    let eph = match min_ratchet::offline_envelope::parse_offline_envelope(raw) {
        Ok(outer) => outer.eph_x25519_pub,
        Err(e) => return EnvelopeOpen::Failed(e),
    };
    let seen_secs = (crate::propagation::SEEN_TTL_MS / 1000) as u64;
    match store.pair_seen_insert(&eph, now_secs.saturating_add(seen_secs)) {
        Ok(true) => EnvelopeOpen::Opened(opened, eph),
        Ok(false) => EnvelopeOpen::Seen(opened.delete_key.map(|key| (opened.dest_hash, key))),
        Err(e) => {
            warn!(error = %e, "envelope not recorded, the inbox row alone guards");
            EnvelopeOpen::Opened(opened, eph)
        }
    }
}

/// TASK-282: send the held proof of an assembled transfer, if any.
async fn send_completion_proof<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    proof: Option<Vec<u8>>,
    transport: &T,
) {
    if let Some(proof) = proof {
        let pkt = DataPacket::new_for_link(link_id, proof, min_packet::RESOURCE_PRF_CONTEXT);
        transport.broadcast(pkt.to_bytes()).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn on_resource_data<T: Transport>(
    data: DataPacket,
    link_id: [u8; 16],
    clock: Clock,
    config: &Config,
    me: &Arc<PrivateIdentity>,
    my_propagation_dest: &Option<Destination>,
    legacy_offline_dk: &min_ratchet::pqxdh::OfflineDecapKey,
    own_prekeys: &min_ratchet::prekey_rotation::OfflinePrekeyStore,
    propagation_gate: &crate::propagation::PropagationGate,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `LINK-PQ-UPGRADE`: where the Link stood when this packet came; the
    // upgrade handling below may move it.
    let phase = super::pq_upgrade::Phase::of(state, &link_id);
    // ANNOUNCE-A5: we clear the flag BEFORE
    // parsing — the final part
    // of the bundle removes the record
    // `state.bundle_pulls` below, and a check
    // after it would emit outwards
    // exactly one progress = 1.0, that is,
    // a flickering progress bar
    // instead of none.
    let is_bundle_link = state.bundles.bundle_pulls.contains_key(&link_id);
    let is_file_pull = state.file_pulls.carries(&link_id);
    // TASK-336: an upload this node sends, or one this node receives as a
    // propagation node.
    let is_file_put = state.file_uploads.carries(&link_id);
    let is_pn_upload = state.pn_uploads.carries(&link_id);
    let Some(rctx) = state.resources.resource_links.get_mut(&link_id) else {
        return;
    };
    // RNS-C2-S3b: refresh the link RTT before the route —
    // the incoming ADV creates a receiver with an adaptive
    // part-rtx timeout (if LRRTT has already arrived).
    rctx.set_rtt(state.link_registry.rtt(&link_id));
    // PKT-F1: the same knock policy as in the tick —
    // here it decides whether to leave a TIME_WAIT trace
    // after assembly.
    rctx.set_proof_knocks(config.resource.proof_knocks);
    let mut r = rctx.on_link_packet_budgeted(
        data.context,
        &data.encrypted_token,
        clock.unix_secs_f64(),
        &mut state.resources.resource_budget,
    );
    // LINK-BUDGET-PRODUCT: the peak of the markup and bodies
    // is taken HERE, in O(1) by `level`
    // of the budget — not by walking the map. A walk on
    // every packet would replace memory DoS with CPU
    // DoS; `watchdog_tick` does it once a second for
    // reconciliation, no more often.
    if let Some(sink) = &events_tx {
        let lvl = state.resources.resource_budget.level();
        sink.note_resource_rx_footprint(
            crate::resource_session::markup_bytes_for(lvl, min_resource::consts::SDU),
            lvl,
        );
    }
    if r.proof_echo {
        if let Some(sink) = &events_tx {
            sink.note_resource_proof_echo();
        }
    }
    // RES-INCOMING-UNCAPPED: refusals to accept an
    // incoming Resource. They are counted HERE, not
    // in the cap itself: `ResourceLinkState` is
    // sans-io and knows nothing of metrics, and without
    // wiring to the snapshot the cap would be
    // visible only by the absence of transfers.
    if let Some(sink) = &events_tx {
        sink.note_resource_rx_refused(
            r.refused_oversize,
            r.refused_sessions,
            r.refused_bytes,
            r.refused_global,
            r.refused_reserved,
        );
        // LINK-BUDGET-PRODUCT: the receive pair
        // to the refusals. Zero refusals by themselves do not
        // distinguish \"the cap did not fire\" from
        // \"nobody got through\".
        sink.note_resource_rx_accepted(r.accepted);
    }
    // PKT-F20: window REQs are born here
    // (the receive path), timeout ones in the tick.
    if let Some(sink) = &events_tx {
        sink.note_resource_arq(0, r.window_requests, 0);
        sink.note_resource_premature(r.premature_rerequests);
        if r.rejected_any {
            sink.note_resource_tx_rejected();
        }
    }
    // TASK-345: only a packet that opened: the note now also steers where
    // the Link's traffic goes, and a forged one must not move it.
    if r.opened {
        state.link_registry.note_inbound(&link_id, clock.now());
        // A copy says nothing of the peer now.
        if r.duplicate_drops == 0 {
            super::note_link_life(&link_id, state);
        }
    }
    // TASK-336: the node asking for parts of a segment keeps the upload
    // alive, as arriving parts keep a pull alive.
    if is_file_put {
        state
            .file_uploads
            .note_alive(&link_id, tokio::time::Instant::now());
    }
    // `LINK-PQ-UPGRADE` §3.2 item 2: a Resource packet the Link key opened is
    // payload of this Link — on a classical Link only: the upgrade's own
    // transfers are not payload.
    if r.opened && phase == super::pq_upgrade::Phase::Classical {
        state.link_registry.note_payload(&link_id);
    }
    // SIM-FIND-13-S3: for this pull, bytes arrived
    // (ADV or part) ⇒ the transfer is alive, and
    // we count the silence afresh. It is here, and not
    // in the arm of the assembled bundle: the purpose of the change
    // is not to kill an IN-FLIGHT transfer.
    if is_bundle_link {
        if let Some(bp) = state.bundles.bundle_pulls.get_mut(&link_id) {
            bp.note_progress(tokio::time::Instant::now());
        }
    }
    // TASK-282: the proof of an assembled transfer waits until the payload
    // is taken. Sent at assembly, it told the sender "delivered" for an LXMF
    // the store then refused: no retry, and the message gone. Only the arm
    // that stores an LXMF decides on it; every other arm sends it first
    // thing, as before — an upload's verdict must not overtake its proof.
    // An echo proof answers a knock on a transfer already taken and goes at
    // once.
    let mut completion_proof = None;
    if r.completed_lxmf.is_some() {
        if let Some(i) = r
            .sends
            .iter()
            .position(|(ctx, _)| *ctx == min_packet::RESOURCE_PRF_CONTEXT)
        {
            completion_proof = Some(r.sends.remove(i).1);
        }
    }
    let mut proof_withheld = false;
    // TASK-618: the mailbox and delete key of a mailbox envelope opened
    // here; told to the storage node once the message is kept.
    let mut mailbox_done: Option<(
        [u8; ADDRESS_LEN],
        [u8; crate::propagation::sync::DELETE_KEY_LEN],
    )> = None;
    for (ctx, payload) in std::mem::take(&mut r.sends) {
        let pkt = DataPacket::new_for_link(link_id, payload, ctx);
        // TASK-737: the parts of a file wait behind the chat's frames. The
        // hashmap update goes with them: ahead of its window's parts it cost
        // a 24 MiB file 6 % and a 12 MiB one 23 % (measured, `tcp` arm of
        // `file_blocks_text_sim`).
        if r.bulk_parts
            && (ctx == min_packet::RESOURCE_CONTEXT || ctx == min_packet::RESOURCE_HMU_CONTEXT)
        {
            transport.broadcast_bulk(pkt.to_bytes()).await;
        } else {
            transport.broadcast(pkt.to_bytes()).await;
        }
    }
    // `LINK-PQ-UPGRADE`: after the sends — the PRF of M3 is out before R
    // switches (§5.3 item 3).
    super::pq_upgrade::on_resource_outcome(
        link_id,
        phase,
        super::pq_upgrade::ResourceUpgrade {
            opened: r.opened,
            quarantine_drops: r.quarantine_drops,
            message: r.upgrade_message.take(),
            rx_failed: r.upgrade_rx_failed,
            progressed: r.upgrade_progressed,
        },
        clock,
        me,
        my_propagation_dest,
        config.ratchet.pq_bundle_eager_prekey,
        transport,
        events_tx,
        state,
    )
    .await;
    // PKT-F8: the receiver gave up and sent
    // RESOURCE_RCL. Previously the sender silently
    // vanished, and \"sending\" hung until
    // the Link's death (STALE_TIME, 720 s), and with a
    // live keepalive, indefinitely. The outcome
    // is the same as for a timeout (PKT-F9: the failure of
    // an attempt, not a verdict on the queue row).
    if let Some((sid, oid)) = r.rejected {
        fail_upload_attempt(
            &state.store,
            events_tx,
            oid,
            sid,
            SendFailReason::PeerGaveUp,
        );
    }
    // TASK-420: whether the part this packet carried is of the pull's own
    // answer — told before the answer is taken below, which clears the
    // question.
    let pull_part = is_file_pull
        && r.incoming_data_len
            .is_some_and(|len| state.file_pulls.answers_asked(&link_id, len));
    // TASK-333: an answer for the file this node pulls on the Link is the
    // pull's; one that answers no request is refused there. TASK-421: the
    // pull rides the chat Link, so whatever else completes on it — a long
    // text, a picture — goes on as on any Link.
    let completed = match r.completed_lxmf.take() {
        // TASK-336: on a propagation node, the segment an upload was told
        // to send.
        Some(raw) if state.pn_uploads.carries(&link_id) => {
            send_completion_proof(link_id, completion_proof.take(), transport).await;
            super::pn_files::on_segment(link_id, raw, clock, state).await;
            None
        }
        // TASK-402: the photo this node asked a contact for.
        Some(raw) if state.photos.claims(&link_id, &raw) => {
            send_completion_proof(link_id, completion_proof.take(), transport).await;
            super::photo::on_answer(link_id, &raw, events_tx, state);
            None
        }
        Some(raw) if state.file_pulls.claims(&link_id, &raw) => {
            send_completion_proof(link_id, completion_proof.take(), transport).await;
            super::file_pull::on_answer(link_id, raw, me, clock, transport, events_tx, state).await;
            None
        }
        other => other,
    };
    // `CHANNEL-S1`: a channel Link carries its card and nothing else.
    let completed = match completed {
        Some(raw) => {
            super::channel::on_resource(
                link_id,
                raw,
                config,
                propagation_gate,
                clock,
                transport,
                events_tx,
                state,
            )
            .await
        }
        None => None,
    };
    // TASK-170 §3.0 step 4b: a cache answer to our question on the sync
    // Link, or a client's own bundle pushed onto this storage node.
    let completed = match completed {
        Some(raw) if !is_bundle_link && crate::bundle_relay::is_cached_wire(&raw) => {
            super::bundle_relay::take_cached(
                link_id,
                raw,
                config.propagation.enabled,
                clock,
                me,
                transport,
                events_tx,
                state,
            )
            .await
        }
        other => other,
    };
    if let Some(raw) = completed {
        // TASK-907: a long body of the session on a Link it is not bound to.
        if crate::ratchet_session::unwrap_secure_resource(&raw).is_some() {
            super::recv_link::take_up_unbound_restore(link_id, clock, events_tx, state);
        }
        // ANNOUNCE-A3b: the reply to our request for a
        // PQ bundle — neither LXMF nor an envelope.
        // The CONTEXT decides, not the content:
        // the bundle is accepted only if it was requested on
        // this Link (and the address for verification is
        // known at that time), and only then
        // do we look at its shape. A single tag
        // `0xC1` is not enough — a signed LXMF
        // starts with a random byte of
        // `destination_hash`, and every 256th
        // message would go to the wrong branch.
        // S4: there are two parts, and both arrive over
        // THIS Link. Part B is not \"one more
        // bundle\" but the second half of the same
        // acquaintance, so the pull record
        // lives until it.
        let is_part_a = is_pq_bundle_part_a_payload(&raw);
        let is_part_b = is_pq_bundle_part_b_payload(&raw);
        let awaited_peer = state
            .bundles
            .bundle_pulls
            .get(&link_id)
            .map(|p| (p.peer, p.challenge))
            .filter(|_| is_part_a || is_part_b);
        if let Some((peer, challenge)) = awaited_peer {
            send_completion_proof(link_id, completion_proof.take(), transport).await;
            // The pre-key is the last thing we
            // need from the peer. TASK-170 §3.0: part A
            // this pull bound completes the bundle
            // for the cache.
            let part_a = if is_part_b {
                state
                    .bundles
                    .bundle_pulls
                    .remove(&link_id)
                    .and_then(|p| p.part_a)
            } else {
                None
            };
            let mut part_b_checked = None;
            // `Some(identity)` for part A: the keys it just proved.
            let bind_result = if is_part_a {
                bind_verified_part_a(
                    &raw,
                    peer,
                    &mut state.paths.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                )
                .map(Some)
            } else {
                bind_verified_part_b(
                    &raw,
                    peer,
                    &challenge,
                    &state.paths.path_table,
                    &state.store,
                    clock.unix_ms_i64(),
                )
                .map(|checked| {
                    part_b_checked = Some(checked);
                    None
                })
            };
            match bind_result {
                Ok(proved_a) => {
                    if let (Some(part_a), Some(checked)) = (part_a, part_b_checked) {
                        super::bundle_relay::keep_direct(
                            peer,
                            part_a,
                            &raw,
                            checked,
                            config.propagation.enabled,
                            clock.unix_secs(),
                            state,
                        );
                    }
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_pq_bundle_pull_bound();
                    }
                    info!(
                        peer = %hex::encode(peer),
                        link_id = %hex::encode(link_id),
                        "A3b: PQ-bundle verified against the address → peer is PQ-bound"
                    );
                    emit(
                        events_tx,
                        if is_part_a {
                            NodeEvent::PqBundleBound { dest_hash: peer }
                        } else {
                            NodeEvent::PqPrekeyBound { dest_hash: peer }
                        },
                    );
                    if is_part_b {
                        super::note_part_b_from_owner(peer, state);
                    }
                    resume_send_after_bundle(peer, me, transport, events_tx, state).await;
                    // TASK-836: the service messages owed to it can be sealed now.
                    super::owed::on_bound(clock, me, transport, events_tx, state, peer).await;
                    // TASK-170 §7.1: part B may have brought a prekey fit
                    // to carry a pair.
                    super::release_bundle_wait(
                        peer,
                        me,
                        transport,
                        events_tx,
                        clock.unix_ms_i64(),
                        state,
                    )
                    .await;
                    // S4: part B — IN THE BACKGROUND, WHILE
                    // THE PEER IS STILL HERE. It cannot be deferred
                    // \"until needed\":
                    // it is needed exactly when
                    // the addressee is already
                    // unreachable, and it can be pulled
                    // only from a present peer.
                    // Sending is not
                    // delayed by this — the session is
                    // already up above.
                    //
                    // `BUNDLE-B-LAZY-PULL`: but
                    // \"while the peer is here\" is an answer to
                    // WHEN, not to WHOM.
                    // Part B is needed by whoever is
                    // GOING TO WRITE: the envelope is
                    // printed by the sender, and
                    // the only consumer of the
                    // stored pre-key is
                    // `offline_target`. Whoever
                    // pulled the bundle only to
                    // check the signature
                    // of an incoming message paid 5003 B for
                    // bytes they will
                    // never read. The gate is
                    // `prekey_wanted`.
                    //
                    // `PREKEY-WANTED-NEVER-EXPIRES`:
                    // and this intent has a validity period
                    // `PREKEY_WANTED_TTL_MS`. Such intents also
                    // come in from other occasions (an incoming
                    // handshake pulls part A `ToVerify`), and
                    // without an expiry, a peer we once wrote
                    // to would pay for part B on every
                    // such binding. The time axis is
                    // `now_ms()`, the same one that
                    // stamps the mark in
                    // `note_prekey_intent`, under
                    // the paused test clock
                    // in the tests
                    // `Clock::virtual_paused`
                    // `clock` runs on its own scale, and the
                    // comparison would come out between
                    // different clocks.
                    // `SIM-AB-SPLIT-NO-CONFIG-LEVER`:
                    // `pq_bundle_eager_prekey`
                    // — the hand of the A/B measurement,
                    // pulling part B at once,
                    // bypassing
                    // `prekey_wanted_is_set`.
                    // The default `false` does not change
                    // the behaviour above.
                    // `PROP-PEER-KEY-FROM-BUNDLE`: a
                    // propagation address has no part B
                    // to give, whoever wants it.
                    let prekey_wanted = is_part_a
                        && proved_a.as_ref().is_some_and(|id| {
                            prekey_wanted_after_part_a(
                                &peer,
                                id,
                                config.ratchet.pq_bundle_eager_prekey,
                                &state.store,
                            )
                        });
                    if is_part_a && !prekey_wanted {
                        // The pull is OVER: part A
                        // is all that we needed. Without
                        // clearing the record
                        // the slot stays in
                        // `AwaitingBundle`, and S3
                        // retries the request until
                        // `PQ_BUNDLE_PULL_TTL` —
                        // the measurement caught exactly this:
                        // `pq_pull_timeout_transfer`
                        // 0 → 1 and the extra
                        // `ctx.pq_bundle_req`.
                        // `resume_send_after_bundle`
                        // clears it only under
                        // a waiting send, and on the
                        // verifying side it
                        // does not exist, by definition.
                        state.bundles.bundle_pulls.remove(&link_id);
                        debug!(
                            peer = %hex::encode(peer),
                            "BUNDLE-B-LAZY-PULL: part B not requested — we do not intend to \
                                write to this peer",
                        );
                    }
                    if prekey_wanted {
                        if let Some(dk) = state.link_registry.derived_key(&link_id) {
                            // Part B continues the same pull, so it asks
                            // with the same challenge (TASK-170 §3.0).
                            let req = seal_split_request(
                                &peer,
                                PqBundleWant::Prekey,
                                &challenge,
                                &link_id,
                                crate::events::LinkRole::Initiator,
                                &dk,
                            );
                            let pkt = DataPacket::new_for_link(
                                link_id,
                                req.clone(),
                                min_packet::CONTEXT_PQ_BUNDLE_REQ,
                            );
                            transport.broadcast(pkt.to_bytes()).await;
                            // The pull record is set up ANEW: `resume_send_after_bundle`
                            // above has already removed the previous one — for it the pull is over,
                            // the session is up. Part B is awaited by the same retry machinery
                            // as part A (S3); `lr_wire` is empty on purpose — the LR re-send
                            // lives only in the `AwaitingLinkProof` phase, and we are already on
                            // an established Link.
                            let now_b = tokio::time::Instant::now();
                            state.bundles.bundle_pulls.insert(
                                link_id,
                                BundlePull {
                                    peer,
                                    want: PqBundleWant::Prekey,
                                    created_at: now_b,
                                    phase: BundlePullPhase::AwaitingBundle {
                                        req_wire: req,
                                        last_req_sent: now_b,
                                        attempts: 0,
                                    },
                                    lr_wire: Vec::new(),
                                    challenge,
                                    last_lr_sent: now_b,
                                    last_progress: now_b,
                                    part_a: Some(raw.clone()),
                                },
                            );
                            debug!(
                                peer = %hex::encode(peer),
                                link_id = %hex::encode(link_id),
                                "S4: part A bound → part B requested in the background"
                            );
                        } else {
                            // There is no key ⇒ the Link is already
                            // not ours: part B
                            // will arrive at
                            // the next encounter,
                            // the offline path until then
                            // stays fail-closed.
                            state.bundles.bundle_pulls.remove(&link_id);
                        }
                    }
                    // ANNOUNCE-A5: encrypting is
                    // now possible — we release the
                    // held sends
                    // to this addressee (kp_req,
                    // Welcome, group app messages).
                    // The order is preserved.
                    //
                    // We ask for the key BEFORE the
                    // queue leaves RAM and the
                    // mirror. The order was the
                    // reversed, and the \"no key\" branch
                    // destroyed the queue in
                    // both places, without saying
                    // ANYTHING: neither a send, nor
                    // a counter, nor a log — the same
                    // silent `remove` that
                    // was fixed twice at neighbouring
                    // sites. Here it costs more:
                    // the site sits on the path of
                    // the discriminator, and a zero
                    // `opportunistic_released`
                    // would read as \"the queue did not
                    // survive a restart\" in
                    // a healthy mechanism.
                    if state.holds.blocked_sends.contains_key(&peer) {
                        // We take the verified
                        // identity FROM ANYWHERE
                        // (RAM or disk): for a peer
                        // without a prior record in
                        // the path table, the binding
                        // was written only to state.store, and
                        // reading from RAM would silently
                        // discard the queue.
                        match crate::pq_bundle_session::bound_identity(
                            &peer,
                            &state.paths.path_table,
                            Some(&state.store),
                        ) {
                            Some(bp) => {
                                let queued =
                                    state.holds.blocked_sends.remove(&peer).unwrap_or_default();
                                // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`:
                                // the queue left RAM —
                                // we clear the mirror too,
                                // otherwise a restart
                                // would resurrect
                                // what was already sent.
                                if let Err(e) = state.store.blocked_send_clear_peer(&peer) {
                                    tracing::warn!(
                                        dest_hash = %hex::encode(peer),
                                        error = %e,
                                        "A5-HOLD: held mirror not removed — restart will revive \
                                            the queue"
                                    );
                                }
                                let n = queued.len();
                                for wire in queued {
                                    send_opportunistic(
                                        transport,
                                        me,
                                        peer,
                                        &bp,
                                        &wire,
                                        &mut state.holds.blocked_sends,
                                        events_tx,
                                        &mut state.store,
                                        clock.unix_ms_i64(),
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
                                if let Some(sink) = events_tx.as_ref() {
                                    sink.note_opportunistic_released(n);
                                }
                                info!(
                                    peer = %hex::encode(peer),
                                    count = n,
                                    "A5: held sends released after binding"
                                );
                            }
                            None => {
                                // The binding has just
                                // passed, but the bound identity
                                // was not assembled either in RAM,
                                // or on disk. The queue
                                // we LEAVE in place — both
                                // in RAM and in the mirror: it
                                // will be picked up
                                // `drive_blocked_sends`,
                                // by the sweep that knows all three
                                // outcomes of `pq_readiness`.
                                // Reachability is NOT
                                // proven; the counter stands
                                // precisely for this reason — if
                                // the branch is dead, it will show
                                // exactly that with a zero, not
                                // with silence.
                                let n = state
                                    .holds
                                    .blocked_sends
                                    .get(&peer)
                                    .map(Vec::len)
                                    .unwrap_or(0);
                                if let Some(sink) = events_tx.as_ref() {
                                    sink.note_opportunistic_release_deferred(n);
                                }
                                warn!(
                                    peer = %hex::encode(peer),
                                    count = n,
                                    "A5: binding passed, but the bound identity was not \
                                        assembled — release deferred to the engine (queue \
                                        intact)"
                                );
                            }
                        }
                    }
                    // ANNOUNCE-A5: the identity is
                    // proven — we parse
                    // the held message.
                    // this sender again. This is
                    // where holding pays off: the
                    // group meta and app
                    // messages have no retry, and
                    // without a re-parse, the
                    // first message from each
                    // new correspondent would
                    // be lost
                    // for good.
                    let wires = state.holds.awaiting_sender_bundle.take(&peer);
                    let background_delivery = state.device.background_delivery;
                    replay_held_inbound(
                        clock,
                        peer,
                        wires,
                        me,
                        transport,
                        events_tx,
                        background_delivery,
                        state,
                    )
                    .await;
                }
                Err(e) => {
                    warn!(
                        peer = %hex::encode(peer),
                        error = %e,
                        "A3b: PQ-bundle rejected"
                    );
                    super::bundle_relay::note_bind_refused(events_tx, &e);
                    // ANNOUNCE-A6 S5
                    // (`ANNOUNCE-A5-COREONLY-TOFU`):
                    // the bundle ARRIVED but did not match the
                    // address — this is proof that the core keys in
                    // our record do not belong to this address.
                    // We forget the unverified record
                    // so that the slot goes to the
                    // next card: otherwise the very first
                    // forgery would lock the peer out
                    // until the path TTL expired, and every
                    // send would hit the same
                    // refusal. Only AddressMismatch:
                    // a timeout or a broken Link
                    // proves nothing, and
                    // the record must not be dropped on their account.
                    // A verified (hybrid) record
                    // is not touched by this either —
                    // the condition
                    // sits in the SQL.
                    if matches!(
                        e,
                        BundleBindError::Verify(
                            min_ratchet::pq_bundle::PqBundleError::AddressMismatch
                        )
                    ) {
                        match state.store.known_dest_forget_unverified(peer) {
                            Ok(true) => {
                                state.paths.path_table.remove(&peer);
                                warn!(
                                    peer = %hex::encode(peer),
                                    "A6: unverified record refuted by the bundle — forgotten, \
                                        slot opened for the next card"
                                );
                            }
                            Ok(false) => {}
                            Err(err) => warn!(error = %err,
                                                                "A6: failed to forget the \
                                                                    refuted record"),
                        }
                    }
                    emit(
                        events_tx,
                        NodeEvent::PqBundleFailed {
                            dest_hash: peer,
                            reason: e.to_string(),
                        },
                    );
                }
            }
        }
        // P2-A: a Resource over a propagation link
        // carries an opaque envelope (0xC0), NOT LXMF —
        // we route it into the propagation queue (the node
        // cannot decrypt it), without parsing it as LXMF.
        else if raw.first() == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
            && state.link_registry.get(&link_id).map(|s| s.target_kind)
                == Some(crate::link::state::LinkTargetKind::Propagation)
        {
            send_completion_proof(link_id, completion_proof.take(), transport).await;
            let vi = state.link_registry.verified_identity(&link_id);
            let now_s = clock.unix_secs_f64();
            // `PROP-NO-ADMISSION-NO-THROTTLE`:
            // a throttled identity gets `0xF6`
            // BEFORE ingest — the envelope is not parsed, and
            // PoW is not counted; the refusal is cheap.
            if state
                .propagation
                .propagation_throttle
                .is_throttled(vi, now_s)
            {
                send_upload_verdict(
                    &state.link_registry,
                    transport,
                    link_id,
                    crate::propagation::UploadVerdict::Rejected(
                        crate::propagation::UploadReject::Throttled,
                    ),
                )
                .await;
            } else {
                // `LINK-PQ-UPGRADE` rule E (§5.4).
                let (policy, withheld) = propagation_gate
                    .for_link_uploader(vi, state.link_registry.classic_peer_core(&link_id));
                if withheld {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_link_pq(crate::link::pq::LinkPqCounter::IdentifyPeerCoreClassic);
                    }
                }
                let ingest = crate::propagation::ingest_propagation_envelope(
                    &state.store,
                    &raw,
                    clock.unix_ms_i64(),
                    policy,
                    &mut propagation_gate.stamp_work(),
                );
                tracing::info!(
                    outcome = ?ingest,
                    "P2-A: propagation envelope via Resource ingested (opaque)"
                );
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_propagation_ingest(ingest);
                }
                // `PROP-PEER-SYNC-DRIVER` (decision F4(b)): remember which
                // peer handed us this envelope, so our own driver does not
                // offer it straight back. In memory only — the queue row
                // keeps no trace of where it came from. Only this entry
                // matters: a peer pushes bodies as Resources, the way a
                // client uploads them (F9).
                if ingest.accepted() {
                    super::peer_sync::note_peer_origin(&link_id, &raw, state);
                }
                // `PROP-NO-ADMISSION-NO-THROTTLE`: the refusal
                // feeds the throttle counter (by proven
                // identity; an anonymous one is a no-op).
                if ingest.reject().is_some() {
                    state
                        .propagation
                        .propagation_throttle
                        .record_reject(vi, now_s);
                }
                // `PKT-F10b-UPLOAD-REJECT-SILENT`: the live
                // production upload path. The Resource proof above
                // is honest (the bytes were accepted), but it is about
                // transport; whether the application layer accepted the envelope is
                // a separate reply, and until this fix
                // there was none at all.
                if let Some(verdict) = ingest.verdict() {
                    send_upload_verdict(&state.link_registry, transport, link_id, verdict).await;
                }
            }
        }
        // `PKT-F12-mtu-policy`: a long 1-1 body
        // that arrived as a Resource over THIS same
        // secure Link. Inside is MLS ciphertext,
        // so the crypto class is the same as for a
        // single packet: a long text does NOT travel
        // weaker than a short one (`PQ-BODY-1 P1b`).
        //
        // Demux is decided by the CONTEXT — an MLS session
        // sits on this Link — and the `0xC5` tag only
        // confirms the shape. The reverse would be a
        // repeat of `BUG-ENVELOPE-PREFIX-
        // COLLISION`: a signed LXMF starts
        // with a random byte, and "sniffing by the
        // first byte" would send some
        // messages to the wrong branch.
        else if state.ratchet_registry.dest_for_link(&link_id).is_some()
            && crate::ratchet_session::unwrap_secure_resource(&raw).is_some()
        {
            // TASK-314: the proof marks the sender's row delivered, so it waits
            // for the body to be kept; the tail of this function sends it or,
            // when `proof_withheld`, drops its echo. Unproven, the row is
            // encrypted again at its ACK deadline and lands. A repeat of a body
            // kept before (its proof was lost) is a duplicate, which counts as
            // kept, so it is proven.
            let ct = crate::ratchet_session::unwrap_secure_resource(&raw)
                .expect("checked by the branch condition");
            let rhash_hex = r.completed_rhash_hex.clone();
            let res = state
                .ratchet_registry
                .on_resource_app_message(link_id, ct, &mut state.store);
            match res {
                Ok(actions) => {
                    let mut pending_acks: Vec<(
                        [u8; ADDRESS_LEN],
                        [u8; min_lxmf::DELIVERY_ACK_LEN],
                    )> = Vec::new();
                    for a in actions {
                        // `dispatch_app` returns
                        // exactly `DecryptedApp`;
                        // anything else is not our arm.
                        if let RatchetAction::DesyncDetected {
                            dest_hash,
                            peer_credential_pk,
                            own_epoch,
                            peer_epoch,
                        } = &a
                        {
                            emit_session_desync(
                                events_tx,
                                *dest_hash,
                                peer_credential_pk.clone(),
                                *own_epoch,
                                *peer_epoch,
                            );
                        }
                        if let RatchetAction::StaleSender { dest_hash } = a {
                            super::start_over_with_stale_sender(
                                dest_hash, me, transport, events_tx, state,
                            )
                            .await;
                            continue;
                        }
                        if let RatchetAction::DecryptedApp {
                            dest_hash: peer_dest,
                            plaintext,
                        } = a
                        {
                            let kept = ingest_secure_app_body(
                                clock,
                                &plaintext,
                                peer_dest,
                                rhash_hex.clone(),
                                me,
                                transport,
                                events_tx,
                                &mut pending_acks,
                                state,
                            )
                            .await;
                            proof_withheld |= !kept;
                        }
                    }
                    queue_delivery_acks(&mut state.delivery, pending_acks);
                }
                // TASK-314: the store refused the session state, so the
                // message is lost; unproven, the sender retries it.
                Err(e @ crate::ratchet_session::RatchetSessionError::Store(_)) => {
                    proof_withheld = true;
                    warn!(
                        error = %e,
                        link_id = %hex::encode(link_id),
                        "TASK-314: secure-resource state not saved, proof withheld"
                    );
                }
                Err(e) => {
                    // The bytes arrived, but there is nothing
                    // to open them with (a foreign MLS epoch,
                    // the session was recreated). TASK-898: nothing
                    // kept the body, so it is not proven; the sender
                    // encrypts the row again at its ACK deadline.
                    proof_withheld = true;
                    warn!(
                        error = %e,
                        link_id = %hex::encode(link_id),
                        "PKT-F12-mtu-policy: secure-resource decrypt failed"
                    );
                }
            }
        }
        // `RELAY-DOES-NOT-CHECK-MTU` (R): the handshake stage (BUNDLE_REQUEST /
        // RESPONSE_AND_KP / WELCOME), arriving as a Resource instead of one
        // raw frame when it outgrows `min_packet::mtu::LINK_MDU` (a KeyPackage
        // or a Welcome can). The same approach as
        // `PKT-F12-mtu-policy` a line above, with its own tag (`0xC6`) and its own gate:
        // `dest_for_link` does not see one BUNDLE_REQUEST (the addressee is not yet
        // known), so `accepts_resource_handshake` also wires in the
        // raw marker `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`.
        else if state.ratchet_registry.accepts_resource_handshake(&link_id)
            && crate::ratchet_session::unwrap_handshake_resource(&raw).is_some()
        {
            send_completion_proof(link_id, completion_proof.take(), transport).await;
            let plain_owned = crate::ratchet_session::unwrap_handshake_resource(&raw)
                .expect("checked by the branch condition")
                .to_vec();
            let rhash_hex = r.completed_rhash_hex.clone();
            // OPT-2-followup (see `on_ratchet_data`): `dispatch_handshake`
            // does the ML-KEM/Ed25519 work synchronously — the same shield, the same
            // spawn_blocking as the single-packet path.
            let peer_pubs = ratchet_peer_pub_snapshot(
                &state.paths.path_table,
                &state.link_registry,
                state.ratchet_registry.dest_for_link(&link_id),
            );
            let peer_pub_misses = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let misses_bg = Arc::clone(&peer_pub_misses);
            let me_bg = Arc::clone(me);
            // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: the address the Link's
            // upgrade proved; a BUNDLE_REQUEST must name it.
            let link_peer = state
                .link_registry
                .verified_peer(&link_id)
                .map(|p| p.address);
            // TASK-366: the handshake's PSK comes from the base of an upgraded
            // Link, so a stage on any other Link is refused here as well as on
            // the single-packet path.
            let link_key = link_peer.and(state.link_registry.derived_key(&link_id));
            let mut st = std::mem::take(&mut state.store);
            let mut reg = std::mem::take(&mut state.ratchet_registry);
            let (res, st_back, reg_back) =
                crate::blocking::join(crate::blocking::spawn(move || {
                    // RATCHET-RX-JOINERROR-KILLS-NODE-LOOP: see on_ratchet_data —
                    // the same shield, the same source of risk (openmls inside).
                    let Some(link_key) = link_key else {
                        let refused = Err(crate::ratchet_session::RatchetSessionError::Wrap(
                            "handshake Resource on a Link that is not upgraded".into(),
                        ));
                        return (refused, st, reg);
                    };
                    let hs_res =
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            reg.on_resource_handshake_message(
                                link_id,
                                &link_key,
                                &plain_owned,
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
                            Ok(hs_res) => hs_res,
                            Err(_) => Err(crate::ratchet_session::RatchetSessionError::Ratchet(
                                "panic while parsing Resource-delivered RATCHET message caught"
                                    .into(),
                            )),
                        };
                    (hs_res, st, reg)
                }))
                .await;
            state.store = st_back;
            state.ratchet_registry = reg_back;
            let misses = peer_pub_misses.load(Ordering::Relaxed);
            if misses > 0 {
                tracing::warn!(
                    link = %hex::encode(link_id),
                    misses,
                    "RATCHET-RESOURCE-RX: identity binding asked for an address outside the \
                        snapshot — the snapshot send is stale"
                );
            }
            // ANNOUNCE-A4: the same gate as the single-packet path — see
            // `announce_a4_gate`.
            if !announce_a4_gate(link_id, clock, transport, events_tx, state).await {
                match res {
                    Ok(actions) => {
                        state.link_registry.note_inbound(&link_id, clock.now());
                        if let (Some(link_key), Some(dir)) = (
                            state.link_registry.derived_key(&link_id),
                            state.link_registry.get(&link_id).map(|s| s.role.tx_dir()),
                        ) {
                            apply_ratchet_actions(
                                actions, dir, &link_key, rhash_hex, clock, me, transport,
                                events_tx, state,
                            )
                            .await;
                        } else {
                            warn!(
                                link_id = %hex::encode(link_id),
                                "RATCHET-RESOURCE-RX: link disappeared between receive and \
                                    reply, actions dropped"
                            );
                        }
                    }
                    Err(e) => warn!(
                        error = %e,
                        link_id = %hex::encode(link_id),
                        "RATCHET-RESOURCE-RX: on_resource_handshake_message failed"
                    ),
                }
            }
        } else {
            // P3-D: a PQ offline envelope (0xC0),
            // delivered by the delivery leg (P2-A.2) —
            // is addressed to US. We open it with the static ML-KEM
            // dk plus the long-term X25519 → LXMF wire.
            // `ver=4` (PKT-F10b) is opened by the same
            // code: the stamp paid for entry to the node, and the
            // recipient does not need it and it is not in the AEAD.
            // Otherwise it is an ordinary LXMF Resource (as-is).
            let offline_envelope = is_offline_envelope_to(&raw, &my_lxmf_dest_hash(me));
            let mut opened_envelope = None;
            // TASK-812: a mailbox envelope lay on a storage node.
            let mut mailbox_envelope = false;
            let (lxmf_owned, carried_pair) = if offline_envelope {
                // PREKEY-ROTATION S2: trial-open by the live slots, then
                // the seed-derived epoch 0 (decrypt-only).
                let legacy = min_ratchet::prekey_rotation::LegacyEpochZero {
                    me,
                    mlkem_dk: legacy_offline_dk,
                };
                match open_offline_envelope_once(
                    own_prekeys,
                    legacy,
                    &raw,
                    &state.store,
                    clock.unix_secs(),
                ) {
                    EnvelopeOpen::Opened(mut opened, eph) => {
                        opened_envelope = Some(eph);
                        // TASK-594: a mailbox envelope names the pair's
                        // mailbox where an addressed one names us. What it
                        // carries is for this node all the same: only its
                        // prekey opened it.
                        if raw
                            .get(1)
                            .is_some_and(|v| min_ratchet::offline_envelope::is_mailbox_version(*v))
                        {
                            mailbox_envelope = true;
                            mailbox_done = opened.delete_key.map(|key| (opened.dest_hash, key));
                            opened.dest_hash = my_lxmf_dest_hash(me);
                        }
                        tracing::info!(
                            body_len = opened.body.len(),
                            epoch = opened.epoch,
                            "P3-D: PQ offline envelope opened → LXMF"
                        );
                        // TASK-170 §3.2 step 2: a pair body carries the
                        // message after its header.
                        match crate::pair::intake::split_opened(opened) {
                            Ok((wire, pair)) => (Some(wire), pair),
                            Err(e) => {
                                warn!(error = %e, "P3-D: opened body unrecognised, drop");
                                (None, None)
                            }
                        }
                    }
                    // The proof still goes: the sender of a copy we hold
                    // stops retrying it.
                    EnvelopeOpen::Seen(boxed) => {
                        // TASK-618: kept the first time; the node is told
                        // again, its first telling may have been lost.
                        mailbox_done = boxed;
                        warn!("TASK-292: offline envelope opened before, drop");
                        (None, None)
                    }
                    EnvelopeOpen::Failed(e) => {
                        warn!(error = %e,
                                                        "P3-D: open_offline_envelope failed, drop");
                        (None, None)
                    }
                }
            } else if phase == super::pq_upgrade::Phase::Upgraded {
                (Some(raw), None)
            } else {
                // TASK-281: a plain LXMF is signed with Ed25519 alone. A
                // single packet travels only under a pair, and a Resource only
                // on an upgraded Link (`MetaResourcePush::link_upgraded` on
                // the sending side); on a classical Link nothing adds the PQ
                // lock, and a forged signature would pass as the contact.
                warn!(
                    link_id = %hex::encode(link_id),
                    "TASK-281: plain LXMF Resource on a Link that is not upgraded, drop"
                );
                if let Some(sink) = events_tx.as_ref() {
                    sink.note_link_pq(crate::link::pq::LinkPqCounter::ClassicLxmfDrop);
                }
                (None, None)
            };
            // MSGR-ATTACH-progress receiver-bar:
            // Resource path → emit rhash_hex
            // in LxmfOutcome (the UI matches against
            // ResourceReceiveProgress).
            if let Some(lxmf_bytes) = lxmf_owned {
                let rhash_hex = r.completed_rhash_hex.clone();
                let ingested = crate::handlers::ingest_link_lxmf_proved(
                    clock,
                    &lxmf_bytes,
                    &state.paths.path_table,
                    Some(&state.link_registry),
                    Some(&state.store),
                    me,
                    state.device.background_delivery,
                    rhash_hex,
                );
                // TASK-898: a body of a secure session this node no longer
                // has on this Link (it restarted under its lock, and the
                // session began anew). Asked only of what did not parse: a
                // signed LXMF may begin with the same two bytes.
                if ingested.is_none()
                    && crate::ratchet_session::unwrap_secure_resource(&lxmf_bytes).is_some()
                {
                    proof_withheld = true;
                    warn!(
                        link_id = %hex::encode(link_id),
                        "TASK-898: secure body without its session, proof withheld"
                    );
                }
                // TASK-282: nothing kept it — no proof, and nothing shown;
                // the sender's retry is the copy that lands.
                if ingested.as_ref().is_some_and(|lxmf| lxmf.not_stored) {
                    proof_withheld = true;
                    // TASK-292: the retry is a copy of the same envelope.
                    if let Some(eph) = opened_envelope {
                        if let Err(e) = state.store.pair_seen_forget(&eph) {
                            warn!(error = %e, "envelope record not forgotten, its retry drops");
                        }
                    }
                }
                let ingested = ingested.filter(|lxmf| !lxmf.not_stored);
                // A message held for its sender's bundle keeps its pair
                // (§3.2 step 3): the pair goes with it into the hold below.
                let held_back = ingested.as_ref().is_some_and(|lxmf| lxmf.needs_bundle);
                let mut carried_pair = carried_pair;
                // TASK-245: a plain envelope (no pair) is one a propagation
                // node kept; a group catch-up in it may be older than 49 h.
                let from_storage_node = offline_envelope && carried_pair.is_none();
                // TASK-812: a mail node handed it over — a mailbox envelope,
                // or one a node kept. Its hops count to that node, not to
                // the sender.
                let via_mail_node = from_storage_node || mailbox_envelope;
                if let Some(pair) = carried_pair.take_if(|_| !held_back) {
                    super::recv_pair::take_carried_pair(
                        pair,
                        super::recv_pair::verified_sender(ingested.as_ref()),
                        link_id,
                        clock,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
                if let Some(lxmf) = ingested {
                    // `A5-OPPORTUNISTIC-HOLD-LIMITS`:
                    // the sender cannot be verified —
                    // we hold it exactly as for
                    // a single packet. We do not pass this
                    // outcome upward: its body is
                    // stripped by SEC-5, and the user
                    // would see an empty bubble.
                    if lxmf.needs_bundle {
                        // `HELD-INBOUND-KEYED-ON-
                        // `UNVERIFIED-SOURCE`: the key of the
                        // map is chosen by the sender,
                        // so the share of the ceilings depends
                        // whether we have heard its card.
                        // We ask for the path here,
                        // rather than dragging a flag
                        // through handlers: the table is right here,
                        // and a spare boolean
                        // argument is easier to mix up
                        // than to make the query.
                        let known = crate::held_inbound::sender_knowledge(
                            &state.paths.path_table,
                            &lxmf.source_hash,
                            &lxmf_bytes,
                        );
                        let held = state.holds.awaiting_sender_bundle.hold(
                            lxmf.source_hash,
                            lxmf_bytes.clone(),
                            tokio::time::Instant::now(),
                            known,
                        );
                        if held == crate::held_inbound::HoldOutcome::Held {
                            mirror_held_inbound(
                                me,
                                &state.store,
                                &lxmf.source_hash,
                                &lxmf_bytes,
                                clock.unix_ms_i64(),
                            );
                        }
                        if let Some(pair) = carried_pair {
                            super::recv_pair::hold_with_message(
                                pair,
                                lxmf.source_hash,
                                &lxmf_bytes,
                                link_id,
                                held == crate::held_inbound::HoldOutcome::Held,
                                clock,
                                transport,
                                events_tx,
                                state,
                            )
                            .await;
                        }
                        if held != crate::held_inbound::HoldOutcome::Held {
                            if let Some(sink) = &events_tx {
                                sink.note_held_inbound_refused(held);
                            }
                            warn!(
                                source = %hex::encode(lxmf.source_hash),
                                ?held,
                                "A5-HOLD: Resource-over-Link NOT held — message LOST"
                            );
                        }
                        // TASK-170 (e): the sender's bundle is pulled
                        // now, as for a single packet — also for a message
                        // too big to hold, whose resend then verifies.
                        // Unless its owner said "busy".
                        let src = lxmf.source_hash;
                        let now = tokio::time::Instant::now();
                        if let (false, PqReadiness::NeedsBundle(core_pub)) = (
                            state.bundles.bundle_relay.is_owner_busy(&src, now),
                            pq_readiness(&src, &state.paths.path_table, &state.store),
                        ) {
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
                    } else {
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
                                from_storage_node,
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
                            // FT-net4 bug-2/7: Resource-over-
                            // Link attachment spooled (locked-
                            // DEK, background) ⇒ a notification instead of
                            // LxmfReceived (drain on unlock).
                            if let Some(src) = lxmf.spooled_sender {
                                emit(
                                    events_tx,
                                    NodeEvent::BackgroundMessageSpooled { source_hash: src },
                                );
                            } else {
                                // TASK-812: delivered by the packet being handled.
                                let arrival = state.arrival.map(|a| {
                                    if via_mail_node {
                                        a.from_mail_node()
                                    } else {
                                        a
                                    }
                                });
                                let lxmf = crate::events::LxmfOutcome { arrival, ..lxmf };
                                emit_lxmf_or_apply_receipt(
                                    clock,
                                    events_tx,
                                    &state.store,
                                    me,
                                    lxmf,
                                );
                            }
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
            }
        }
    }
    if let Some(proof) = completion_proof {
        if proof_withheld {
            // A knock must not fetch the proof from the TIME_WAIT trace either.
            if let (Some(ctx), Some(rh)) = (
                state.resources.resource_links.get_mut(&link_id),
                r.completed_rhash_hex
                    .as_deref()
                    .and_then(|h| hex::decode(h).ok()),
            ) {
                ctx.forget_proof_echo(&rh);
            }
        } else {
            send_completion_proof(link_id, Some(proof), transport).await;
            // TASK-618: the message is kept; only now may the storage node
            // erase the envelope, and only the recipient can have it erased.
            if let Some((mailbox, key)) = mailbox_done {
                super::propagation::send_mailbox_done(
                    link_id, mailbox, key, transport, clock, state,
                )
                .await;
            }
        }
    }
    if let Some((sid, oid)) = r.delivered {
        // `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`:
        // The Resource proof proves that the bytes were
        // accepted by the OTHER SIDE OF THE LINK. On a direct
        // 1-1 path the other side is the addressee,
        // and the proof is real delivery. On an upload
        // this is the propagation node: it accepted
        // the transport, and the application outcome will say
        // with its verdict (`apply_upload_verdict`).
        // The discriminator is `state.tracked_uploads`, into which
        // a row goes ONLY when
        // `pl.to_propagation_node`.
        // `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`:
        // the same discriminator marks that the bytes
        // are at the node. Before this, the
        // `Accepted` verdict from it was a lie by construction.
        let is_upload_to_node = match state.resources.tracked_uploads.get_mut(&link_id) {
            Some(t) => {
                t.bytes_delivered = true;
                t.delivered_at = Some(clock.now());
                true
            }
            None => false,
        };
        // TASK-800: the node's `Accepted` came first and was kept; with the
        // bytes now proven at the node it moves the row.
        let early_accepted = state
            .resources
            .tracked_uploads
            .get(&link_id)
            .is_some_and(|t| t.early_accepted);
        if early_accepted {
            let stored = super::delivery::apply_upload_verdict(
                &state.store,
                events_tx,
                &mut state.resources.tracked_uploads,
                link_id,
                crate::propagation::UploadVerdict::Accepted,
            );
            if let Some(outbox_id) = stored {
                state.delivery.node_letters.note_stored();
                super::file_put::on_message_stored(outbox_id, clock, events_tx, state);
            }
        }
        // `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`:
        // the proof closes ONE transfer, not the
        // Link. A bare `remove` also took away with it
        // the other outgoing transfers of this Link
        // (their senders vanished, and the body travelled
        // again from zero by an upstream retry of the
        // queue — measurement `two_attachments_one_link`:
        // 3 starts instead of 2, 11.0 s vs 2.8),
        // the receiving half — its
        // parts stop passing the gate
        // `state.resource_links.contains_key` — and the
        // global byte budget it occupied.
        // `forget_link_satellites` does NOT
        // fit here, although it does the cleanup: it
        // removes `state.tracked_uploads`, where a row above
        // was written with `bytes_delivered = true`
        // (the node's verdict is awaited), and emits a
        // sync `Failed` — on a successful proof this is
        // a lie. What is needed here is not a teardown
        // of the Link but the question "is anything
        // left?"
        if link_resource_context_is_idle(&state.resources.resource_links, &link_id) {
            state.resources.resource_links.remove(&link_id);
        }
        if is_upload_to_node {
            debug!(
                send_id = %sid,
                outbox_id = oid,
                link_id = %hex::encode(link_id),
                "upload reached the node at transport level; awaiting the verdict"
            );
        } else {
            if let Err(e) = state
                .store
                .outbox_mark_delivered(oid, min_store::outbox::ProofKind::Lxmf)
            {
                warn!(error = %e, outbox_id = oid,
                                                    "outbox_mark_delivered (resource) failed");
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: sid,
                    status: SendStatus::Delivered {
                        kind: min_packet::ProofKind::Lxmf,
                    },
                },
            );
        }
    }
    // `GROUP-META-RESOURCE-UNTRACKED`: the receiver proved
    // a group meta sent as a Resource under the pair.
    // TASK-336: an upload's segment is watched under its Link's id; its
    // proof asks the node for the next one.
    if let Some(token) = r.delivered_watched.filter(|t| is_file_put && *t == link_id) {
        super::file_put::on_proved(token, clock, transport, state).await;
    } else if let Some(token) = r.delivered_watched.filter(|t| {
        !super::client_channel::on_own_bundle_proved(t, state)
            && !super::owed::on_carry_proved(t, &link_id, state)
    }) {
        state.pairs.proofs.on_proof(&token);
        if let Some(sink) = events_tx {
            sink.set_unproven_bytes(state.pairs.proofs.bytes());
        }
    }
    // TASK-370: a proved WELCOME stops its handshake retransmit.
    if let Some(digest) = r.delivered_stage {
        state
            .ratchet_registry
            .on_stage_resource_proved(link_id, &digest);
    }
    // P2-A.2 delete-on-proof: Resource-proof
    // the addressee's delivery envelope → we remove
    // the stored record (not earlier). A separate
    // channel from `delivered` (there is no outbox row).
    if let Some(tid) = r.delivered_delivery {
        // `PROP-SEEN-TABLE`: the delete also records the id as seen.
        // TASK-618: a mailbox row stays; its recipient erases it.
        match state
            .store
            .propagation_delete_delivered(&tid, clock.unix_ms_i64())
        {
            Ok(removed) => info!(
                tid = %hex::encode(&tid),
                removed,
                link_id = %hex::encode(link_id),
                "P2-A.2: delivery proven → propagation entry deleted"
            ),
            Err(e) => warn!(error = %e,
                                                tid = %hex::encode(&tid),
                                                "P2-A.2: propagation_delete after proof failed"),
        }
        // `PROP-PEER-SYNC-DRIVER` (F4): the row has left the queue for good,
        // so the memory of which peer handed it over goes with it. The origin
        // exists to keep the row from being offered back; with no row there
        // is nothing to offer, and keeping the pair would be a trace with no
        // purpose.
        if let Ok(tid) = <[u8; crate::propagation::sync::TRANSIENT_ID_LEN]>::try_from(&tid[..]) {
            state.propagation.peer_origins.forget(&tid);
        }
        // `PKT-F10d` G1: the context is cleared only
        // if nothing is left on the Link.
        // The push raises a Link for EVERY envelope, and
        // the unconditional remove was correct there; sync
        // hands out as many per Link as
        // asked, and the first proof would take away
        // the other transfers together with the receiving
        // half of the context.
        // `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`:
        // the gate existed, but asked only about
        // the outgoing half — a client that, on the same
        // Link, UPLOADS its mail and at once
        // DOWNLOADS it, lost the upload on
        // the first proof of the sync.
        if link_resource_context_is_idle(&state.resources.resource_links, &link_id) {
            state.resources.resource_links.remove(&link_id);
        }
    }
    // MSGR-ATTACH-progress: emit after each REQ batch.
    if let Some((sid, p)) = r.progress {
        emit(
            events_tx,
            NodeEvent::ResourceSendProgress {
                send_id: sid,
                progress: p,
            },
        );
    }
    // TASK-669: a request for the next window of a served file segment is
    // its recipient's progress, told as the segment crosses.
    if let Some((served, received)) = r.served_progress {
        emit(
            events_tx,
            NodeEvent::FilePeerProgress {
                file_id: served.file_id,
                peer: served.peer,
                received,
                size: served.size,
            },
        );
    }
    // MSGR-ATTACH-progress-rx: emit after each
    // part that advances the transfer. The UI keys the placeholder
    // by rhash_hex.
    //
    // ANNOUNCE-A5: the PQ bundle pull travels as the same
    // Resource (6.9 KB = 17 parts), but it is not a
    // user transfer — like `PqBundleBound`/`PqBundleFailed`
    // themselves, it has no FFI mirror (A3b). Before the slim
    // the bundle was pulled rarely; after it, on EVERY
    // first contact, the UI would draw
    // a phantom "receiving a file" progress bar
    // for each
    // new correspondent.
    if let Some((rh, p)) = r.incoming_progress {
        let now = tokio::time::Instant::now();
        // TASK-333: a pulled segment is alive while its parts arrive.
        if is_file_pull {
            state.file_pulls.note_alive(&link_id, now);
        }
        // TASK-333: the segment's progress is the pull's own
        // (`FileTransfer`), not a file placeholder per segment. TASK-420:
        // told by parts, so the bubble moves while a segment crosses;
        // TASK-421: any other Resource on the pull's Link — a long text, a
        // picture — gets its placeholder as on any Link.
        if pull_part {
            if let Some(progress) = state.file_pulls.part_progress(&link_id, f64::from(p), now) {
                emit(
                    events_tx,
                    NodeEvent::FileTransfer {
                        file_id: progress.file_id,
                        status: crate::events::FileTransferStatus::Progress {
                            received: progress.received,
                            size: progress.size,
                            eta_secs: Some(progress.eta_secs),
                        },
                    },
                );
            }
        } else if !is_bundle_link && !is_pn_upload {
            emit(
                events_tx,
                NodeEvent::ResourceReceiveProgress {
                    rhash_hex: rh,
                    progress: p,
                },
            );
        }
    }
}
