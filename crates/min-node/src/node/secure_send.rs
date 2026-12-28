// SPDX-License-Identifier: Apache-2.0
//! Secure sending: routing an LXMF body over a ratchet session and sealing it for the wire.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// PQ-BODY-1 P1b: routing of the 1-1 body (`SendLxmf`, `channel_id_hex==None`) through
/// secure MLS: the default flipped (it was opportunistic X25519-only). The intercept in
/// `node_loop` happens before `handle_command` (owned Store/RatchetRegistry for the
/// spawn_blocking encrypt). The logic:
/// 1. Persist to the outbox with an EMPTY payload + promote `in_flight`: a fail-closed
///    anchor. Startup replay `mark_dead`s such a row and does NOT send it
///    opportunistically (the 1-1 body NEVER degrades to classical). The derived fields
///    (title/ttl/reply/attach) go into columns, for the UI history.
/// 2. Established already now → secure send immediately (`handle_send_secure`).
/// 3. Otherwise → enqueue into `pending_secure_send` + auto-establish on the FIRST item
///    for the dest (HIT `initiate_ratchet_link` / MISS PathRequest + `pending_secure_establish`);
///    the flush happens in `secure_flush_tick` on Established.
///
/// There is NO opportunistic fallback for the 1-1 body (fail-closed, PQ-BODY-1 red line).
/// Channels/groups do not get in here (intercepted only for `channel_id_hex==None`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_send_lxmf_secure_routed<T: Transport>(
    clock: Clock,
    req: SendRequest,
    me: &PrivateIdentity,
    // `store`/`registry` stay owned parameters (not fields of `state`): spawn_blocking
    // inside needs an owned value (Store is not Sync), and the caller always takes them
    // via `mem::take(&mut state.X)` before the call: the same OPT-2-followup idiom as
    // before, except the source is now a struct field.
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    delivery: DeliveryPolicy,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    // `link_registry`/`resource_links` are not read here: the only chain that needed
    // them (`handle_send_secure`) now takes `state` as a whole and fetches them itself.
    let pending_secure_send = &mut state.delivery.pending_secure_send;
    let pending_ratchet_links = &mut state.pending_ratchet_links;
    let bundle_pulls = &mut state.bundles.bundle_pulls;
    let pending_secure_establish = &mut state.delivery.pending_secure_establish;
    let path_table = &state.paths.path_table;
    let client_legs = &state.client_legs;
    let SendRequest {
        send_id,
        recipient_hash,
        title,
        content,
        ttl_secs,
        reply_quote,
        reply_to,
        attach,
    } = req;
    // Every refusal comes BEFORE the queue row: a row laid down for a message
    // that cannot go would wait out its TTL, and nobody would learn why.
    if let Some(reason) = attach_refusal(&attach, &state.device.file_limits) {
        warn!(send_id = %send_id, %reason, "attachment refused before the queue");
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { reason },
            },
        );
        return (store, registry);
    }
    let now_ms = clock.unix_ms_i64();
    // MSGR-DELIVERY: the wire timestamp is fixed ONCE per message and survives all
    // attempts; see `PendingSecureSend::wire_ts`.
    let wire_ts = state.delivery.wire_clock.next(clock);
    // 0. Early fail-closed size gate for attachments. `PKT-F12-mtu-policy` moved the
    //    THRESHOLD, but not the meaning: exceeding the single packet now selects a
    //    Resource, and the refusal must sit where even a Resource would fail. The early
    //    refusal itself remains valuable: it does not raise a Link/ratchet for nothing
    //    and does not leave an outbox row behind. The text is always below the ceiling ⇒
    //    gate only when an attachment is present (do not build the wire twice on the
    //    common text path). `handle_send_secure` keeps the same gate as a backstop on the
    //    flush path, and the refusal wording there is THE SAME: a divergence of text
    //    would read as two different causes.
    if attach.is_some() {
        let ts = clock.unix_secs_f64();
        let probe = min_lxmf::build_with_attach(
            me,
            recipient_hash,
            ts,
            &content,
            ttl_secs,
            reply_quote.as_deref(),
            reply_to,
            attach.wire(),
        );
        if probe.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
            warn!(
                len = probe.len(),
                "PKT-F12-mtu-policy: 1-1 attachment larger than Resource MAX_EFFICIENT_SIZE"
            );
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: SendFailReason::TooLarge,
                    },
                },
            );
            return (store, registry);
        }
    }
    // 1. Persist + promote in_flight with an ACK deadline (MSGR-DELIVERY).
    let f0 = attach.file();
    let image = attach.image();
    let outbox_id = match store.outbox_insert_full(min_store::outbox::OutboxInsertFull {
        send_id: &send_id,
        dest_hash: recipient_hash,
        payload: &[],
        payload_kind: min_store::outbox::PayloadKind::Empty,
        title: if title.is_empty() {
            None
        } else {
            Some(&title[..])
        },
        content: &content,
        now_ms,
        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
        reply_to: reply_to.map(crate::reply_ref::of_outgoing),
        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
        // MSGR-DELIVERY: this used to be `None`, which meant the secure rows were not
        // matched by the read-marks cursor (`outbox_mark_read_to` skips rows without a
        // timestamp). Now it is the same ts that goes out on the wire.
        lxmf_timestamp_f64: Some(wire_ts),
        image_bytes: image.map(|(_, b)| b.as_slice()),
        image_type: image.map(|(t, _)| t.as_str()),
        file_name: f0.map(|(n, _)| n.as_bytes()),
        file_bytes: f0.map(|(_, b)| b.as_slice()),
        file_id: attach.file_id(),
        voice: attach.is_voice(),
    }) {
        Ok(id) => id,
        Err(e) => {
            warn!(error = %e, send_id = %send_id, "P1b: secure outbox_insert failed");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: SendFailReason::DeviceError,
                    },
                },
            );
            return (store, registry);
        }
    };
    // TASK-419: the UI keys reactions and deletion on this timestamp, and its own
    // clock does not know it. Told here, once per row, because `wire_ts` is fixed
    // for every attempt, so the immediate send and the queued flush share it.
    emit(
        events_tx,
        NodeEvent::OutboxLxmfTimestampSet {
            send_id: send_id.clone(),
            ts_f64: wire_ts,
        },
    );
    // MSGR-DELIVERY: in_flight with an ACK deadline. The `payload` stays empty (the
    // opportunistic replay will not send such a row: the fail-closed anchor of P1b
    // stays intact), but the bytes for a REPEAT are put into `retry_frame` by
    // `handle_send_secure` right after a successful encrypt. On expiry of the deadline
    // the row is picked up by the delivery tick (`outbox_due_unacked`).
    if let Err(e) =
        store.outbox_promote_to_in_flight_until(outbox_id, delivery.ack_deadline_at(now_ms))
    {
        warn!(error = %e, outbox_id, "P1b: promote_to_in_flight failed");
    }

    // 1b. `BUNDLE-B-LAZY-PULL`: sending is precisely the deliberate action after which
    //     the addressee's offline prekey becomes needed. We mark the intent and (if the
    //     identity is already verified but there is no key) catch up part B while the
    //     addressee is reachable. It stands BEFORE the branch on established/queued: in
    //     the first branch `begin_secure_establish` is not called at all, and a peer to
    //     whom we are replying to its own message would be left without a prekey forever.
    let noted = note_prekey_intent(&store, recipient_hash, PullIntent::ToSend);

    // 2. Established already now → secure send immediately (the same path as P1a
    //    opt-in SendLxmfSecure).
    if registry.is_established(&recipient_hash) {
        // `BUNDLE-B-LAZY-PULL`: the part-B catch-up lives IN THIS branch. Here the session
        // is already up ⇒ (a) the peer is proven to be online, (b) a separate Link for
        // part B competes with nothing. In the branch below the handshake is only
        // starting, and a second pull would share the air with it, while the case the
        // catch-up is for is exactly this one: they wrote to us first, we pulled the
        // bundle only for the signature (`ToVerify`), and now we are replying.
        // For an unverified peer the pull and part B are provided by
        // `begin_secure_establish` along the common path.
        if let Some((bound_pub, noted)) =
            plan_prekey_top_up(recipient_hash, &store, path_table, noted, clock.unix_secs())
        {
            initiate_bundle_pull(
                recipient_hash,
                bound_pub,
                PqBundleWant::Prekey,
                noted,
                transport,
                &state.bundles.bundle_relay,
                bundle_pulls,
                &mut state.rendezvous,
                events_tx,
            )
            .await;
        }
        return handle_send_secure(
            clock,
            SendRequest {
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_to,
                reply_quote,
                attach,
            },
            me,
            store,
            registry,
            transport,
            events_tx,
            Some(outbox_id),
            Some(wire_ts),
            delivery,
            state,
        )
        .await;
    }

    // 3. Not Established → enqueue + (first item for the dest) auto-establish.
    //
    // PKT-F9: the "this row belongs to the secure queue" mark (`msg_hash`) is set HERE,
    // not at the first successful encryption. By this mark the announce of a returning
    // addressee decides whether to raise a session for the waiting send
    // (`outbox_has_unacked`), and a message to a peer who has never been on the network
    // does not reach encryption before then: `handle_send_secure` is called only after
    // Established. Such a row used to stay without the mark forever: the RAM record was
    // dropped by `SECURE_SEND_ESTABLISH_TTL`, the row honestly lay in the queue, but the
    // addressee's return no longer revived it, and it silently lived out the queue TTL.
    // The cost of the mark is one deterministic signature; the hash will match the one
    // computed at send time, because the wire there is built by the same builder with
    // the same `wire_ts`.
    {
        let queued_wire = min_lxmf::build_with_attach(
            me,
            recipient_hash,
            wire_ts,
            &content,
            ttl_secs,
            reply_quote.as_deref(),
            reply_to,
            attach.wire(),
        );
        let msg_hash = min_identity::truncated_hash(&queued_wire);
        if let Err(e) = store.outbox_set_msg_hash(outbox_id, &msg_hash) {
            warn!(error = %e, outbox_id, "PKT-F9: msg_hash not recorded when queued");
        }
    }
    let evicted = enforce_secure_send_caps(pending_secure_send, recipient_hash);
    if evicted > 0 {
        if let Some(sink) = events_tx {
            sink.note_pending_secure_send_evicted(evicted);
        }
    }
    let queue = pending_secure_send.entry(recipient_hash).or_default();
    let first = queue.is_empty();
    queue.push(PendingSecureSend {
        send_id: send_id.clone(),
        outbox_id,
        title,
        content,
        ttl_secs,
        reply_to,
        reply_quote,
        attach,
        enqueued_at: tokio::time::Instant::now(),
        wire_ts,
    });
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Queued,
        },
    );

    // Auto-establish only if the handshake is not already in flight (idempotent guard:
    // repeated sends before Established do NOT spawn duplicate LinkRequests).
    let establish_in_flight = pending_secure_establish.contains_key(&recipient_hash)
        || pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == recipient_hash);
    if first && !establish_in_flight {
        // ANNOUNCE-A4: the funnel decides for itself whether to raise the handshake or
        // first pull the PQ bundle. In both cases the message is already in the queue,
        // and it will go out when the session appears (`secure_flush_tick`).
        let started = begin_secure_establish(
            recipient_hash,
            me,
            &mut registry,
            transport,
            pending_ratchet_links,
            &mut state.bundles.bundle_relay,
            bundle_pulls,
            events_tx,
            &mut store,
            path_table,
            client_legs,
            true,
            Seeker {
                rendezvous: &mut state.rendezvous,
                asked: &mut state.announce.neighbour_announces,
            },
        )
        .await;
        if started == SecureEstablishStart::Unknown {
            broadcast_path_request(
                recipient_hash,
                transport,
                &mut state.announce.neighbour_announces,
            )
            .await;
            pending_secure_establish.insert(recipient_hash, tokio::time::Instant::now());
            info!(
                dest = %hex::encode(recipient_hash),
                "P1b: secure 1-1 send, path MISS — PathRequest broadcast, waiting for resolve"
            );
        } else if started == SecureEstablishStart::RendezvousPath {
            pending_secure_establish.insert(recipient_hash, tokio::time::Instant::now());
        }
    }
    (store, registry)
}

/// TASK-332: why `attach` cannot go, checked before anything is queued;
/// `None` lets it through. In order: the queue keeps one inline file
/// (`SendFailReason::OneFilePerMessage`); an inline attachment over the
/// receiver's parse cap would arrive dropped (`file_policy::transport_for`);
/// a referenced file over this device's own send limit (`file_policy`).
pub(super) fn attach_refusal(
    attach: &OutAttach,
    limits: &crate::file_policy::FileLimits,
) -> Option<SendFailReason> {
    use crate::file_policy::{file_policy, FileDecision, FileQuery, INLINE_MAX_BYTES};
    if attach.inline_file_count() > 1 {
        return Some(SendFailReason::OneFilePerMessage);
    }
    if attach.largest_inline() > INLINE_MAX_BYTES {
        return Some(SendFailReason::AttachmentTooLarge);
    }
    match attach {
        OutAttach::Reference(file)
            if file_policy(FileQuery::Send { size: file.size() }, limits)
                == FileDecision::Refuse =>
        {
            Some(SendFailReason::FileOverLimit)
        }
        _ => None,
    }
}

/// A-S4c2 secure send (`NodeCommand::SendLxmfSecure`), moved out of `handle_command`:
/// MLS encrypt + CAS-save are synchronous and heavy ⇒ they go into `spawn_blocking`, which
/// needs owned `Store`/`RatchetRegistry` (OPT-2-followup). It is called from the cmd arm of
/// `node_loop` (intercepted before dispatch, a mirror of `SetBackgroundDelivery`); ownership
/// is returned to the caller. Inline await ⇒ the save-before-send order (A-S1-persist S3) is kept.
///
/// PQ-BODY-1 P1a: full wire parity of the 1-1 body with the opportunistic `SendLxmf`
/// (ttl/reply/a small attachment via `build_with_attachments`). `title` does NOT go on the
/// wire, as on the single-packet path (title = the local field of the outbox).
/// **`PKT-F12-mtu-policy`:** raw `lxmf_wire` >
/// [`crate::sender::SECURE_BODY_LXMF_MAX`] selects the TRANSPORT: the body travels as a
/// Resource over the same secure Link, with the same MLS ciphertext; there is still no silent
/// opportunistic fallback (fail-closed is intact), and the honest `Failed` remained beyond the
/// `MAX_EFFICIENT_SIZE` ceiling. Strict-explicit: requires Established, NoSession → Failed;
/// auto-routing lives on `SendLxmf` (P1b).
///
/// P1a scope fence: WITHOUT outbox persist/receipts. Persisting the secure body is tied to
/// the retransmit design (MLS ciphertext cannot be stored for replay: the ratchet advances
/// per encrypt), so it goes into P1b together with the default flip. Here (the opt-in path)
/// the persist behaviour is as before A-S4c2 (none), with zero regression.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_send_secure<T: Transport>(
    clock: Clock,
    req: SendRequest,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    // MSGR-DELIVERY: the queue row that this send serves.
    // `None`: the explicit path `NodeCommand::SendLxmfSecure` (P1a opt-in), which does not
    // create an outbox row, so there is nothing to repeat.
    outbox_id: Option<i64>,
    // MSGR-DELIVERY: the fixed wire timestamp (see `PendingSecureSend`).
    // `None` ⇒ take the current time (the explicit path without a queue).
    wire_ts: Option<f64>,
    delivery: DeliveryPolicy,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let SendRequest {
        send_id,
        recipient_hash,
        title: _title,
        content,
        ttl_secs,
        reply_quote,
        reply_to,
        attach,
    } = req;
    if !registry.is_established(&recipient_hash) {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SendFailReason::NoSecureSession,
                },
            },
        );
        return (store, registry);
    }
    // Build the signed LXMF wire: the same builder as the opportunistic path
    // (`build_with_attachments`) ⇒ a byte-identical symmetric wire (the receive-side
    // `ingest_link_lxmf` already parses ttl/reply/attach).
    let timestamp = wire_ts.unwrap_or_else(|| state.delivery.wire_clock.next(clock));
    let lxmf_wire = min_lxmf::build_with_attach(
        me,
        recipient_hash,
        timestamp,
        &content,
        ttl_secs,
        reply_quote.as_deref(),
        reply_to,
        attach.wire(),
    );
    transmit_secure_lxmf(
        clock,
        send_id,
        recipient_hash,
        lxmf_wire,
        attach.is_some(),
        store,
        registry,
        transport,
        events_tx,
        outbox_id.map(|id| (id, delivery)),
        state,
    )
    .await
}

/// Encrypts an already signed LXMF wire for an Established peer and puts it on
/// the secure Link: one packet up to [`crate::sender::SECURE_BODY_LXMF_MAX`],
/// a Resource over the same Link above it (same MLS ciphertext either way).
///
/// Shared tail of [`handle_send_secure`] and of meta pushes that must never go
/// opportunistic (`NodeCommand::SendRosterInvite`, PQ-BODY-1). The caller has
/// already checked `is_established`. `outbox` is the queue row this send serves
/// together with its delivery policy; `None` means an untracked send, whose
/// outcome is final and reported only through `SendReceipt`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn transmit_secure_lxmf<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    lxmf_wire: Vec<u8>,
    has_attach: bool,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    outbox: Option<(i64, DeliveryPolicy)>,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let link_registry = &mut state.link_registry;
    let resource_links = &mut state.resources.resource_links;
    let outbox_id = outbox.map(|(id, _)| id);
    // `PKT-F12-mtu-policy` (decision 2026-07-31): the size selects the TRANSPORT,
    // not a verdict. What did not fit into a single packet goes as a Resource over the
    // SAME secure Link: a Resource has per-part ARQ, and a loss is repaired by
    // retransmitting one part, whereas a large packet on BLE falls apart into fragments
    // where the loss of any one kills the whole (measurement `SIM-FIND-11`).
    //
    // The crypto class is NOT lowered by this, and that is the main requirement of the
    // edit: the Resource carries the same MLS ciphertext (`encrypt_app` below), not the
    // open body. Otherwise a long text would travel weaker than a short one, which
    // directly contradicts `PQ-BODY-1 P1b` (the 1-1 body is fail-closed secure-MLS).
    let via_resource = lxmf_wire.len() > crate::sender::SECURE_BODY_LXMF_MAX;
    // The Resource ceiling is checked BEFORE the handshake and BEFORE the encrypt,
    // otherwise `ResourceSender::new` would fail internally at a not-so-nice boundary
    // (the same checkpoint as on the opportunistic R4b path).
    if via_resource && lxmf_wire.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
        warn!(
            len = lxmf_wire.len(),
            has_attach, "PKT-F12-mtu-policy: body larger than Resource MAX_EFFICIENT_SIZE"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SendFailReason::TooLarge,
                },
            },
        );
        return (store, registry);
    }
    // MSGR-DELIVERY: the key matching a delivery ACK to the queue row. Computed BEFORE
    // the encrypt (afterwards `lxmf_wire` goes into spawn_blocking); the recipient
    // derives the same hash from the decrypted body.
    let msg_hash = min_identity::truncated_hash(&lxmf_wire);
    // We write the hash AT ONCE, without waiting for a successful encryption: it also
    // marks the row as belonging to the secure queue, and by this mark the announce of a
    // returning addressee decides whether to raise the session. While the write stood
    // after the encrypt, messages from the offline window stayed without a mark, and the
    // queue to a returning addressee did not revive at all.
    if let Some(id) = outbox_id {
        if let Err(e) = store.outbox_set_msg_hash(id, &msg_hash) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: msg_hash not recorded");
        }
    }
    // MSGR-DELIVERY (SIM-FIND-8): the Link to the addressee is dead (he has left the
    // network) ⇒ we do NOT encrypt. The same principle as the size gate above:
    // `encrypt_app` advances the ratchet, and a generation spent on sending into nowhere
    // is later skipped by the recipient. While the addressee is absent, dozens of such
    // generations push the sides beyond the window of tolerable desynchronisation, and
    // even a ciphertext that arrives later no longer opens. Exactly this left churn
    // messages undelivered. The queue row simply waits: the delivery tick will encrypt it
    // with the current session when the addressee returns.
    let link_alive = registry
        .established_link_id(&recipient_hash)
        .is_some_and(|lid| link_registry.derived_key(&lid).is_some());
    if !link_alive && outbox_id.is_some() {
        debug!(
            peer = %hex::encode(recipient_hash),
            "MSGR-DELIVERY: Link dead — deferring encryption until the recipient returns",
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            },
        );
        return (store, registry);
    }
    // Length of the signed body, for the log, after `lxmf_wire` has moved by value
    // into the blocking task.
    let lxmf_len = lxmf_wire.len();
    let (res, st_back, reg_back) = crate::blocking::join(crate::blocking::spawn(move || {
        let r = registry.encrypt_app(&recipient_hash, &lxmf_wire, &mut store);
        (r, store, registry)
    }))
    .await;
    let store = st_back;
    let registry = reg_back;
    let action = match res {
        Ok(a) => a,
        Err(e) => {
            warn!(error = %e, send_id = %send_id, "ratchet encrypt failed");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: SendFailReason::DeviceError,
                    },
                },
            );
            return (store, registry);
        }
    };
    let RatchetAction::SendOnLink {
        link_id,
        wrapper_flags,
        plain,
    } = action
    else {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SendFailReason::DeviceError,
                },
            },
        );
        return (store, registry);
    };
    // MSGR-DELIVERY (SIM-FIND-8): we save everything needed for a repeat AT ONCE after a
    // successful encryption, before the Link liveness checks. The order is essential: in
    // exactly the churn scenario the Link is already dead (the addressee has left), and
    // if the save came "before the broadcast", the function would exit at the guard
    // before the frame reached the row. The ratchet has already advanced at that point,
    // so the message was lost irrecoverably: exactly the "45/45 silently" of the simulation.
    //
    // `plain` = the MLS PrivateMessage, already a ciphertext for the addressee, so the
    // column is not sealed and is readable with the DEK locked (background resend).
    // The Link wrapper (`wrap_for_ratchet`) is deliberately NOT saved: it is bound to a
    // concrete `link_id` and dies with the Link; the repeat will assemble it on the
    // current one. `msg_hash` is computed from the signed LXMF wire, that is, the
    // recipient derives the same hash from the decrypted body and returns it in the ACK.
    if let Some((id, delivery)) = outbox {
        if let Err(e) = store.outbox_set_retry_frame(id, &plain, wrapper_flags, &msg_hash) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: retry frame not saved — retry will require re-encrypt");
        }
        // The move to in_flight is needed for rows from the `pending_secure_send` queue
        // (they have stayed pending since they were enqueued); for freshly promoted ones it
        // is a no-op by `WHERE status='pending'`.
        let now_ms = clock.unix_ms_i64();
        // TASK-643: see `delivery_tick`, which raises the session again.
        // TASK-889: a Resource repairs its own losses, a single frame has only
        // this row to be sent again by.
        let lost_neighbour = link_registry.lost_its_neighbour(&link_id);
        // TASK-894: on a Link that lost its neighbour the wait is as short, and
        // the tick runs at its end: its own period made up to 10 s on top.
        let sent_at = tokio::time::Instant::now();
        let window = if lost_neighbour {
            delivery.lost_neighbour_ack_wait()
        } else {
            delivery.unacked_deadline()
        };
        let short_wait = if via_resource {
            None
        } else {
            state.delivery.ack_waits.sent(
                id,
                &recipient_hash,
                sent_at,
                window,
                delivery.ack_deadline_at(now_ms),
            )
        };
        let short_wait = if lost_neighbour && short_wait.is_none() {
            state.delivery.ack_waits.wake_in(sent_at, window);
            Some(window)
        } else {
            short_wait
        };
        let deadline = if let Some(wait) = short_wait {
            now_ms.saturating_add(wait.as_millis() as i64)
        } else {
            delivery.ack_deadline_at(now_ms)
        };
        match store.outbox_promote_to_in_flight_until(id, deadline) {
            Ok(true) => {}
            // TASK-350: an `in_flight` row keeps whatever deadline it had, and
            // an announce may have redriven it to 'now' while it waited for the
            // session: the delivery tick would send it a second time.
            Ok(false) => {
                if let Err(e) = store.outbox_restart_ack_window(id, deadline) {
                    warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: ACK window not restarted");
                }
            }
            Err(e) => warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: promote failed"),
        }
    }
    // The Link is dead (teardown / the addressee has left). For a queue row this is NOT
    // a failure: the frame is saved, and the delivery tick will raise the session on the
    // addressee's announce and resend it. An honest `Failed` remains only for the explicit
    // path without a row: there is truly nothing to repeat.
    //
    // `PKT-F12-mtu-policy`: the role in the Link for the Resource context is taken from
    // here too, with one lookup, not a second. The AAD of the outer layer is directional
    // (anti-reflection); a guessed role would mean the peer opens none of the parts. A
    // separate check "is there a session" would be an unreachable branch: this guard has
    // already done it.
    let link_alive = link_registry.derived_key(&link_id).zip(
        link_registry
            .get(&link_id)
            .map(|s| (s.role.tx_dir(), s.role)),
    );
    let Some((link_key, (my_dir, link_role))) = link_alive else {
        let status = if outbox_id.is_some() {
            SendStatus::Sending
        } else {
            SendStatus::Failed {
                reason: SendFailReason::ConnectionLost,
            }
        };
        emit(events_tx, NodeEvent::SendReceipt { send_id, status });
        return (store, registry);
    };
    // TASK-233: a queued message waits for its delivery ACK, so the Link
    // probes on the scale of its RTT until something comes back.
    if outbox_id.is_some() {
        link_registry.note_awaiting_reply(&link_id, clock.now());
        // TASK-917: and is given up if nothing does.
        state
            .delivery
            .ack_waits
            .watch_silence(recipient_hash, tokio::time::Instant::now());
    }
    if via_resource {
        // `PKT-F12-mtu-policy`: the same ciphertext, a different transport.
        let payload = crate::ratchet_session::wrap_secure_resource(&plain);
        let rctx = resource_links.entry(link_id).or_insert_with(|| {
            ResourceLinkContext::new(link_key, link_id, link_role, link_registry.mtu(&link_id))
        });
        rctx.set_rtt(link_registry.rtt(&link_id));
        // Collision retry ≤2 s with a new `resource_random`: the same invariant as on the
        // opportunistic Resource path (advisor R4a).
        let mut adv: Option<(u8, Vec<u8>)> = None;
        // RES-OUTGOING-NOT-SERIALIZED dimension: under serialize_outgoing `start_send_*` may
        // return `Ok(None)`: the Link is busy with another outgoing transfer, and this one
        // is queued at `rctx` and starts by itself on the next tick. This is neither a
        // failure nor a collision: a queue row / receipt must not go to fail_upload_attempt.
        let mut queued = false;
        for attempt in 0..3 {
            // A queue row exists ⇒ tracked: its fate is decided by the proof and the timeout.
            // The explicit path (`SendLxmfSecure` without a queue) is untracked: there is
            // nothing to mark as delivered and nothing to repeat, and a sentinel id in the
            // `outgoing_ids` map would mean `fail_upload_attempt` on a non-existent row.
            let started = match outbox_id {
                Some(id) => {
                    rctx.start_send_tracked(&payload, &random4(), &random4(), send_id.clone(), id)
                }
                None => rctx.start_send_untracked(&payload, &random4(), &random4()),
            };
            match started {
                Ok(Some(a)) => {
                    // PKT-F20: we count only a successful start, so that the `resource_adv` on the
                    // wire decomposes without a remainder into "started a transfer" + "repeated the
                    // announcement". Failed collision attempts produce no ADV and do not enter the
                    // decomposition.
                    if outbox_id.is_some() {
                        if let Some(sink) = events_tx {
                            sink.note_resource_tx_started();
                        }
                    }
                    adv = Some(a);
                    break;
                }
                Ok(None) => {
                    queued = true;
                    break;
                }
                Err(e) if attempt < 2 => {
                    warn!(error = %e, attempt, "PKT-F12-mtu-policy: start_send collision, retry")
                }
                Err(e) => warn!(error = %e, "PKT-F12-mtu-policy: start_send failed"),
            }
        }
        if queued {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Sending,
                },
            );
            return (store, registry);
        }
        let Some((ctx, adv_payload)) = adv else {
            // `PKT-F9`: a failed attempt is not a verdict on the queue row.
            if let Some(id) = outbox_id {
                fail_upload_attempt(
                    &store,
                    events_tx,
                    id,
                    send_id,
                    SendFailReason::TransferNotStarted,
                );
            } else {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: SendFailReason::TransferNotStarted,
                        },
                    },
                );
            }
            return (store, registry);
        };
        let pkt = DataPacket::new_for_link(link_id, adv_payload, ctx);
        transport.broadcast(pkt.to_bytes()).await;
        info!(
            send_id = %send_id,
            link_id = %hex::encode(link_id),
            body = lxmf_len,
            ct = plain.len(),
            "PKT-F12-mtu-policy: long body → Resource over secure Link"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            },
        );
        return (store, registry);
    }
    let wire =
        crate::sender::build_ratchet_datapacket(&plain, &link_id, my_dir, wrapper_flags, &link_key);
    transport.broadcast(wire).await;
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
    (store, registry)
}
