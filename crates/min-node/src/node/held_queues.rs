// SPDX-License-Identifier: Apache-2.0
//! Held queues: the outbox replayed at startup, sends waiting for a transport, held inbound and blocked sends.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// What a replayed outbox row still has to do once its Store bookkeeping is
/// written: what [`dispatch_outbox_row`] does.
pub(super) enum OutboxRowStep {
    /// The row was marked dead; the app hears `Failed`.
    Failed { send_id: String, reason: String },
    /// A signed LXMF the funnel seals: sent on the outbox tick, which holds
    /// the node's pairs ([`send_sealed_row`]). The row stays `pending` until
    /// then.
    Seal(SealRow),
}

/// An outbox row of [`PayloadKind::SignedLxmf`](min_store::outbox::PayloadKind)
/// due to go.
pub(crate) struct SealRow {
    pub(super) send_id: String,
    pub(super) outbox_id: i64,
    pub(super) dest: [u8; ADDRESS_LEN],
    pub(super) signed_lxmf: Vec<u8>,
}

/// Process one outbox row by its `payload_kind` (`OUTBOX-PAYLOAD-KIND`): `SignedLxmf` waits for
/// the outbox tick, which seals it under the pair; the other kinds → mark_dead + Failed: `Empty`
/// (a path-miss row after a restart: title and content were not saved), `RawLxmf` /
/// `PropagationEnvelope` (a Resource row, the transfer was interrupted by a restart —
/// R4b-integ-restart), `DataPacket` (a classic envelope, TASK-170 §8).
///
/// Every Store call the row needs, so a caller runs it inside
/// `spawn_blocking`; the rest goes to [`dispatch_outbox_row`].
pub(super) fn prepare_outbox_row(
    entry: min_store::outbox::OutboxEntry,
    send_id: String,
    store: &mut min_store::Store,
) -> OutboxRowStep {
    use min_store::outbox::PayloadKind;
    // `OUTBOX-PAYLOAD-KIND`: the kind recorded by the author of the row decides, not the bytes.
    // The former sniffer (`payload[..ADDRESS_LEN] == dest_hash`, `parse_envelope_outer`) was fixed
    // twice (`7c652fc`, `f6e318a`) — both times after a form it did not know had gone out as a
    // garbage packet in the broadcast. The match is exhaustive on purpose: a new kind will not
    // compile until it is separated here.
    let (last_error, reason) = match entry.payload_kind {
        PayloadKind::SignedLxmf => {
            return OutboxRowStep::Seal(SealRow {
                send_id,
                outbox_id: entry.id,
                dest: entry.dest_hash,
                signed_lxmf: entry.payload,
            })
        }
        // TASK-170 §8: the one writer of this kind stored a classic
        // envelope, and no receiver opens one any more.
        PayloadKind::DataPacket => ("classic envelope retired", "classic-envelope-retired"),
        PayloadKind::Empty => ("payload lost after restart", "lost-during-resolution"),
        // A raw LXMF wire and a propagation envelope live in_flight during a Resource transfer.
        // A replay by broadcast would send a garbage "packet" with a fictitious packet_hash, and
        // the
        // row would hang in_flight forever. Fail-closed: mark_dead + an honest Failed (a mirror of
        // the Empty rows).
        PayloadKind::RawLxmf | PayloadKind::PropagationEnvelope => (
            "resource transfer interrupted by restart",
            "resource-transfer-interrupted",
        ),
    };
    warn!(
        outbox_id = entry.id,
        send_id = %send_id,
        len = entry.payload.len(),
        dest = %hex::encode(entry.dest_hash),
        kind = ?entry.payload_kind,
        "outbox replay: row has no replayable wire — marking dead"
    );
    if let Err(e) = store.outbox_mark_dead(entry.id, last_error) {
        warn!(error = %e, outbox_id = entry.id, "mark_dead failed during replay");
    }
    OutboxRowStep::Failed {
        send_id,
        reason: reason.to_string(),
    }
}

/// The async half of a replayed outbox row: no Store access.
pub(super) fn dispatch_outbox_row(step: OutboxRowStep, events_tx: &Option<EventSink>) {
    match step {
        OutboxRowStep::Failed { send_id, reason } => emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { reason },
            },
        ),
        // The startup replay has no pairs at hand: the row waits, `pending`,
        // for the first outbox tick.
        OutboxRowStep::Seal(_) => {}
    }
}

/// Startup replay: called after `warm_up_path_table`, before the main `select!`. It resurrects all
/// `in_flight` → `pending`, then lists the first 256 pending+due rows and processes each. It emits
/// `Queued` per row, so that the Kotlin side sees the restart intent through `recv_event`.
///
/// PROD-POLISH: all the synchronous SQLite of the pass — resurrect, list, and the bookkeeping of
/// each row ([`prepare_outbox_row`], `outbox_set_send_id` on schema-v1 rows) — goes through one
/// `spawn_blocking` owned-Store-move round trip (the OPT-2-followup pattern, the same as the boot
/// warm-up and the purge around this call in `node_loop`). After it the async loop does not see
/// the Store: only events ([`dispatch_outbox_row`]).
pub(super) async fn replay_outbox_at_startup(
    clock: Clock,
    store: min_store::Store,
    events_tx: &Option<EventSink>,
) -> min_store::Store {
    let now_ms = clock.unix_ms_i64();
    let (store, steps) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let mut store = store;
        let steps = prepare_replay(&mut store, now_ms);
        (store, steps)
    }))
    .await;
    for (send_id, step) in steps {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Queued,
            },
        );
        dispatch_outbox_row(step, events_tx);
    }
    store
}

/// The Store half of [`replay_outbox_at_startup`]: each row's `send_id` for
/// its `Queued`, and what is left to do for it.
pub(super) fn prepare_replay(
    store: &mut min_store::Store,
    now_ms: i64,
) -> Vec<(String, OutboxRowStep)> {
    match store.outbox_resurrect_in_flight(now_ms) {
        Ok(0) => {}
        Ok(resurrected) => info!(
            resurrected,
            "outbox replay: reset in_flight rows to pending"
        ),
        Err(e) => warn!(error = %e, "outbox_resurrect_in_flight failed"),
    }
    let entries = match store.outbox_list_pending(now_ms, 256) {
        Ok(e) => e,
        Err(e) => {
            warn!(error = %e, "outbox_list_pending failed on startup");
            return Vec::new();
        }
    };
    if !entries.is_empty() {
        info!(
            count = entries.len(),
            "outbox replay: processing pending rows"
        );
    }
    entries
        .into_iter()
        .map(|entry| {
            let send_id = match &entry.send_id {
                Some(s) => s.clone(),
                None => {
                    // Schema v1 row (no send_id): generate one and persist it.
                    let s = generate_replay_send_id();
                    if let Err(e) = store.outbox_set_send_id(entry.id, &s) {
                        warn!(error = %e, outbox_id = entry.id,
                            "outbox replay: outbox_set_send_id failed");
                    }
                    s
                }
            };
            let step = prepare_outbox_row(entry, send_id.clone(), store);
            (send_id, step)
        })
        .collect()
}

/// `AWAITING-TRANSPORT-DRAIN-CAP-64`: drain the queue of `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
/// (written while the transports were off) INSIDE `node_loop`, rather than pushing it into the
/// command channel (`COMMANDS_BUFFER` = 64). Before this fix the drain ran in
/// `min-ffi::finalize_start`, BEFORE `node_loop` was spawned, the channel was read by nobody, and
/// `try_send` discarded everything after the 64th row, silently, until the next restart. Here the
/// consumer (the dispatcher) already exists and the limit disappears: in batches, until
/// `outbox_list_awaiting_transport` returns nothing. The call order: right after `state` is
/// constructed, before the main `select!`, in the same place as `replay_outbox_at_startup` above.
///
/// **The dispatch is NOT a bare [`handle_command`].** The rows of this queue are always 1-1
/// (`channel_id_hex: None`), and P1b (see [`handle_send_lxmf_secure_routed`]) intercepts exactly
/// such `SendLxmf` BEFORE `handle_command`, in the command arm of `select!`, and routes them
/// through secure MLS instead of the opportunistic path. A bare `handle_command` does not know
/// that interception: the first version of this function called it directly, and the body of a
/// 1-1 went out by the wrong (opportunistic) path. The scene was assembled, `Queued`/`Sending`
/// were emitted, and the recipient never saw `LxmfReceived` (measurement:
/// `offline_queue::queued_message_is_delivered_after_the_transport_comes_back`, red without this
/// branch, green with it). A copy of the decision "`channel_id_hex==None` ⇒ secure" is unavoidable
/// here (P1b lives elsewhere, inline in `select!`), but it repeats ITS condition literally: look
/// for a divergence from the `select!` branch by this same condition there.
pub(super) async fn drain_awaiting_transport_at_startup<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        delivery_policy,
        me,
        my_lxmf_dest,
        pathfinder_cfg,
        events_tx,
        ..
    } = *env;
    const BATCH: usize = 256;
    let mut total = 0usize;
    loop {
        let entries = match state.store.outbox_list_awaiting_transport(BATCH) {
            Ok(e) if !e.is_empty() => e,
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(error = %e, "failed to read the transport wait queue");
                break;
            }
        };
        let batch_len = entries.len();
        for entry in entries {
            let Some(send_id) = entry.send_id.clone() else {
                // Such a row cannot be created through the public API (`send_id` is mandatory on
                // insert),
                // and there is no way to remove it either: the DELETE gate goes by `send_id`. We
                // complain loudly.
                tracing::warn!(outbox_id = entry.id, "wait row without send_id — skipped");
                continue;
            };
            match state.store.outbox_drop_awaiting_transport(&send_id) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(error = %e, %send_id, "failed to remove the wait row");
                    continue;
                }
            }
            // The user set the TTL as relative, but in the DB it is stored as an absolute deadline
            // counted from the moment of WRITING. The Send path will recompute the deadline from
            // "now", so we subtract the time spent waiting: otherwise a message that had lain for a
            // week would get a fresh deadline at the recipient.
            let now_ms = clock.unix_ms_i64();
            let ttl_secs = entry
                .expires_at_ms
                .and_then(|deadline| u32::try_from((deadline - now_ms).max(0) / 1000).ok());
            let attach = match queued_attach(&state.store, &entry) {
                Ok(attach) => attach,
                Err(reason) => {
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed {
                                reason: reason.into(),
                            },
                        },
                    );
                    total += 1;
                    continue;
                }
            };
            let title = entry.title.unwrap_or_default();
            let content = entry.content.unwrap_or_default();
            let reply_quote = entry
                .reply_quote
                .map(|q| String::from_utf8_lossy(&q).into_owned());
            let reply_to = entry.reply_to.map(crate::reply_ref::to_outgoing);
            // TASK-332: a reference or a voice note has no `SendLxmf` shape;
            // it is a 1-1 body, so it takes the secure route directly.
            let OutAttach::Inline { image, files } = attach else {
                let (st, reg) = handle_send_lxmf_secure_routed(
                    clock,
                    SendRequest {
                        send_id,
                        recipient_hash: entry.dest_hash,
                        title,
                        content,
                        ttl_secs,
                        reply_to,
                        reply_quote,
                        attach,
                    },
                    me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    transport,
                    events_tx,
                    delivery_policy,
                    state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
                total += 1;
                continue;
            };
            let cmd = NodeCommand::SendLxmf {
                send_id,
                recipient_hash: entry.dest_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                reply_to,
                image,
                files,
                channel_id_hex: None,
                rel_from_hex: None,
            };
            // P1b mirror (see the docstring above): the same condition as the `select!` command
            // arm;
            // one function for both sites.
            if command::sends_secure(&cmd) {
                let NodeCommand::SendLxmf {
                    send_id,
                    recipient_hash,
                    title,
                    content,
                    ttl_secs,
                    reply_quote,
                    reply_to,
                    image,
                    files,
                    ..
                } = cmd
                else {
                    unreachable!("confirmed by the pattern above")
                };
                let (st, reg) = handle_send_lxmf_secure_routed(
                    clock,
                    SendRequest {
                        send_id,
                        recipient_hash,
                        title,
                        content,
                        ttl_secs,
                        reply_to,
                        reply_quote,
                        attach: OutAttach::Inline { image, files },
                    },
                    me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    transport,
                    events_tx,
                    delivery_policy,
                    state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
            } else {
                handle_command(
                    clock,
                    cmd,
                    me,
                    my_lxmf_dest,
                    transport,
                    events_tx,
                    pathfinder_cfg,
                    state,
                )
                .await;
            }
            total += 1;
        }
        if batch_len < BATCH {
            break;
        }
    }
    if total > 0 {
        tracing::info!(total, "transport wait queue parsed (without limit)");
    }
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: re-parse everything that was held back before the `peer`
/// was bound.
///
/// The tail of the parse is the same as for an ordinary receive, and it is factored out for exactly
/// the same reason as [`ingest_secure_app_body`]: a second inline copy would diverge from the first
/// at the next edit, and would diverge silently. There are two callers: the binding on an event,
/// and the engine that catches up with a binding which happened without it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn replay_held_inbound<T: Transport>(
    clock: Clock,
    peer: [u8; ADDRESS_LEN],
    wires: Vec<Vec<u8>>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    background_delivery: bool,
    state: &mut NodeLoopState,
) {
    // TASK-170 §3.2 step 3: the pairs that rode with these messages, each
    // taken below only if its own message now verifies as `peer`'s.
    let mut held_pairs = state.pairs.intake.take_held(&peer);
    let mut released_pairs = Vec::new();
    let path_table = &state.paths.path_table;
    let store = &mut state.store;
    let group_registry = &mut state.group_registry;
    let blocked_sends = &mut state.holds.blocked_sends;
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: see `send_opportunistic`.
    // Assembled here rather than accepted as a parameter: `MetaResourcePush` is a pure view with
    // no state of its own (three `&`/`&mut` into `state`), and assembling it from the SAME fields
    // of `state` would conflict with the `&mut state` at the caller (E0502), whereas a
    // field-disjoint
    // reborrow inside the function does not.
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has been taken out of RAM, so we remove its
    // mirror too. Here, and not in the two callers: `take` and the removal of the mirror must go
    // as a pair, and there are two `take` sites.
    if let Err(e) = store.held_inbound_clear_sender(&peer) {
        warn!(
            source = %hex::encode(peer),
            error = %e,
            "A5-HOLD: held-inbound mirror not removed — restart will re-process them"
        );
    }
    if wires.is_empty() {
        recv_pair::note_pairs_lost(held_pairs.len(), events_tx);
        return;
    }
    let total = wires.len();
    let mut parsed = 0usize;
    for wire in wires {
        let Some(lxmf) = crate::handlers::ingest_link_lxmf(
            clock,
            &wire,
            path_table,
            Some(store),
            me,
            background_delivery,
            None,
        ) else {
            continue;
        };
        // The binding was there, and yet it is not checked. So the bundle belonged to someone other
        // than the one who signed this letter. We do not hand it upward (that would be an empty
        // bubble), and we do NOT put it back into the queue: there it would wait for a binding that
        // has already happened.
        if lxmf.needs_bundle {
            warn!(
                peer = %hex::encode(peer),
                "A5: held item still not verified after binding — NOT accepted"
            );
            continue;
        }
        // TASK-499: what the siblings honour (`ingest_secure_app_body`, the
        // Resource leg). A held message was never proved, so a copy nothing
        // kept is neither shown nor counted: the sender's retry is the copy
        // that lands, and its pair stays unreleased with it.
        if lxmf.not_stored {
            warn!(
                peer = %hex::encode(peer),
                "TASK-499: released held message not stored — not shown"
            );
            continue;
        }
        parsed += 1;
        if lxmf.verified && lxmf.source_hash == peer {
            let (rode, rest) = held_pairs.into_iter().partition(|p| p.rode_with(&wire));
            held_pairs = rest;
            released_pairs.extend(rode);
        }
        let relay_copies = prepare_relay_copies(&lxmf, store, me);
        let consumed = handle_incoming_group_meta_pushing(
            clock,
            events_tx,
            me,
            transport,
            &lxmf,
            &mut GroupMetaCtx {
                store: &mut *store,
                path_table,
                group_registry: &mut *group_registry,
                blocked_sends: &mut *blocked_sends,
                background_delivery,
                from_storage_node: false,
            },
            &mut push,
        )
        .await;
        if !consumed {
            // TASK-499: spooled under a locked store ⇒ the content-less
            // notification, and the drain emits the message on unlock.
            if let Some(src) = lxmf.spooled_sender {
                emit(
                    events_tx,
                    NodeEvent::BackgroundMessageSpooled { source_hash: src },
                );
            } else {
                emit_lxmf_or_apply_receipt(clock, events_tx, store, me, lxmf);
            }
        }
        send_relay_copies(
            relay_copies,
            me,
            transport,
            events_tx,
            clock.unix_ms_i64(),
            store,
            blocked_sends,
            &mut push,
        )
        .await;
    }
    info!(
        peer = %hex::encode(peer),
        total,
        parsed,
        "A5: held item parsed after binding"
    );
    for held in released_pairs {
        recv_pair::take_carried_pair(
            held.pair,
            Some(peer),
            held.link_id,
            clock,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    recv_pair::note_pairs_lost(held_pairs.len(), events_tx);
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: the engine of the queue of HELD-BACK INCOMING messages.
///
/// It is symmetric to [`drive_blocked_sends`], and its absence was a hole exactly where the queue
/// was created for. Holding back incoming receipt became the case also for a sender who is NOT
/// KNOWN AT ALL (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`), and fetching its bundle at that moment was
/// NOT POSSIBLE: `pq_readiness` returns `Unknown` until there is an address or a core key. The
/// fetch attempt was the one and only, at the receive site, and for this case it was certainly
/// empty: a sender card that arrived later started nothing, and the message lay there until the
/// process ended.
///
/// Three outcomes, the same three as for the send, and for the same reason: `Bound`
/// means that the binding event has already passed us by (the peer may have bound for another
/// reason), and there is nothing to wait for a second time.
#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_held_inbound<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    background_delivery: bool,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    // Expiry first: there is no point in parsing what no one will wait for any more, but the
    // slot has to be freed.
    for (peer, dropped) in state
        .holds
        .awaiting_sender_bundle
        .expire(now, crate::held_inbound::HELD_INBOUND_TTL)
    {
        if let Some(sink) = events_tx {
            sink.note_held_inbound_expired(dropped);
        }
        recv_pair::note_pairs_lost(state.pairs.intake.take_held(&peer).len(), events_tx);
        if let Err(e) = state.store.held_inbound_clear_sender(&peer) {
            warn!(
                source = %hex::encode(peer),
                error = %e,
                "A5-HOLD: stale inbound mirror not removed — restart will revive it"
            );
        }
        warn!(
            source = %hex::encode(peer),
            dropped,
            "A5-HOLD: sender's card never arrived — held item LOST"
        );
    }
    // `senders()`/`expire()` return an OWNED `Vec`: the borrow of `state` lasts only for the
    // duration of the call itself, not through the whole loop (otherwise `&mut state` in the body
    // would conflict with it, as with `MetaResourcePush` above).
    for peer in state.holds.awaiting_sender_bundle.senders() {
        match pq_readiness(&peer, &state.paths.path_table, &state.store) {
            PqReadiness::Bound(_) => {
                let wires = state.holds.awaiting_sender_bundle.take(&peer);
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
            // The owner said "busy": asked again only when it said
            // (TASK-170 (e)); the storage node is asked meanwhile.
            PqReadiness::NeedsBundle(_) if state.bundles.bundle_relay.is_owner_busy(&peer, now) => {
            }
            PqReadiness::NeedsBundle(core_pub) => {
                // An incoming letter needs the SENDER's signature, not his prekey
                // (`BUNDLE-B-LAZY-PULL`): we mark the intent as `ToVerify`.
                let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
                initiate_bundle_pull(
                    peer,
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
            // Nothing is yet known about the peer, so there is nothing to pull from: we wait for
            // the card until its expiry.
            PqReadiness::Unknown => {}
        }
    }
}

/// TASK-542: write the durable mirror row of a send held for `dest`. An
/// unlocked store seals it under the DEK; a locked one has none, and the row
/// is sealed to our own identity (`spool::seal_held_send_to_self`), so a
/// restart under the lock still finds the send.
pub(super) fn mirror_held_send(
    me: &PrivateIdentity,
    store: &min_store::Store,
    dest: &[u8; ADDRESS_LEN],
    wire: &[u8],
    now_ms: i64,
) -> Result<(), String> {
    if !store.is_locked() {
        return store
            .blocked_send_push(dest, wire, now_ms)
            .map_err(|e| e.to_string());
    }
    let sealed = crate::spool::seal_held_send_to_self(me, dest, wire).map_err(|e| e.to_string())?;
    store
        .blocked_send_push_sealed_to_self(dest, &sealed, now_ms)
        .map_err(|e| e.to_string())
}

/// TASK-542: at the lock, while the DEK still opens them, the mirror rows
/// are resealed to our identity, so a restart under the lock opens them.
/// TASK-552: the inbound mirror's rows too.
pub(super) fn seal_held_mirror_to_self(me: &PrivateIdentity, store: &min_store::Store) {
    let sealed = store.blocked_send_seal_to_self(|dest, wire| {
        crate::spool::seal_held_send_to_self(me, dest, wire)
            .inspect_err(|e| warn!(error = %e, "TASK-542: held send not sealed to self"))
            .ok()
    });
    match sealed {
        Ok(0) => {}
        Ok(n) => info!(n, "TASK-542: held-sends mirror sealed to self at the lock"),
        Err(e) => warn!(
            error = %e,
            "TASK-542: held-sends mirror not sealed to self — a restart under the lock skips it"
        ),
    }
    let sealed = store.held_inbound_seal_to_self(|sender, wire| {
        crate::spool::seal_held_inbound_to_self(me, sender, wire)
            .inspect_err(|e| warn!(error = %e, "TASK-552: held inbound not sealed to self"))
            .ok()
    });
    match sealed {
        Ok(0) => {}
        Ok(n) => info!(
            n,
            "TASK-552: held-inbound mirror sealed to self at the lock"
        ),
        Err(e) => warn!(
            error = %e,
            "TASK-552: held-inbound mirror not sealed to self — a restart under the lock skips it"
        ),
    }
}

/// TASK-542: where the store is unlocked (the node's start, the unlock), the
/// rows sealed to our identity go back under the DEK: they are needed only
/// while the store is locked.
pub(super) fn seal_held_mirror_under_dek(
    me: &PrivateIdentity,
    store: &min_store::Store,
    why: &'static str,
) {
    let resealed =
        store.blocked_send_seal_under_dek(|dest, sealed| open_held_row(me, dest, sealed));
    match resealed {
        Ok(0) => {}
        Ok(n) => info!(n, why, "TASK-542: held-sends mirror resealed under the DEK"),
        Err(e) => warn!(
            error = %e,
            why,
            "TASK-542: held-sends mirror not resealed under the DEK — the next unlock tries again"
        ),
    }
    let resealed = store
        .held_inbound_seal_under_dek(|sender, sealed| open_held_inbound_row(me, sender, sealed));
    match resealed {
        Ok(0) => {}
        Ok(n) => info!(
            n,
            why, "TASK-552: held-inbound mirror resealed under the DEK"
        ),
        Err(e) => warn!(
            error = %e,
            why,
            "TASK-552: held-inbound mirror not resealed under the DEK — the next unlock tries again"
        ),
    }
}

/// TASK-552: open an inbound mirror row sealed to our identity.
pub(super) fn open_held_inbound_row(
    me: &PrivateIdentity,
    sender: &[u8; ADDRESS_LEN],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    crate::spool::unseal_held_inbound(me, sender, sealed)
        .inspect_err(|e| warn!(source = %hex::encode(sender), error = %e, "TASK-552: held inbound row does not open"))
        .ok()
}

/// TASK-552: at the unlock, the queues a locked start left on the disk —
/// a peer with a DEK row is not loaded whole while the store is locked
/// (`blocked_send_load_all_with`) — come up into memory, so the next
/// release sends them and its clear, the store now unlocked, does not
/// erase them unsent. The mirror holds every row the memory does, in its
/// order; a row only memory holds (its mirror write failed) goes after.
pub(super) fn take_up_held_mirror(
    clock: Clock,
    me: &PrivateIdentity,
    store: &min_store::Store,
    holds: &mut super::state::HoldState,
) {
    let now = tokio::time::Instant::now();
    let now_ms = clock.unix_ms_i64();
    match store.blocked_send_load_all_with(|dest, sealed| open_held_row(me, dest, sealed)) {
        Ok(spooled) => {
            for q in spooled {
                let in_ram = holds.blocked_sends.get(&q.peer).map_or(0, Vec::len);
                if q.wires.len() <= in_ram {
                    continue;
                }
                let mut merged = q.wires;
                for wire in holds.blocked_sends.remove(&q.peer).unwrap_or_default() {
                    if !merged.contains(&wire) {
                        merged.push(wire);
                    }
                }
                merged.truncate(MAX_BLOCKED_SENDS_PER_PEER);
                let since = wall_mark_as_instant(now, now_ms, q.since_ms);
                let mark = holds.blocked_since.entry(q.peer).or_insert(since);
                *mark = (*mark).min(since);
                info!(
                    dest_hash = %hex::encode(q.peer),
                    n = merged.len(),
                    "TASK-552: held sends a locked start left taken up at the unlock"
                );
                holds.blocked_sends.insert(q.peer, merged);
            }
        }
        Err(e) => warn!(error = %e, "TASK-552: held-sends mirror not read at the unlock"),
    }
    match store.held_inbound_load_all_with(|s, sealed| open_held_inbound_row(me, s, sealed)) {
        Ok(spooled) => {
            for q in spooled {
                let held = &mut holds.awaiting_sender_bundle;
                let in_ram = held.count_for(&q.peer);
                if q.wires.len() <= in_ram {
                    continue;
                }
                let ram_since = held.since(&q.peer);
                let on_disk = q.wires.len();
                let mut merged = q.wires;
                for wire in held.take(&q.peer) {
                    if !merged.contains(&wire) {
                        merged.push(wire);
                    }
                }
                let since = wall_mark_as_instant(now, now_ms, q.since_ms);
                let since = ram_since.map_or(since, |r| r.min(since));
                let got = held.restore(q.peer, merged, since);
                // As at the start: what did not fit is cut from the mirror's
                // tail, so the two keep one prefix.
                if got < on_disk {
                    if let Err(e) = store.held_inbound_trim_sender(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "TASK-552: inbound mirror not truncated — RAM and disk diverged");
                    }
                }
                info!(
                    source = %hex::encode(q.peer),
                    got,
                    "TASK-552: held inbound a locked start left taken up at the unlock"
                );
            }
        }
        Err(e) => warn!(error = %e, "TASK-552: held-inbound mirror not read at the unlock"),
    }
}

/// TASK-542: open a mirror row sealed to our identity; one that does not
/// open is skipped, as a DEK row that does not decrypt.
pub(super) fn open_held_row(
    me: &PrivateIdentity,
    dest: &[u8; ADDRESS_LEN],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    crate::spool::unseal_held_send(me, dest, sealed)
        .inspect_err(|e| warn!(dest = %hex::encode(dest), error = %e, "TASK-542: held send row does not open"))
        .ok()
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: raises the held queues of `node_loop`
/// (outgoing `blocked_sends`, incoming `awaiting_sender_bundle`) from their
/// durable mirror, under the same caps as on receipt.
pub(super) fn restore_held_queues(
    clock: Clock,
    me: &PrivateIdentity,
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    blocked_since: &mut HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    awaiting_sender_bundle: &mut crate::held_inbound::HeldInbound,
) {
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: we raise both queues from the durable
    // mirror (migration 0027).
    //
    // Both lived only in RAM, and a restart took them away without passing through a
    // single loss counter: the release tool had none at all, and all four `dropped`
    // sites were silent. "Nothing was lost" and "the queue vanished along with the
    // process" read the same. For a mobile node this cost the first message to every
    // new correspondent at every kill of the process by the system.
    //
    // The timestamps are restored TOGETHER with the queues: the lifetime of both is
    // measured from an `Instant`, which does not exist after a restart. Without
    // carrying the timestamp across, the restored entry would either live forever
    // (`blocked_sends`: with no mark, `drive_blocked_sends` never recognises it as
    // stale) or get its full lifetime again (`HeldInbound`).
    let restore_now = tokio::time::Instant::now();
    let restore_now_ms = clock.unix_ms_i64();
    // TASK-542: a row sealed to our identity opens locked too.
    match store.blocked_send_load_all_with(|dest, sealed| open_held_row(me, dest, sealed)) {
        Ok(spooled) => {
            let mut wires = 0usize;
            let mut refused = 0usize;
            for mut q in spooled {
                // The caps hold on the way up too, by the same numbers as on receipt. Otherwise the
                // mirror would bypass them: a spool accumulated over several process lives would
                // raise into RAM more peers and more sends than `send_opportunistic` allows at all,
                // and `QUEUE-1`/`QUEUE-3` would guard only one of the two entries. The excess is
                // DROPPED (as on receipt), not evicted.
                let want = q.wires.len();
                if blocked_sends.len() >= MAX_BLOCKED_SEND_PEERS {
                    q.wires.clear();
                } else {
                    q.wires.truncate(MAX_BLOCKED_SENDS_PER_PEER);
                }
                let got = q.wires.len();
                refused += want - got;
                // The mirror and RAM must match: the `Queued` shown to the user is a promise that a
                // copy will still go, and after a restart that promise holds exactly as far as the
                // DB content matched the restored queue.
                //
                // We TRUNCATE the queue rather than clear it entirely: the survivors are NOT
                // written back, and a full clear would lose durability exactly for the queues the
                // mirror was set up for. Re-appending them is not allowed either:
                // `blocked_send_push` sets the `now_ms` mark and resets the age.
                if got < want {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_opportunistic_restore_refused(want - got);
                    }
                    if let Err(e) = store.blocked_send_trim_peer(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "A5-HOLD: mirror not truncated to the ceiling — RAM and disk diverged");
                    }
                }
                if got == 0 {
                    continue;
                }
                wires += got;
                blocked_since.insert(
                    q.peer,
                    wall_mark_as_instant(restore_now, restore_now_ms, q.since_ms),
                );
                blocked_sends.insert(q.peer, q.wires);
            }
            if wires > 0 || refused > 0 {
                info!(
                    peers = blocked_sends.len(),
                    wires, refused, "A5-HOLD: held sends survived a restart"
                );
            }
        }
        Err(e) => warn!(error = %e, "A5-HOLD: held-sends mirror not read"),
    }
    // TASK-552: so does an inbound row.
    match store.held_inbound_load_all_with(|s, sealed| open_held_inbound_row(me, s, sealed)) {
        Ok(spooled) => {
            let mut restored = 0usize;
            let mut refused = 0usize;
            for q in spooled {
                let want = q.wires.len();
                let got = awaiting_sender_bundle.restore(
                    q.peer,
                    q.wires,
                    wall_mark_as_instant(restore_now, restore_now_ms, q.since_ms),
                );
                restored += got;
                refused += want - got;
                // The same as for the outgoing one: truncation to the prefix that fitted, not a
                // full clear. `restore` stops for this at the first record that did not fit: what
                // is kept must be a prefix, otherwise there would be nothing to truncate the
                // mirror by.
                if got < want {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_held_inbound_restore_refused(want - got);
                    }
                    if let Err(e) = store.held_inbound_trim_sender(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "A5-HOLD: inbound mirror not truncated — RAM and disk diverged");
                    }
                }
            }
            if restored > 0 || refused > 0 {
                info!(
                    restored,
                    refused, "A5-HOLD: held inbound survived a restart"
                );
            }
        }
        Err(e) => warn!(error = %e, "A5-HOLD: held-inbound mirror not read"),
    }
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: convert a wall-clock timestamp into an `Instant` of
/// the current process, preserving the AGE.
///
/// The expiry of both queues is counted from an `Instant`, and it dies together with the process.
/// Computing the age from wall-clock time and subtracting it from "now" is the only way in which
/// a queue that survives a restart lives exactly its remaining span, rather than getting a fresh
/// deadline.
///
/// A timestamp from the future (the clock was turned back) gives age 0, not a panic: the mirror
/// is not the place to crash over system time.
pub(super) fn wall_mark_as_instant(
    now: tokio::time::Instant,
    now_ms: i64,
    mark_ms: i64,
) -> tokio::time::Instant {
    let age = std::time::Duration::from_millis(now_ms.saturating_sub(mark_ms).max(0) as u64);
    now.checked_sub(age).unwrap_or(now)
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: put the held-back incoming message into the durable
/// mirror.
///
/// Factored out rather than written in twice, for the reason already named at
/// [`replay_held_inbound`]: there are two hold sites, and a second inline copy would diverge from
/// the first silently. A failure of the mirror does not cancel the hold: the message will survive
/// the wait for the card, but not a restart, and the log says exactly that rather than "lost".
///
/// TASK-552: a locked store has no DEK, and the row is sealed to our own
/// identity, as a held send's is (`mirror_held_send`).
pub(super) fn mirror_held_inbound(
    me: &PrivateIdentity,
    store: &min_store::Store,
    sender: &[u8; ADDRESS_LEN],
    wire: &[u8],
    now_ms: i64,
) {
    let written = if store.is_locked() {
        crate::spool::seal_held_inbound_to_self(me, sender, wire)
            .map_err(|e| e.to_string())
            .and_then(|sealed| {
                store
                    .held_inbound_push_sealed_to_self(sender, &sealed, now_ms)
                    .map_err(|e| e.to_string())
            })
    } else {
        store
            .held_inbound_push(sender, wire, now_ms)
            .map_err(|e| e.to_string())
    };
    if let Err(e) = written {
        warn!(
            source = %hex::encode(sender),
            error = %e,
            "A5-HOLD: held inbound not written to the durable mirror — survives the hold, but \
                not a restart"
        );
    }
}

/// `A5-PULL-STARTS-ON-A-TIMER`: is there a held-back addressee for whom the pull is NOT yet under
/// way?
///
/// This is the condition for switching the fast engine on ([`BLOCKED_SEND_PULL_KICK`]) and at the
/// same time its switch-off: as soon as the pull has been started for each held-back peer, the
/// engine has nothing to do, the arm goes out, and no repeated `prekey_wanted_mark` happens in the
/// Store. Returning `true` after a pull has failed by `PQ_BUNDLE_PULL_TTL` is not an increase in
/// airtime: the rhythm of restarts is set by the TTL (30 s), not by this floor.
pub(super) fn blocked_send_needs_pull(
    blocked: &HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    pulls: &HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    relay: &crate::bundle_relay::RelayState,
    now: tokio::time::Instant,
) -> bool {
    blocked
        .keys()
        .any(|peer| !pulls.values().any(|p| p.peer == *peer) && !relay.is_owner_busy(peer, now))
}

/// `ANNOUNCE-A5`: the engine of the queue of held-back sends.
///
/// [`send_opportunistic`] can only hold back: it has no pull map. If nobody pulls the bundle, the
/// queue sits forever (this is how the QR invite broke: the scanner held the token for the owner
/// and had no reason to pull from him, since he was not yet a group member).
///
/// `A5-PULL-STARTS-ON-A-TIMER`: previously this code lived inside the `kp_req_retry_tick` arm, and
/// therefore started not when the message was queued but on the first tick, via
/// `KP_REQ_RETRY_INTERVAL`. A measurement (`docs/e2e-convergence.md`) showed that **86.7%** of the
/// convergence time of multi-node scenes went to this, although the pull itself on loopback takes
/// milliseconds: in the application each first message to a new contact waited the same way. Now
/// the engine is its own and fast, and the `kp_req` repeat frequency stayed as before.
#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_blocked_sends<T: Transport>(
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the release of the held-back goes through
    // `send_opportunistic`, and that one signs the fragments of the split.
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: wall-clock time for the mirror. The engine had none of
    // its own: it measures TTL with the monotonic `now: Instant`, while the mark in the spool must
    // survive the process, so it has to be wall-clock.
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    let blocked_sends = &mut state.holds.blocked_sends;
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: when each addressee was first held back. It is kept
    // HERE, because this is the only place to which the whole set of keys is visible at once:
    // the placement into the queue lives in `send_opportunistic`, which has no time map, and
    // there is no reason to thread it through four dozen calls.
    let blocked_since = &mut state.holds.blocked_since;
    let bundle_pulls = &mut state.bundles.bundle_pulls;
    let bundle_relay = &state.bundles.bundle_relay;
    let path_table = &state.paths.path_table;
    let store = &mut state.store;
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: releasing a held-back meta is the same
    // `send_opportunistic`, so the Resource path is available to it right there too. Assembled
    // here rather than accepted as a parameter, for the same reason as `replay_held_inbound`:
    // `MetaResourcePush` is a pure view with no state of its own, and assembling it from the
    // fields of `state` would conflict with `&mut state` at the caller (E0502).
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    // The marks are created before the walk and removed after it: a key that left the queue
    // during this same pass must not leave a permanent mark behind.
    for peer in blocked_sends.keys() {
        blocked_since.entry(*peer).or_insert(now);
    }
    // Expiry: the peer is known, but there is no bundle and none is coming. A separate branch from
    // `Unknown` below on purpose: there "the path is gone", here "the peer does not hand over its
    // keys", and these are cured differently.
    for peer in blocked_sends.keys().copied().collect::<Vec<_>>() {
        let expired = blocked_since
            .get(&peer)
            .is_some_and(|since| now.saturating_duration_since(*since) >= BLOCKED_SEND_TTL);
        if !expired {
            continue;
        }
        let dropped = blocked_sends.remove(&peer).map(|q| q.len()).unwrap_or(0);
        // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has left RAM, so we remove its mirror as
        // well, otherwise a restart would resurrect an already expired one.
        if let Err(e) = store.blocked_send_clear_peer(&peer) {
            tracing::warn!(
                dest_hash = %hex::encode(peer),
                error = %e,
                "A5-HOLD: held mirror not removed — restart will revive the queue"
            );
        }
        if dropped > 0 {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_expired(dropped);
            }
            tracing::warn!(
                dest_hash = %hex::encode(peer),
                dropped,
                "A5-HOLD: recipient's bundle never arrived — held sends LOST"
            );
        }
    }
    for peer in blocked_sends.keys().copied().collect::<Vec<_>>() {
        match pq_readiness(&peer, path_table, store) {
            // The owner said "busy": asked again only when it said
            // (TASK-170 (e)).
            PqReadiness::NeedsBundle(_) if bundle_relay.is_owner_busy(&peer, now) => {}
            PqReadiness::NeedsBundle(core_pub) => {
                // A held-back queue consists of our outgoing messages.
                let noted = note_prekey_intent(store, peer, PullIntent::ToSend);
                initiate_bundle_pull(
                    peer,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    bundle_relay,
                    bundle_pulls,
                    push.rendezvous,
                    events_tx,
                )
                .await;
            }
            // The peer was bound for another reason, but the queue remained: we release it here
            // (the `PqBundleBound` arm will no longer fire).
            PqReadiness::Bound(bound_pub) => {
                if let Some(queued) = blocked_sends.remove(&peer) {
                    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has left RAM, so we remove
                    // its
                    // mirror as well, otherwise a restart would resurrect what was already sent.
                    if let Err(e) = store.blocked_send_clear_peer(&peer) {
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            error = %e,
                            "A5-HOLD: held mirror not removed — restart will revive the queue"
                        );
                    }
                    // The second release site, and before `A5-HOLD-NOT-DURABLE-ACROSS-RESTART` it
                    // was
                    // silent ENTIRELY: no counter, no log, unlike the `PqBundleBound` arm. The pair
                    // "released here" and "released there" must count as one number, otherwise the
                    // measurement "did the queue survive a restart" depends on which of the two
                    // paths
                    // the peer happened to be bound by.
                    let n = queued.len();
                    for wire in queued {
                        send_opportunistic(
                            transport,
                            me,
                            peer,
                            &bound_pub,
                            &wire,
                            blocked_sends,
                            events_tx,
                            store,
                            now_ms,
                            &mut push,
                        )
                        .await;
                    }
                    if let Some(sink) = events_tx {
                        sink.note_opportunistic_released(n);
                    }
                }
            }
            // The path to the peer is lost: there is nothing to hold.
            //
            // `QUEUE-1`, the second site of the class: `remove` destroyed the queue silently, and
            // "the path disappeared, the queue was empty" was indistinguishable from "the path
            // disappeared, eight invitations were thrown away". We count BEFORE removal, and we
            // count sends, not peers.
            PqReadiness::Unknown => {
                if let Some(queued) = blocked_sends.remove(&peer) {
                    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has left RAM, so we remove
                    // its
                    // mirror as well, otherwise a restart would resurrect what was already
                    // discarded.
                    if let Err(e) = store.blocked_send_clear_peer(&peer) {
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            error = %e,
                            "A5-HOLD: held mirror not removed — restart will revive the queue"
                        );
                    }
                    if !queued.is_empty() {
                        if let Some(sink) = events_tx {
                            sink.note_opportunistic_dropped_no_path(queued.len());
                        }
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            dropped = queued.len(),
                            "QUEUE-1: path to the peer lost — held sends LOST"
                        );
                    }
                }
            }
        }
    }
    // The mark lives exactly as long as the queue it dates.
    blocked_since.retain(|peer, _| blocked_sends.contains_key(peer));
}
