// SPDX-License-Identifier: Apache-2.0
//! Handlers for the periodic timer arms of `node_loop`'s `select!`.
//!
//! Moved out of `node.rs` verbatim (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The
//! timers themselves stay in `node_loop`; each function here is one tick's body.

use super::*;

/// `path_gc_tick`: evicts path-table entries older than `path_ttl`.
pub(super) fn on_path_gc(clock: Clock, path_ttl: Duration, state: &mut NodeLoopState) {
    let evicted = state.paths.path_table.gc(clock.now(), path_ttl);
    if evicted > 0 {
        info!(
            evicted,
            remaining = state.paths.path_table.len(),
            "path-table GC: evicted stale entries"
        );
    }
}

/// `ephemeral_tick`: purges expired disappearing messages.
pub(super) fn on_ephemeral(clock: Clock, state: &mut NodeLoopState) {
    match state.store.purge_expired(clock.unix_ms_i64()) {
        Ok(n) if n > 0 => {
            tracing::debug!(purged = n, "MSGR-EPHEMERAL sweep")
        }
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral purge failed"),
    }
}

/// `prekey_rotation_tick`: `PREKEY-ROTATION` S3 — drives
/// `OfflinePrekeyStore::rotate_if_due` on a fixed cadence
/// ([`super::PREKEY_ROTATION_TICK_SECS`]), independent of any peer asking for
/// part B. Before S3 rotation only happened at boot (`boot_own_prekeys`) and
/// while serving a live part-B request (`serve_own_part_b`); a node that runs
/// for weeks without either never rotated. `own_prekeys` is a loop-local, not
/// a `NodeLoopState` field (same reason the 13 interval timers stay locals —
/// it is touched by exactly the receive arms and this tick), so it is passed
/// in directly rather than through `state`.
///
/// While the store is locked it rotates in memory and marks `own_unsaved`
/// (TASK-221, [`crate::pq_bundle_session::rotate_own_prekeys_on_tick`]).
///
/// TASK-170 §3.0: the bundle pushed onto the storage node follows the current
/// epoch — asked of the epoch, not of this rotation, since serving part B
/// rotates too.
///
/// TASK-170 4g: slots issued while the store was locked (`own_unsaved`) go to
/// the sidecar first, laid over it; the node runs this on unlock as well as on
/// the tick, so the rotation that waited for the store follows at once.
pub(super) fn on_prekey_rotation(
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    own_prekeys: &mut min_ratchet::prekey_rotation::OfflinePrekeyStore,
    own_unsaved: &mut bool,
    state: &mut NodeLoopState,
) {
    let now_secs = clock.unix_secs();
    if *own_unsaved
        && crate::pq_bundle_session::settle_own_prekeys(own_prekeys, &state.store, now_secs)
    {
        *own_unsaved = false;
    }
    let outcome = crate::pq_bundle_session::rotate_own_prekeys_on_tick(
        own_prekeys,
        &state.store,
        now_secs,
        own_unsaved,
    );
    if outcome.rotated() || !outcome.pruned.is_empty() {
        info!(
            rotated_to = ?outcome.rotated_to,
            pruned = outcome.pruned.len(),
            "PREKEY-ROTATION: periodic tick rotated/pruned own offline prekey slots"
        );
    }
    let relay = &mut state.bundles.bundle_relay;
    if relay
        .own
        .as_ref()
        .is_none_or(|own| own.is_stale(own_prekeys))
    {
        relay.own = Some(crate::bundle_relay::OwnCached::build(
            me,
            my_lxmf_dest,
            own_prekeys,
        ));
    }
}

/// `prekey_rotation_tick`: TASK-170 §6 — erases expired pairs both ways. Not
/// part of `rotate_own_prekeys`, which returns early when nothing is due; the
/// sidecar write follows from the dirty mark.
pub(super) fn on_pair_prune(clock: Clock, state: &mut NodeLoopState) {
    state.pairs.registry.prune(clock.unix_secs());
}

/// `nonce_persist_tick`: journals pending nonces and expires old ones.
pub(super) fn on_nonce_persist(clock: Clock, state: &mut NodeLoopState) {
    // C-S3c: async-batched persist + periodic gc for NonceTracker.
    let now = clock.unix_ms_i64();
    let pending = state.nonce_tracker.drain_pending();
    if !pending.is_empty() {
        if let Err(e) = state.store.nonce_journal_append_batch(&pending) {
            warn!(error = %e, "nonce_journal append_batch failed");
        }
    }
    state.nonce_tracker.evict_expired(now);
    if let Err(e) = state
        .store
        .nonce_journal_purge_expired(now, crate::nonce_cache::DEFAULT_TTL_MS)
    {
        warn!(error = %e, "nonce_journal purge_expired failed");
    }
    // TASK-224: what a pair opened is kept while the pair lives.
    if let Err(e) = state.store.pair_seen_purge_expired(clock.unix_secs()) {
        warn!(error = %e, "pair_seen purge failed");
    }
}

/// `watchdog_tick`: Link keepalive probes and teardown of stale Links.
pub(super) async fn on_watchdog<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock, events_tx, ..
    } = *env;
    let actions = state.link_registry.tick(clock.now());
    for action in actions {
        match action {
            link_state::TickAction::SendKeepalive { link_id } => {
                // RNS-2: initiator-side keepalive probe (0xFF).
                // The peer responder answers echo 0xFE → our
                // last_inbound is refreshed; a dead peer stays silent
                // → STALE → teardown. Mirror Link.py:846-851.
                let Some(key) = state.link_registry.derived_key(&link_id) else {
                    continue;
                };
                match link_state::build_keepalive_packet(link_id, &key) {
                    Ok(pkt) => {
                        let _ = transport.broadcast(pkt.to_bytes()).await;
                        state
                            .link_registry
                            .note_keepalive_sent(&link_id, clock.now());
                        tracing::debug!(
                                    link_id = %hex::encode(link_id),
                                    "keepalive probe sent");
                    }
                    Err(e) => {
                        warn!(error = %e,
                                    "build_keepalive_packet failed");
                    }
                }
            }
            link_state::TickAction::SendTeardown {
                link_id,
                derived_key,
                dir,
            } => {
                match link_state::build_linkclose_packet(link_id, &derived_key, dir) {
                    Ok(pkt) => {
                        info!(link_id = %hex::encode(link_id),
                                    "Link STALE → teardown");
                        let _ = transport.broadcast(pkt.to_bytes()).await;
                    }
                    Err(e) => {
                        warn!(error = %e, "build_linkclose_packet failed");
                    }
                }
                // R4b-integ lifetime sync: the Link is dead →
                // unfinished outgoing Resources will not
                // arrive. We clear the context and emit an honest Failed
                // (so the UI does not hang; required by the advisor),
                // the "bundle handed over" mark, an unclosed `/get`,
                // the upload binding and the secure session.
                //
                // `LINK-COUNT-UNCAPPED`: the same cleanup as
                // on LINKCLOSE and on eviction by the cap —
                // ONE function. Three hand-written copies
                // had diverged: the LINKCLOSE copy lacked
                // `state.resource_links`, and that was a leak
                // that nobody is left to pick up.
                forget_link_satellites(
                    &link_id,
                    &mut state.resources.resource_links,
                    &mut state.resources.resource_budget,
                    &mut state.bundles.bundle_served,
                    &mut state.propagation.sync_links,
                    &mut state.resources.tracked_uploads,
                    &mut state.ratchet_registry,
                    &mut state.link_pq,
                    &state.store,
                    events_tx,
                    "STALE",
                );
            }
        }
    }
}

/// `resource_watchdog_tick`: Resource retransmits, timeouts and receive-budget reconciliation.
pub(super) async fn on_resource_watchdog<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        events_tx,
        ..
    } = *env;
    // RESOURCE-RETRY (roadmap §2.2): a tick over all Resource-Link
    // sessions — re-REQ of lost parts + fail of hung
    // transfers (a faithful bounded watchdog port).
    //
    // PKT-F7: ITS OWN timer, not `watchdog_tick`. RNS has two
    // watchdogs with different periods (`Resource.py:137` = 1 s,
    // `Link.py:108` = 5 s), and dividing the Resource's timeouts into
    // 6 s windows (`PART_RTX_TIMEOUT`) suffices only when
    // polled once a second: a tick less frequent than the period only rounds
    // the deadline UP to a multiple of itself.
    let res_now = clock.unix_secs_f64();
    // LINK-BUDGET-PRODUCT: `watchdog_tick` is the only place where the node
    // sees ALL Links at once. Here and only here we compute the actual
    // sum of declared bytes and reconcile it with the incremental `level`
    // of the budget: a discrepancy grows `drift`, and its zero at measurement
    // is proof that the field did not lie.
    let mut declared_all = 0usize;
    // `LINK-PQ-UPGRADE` §6.2: Links whose expected upgrade message failed to
    // arrive; they fail after the loop, which holds the context map.
    let mut upgrade_rx_failed: Vec<[u8; 16]> = Vec::new();
    for (link_id, rctx) in state.resources.resource_links.iter_mut() {
        // RNS-C2-S3b: refresh the link RTT (LRRTT may have arrived after
        // the context was created) ⇒ new transfers take the adaptive
        // part-rtx timeout instead of the conservative ASSUMED_RTT.
        rctx.set_rtt(state.link_registry.rtt(link_id));
        // PKT-F1: the knock policy for the proof — from the node config
        // (by the same route as the RTT: the only two points where
        // the driver talks to a Resource session at all).
        rctx.set_proof_knocks(config.resource.proof_knocks);
        // `tick` frees receivers (RxTick::Failed) — we account for it
        // as a delta, otherwise `reconcile` would count the routine release as
        // a discrepancy and `drift` would stop being a bug signal.
        let declared_before = rctx.incoming_declared_bytes();
        let rt = rctx.tick(res_now);
        if rt.upgrade_rx_failed {
            upgrade_rx_failed.push(*link_id);
        }
        let declared_after = rctx.incoming_declared_bytes();
        state
            .resources
            .resource_budget
            .apply_delta(declared_after as i64 - declared_before as i64);
        declared_all += declared_after;
        // S1b: everything the tick sends — timeout retries
        // (re-REQ / re-send) — is counted in the retransmit metric.
        if let Some(sink) = &events_tx {
            sink.note_resource_retransmits(rt.sends.len() as u64);
            sink.note_resource_proof_knocks(rt.proof_knocks);
            // PKT-F20: what exactly this retry consists of —
            // REQ on silence and receive refusals. Window REQs
            // do not land here by construction: they are produced by
            // routing, not by the tick.
            sink.note_resource_arq(rt.timeout_requests, 0, rt.gave_up);
            sink.note_resource_tx_readvertised(rt.readvertised);
            for _ in 0..rt.started_tracked {
                sink.note_resource_tx_started();
            }
        }
        for (ctx, payload) in rt.started.into_iter().chain(rt.sends) {
            let pkt = DataPacket::new_for_link(*link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
        }
        for (sid, oid) in rt.failed {
            // PKT-F9: the receiver's silence = a failed attempt,
            // not a verdict on the queue row.
            fail_upload_attempt(
                &state.store,
                events_tx,
                oid,
                sid,
                "Resource retry timeout (peer silent)",
                "Resource transfer timed out (no proof)",
            );
        }
    }
    // A reconciliation "instead of hope": the budget's `level` against the actual
    // sum. A mismatch ⇒ `drift += 1` and a correction to the fact.
    state.resources.resource_budget.reconcile(declared_all);
    if let Some(sink) = &events_tx {
        sink.note_resource_budget_drift(state.resources.resource_budget.drift());
    }
    super::pq_upgrade::on_tick(upgrade_rx_failed, clock, transport, events_tx, state).await;
}

/// `proof_gc_tick`: store GC — proofs, propagation queue, prekey intents, message retention.
pub(super) fn on_proof_gc(clock: Clock, config: &Config, state: &mut NodeLoopState) {
    let now = clock.unix_ms_i64();
    match state.store.proof_gc(now) {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "proof_gc failed"),
    }
    if config.propagation.enabled {
        use crate::propagation::{PROP_TTL_MS, SEEN_TTL_MS};
        // LXMF MESSAGE_EXPIRY = 30 days. The expired ids go to the seen
        // table inside the same call (`PROP-SEEN-TABLE`).
        match state.store.propagation_gc(now, PROP_TTL_MS) {
            Ok(n) if n > 0 => {
                tracing::debug!(removed = n, "propagation_queue GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "propagation_gc failed"),
        }
        // `CHANNEL-S3`: the channel archive's TTL, same tick.
        let archive_ttl_ms =
            i64::try_from(config.propagation.archive_ttl_secs.saturating_mul(1000))
                .unwrap_or(i64::MAX);
        match state.store.channel_archive_gc(now, archive_ttl_ms) {
            Ok(n) if n > 0 => tracing::debug!(removed = n, "channel archive GC"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "channel_archive_gc failed"),
        }
        // `PROP-SEEN-TABLE`: the seen table's own GC, same tick.
        match state.store.propagation_seen_gc(now, SEEN_TTL_MS) {
            Ok(n) if n > 0 => {
                tracing::debug!(removed = n, "propagation_seen GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "propagation_seen_gc failed"),
        }
        // `PROP-NODE-STATS-ABSENT`: the node operator had no
        // way to answer "how much is lying there". The snapshot goes in
        // the same tick as the GC — that is, after the cleanup, not before it:
        // otherwise the "lying" number would include what has already expired.
        //
        // "Who uploads" is not here and will not be: see the doc
        // `min_store::propagation::PropagationStats` — the uploader column
        // in the queue does not exist on purpose.
        match state.store.propagation_stats() {
            Ok(st) => info!(
                rows = st.rows,
                bytes = st.bytes,
                dests = st.dests,
                oldest_received_at_ms = ?st.oldest_received_at_ms,
                "propagation queue"
            ),
            Err(e) => warn!(error = %e, "propagation_stats failed"),
        }
    }
    // `PREKEY-WANTED-NEVER-EXPIRES`: expired intent marks.
    // The gate of part B would not let them through without cleanup (it looks at
    // age), but "I was about to write to this address" is
    // per-peer metadata, and there is no reason to keep it forever. The cutoff
    // is taken from the `min_store::now_ms()` axis — the same one by which
    // `note_prekey_intent` sets the mark — and NOT from `clock`, like the neighbouring
    // GCs in this tick: under `Clock::virtual_paused` these are different axes
    // with a shift in an arbitrary direction (today's sim epoch
    // `SIM_WALL_EPOCH_MS` lags behind the system clock, so a
    // cutoff by `clock` would delete NOTHING, and the validity period would
    // silently become infinite — exactly the trouble that is being fixed).
    match state
        .store
        .prekey_wanted_gc(min_store::now_ms(), PREKEY_WANTED_TTL_MS)
    {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "prekey_wanted GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "prekey_wanted_gc failed"),
    }
    // PROD-STORE-RETENTION: growth cap on message tables (the gc functions
    // were implemented earlier, but were not called — tick wiring).
    for (table, res) in [
        ("inbox", state.store.inbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
        ("outbox", state.store.outbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
        (
            "group_inbox",
            state.store.group_inbox_gc(MESSAGE_RETENTION_KEEP_LAST),
        ),
    ] {
        match res {
            Ok(n) if n > 0 => {
                tracing::debug!(table, removed = n, "retention GC")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, table, "retention GC failed"),
        }
    }
}

/// `outbox_tick`: replays due outbox rows, runs delivery retries and starts missing secure
/// sessions.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_outbox_tick<T: Transport>(
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // Forward-looking: in steady state startup replay has already picked up
    // all pending+due rows, and `handle_command` leaves new ones
    // in `in_flight` right after the broadcast. outbox_tick has
    // work to do only when some future path (transport
    // failure retry, manual resurrect via the UI) puts a row
    // back into `pending` with an overdue `next_attempt_at_ms`.
    let now_ms = clock.unix_ms_i64();
    // BUG-1: a row in active path resolution — its lifecycle is owned by
    // drive_pending_path (resume on Announce / NoPath on exhaustion).
    // Killing the empty payload here = a false Failed{lost-during-resolution}.
    // Skip — startup replay (state.pending_path is empty) is not affected.
    let resolving: HashSet<[u8; ADDRESS_LEN]> = state.paths.pending_path.keys().copied().collect();
    // PROD-POLISH: listing and bookkeeping of rows — synchronous SQLite, so
    // in one `spawn_blocking`; the async half keeps the broadcast and events.
    let store = std::mem::take(&mut state.store);
    let (store, steps) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let mut store = store;
        let steps = match store.outbox_list_pending(now_ms, 64) {
            Ok(entries) => entries
                .into_iter()
                .filter(|entry| !resolving.contains(&entry.dest_hash))
                .map(|entry| {
                    let send_id = entry
                        .send_id
                        .clone()
                        .unwrap_or_else(generate_replay_send_id);
                    prepare_outbox_row(entry, send_id, &mut store)
                })
                .collect(),
            Err(e) => {
                warn!(error = %e, "outbox_list_pending failed on tick");
                Vec::new()
            }
        };
        (store, steps)
    }))
    .await;
    state.store = store;
    for step in steps {
        match step {
            OutboxRowStep::Seal(row) => {
                super::send_sealed_row(row, me, transport, events_tx, now_ms, state).await
            }
            step => dispatch_outbox_row(step, events_tx),
        }
    }
    // MSGR-DELIVERY (SIM-FIND-8): the queue of secure 1-1 lives in
    // `in_flight` (the opportunistic path must not touch its rows) ⇒
    // a separate pass over the unconfirmed ones.
    let (st, reg, needs_establish) = delivery_tick(
        clock,
        delivery_policy,
        state.device.background_resend,
        me,
        my_lxmf_dest,
        std::mem::take(&mut state.store),
        std::mem::take(&mut state.ratchet_registry),
        transport,
        events_tx,
        &config.propagation,
        state,
    )
    .await;
    state.store = st;
    state.ratchet_registry = reg;
    // PKT-F19: the row waits, there is no session — raise it HERE.
    // Previously a repeat establish was triggered only by the incoming
    // announce of the addressee, and it was wasted if it
    // found a dead entry in the registry not yet collected by the gc tick
    // `Pending*` (`start_initiator` → `AlreadyInFlight`).
    // The condition is the same as on the announce path, so as not to
    // open a second handshake to the same peer.
    for dest in needs_establish {
        let in_flight = state.delivery.pending_secure_establish.contains_key(&dest)
            || state
                .pending_ratchet_links
                .values()
                .any(|p| p.peer_dest_hash == dest);
        if in_flight || state.ratchet_registry.is_established(&dest) {
            continue;
        }
        begin_secure_establish(
            dest,
            me,
            &mut state.ratchet_registry,
            transport,
            &mut state.pending_ratchet_links,
            &mut state.bundles.bundle_relay,
            &mut state.bundles.bundle_pulls,
            events_tx,
            &mut state.store,
            &state.paths.path_table,
            &state.client_legs,
            true,
        )
        .await;
    }
}

/// `secure_flush_tick`: drains deferred secure 1-1 sends to Established peers and expires the rest.
pub(super) async fn on_secure_flush<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        delivery_policy,
        me,
        my_lxmf_dest,
        events_tx,
        ..
    } = *env;
    // PQ-BODY-1 P1b: flush of the queue of deferred secure 1-1 messages.
    // (1) dests that became Established → drain the queue via
    // handle_send_secure (size-gate + MLS encrypt + Link-broadcast,
    // owned Store/registry move-return — the same path as the opt-in
    // SendLxmfSecure). (2) entries older than SECURE_SEND_ESTABLISH_TTL and
    // still not Established → are thrown out of the RAM map, while the queue
    // row REMAINS (`MSGR-DELIVERY`/`SIM-FIND-8`, see the code of the branch
    // below): "not delivered" is decided only by the queue TTL. The former
    // `Failed` + `mark_dead` here gave "45/45 lost" in
    // churn scenarios. Fail-closed remains in force — there is no
    // opportunistic fallback for a 1-1 body.
    // TTL(30s) > path(15s)+LP(10s at the NEIGHBOUR), therefore it
    // also covers the restore→vanilla fallback retry (we give the handshake
    // time to mature). PKT-F16: at a distant peer the LP window grows per hop and
    // the sum stops fitting — see the doc SECURE_SEND_ESTABLISH_TTL.
    if !state.delivery.pending_secure_send.is_empty() {
        let ready: Vec<[u8; ADDRESS_LEN]> = state
            .delivery
            .pending_secure_send
            .keys()
            .filter(|d| state.ratchet_registry.is_established(d))
            .copied()
            .collect();
        for dest in ready {
            let Some(queue) = state.delivery.pending_secure_send.remove(&dest) else {
                continue;
            };
            for item in queue {
                let (st, reg) = handle_send_secure(
                    clock,
                    SendRequest {
                        send_id: item.send_id,
                        recipient_hash: dest,
                        title: item.title,
                        content: item.content,
                        ttl_secs: item.ttl_secs,
                        reply_quote: item.reply_quote,
                        image: item.image,
                        files: item.files,
                    },
                    me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    transport,
                    events_tx,
                    Some(item.outbox_id),
                    Some(item.wire_ts),
                    delivery_policy,
                    state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
            }
        }
        let now = tokio::time::Instant::now();
        let expired: Vec<[u8; ADDRESS_LEN]> = state
            .delivery
            .pending_secure_send
            .iter()
            .filter(|(d, q)| {
                !state.ratchet_registry.is_established(d)
                    && q.iter()
                        .any(|i| now.duration_since(i.enqueued_at) > SECURE_SEND_ESTABLISH_TTL)
            })
            .map(|(d, _)| *d)
            .collect();
        for dest in expired {
            let Some(queue) = state.delivery.pending_secure_send.remove(&dest) else {
                continue;
            };
            // P3-C.2: the recipient is offline (secure establish timeout).
            // The static ML-KEM pre-key is known and a propagation
            // node is configured? → a PQ offline envelope to the node (fail-closed PQ, NOT
            // classic opportunistic).
            let target = offline_target(
                dest,
                &state.paths.path_table,
                &state.store,
                &config.propagation,
                events_tx,
                clock.unix_secs(),
            );
            // `BUNDLE-B-LAZY-PULL`: the refusal of the offline leg is now
            // NAMED. Previously all causes collapsed into `None`,
            // and only one `debug!` "establish did not
            // succeed" came out — by it one could not tell "no node"
            // from "no pre-key", and their remedies differ.
            if let Err(why) = target.as_ref() {
                info!(
                    peer = %hex::encode(dest),
                    reason = why.as_str(),
                    queued = queue.len(),
                    "offline leg not assembled — message waits for a direct path",
                );
            }
            // `LINK-PQ-ALL-LEGS`: the delivery leg needs the whole `&mut state`
            // (it raises the PQ Link), and the store is needed by it separately and
            // for real. The same trick as `delivery_tick` above: take it out
            // and return it. `target` was read above, while the store is still in place.
            let mut store = std::mem::take(&mut state.store);
            for item in queue {
                if let Ok(t) = target.as_ref() {
                    let pushed = try_pq_offline_propagation(
                        item.offline_body(),
                        dest,
                        t.node_hash,
                        &t.recipient_prekey,
                        clock,
                        me,
                        my_lxmf_dest,
                        &mut store,
                        transport,
                        events_tx,
                        state,
                        &config.propagation,
                        t.node_stamp_cost,
                    )
                    .await;
                    if pushed {
                        continue;
                    }
                }
                // MSGR-DELIVERY (SIM-FIND-8): previously here were
                // mark_dead + Failed — the message died after
                // 30 seconds only because the addressee had not yet
                // appeared on the network. This is what gave "45/45 lost"
                // in churn scenarios. Now the row stays in
                // the long-term queue (it is already in_flight):
                // the delivery tick will raise the session by the addressee's
                // announce and send it on, and "not delivered"
                // will come only from the queue TTL.
                // The entry leaves memory — the body lives in the row.
                debug!(
                    outbox_id = item.outbox_id,
                    peer = %hex::encode(dest),
                    "MSGR-DELIVERY: establish did not finish in time — message stays queued",
                );
            }
            state.store = store;
        }
    }
    // PKT-F19: the session came up ⇒ drain the durable queue
    // here, and not via the `outbox_tick` period. A flag, not an
    // unconditional run: SELECTs over the outbox four times a second
    // on a phone are a cost without a reason.
    if state.delivery.delivery_kick {
        state.delivery.delivery_kick = false;
        let (st, reg, _needs) = delivery_tick(
            clock,
            delivery_policy,
            state.device.background_resend,
            me,
            my_lxmf_dest,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            transport,
            events_tx,
            &config.propagation,
            state,
        )
        .await;
        state.store = st;
        state.ratchet_registry = reg;
    }
}

/// `announce_tick`: rate-capped self-announce (and the propagation node's own announce).
pub(super) async fn on_announce_tick<T: Transport>(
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
    let raw = crate::handlers::announce_wire_observed(
        &build_self_announce(me, &state.announce.announce_app_data, my_lxmf_dest, clock),
        "self-tick",
    );
    let bytes = raw.len() as u64;
    let now = clock.now();
    if !state.announce.announce_limiter.can_send(now, bytes) {
        // `ANNOUNCE-CAP-HIT-NOT-COUNTED`: until now the trigger lived
        // only in `warn!`, that is, the mechanism's metrics did not have it.
        if let Some(sink) = &events_tx {
            sink.note_announce_tx_capped();
        }
        tracing::warn!(
            bytes_in_window = state.announce.announce_limiter.bytes_in_window(now),
            "announce rate-cap hit, skipping self-announce"
        );
    } else {
        let n = transport.broadcast(raw).await;
        if n > 0 {
            state.announce.announce_limiter.record_sent(now, bytes);
            tracing::debug!(receivers = n, "self-announce broadcast");
        } else {
            tracing::trace!("self-announce: no peers connected");
        }
    }
    // 2b-3d: the propagation node also announces its `lxmf.propagation`
    // dest — otherwise clients will not learn its destination hash for
    // `node_dest_hex`. The same rate cap (state.announce_limiter is shared).
    // `PKT-F10d` G6: `app_data` here is the NODE's card, not a user profile
    // (the stamp cost, the work flag, the name).
    if let Some(prop_dest) = &my_propagation_dest {
        let pn_app_data = propagation_app_data(&config.propagation, identity_name, clock);
        let praw = crate::handlers::announce_wire_observed(
            &build_self_announce(me, &pn_app_data, prop_dest, clock),
            "propagation-tick",
        );
        let pbytes = praw.len() as u64;
        let pnow = clock.now();
        if !state.announce.announce_limiter.can_send(pnow, pbytes) {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            tracing::warn!("announce rate-cap hit, skipping propagation self-announce");
        } else {
            let pn = transport.broadcast(praw).await;
            if pn > 0 {
                state.announce.announce_limiter.record_sent(pnow, pbytes);
                tracing::debug!(receivers = pn, "propagation self-announce broadcast");
            }
        }
    }
    // `CHANNEL-S1`: hosted channels ride the same tick and the same limiter.
    super::channel::announce(None, clock, transport, events_tx, state).await;
}

/// `kp_req_retry_tick`: retries kp_req for open invites.
///
/// TASK-170 (e): the bundles of the other members of our groups are not
/// pulled ahead here any more. Every member pulling every other member's
/// bundle costs membership², 30 members restarted such pulls up to 405
/// times each in 600 s against the owners' busy, and a 1000-member group
/// would need about 7 GB. A send pulls its addressee's bundle when it waits
/// for it (`pairs.wait`, `blocked_sends`) and a held message its sender's
/// (`awaiting_sender_bundle`), each with the storage node behind the owner:
/// the cost is writers × membership (`plans/pq-pair-envelope.md` §3.0).
pub(super) async fn on_kp_req_retry<T: Transport>(
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // ANNOUNCE-A5: a repeat of kp_req for unclosed
    // invitations. The first message to a new
    // correspondent is certainly not verified (it knows
    // us only by the slim card and first pulls our
    // bundle), so a one-off kp_req would silently
    // lose the group.
    let now_ms = clock.unix_ms_i64();
    let due = state
        .group_registry
        .pending_invites_due(now_ms, KP_REQ_RETRY_INTERVAL.as_millis() as i64);
    let now_f64 = clock.unix_secs_f64();
    for (peer_hash, group_id) in due {
        let Some(entry) = state.paths.path_table.get(&peer_hash) else {
            continue;
        };
        let recipient_pub = entry.public_identity.clone();
        // A5: without the addressee's bundle the envelope will not open —
        // first the pull; kp_req will go on the next tick.
        if !recipient_pub.is_pq_bound() {
            // TASK-170 (e): an owner that said "busy" is asked again only
            // when it said.
            let busy = state
                .bundles
                .bundle_relay
                .is_owner_busy(&peer_hash, tokio::time::Instant::now());
            if let (false, PqReadiness::NeedsBundle(core_pub)) = (
                busy,
                pq_readiness(&peer_hash, &state.paths.path_table, &state.store),
            ) {
                // We invite them — so we will be writing to them.
                let noted = note_prekey_intent(&state.store, peer_hash, PullIntent::ToSend);
                initiate_bundle_pull(
                    peer_hash,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    &state.bundles.bundle_relay,
                    &mut state.bundles.bundle_pulls,
                    events_tx,
                )
                .await;
            }
            continue;
        }
        // `KP-REQ-RETRY-DUPLICATES-IN-BUNDLE-WAIT`: a kp_req already waiting
        // for this peer's part B goes out on the bind; a copy per tick would
        // go out with it and crowd others out of the wait.
        let kp_req_waits = state.pairs.wait.holds_wire(&peer_hash, |wire| {
            min_lxmf::parse_carried(wire).is_ok_and(|m| m.kp_request)
        });
        if kp_req_waits {
            continue;
        }
        let signed_lxmf = min_lxmf::build_kp_request(me, peer_hash, now_f64);
        send_opportunistic(
            transport,
            me,
            peer_hash,
            &recipient_pub,
            &signed_lxmf,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(peer_hash),
            group = %hex::encode(&group_id),
            "A5: kp_req retry for a pending invite"
        );
    }
}

/// `path_retry_tick`: drives pending path resolution and the queues waiting on it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_path_retry<T: Transport>(
    clock: Clock,
    config: &Config,
    our_transport_id: [u8; ADDRESS_LEN],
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
        .filter(|(_, at)| now_pa >= **at)
        .map(|(t, _)| *t)
        .collect();
    for target in due {
        state.paths.pending_path_answers.remove(&target);
        let answer = crate::relay::path_answer_from_table(
            &min_packet::PathRequest {
                target_hash: target,
                tag: [0u8; min_packet::TAG_LEN],
                // The requester is no longer here: the gate
                // "the requester = our next_hop" passed
                // at receipt, when `transport_id` was there.
                transport_id: None,
                hops: 0,
            },
            state.paths.path_table.get(&target),
            our_transport_id,
        );
        let crate::relay::PathAnswer::Send(wire) = answer else {
            tracing::debug!(
                target = %hex::encode(target),
                "F15: during grace there is nothing left to answer with",
            );
            continue;
        };
        let bytes = wire.len() as u64;
        if !state.announce.announce_limiter.can_send(now_pa, bytes) {
            if let Some(sink) = &events_tx {
                sink.note_announce_tx_capped();
            }
            tracing::debug!(
                target = %hex::encode(target),
                "F15: the path-request response was eaten by the rate cap",
            );
            continue;
        }
        let n = transport.broadcast(wire).await;
        state.announce.announce_limiter.record_sent(now_pa, bytes);
        tracing::debug!(
            target = %hex::encode(target),
            receivers = n,
            "F15: answered a foreign path-request from our own table",
        );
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
        super::carry_via_node(
            carry.dest,
            carry.envelopes,
            clock,
            &config.propagation,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    super::raise_waiting_carries(transport, &mut state.pairs.carry, events_tx).await;
    let links = &state.link_registry;
    state
        .pairs
        .carry
        .prune_open(|link_id| links.get(link_id).is_some());
    // TASK-170 §7.1: sends waiting for their peer's part B.
    super::drive_bundle_wait(me, transport, events_tx, clock.unix_ms_i64(), now, state).await;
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
                BundlePullPhase::AwaitingLinkProof(_) => None,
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
            if prl.restore.is_some() {
                // A-S1 S3c: the restore-LR did not get an LP — the responder has no
                // matching persisted state (wiped / vanilla peer) and it
                // silently dropped. Fallback to a fresh vanilla BUNDLE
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

/// `group_pending_tick`: expires pending invites, retries or expires outstanding group fan-outs and
/// GCs the group buffers.
pub(super) async fn on_group_pending<T: Transport>(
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
    // GROUP-FS F4: prune expired pending-invites (TTL=1h).
    // For each expired one we emit GroupMemberInviteFailed —
    // the UI draws "could not invite X".
    let now_ms = clock.unix_ms_i64();
    let expired = state.group_registry.gc_expired_pending(now_ms);
    for (member_source_hash, group_id) in expired {
        emit(
            events_tx,
            NodeEvent::GroupMemberInviteFailed {
                group_id,
                member_source_hash,
                reason: "pending-invite TTL expired".into(),
            },
        );
    }

    // GROUP-FS F6 S3: retry of outstanding fan-outs + expire +
    // GC of the buffer. Retry: for each outstanding one with last_sent_ms
    // ≥60 s ago — a lookup target_cred → state.path_table → a fan-out
    // retry (a mirror of the F6 S2 send path). Expire: outstanding
    // older than 1 h → GroupMemberInviteFailed{reason=ack-timeout}.
    let (retries, expired_fanouts) = state.group_registry.tick_outstanding(now_ms);
    // GROUP-BURST-SORTS-RECIPIENTS, the second site of the same class.
    // The retry sent a newcomer the Welcome, and the old members the Commit: the packet to the
    // addressee is one, but the lengths differ — the relay again read the role,
    // only by the second discriminator instead of the first. We assemble the retry
    // as the SAME single packet as the primary volley.
    //
    // The storage does not change here: the welcome, the commit and the newcomer's address
    // are taken from the retry queue. `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`:
    // the key is `(group_id, target_epoch)`, not group_id. The queue of one
    // group holds invitations of DIFFERENT epochs while nobody has acked;
    // by group_id the last Welcome survived among them, and with it went all
    // retries of the group — a foreign Welcome to the first newcomer, a Commit of another
    // epoch to an old member. One `add_member` gives one Welcome and one
    // Commit per epoch, so the pair by epoch is unambiguous. No pair —
    // there is nothing to sort: either only Commits remain (the newcomer
    // has already acked, or it is a Remove), or one Welcome (there are no old members).
    let retry_burst: std::collections::HashMap<(Vec<u8>, u64), RetryBurstParts> = retries
        .iter()
        .filter_map(|r| {
            let crate::group_session::FanoutKind::Welcome(w) = &r.kind else {
                return None;
            };
            let newcomer_dest = state
                .paths
                .path_table
                .destinations()
                .find_map(|(d, entry)| {
                    (entry.public_identity.sign_pub_bytes().as_slice() == r.target_cred.as_slice())
                        .then_some(*d)
                })?;
            let commit = retries.iter().find_map(|o| match &o.kind {
                crate::group_session::FanoutKind::Commit(c)
                    if o.group_id == r.group_id && o.target_epoch == r.target_epoch =>
                {
                    Some(c.clone())
                }
                _ => None,
            })?;
            // The caps of both halves: a single packet without one of them is
            // again two different packets, not one.
            if (w.len() as u64) > min_lxmf::MAX_WELCOME_CARRIED_BYTES
                || (commit.len() as u64) > min_lxmf::MAX_COMMIT_CARRIED_BYTES
            {
                return None;
            }
            // TASK-234: the forwarders come from this retry's own
            // recipients — a member that already acked gets no burst, so
            // naming it would name nobody.
            let mut joined: Vec<[u8; ADDRESS_LEN]> = Vec::new();
            let mut queued: Vec<[u8; ADDRESS_LEN]> = Vec::new();
            for o in retries.iter().filter(|o| {
                matches!(o.kind, crate::group_session::FanoutKind::Commit(_))
                    && o.group_id == r.group_id
                    && o.target_epoch == r.target_epoch
            }) {
                let Some(dest) = state
                    .paths
                    .path_table
                    .destinations()
                    .find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice()
                            == o.target_cred.as_slice())
                        .then_some(*d)
                    })
                else {
                    continue;
                };
                if state
                    .group_registry
                    .awaits_welcome_ack(&r.group_id, &o.target_cred)
                {
                    queued.push(dest);
                } else {
                    joined.push(dest);
                }
            }
            let forwarders = crate::welcome_forwarders::pick(&joined, &queued, &newcomer_dest);
            Some((
                (r.group_id.clone(), r.target_epoch),
                (w.clone(), commit, newcomer_dest, forwarders),
            ))
        })
        .collect();
    // GROUP-BURST-OVERFLOWS-RADIO-QUEUE: the same class of volley as the F6 S2
    // add-burst (`node.rs::dispatch_group_meta_fields`) — one packet to ALL
    // outstanding addressees of the tick at once, without a pause between them. The same
    // `GROUP_BURST_FANOUT_PACING` between iterations.
    for (i, retry) in retries.into_iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(GROUP_BURST_FANOUT_PACING).await;
        }
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = state
            .paths
            .path_table
            .destinations()
            .find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == retry.target_cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(&retry.target_cred),
                group = %hex::encode(&retry.group_id),
                "F6 S3 retry: no path for target — skip (the next tick will try again)",
            );
            continue;
        };
        // GROUP-WIRE-NO-SIZE-GATE: repeating the send of a
        // field that `encode_payload` will cut by the
        // cap means putting an empty meta-LXMF on the air each tick. We skip it and say so.
        // (the skip is reported).
        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: the role change from the invitation is told by the
        // burst key only through the guard of its epoch — without this
        // filter the role repeat would rest on the choice of that guard.
        let burst_parts = retry
            .kind
            .rides_the_add_burst()
            .then(|| retry_burst.get(&(retry.group_id.clone(), retry.target_epoch)))
            .flatten();
        let built = if let Some((w, c, target, forwarders)) = burst_parts {
            min_lxmf::build_mls_add_burst(
                me,
                dest_hash,
                clock.unix_ms_i64() as f64 / 1000.0,
                target,
                w,
                &retry.group_id,
                c,
                forwarders,
            )
        } else {
            match &retry.kind {
                // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the retry sends the
                // stored Welcome bytes as they are; the owner binding
                // inside them names the owner, so nothing is re-signed.
                //
                // `GROUP-SIZE-CEILING-IS-SILENT`: here stood two
                // own length checks against `MAX_*_BYTES` — a copy of a rule
                // that now belongs to the assembler. Removed: the assembler
                // answers with the same refusal, only with the length, cap and a
                // counter, and the retry is still skipped.
                crate::group_session::FanoutKind::Welcome(w) => min_lxmf::build_mls_welcome(
                    me,
                    dest_hash,
                    clock.unix_ms_i64() as f64 / 1000.0,
                    w,
                ),
                crate::group_session::FanoutKind::Commit(c) => min_lxmf::build_mls_commit(
                    me,
                    dest_hash,
                    clock.unix_ms_i64() as f64 / 1000.0,
                    c,
                ),
            }
        };
        let signed_lxmf = match built {
            Ok(w) => w,
            Err(e) => {
                crate::node::note_group_meta_refused(events_tx, &retry.group_id, &dest_hash, e);
                continue;
            }
        };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&retry.group_id),
            kind = match retry.kind {
                crate::group_session::FanoutKind::Welcome(_) => "welcome",
                crate::group_session::FanoutKind::Commit(_) => "commit",
            },
            "F6 S3 retry: fan-out repeat",
        );
    }
    for expired in expired_fanouts {
        // target_cred stores the sign_pub of the new members — for the UI
        // mapping onto dest_hash we use state.path_table. If
        // the path has vanished → we send an all-zero dest (the UI draws it as
        // "unknown", which is honest: we do not know exactly whom).
        let member_source_hash: [u8; ADDRESS_LEN] = state
            .paths
            .path_table
            .destinations()
            .find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice()
                    == expired.target_cred.as_slice())
                .then_some(*d)
            })
            .unwrap_or([0u8; ADDRESS_LEN]);
        emit(
            events_tx,
            NodeEvent::GroupMemberInviteFailed {
                group_id: expired.group_id,
                member_source_hash,
                reason: "commit-ack-timeout".into(),
            },
        );
    }
    let dropped = state.group_registry.gc_expired_buffered(now_ms);
    // TASK-220: no Commit came for what expired; its carriers hear it.
    super::send_group_nacks(
        clock,
        events_tx,
        me,
        transport,
        &state.paths.path_table,
        &mut state.group_registry,
        &mut state.holds.blocked_sends,
        &mut state.store,
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resources.resource_links,
            &mut state.pairs,
        ),
    )
    .await;
    let held_expired = state.group_registry.expire_held_catchups(now_ms);
    if let Some(sink) = events_tx.as_ref() {
        sink.note_group_catchup_held_expired_ttl(held_expired);
    }
    if dropped > 0 {
        tracing::debug!(
            dropped,
            "GROUP-FS F6 S3: gc_expired_buffered dropped stale cts",
        );
    }
    // `WELCOME-DEDUP-GC-NEVER-CALLED`: the cleaner of the dedup window of
    // Welcomes existed, but from production it was never called once —
    // the map grew for the whole life of the process and went in full
    // into the sealed blob `group_prejoin` on each write-through.
    let dedup_dropped = state.group_registry.gc_expired_welcome_dedup(now_ms);
    if dedup_dropped > 0 {
        tracing::debug!(
            dropped = dedup_dropped,
            "GROUP-FS F6 S4: gc_expired_welcome_dedup dropped stale records",
        );
    }
    // `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: the same cleanup for unfinished
    // group-meta fragments — otherwise the buffer lives until the next incoming
    // fragment (which may never come) instead of the periodic tick.
    let frag_dropped = state.group_registry.gc_expired_frag_bufs(now_ms);
    if frag_dropped > 0 {
        tracing::debug!(
            dropped = frag_dropped,
            "GROUP-META-FRAG-BUFS-NEVER-EXPIRE: gc_expired_frag_bufs dropped stale slices",
        );
    }
}

/// `BOOT-SYNC-FAILURE-NEVER-RETRIED` / `PROP-SYNC-PASS-CAP`: start an owed
/// mailbox sync once its pause is over (`crate::sync_debt`).
///
/// Rides `path_retry_tick` rather than a timer of its own. Ready means no sync
/// is running and the node's path is known: without a path the retry would
/// only report `NoNode`, and the path's return starts a sync by itself.
pub(super) async fn on_sync_debt<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        config,
        my_lxmf_dest,
        events_tx,
        ..
    } = *env;
    let ready = !state.client_legs.is_syncing()
        && state.propagation.sync_links.is_empty()
        && config
            .propagation
            .node_dest()
            .is_some_and(|node| state.paths.path_table.get(&node).is_some());
    if !state
        .propagation
        .sync_debt
        .poll(tokio::time::Instant::now(), ready)
    {
        return;
    }
    info!("BOOT-SYNC: the last mailbox sync did not finish — retrying");
    begin_propagation_sync(
        clock,
        my_lxmf_dest,
        &config.propagation,
        transport,
        events_tx,
        state,
    )
    .await;
}
