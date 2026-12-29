// SPDX-License-Identifier: Apache-2.0
//! Handlers for the periodic timer arms of `node_loop`'s `select!`.
//!
//! Moved out of `node.rs` verbatim (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The
//! timers themselves stay in `node_loop`; each function here is one tick's body.

use super::*;
use crate::link::pq::LinkPqFailure;

/// `path_gc_tick`: evicts path-table entries older than `path_ttl`, a
/// rendezvous address's older than its period (TASK-600).
pub(super) fn on_path_gc(clock: Clock, path_ttl: Duration, state: &mut NodeLoopState) {
    // TASK-600: a rendezvous address's path lives one period.
    let evicted = state.paths.path_table.gc_with(clock.now(), |dest, entry| {
        crate::rendezvous::path_ttl(dest, entry, path_ttl)
    });
    if evicted > 0 {
        info!(
            evicted,
            remaining = state.paths.path_table.len(),
            "path-table GC: evicted stale entries"
        );
    }
}

/// `ephemeral_tick`: purges expired disappearing messages.
///
/// TASK-520: each received one the sweep erased is announced
/// (`MessageExpired`, reliable lane), so the UI takes its text out of the
/// notification. The list comes from the sweep's own transaction: a failed
/// sweep erases nothing and the next tick tells them.
pub(super) fn on_ephemeral(clock: Clock, tx: &Option<EventSink>, state: &mut NodeLoopState) {
    match state.store.purge_expired_received(clock.unix_ms_i64()) {
        Ok((n, expired)) if n > 0 => {
            tracing::debug!(purged = n, "MSGR-EPHEMERAL sweep");
            announce_expired(tx, expired);
        }
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral purge failed"),
    }
    held_edits_gc(clock, state);
    tombstones_gc(clock, state);
}

/// TASK-520: one `MessageExpired` per received message an ephemeral sweep
/// erased — by the tick and by the on-open sweep.
pub(super) fn announce_expired(tx: &Option<EventSink>, expired: Vec<([u8; ADDRESS_LEN], f64)>) {
    for (peer_hash, target_ts_f64) in expired {
        emit(
            tx,
            NodeEvent::MessageExpired {
                peer_hash,
                target_ts_f64,
            },
        );
    }
}

/// TASK-436: edits held for messages that did not come, past their time or
/// over the cap; TASK-836: reactions too. Runs with the ephemeral and the retention sweeps, on the
/// clock the edits were held by.
fn held_edits_gc(clock: Clock, state: &mut NodeLoopState) {
    match state.store.held_edits_gc(clock.unix_ms_i64()) {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "held edits GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "held_edits_gc failed"),
    }
    // TASK-836: reactions are held the same way, under the same bounds.
    match state.store.held_reactions_gc(clock.unix_ms_i64()) {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "held reactions GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "held_reactions_gc failed"),
    }
}

/// TASK-639: tombstones of peers' messages, settled past their time or over
/// the cap. Runs with [`held_edits_gc`].
fn tombstones_gc(clock: Clock, state: &mut NodeLoopState) {
    match state.store.tombstones_gc(clock.unix_ms_i64()) {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "tombstones GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "tombstones_gc failed"),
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
    if let Err(e) = state.nonce_tracker.persist_pending(&mut state.store) {
        warn!(error = %e, "nonce_journal append_batch failed, kept for the next tick");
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
    // TASK-448: a 1:1 session the unlocked store refused is written here.
    state
        .ratchet_registry
        .persist_unsaved_on_tick(&mut state.store);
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
            crate::link::state::TickAction::SendKeepalive { link_id } => {
                // RNS-2: initiator-side keepalive probe (0xFF).
                // The peer responder answers echo 0xFE → our
                // last_inbound is refreshed; a dead peer stays silent
                // → STALE → teardown. Mirror Link.py:846-851.
                let Some(key) = state.link_registry.derived_key(&link_id) else {
                    continue;
                };
                let pkt = crate::link::state::build_keepalive_packet(link_id, &key);
                let _ = transport.broadcast(pkt.to_bytes()).await;
                state
                    .link_registry
                    .note_keepalive_sent(&link_id, clock.now());
                tracing::debug!(link_id = %hex::encode(link_id), "keepalive probe sent");
            }
            crate::link::state::TickAction::SendTeardown {
                link_id,
                derived_key,
                dir,
            } => {
                let pkt = crate::link::state::build_linkclose_packet(link_id, &derived_key, dir);
                info!(link_id = %hex::encode(link_id), "Link STALE → teardown");
                let _ = transport.broadcast(pkt.to_bytes()).await;
                super::file_pull::end_on_stale(&link_id, events_tx, state);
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
    // TASK-22: the Channels' retry deadlines ride the same watchdog.
    for tick in state.link_registry.channel_tick(clock.now()) {
        for pkt in tick.packets {
            let _ = transport.broadcast(pkt.to_bytes()).await;
        }
        for event in tick.events {
            tracing::debug!(link_id = %hex::encode(tick.link_id), ?event, "channel");
        }
        // TASK-682: the Channel gave its Link up; the registry closed it.
        if let Some(pkt) = tick.teardown {
            info!(link_id = %hex::encode(tick.link_id), "channel retries exhausted → Link teardown");
            let _ = transport.broadcast(pkt.to_bytes()).await;
            // The peer stopped answering, as on STALE: a pull on it resumes.
            super::file_pull::end_on_stale(&tick.link_id, events_tx, state);
            forget_link_satellites(
                &tick.link_id,
                &mut state.resources.resource_links,
                &mut state.resources.resource_budget,
                &mut state.bundles.bundle_served,
                &mut state.propagation.sync_links,
                &mut state.resources.tracked_uploads,
                &mut state.ratchet_registry,
                &mut state.link_pq,
                &state.store,
                events_tx,
                "CHANNEL",
            );
        }
    }
    close_pair_links_past_their_period(clock, events_tx, transport, state).await;
}

/// TASK-600: a Link on a pair's rendezvous address lives no longer than the
/// period of its address: past it the Link's id would tie the pair's
/// periods together on the air. It closes at the period's end, or as soon
/// after as nothing is under way on it (decision 2026-11-27); the
/// next send raises a new one on the new period's address.
///
/// TASK-849 (decision 2026-12-20): "at the end" is
/// [`SPEAK_AHEAD_SECS`] before it, when the node starts speaking the next
/// period's addresses: a Link closed at the end itself put its
/// `LINKCLOSE` on the air after it, the one frame that tied the periods.
/// A Link carrying a Resource still crosses and closes after it.
///
/// [`SPEAK_AHEAD_SECS`]: crate::rendezvous::SPEAK_AHEAD_SECS
async fn close_pair_links_past_their_period<T: Transport>(
    clock: Clock,
    events_tx: &Option<EventSink>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let now = clock.now();
    let now_unix = clock.unix_secs_f64();
    for (link_id, period, dialled) in state.link_registry.pair_links_unscheduled() {
        // TASK-871: the period is of the clock of the address's owner. A
        // period out of that clock's reach (the owner's clock is not known
        // yet, or the address is the one no clock reaches) says nothing of
        // when to close: the Link then ends with this node's own period.
        let owner_secs = dialled.map_or(clock.unix_secs(), |peer| state.rendezvous.clock_of(&peer));
        let (period, now_unix) =
            if min_crypto::rendezvous::listened_periods(owner_secs).contains(&period) {
                let ahead = owner_secs as f64 - clock.unix_secs() as f64;
                (period, now_unix + ahead)
            } else {
                (
                    crate::rendezvous::speaking_period(clock.unix_secs()),
                    now_unix,
                )
            };
        let end_unix = (period + 1)
            .saturating_mul(min_crypto::rendezvous::RENDEZVOUS_PERIOD_SECS)
            .saturating_sub(crate::rendezvous::SPEAK_AHEAD_SECS) as f64;
        let end = now + Duration::from_secs_f64((end_unix - now_unix).max(0.0));
        state.link_registry.ends_with_period(link_id, end);
    }
    for link_id in state.link_registry.period_ended(now) {
        if !link_resource_context_is_idle(&state.resources.resource_links, &link_id) {
            continue;
        }
        let Some(session) = state.link_registry.close(&link_id) else {
            continue;
        };
        let pkt = crate::link::state::build_linkclose_packet(
            link_id,
            &session.derived_key,
            session.role.tx_dir(),
        );
        info!(link_id = %hex::encode(link_id), "pair Link closed at the end of its period");
        let _ = transport.broadcast(pkt.to_bytes()).await;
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
            "PERIOD",
        );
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
    // arrive, or whose own unanswered one failed to leave (TASK-378); they
    // fail after the loop, which holds the context map.
    let mut upgrade_failed: Vec<([u8; 16], LinkPqFailure)> = Vec::new();
    // TASK-766: the Links in the order they were made, not the map's: the
    // re-requests of one tick go out in an order that holds from run to run.
    let mut links: Vec<_> = state.resources.resource_links.iter_mut().collect();
    links.sort_unstable_by_key(|(_, rctx)| rctx.created());
    for (link_id, rctx) in links {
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
        if let Some(reason) = rt.upgrade_failure() {
            upgrade_failed.push((*link_id, reason));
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
                SendFailReason::PeerSilent,
            );
        }
    }
    // A reconciliation "instead of hope": the budget's `level` against the actual
    // sum. A mismatch ⇒ `drift += 1` and a correction to the fact.
    state.resources.resource_budget.reconcile(declared_all);
    if let Some(sink) = &events_tx {
        sink.note_resource_budget_drift(state.resources.resource_budget.drift());
    }
    super::pq_upgrade::on_tick(upgrade_failed, clock, transport, events_tx, state).await;
}

/// `resource_rx_check_tick` (TASK-437): the receivers' half of
/// [`on_resource_watchdog`], between its 1 s ticks — re-REQs on part
/// timeout and the receivers that gave up, counted the same way.
pub(super) async fn on_resource_rx_check<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let res_now = env.clock.unix_secs_f64();
    // TASK-766: the Links in the order they were made, not the map's: the
    // re-requests of one tick go out in an order that holds from run to run.
    let mut links: Vec<_> = state.resources.resource_links.iter_mut().collect();
    links.sort_unstable_by_key(|(_, rctx)| rctx.created());
    for (link_id, rctx) in links {
        let declared_before = rctx.incoming_declared_bytes();
        let rt = rctx.tick_incoming(res_now);
        state
            .resources
            .resource_budget
            .apply_delta(rctx.incoming_declared_bytes() as i64 - declared_before as i64);
        if let Some(sink) = &env.events_tx {
            sink.note_resource_retransmits(rt.sends.len() as u64);
            sink.note_resource_arq(rt.timeout_requests, 0, rt.gave_up);
        }
        for (ctx, payload) in rt.sends {
            let pkt = DataPacket::new_for_link(*link_id, payload, ctx);
            transport.broadcast(pkt.to_bytes()).await;
        }
    }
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
    held_edits_gc(clock, state);
    tombstones_gc(clock, state);
}

/// `proof_gc_tick`, second half (TASK-331): a sealed file goes once no live
/// message names it. Runs after [`on_proof_gc`], so the rows its message GCs
/// removed free their files in the same tick. Unlinking a gigabyte and
/// sweeping the directory are file I/O, so the store goes to a blocking
/// thread. Wall-clock axis, as `file_insert` writes it (see `prekey_wanted_gc`).
///
/// TASK-338: then the keep-files period drops the content of unpinned files
/// held longer than it; TASK-813: received ones only (`DropScope::HeldSince`).
///
/// TASK-336: and a propagation node lets go of the files it held for
/// recipients past their TTL or an hour after they were served, on the
/// `clock` axis it dates them by (`super::pn_files`).
pub(super) async fn on_files_gc(
    clock: Clock,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let store = std::mem::take(&mut state.store);
    let limits = state.device.file_limits;
    let pn_now = clock.unix_ms_i64();
    let (store, result, kept, pn) = crate::blocking::join(crate::blocking::spawn(move || {
        let now = min_store::now_ms();
        let result = store.files_gc(now);
        let pn = store.pn_files_gc(
            pn_now,
            crate::pn_files::PN_FILE_TTL.as_millis() as i64,
            crate::pn_files::PN_FILE_AFTER_SERVED.as_millis() as i64,
            crate::pn_files::PN_FILE_STALLED.as_millis() as i64,
        );
        let kept = limits.keep_cutoff_ms(now).map(|cutoff| {
            store.files_drop(
                min_store::files::DropScope::HeldSince(cutoff),
                None,
                limits.hold_cutoff_ms(now),
                now,
            )
        });
        (store, result, kept, pn)
    }))
    .await;
    state.store = store;
    match pn {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "TASK-336: held files GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "TASK-336: held files GC failed"),
    }
    match result {
        Ok(n) if n > 0 => tracing::debug!(removed = n, "files GC"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "files GC failed"),
    }
    match kept {
        Some(Ok(freed)) if freed.files > 0 => {
            tracing::debug!(
                files = freed.files,
                bytes = freed.bytes,
                "keep-files period"
            );
            // TASK-492 (3): a bubble's live "downloaded" no longer stands.
            emit(
                events_tx,
                NodeEvent::FilesDropped {
                    files: freed.files,
                    bytes: freed.bytes,
                },
            );
        }
        Some(Err(e)) => warn!(error = %e, "keep-files period failed"),
        _ => {}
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
    let (store, steps) = crate::blocking::join(crate::blocking::spawn(move || {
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
    raise_for_waiting_rows(needs_establish, me, transport, events_tx, state).await;
    // TASK-835: a pair bug-report request that waited goes once a path is
    // there, by whatever way it came (announce, path answer, a neighbour).
    // TASK-836: the owed service messages that are due.
    super::owed::on_tick(clock, me, transport, events_tx, state).await;
    // CB-9: and those owed long enough, to the storage node as well.
    super::owed::hand_off_to_node(
        clock,
        me,
        my_lxmf_dest,
        transport,
        events_tx,
        &config.propagation,
        state,
    )
    .await;
    refresh_rendezvous_seeks(clock, transport, state).await;
}

/// PKT-F19: a row waits and there is no session with its addressee — raise it
/// here. Previously a repeat establish was triggered only by the incoming
/// announce of the addressee, and it was wasted if it found a dead entry in
/// the registry not yet collected by the gc tick `Pending*`
/// (`start_initiator` → `AlreadyInFlight`). The condition is the same as on
/// the announce path, so as not to open a second handshake to the same peer.
async fn raise_for_waiting_rows<T: Transport>(
    needs_establish: Vec<[u8; ADDRESS_LEN]>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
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
            Seeker {
                rendezvous: &mut state.rendezvous,
                asked: &mut state.announce.neighbour_announces,
            },
        )
        .await;
    }
}

/// TASK-614: keep the search for each waiting contact alive at the relays.
/// The queue asks for a path only on a rung of its backoff, and past the
/// first quarter of an hour the rungs are longer than a relay remembers a
/// request, so a contact that came back behind a relay was told of nobody
/// looking for it until the next rung (measured: up to 35 minutes). A path
/// request is one packet and raises no Link by itself; its answer does
/// (`rendezvous_found`).
async fn refresh_rendezvous_seeks<T: Transport>(
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    if state.store.is_locked() && !state.device.background_resend {
        return;
    }
    let peers = match state
        .store
        .outbox_waiting_peers(super::RENDEZVOUS_SEEK_REFRESH_PEERS)
    {
        Ok(peers) => peers,
        Err(e) => {
            warn!(error = %e, "TASK-614: fetch of waiting peers failed");
            return;
        }
    };
    for peer in peers {
        let busy = state.ratchet_registry.is_established(&peer)
            || state
                .pending_ratchet_links
                .values()
                .any(|p| p.peer_dest_hash == peer);
        if busy || !state.rendezvous.has(&peer) {
            continue;
        }
        let seek = state.rendezvous.seek(&peer, super::RENDEZVOUS_SEEK_REFRESH);
        if let Some(crate::rendezvous::Seek::Ask(addr)) = seek {
            super::broadcast_path_request(addr, transport, &mut state.announce.neighbour_announces)
                .await;
            tracing::debug!(
                peer = %hex::encode(peer),
                "TASK-614: path request for a waiting contact repeated"
            );
        }
    }
    seek_owed_receipts(clock, transport, state).await;
}

/// TASK-592: ask for the contacts a service message is owed to (TASK-836:
/// any kind, not only receipts). A contact that was away no longer says by
/// an announce that it is back: the verified answer to this request is
/// that news, and sends what is owed (`recv_announce::on_announce`). Only
/// contacts with a row still on its ladder's timer are asked
/// ([`super::owed::peers_to_seek`]): one that never comes back is asked for
/// about an hour, then left to its own news.
///
/// Each owed contact is asked once per [`super::RENDEZVOUS_SEEK_REFRESH`],
/// and on the first outbox tick after a new direct neighbour connected (not
/// in the instant of the connect: up to one tick later, TASK-740) — it may be
/// the contact or the way to it. At most
/// [`super::RENDEZVOUS_SEEK_REFRESH_PEERS`] a pass. A pair with no secret is
/// left to its contact's announce, as before.
pub(super) async fn seek_owed_receipts<T: Transport>(
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    let peers = super::owed::peers_to_seek(&state.store, now_ms);
    if peers.is_empty() {
        return;
    }
    let delivery = &state.delivery;
    // The arrival itself is compared, not its time against the time of the
    // last pass: a neighbour that connects in the instant of a pass is
    // neither missed nor served twice, whichever the loop takes first.
    let came = delivery.neighbour_redrive_at;
    let new_neighbour = came.is_some() && came != delivery.owed_receipts_asked_at;
    // A request sent before the neighbour came never reached it. The
    // neighbour's arrival is itself paced
    // ([`super::delivery::NEIGHBOUR_REDRIVE_MIN_GAP`]), so a flapping
    // connection does not turn this into a flood.
    let in_flight = if new_neighbour {
        Duration::ZERO
    } else {
        super::RENDEZVOUS_SEEK_REFRESH
    };
    state.delivery.owed_receipts_asked_at = came;
    let mut asked = 0usize;
    for peer in peers {
        if asked >= super::RENDEZVOUS_SEEK_REFRESH_PEERS {
            break;
        }
        let Some(addr) = state.rendezvous.seek_for_news(&peer, in_flight) else {
            continue;
        };
        asked += 1;
        super::owed::note_sought(&state.store, &peer, now_ms);
        super::broadcast_path_request(addr, transport, &mut state.announce.neighbour_announces)
            .await;
        tracing::debug!(
            peer = %hex::encode(peer),
            "TASK-592: path request for a contact owed a receipt"
        );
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
                        reply_to: item.reply_to,
                        reply_quote: item.reply_quote,
                        attach: item.attach,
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
                state.rendezvous.mailbox_to(&dest).is_some(),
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
    // TASK-889: so is a short ACK wait that ran out.
    let wait_ran_out = state
        .delivery
        .ack_waits
        .take_due(tokio::time::Instant::now());
    if state.delivery.delivery_kick || wait_ran_out {
        state.delivery.delivery_kick = false;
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
        // TASK-894: the row whose Link lost its neighbour has no session now,
        // and its deadline moved on: the next slow tick would not see it due.
        raise_for_waiting_rows(needs_establish, me, transport, events_tx, state).await;
    }
    super::ratchet_link::give_up_silent_links(clock, me, transport, events_tx, state).await;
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
    if !config.announce.personal {
        // `UNLINK-1`: the measurement arm without a personal announce.
    } else if !state.announce.announce_limiter.can_send(now, bytes) {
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
        // TASK-395: a neighbour found from now on gets a card of its own.
        state.announce.neighbour_announces.note_broadcast();
        // TASK-464: the journal hears when the mesh around us empties or fills.
        if let Some(receivers) = state.announce.diag.broadcast(n) {
            tracing::info!(receivers = receivers as u64, "self-announce reach changed");
        }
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
        let pn_app_data = propagation_app_data(&config.propagation, identity_name, clock, me);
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
                    &mut state.rendezvous,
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
                &mut state.rendezvous,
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
            let crate::group::session::FanoutKind::Welcome(w) = &r.kind else {
                return None;
            };
            let (newcomer_dest, _) = member_delivery(&state.paths.path_table, &r.target_cred)?;
            let commit = retries.iter().find_map(|o| match &o.kind {
                crate::group::session::FanoutKind::Commit(c)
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
                matches!(o.kind, crate::group::session::FanoutKind::Commit(_))
                    && o.group_id == r.group_id
                    && o.target_epoch == r.target_epoch
            }) {
                let Some((dest, _)) = member_delivery(&state.paths.path_table, &o.target_cred)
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
        let resolved = member_delivery(&state.paths.path_table, &retry.target_cred);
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
                crate::group::session::FanoutKind::Welcome(w) => min_lxmf::build_mls_welcome(
                    me,
                    dest_hash,
                    clock.unix_ms_i64() as f64 / 1000.0,
                    w,
                ),
                crate::group::session::FanoutKind::Commit(c) => min_lxmf::build_mls_commit(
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
                &mut state.rendezvous,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&retry.group_id),
            kind = match retry.kind {
                crate::group::session::FanoutKind::Welcome(_) => "welcome",
                crate::group::session::FanoutKind::Commit(_) => "commit",
            },
            "F6 S3 retry: fan-out repeat",
        );
    }
    for expired in expired_fanouts {
        // target_cred stores the sign_pub of the new members — for the UI
        // mapping onto dest_hash we use state.path_table. If
        // the path has vanished → we send an all-zero dest (the UI draws it as
        // "unknown", which is honest: we do not know exactly whom).
        let member_source_hash: [u8; ADDRESS_LEN] =
            member_delivery(&state.paths.path_table, &expired.target_cred)
                .map_or([0u8; ADDRESS_LEN], |(dest, _)| dest);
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
            &mut state.rendezvous,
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
        && config.propagation.node_dest().is_some_and(|node| {
            state.paths.path_table.get(&node).is_some()
                // TASK-824: nor while the node's refusal holds.
                && !super::propagation::sync_held(&node, state)
        });
    if !state
        .propagation
        .sync_debt
        .poll(tokio::time::Instant::now(), ready)
    {
        return;
    }
    info!("BOOT-SYNC: a mailbox sync is due — the last one did not finish, a neighbour or a session came, or the online pull (TASK-761)");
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
