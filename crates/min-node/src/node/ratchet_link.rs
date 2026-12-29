// SPDX-License-Identifier: Apache-2.0
//! Ratchet links: link closure, prekey intents and the bookkeeping that ties a ratchet session to its link.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// A-S4c2-link-reuse (lifetime sync): the Link was evicted from the LinkRegistry
/// (local STALE teardown or the peer's LINKCLOSE), so synchronise the RatchetRegistry.
/// A pending handshake → an honest `SecureSessionFailed`; Established → a silent
/// detach (the persisted snapshot stays, and the next send re-establishes via the
/// restore-LR fast path: a `SecureSessionFailed` here would be a false error).
pub(super) fn note_ratchet_link_closed(
    ratchet_registry: &mut RatchetRegistry,
    link_id: &[u8; 16],
    events_tx: &Option<EventSink>,
) {
    use crate::ratchet_session::LinkClosedOutcome;
    match ratchet_registry.on_link_closed(link_id) {
        Some(LinkClosedOutcome::PendingAborted { dest_hash }) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: "Link torn down mid-handshake".into(),
                },
            );
        }
        Some(LinkClosedOutcome::EstablishedDetached { dest_hash }) => {
            info!(
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(link_id),
                "A-S4c2: Link died — Established session unbound (resume via restore-LR)"
            );
            emit(events_tx, NodeEvent::SecureSessionDetached { dest_hash });
        }
        None => {}
    }
}

/// `LINK-COUNT-UNCAPPED`: remove from the `node_loop` maps everything that lives
/// exactly as long as the Link itself.
///
/// `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`: whether the Link is empty enough
/// that the per-Link Resource context can be torn down.
///
/// It is asked at the proof of ONE transfer, where an unconditional `remove` used
/// to stand. Both halves are named explicitly:
///
/// · outgoing: [`ResourceLinkContext::has_pending_transfers`];
/// · untracked outgoing — [`ResourceLinkContext::has_outgoing`]: a handshake
///   stage or a bundle answer is in neither of the maps the first predicate
///   reads, and a tracked body proving first used to take the context with
///   the stage unfinished (`RESOURCE-IDLE-BLIND-TO-UNTRACKED`);
/// · incoming: [`ResourceLinkContext::incoming_count`], a **positive** discriminator:
///   the number of live receivers, not "there was no refusal".
///
/// ⚠️ The prediction of this function's author, "they will widen the first
/// predicate, and the second will become redundant but not false", **came true the
/// same day**: `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND` is closed, and
/// `has_pending_transfers` now itself asks `incoming_count() > 0`.
/// The second term is not removed from here on purpose: it remains the only place
/// where the condition is stated as a NUMBER of live receivers rather than as the
/// boolean answer of someone else's predicate, and it turns red if that predicate
/// is narrowed again. The earlier version of this doc block claimed that
/// `has_pending_transfers` "knows nothing at all about inbound": with the closure of
/// that line the claim became false and was withdrawn.
///
/// Returning `true` for a missing context means not "empty by default" but "there
/// is nothing left to tear down": the caller calls `remove` straight after this.
///
/// The budget is also closed as a side effect: teardown is possible only when
/// `incoming_count() == 0`, and `incoming_declared_bytes()` is the sum over the same
/// receiver map, so on this path it is zero and there is nothing to return. Returning
/// the live budget stays with `forget_link_satellites`, where the Link dies.
pub(super) fn link_resource_context_is_idle(
    resource_links: &HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    link_id: &[u8; min_packet::LINK_ID_LEN],
) -> bool {
    resource_links
        .get(link_id)
        .map(|c| !c.has_pending_transfers() && !c.has_outgoing() && c.incoming_count() == 0)
        .unwrap_or(true)
}

/// `RESOURCE-CONTEXT-GONE-ON-LIVE-LINK` (found by TASK-338): a context torn
/// down as idle by [`link_resource_context_is_idle`] leaves its Link alive,
/// and the peer may advertise another Resource on it later — a meta push, a
/// long reply. Without a context the advertisement fell through to "unknown
/// context, ignore", and the peer's Resource never arrived: measured in
/// `file_pull_e2e`, where the recipient's "downloaded" went over the secure
/// Link the sender had already used and proved its message on.
///
/// A new advertisement on an upgraded Link gets a fresh context, built as
/// [`super::pq_upgrade`]'s switch builds it. Only an upgraded Link: before
/// the upgrade its context carries the upgrade's gate, and a Link that
/// never had one is not this node's to give one. `true` when the Link now
/// has a context.
pub(super) fn revive_resource_context(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    state: &mut NodeLoopState,
) -> bool {
    if state.resources.resource_links.contains_key(link_id) {
        return true;
    }
    let Some(session) = state.link_registry.get(link_id) else {
        return false;
    };
    if !matches!(
        session.pq.security,
        crate::link::state::LinkSecurity::Upgraded(_)
    ) {
        return false;
    }
    let mut rctx =
        ResourceLinkContext::new(*session.derived_key, *link_id, session.role, session.mtu);
    rctx.set_rtt(state.link_registry.rtt(link_id));
    state.resources.resource_links.insert(*link_id, rctx);
    debug!(
        link_id = %hex::encode(link_id),
        "Resource context revived for a new advertisement on a live Link"
    );
    true
}

/// Satellites are created on EVERY established Link (`resource_links`, unconditionally
/// at establish; `bundle_served`, at the first bundle request; `sync_links`, on the
/// client leg of the sync), and have no lifetime of their own: their only collector
/// is the Link's death. Skipping even one map here means leaving a leak that nothing
/// will pick up: the watchdog walks `link_registry`, and a link_id evicted from there
/// does not exist for it.
/// That is exactly how `resource_links` leaked on LINKCLOSE: `registry.close` tore
/// down the session, the arm cleaned the neighbouring maps, and the Resource context
/// stayed hanging forever, one entry for each Link closed by the peer.
#[allow(clippy::too_many_arguments)]
pub(super) fn forget_link_satellites(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    resource_budget: &mut crate::resource_budget::GlobalRxBudget,
    bundle_served: &mut std::collections::HashSet<(
        [u8; min_packet::LINK_ID_LEN],
        [u8; ADDRESS_LEN],
        u8,
    )>,
    sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    ratchet_registry: &mut RatchetRegistry,
    link_pq: &mut crate::link::pq::LinkPqEngine,
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    reason: &str,
) {
    bundle_served.retain(|(l, _, _)| l != link_id);
    // `LINK-PQ-UPGRADE` §5.3 item 6: the stage crypto of an upgrade lives in
    // the engine's map, a satellite like the others. A Link that dies
    // mid-upgrade fails it; after the switch only M4 resends were left.
    // TASK-595: an offer of a pair secret is answered on its Link or not
    // at all; the next Link of the pair offers anew.
    link_pq.rekeys.retain(|_, offer| offer.link_id != *link_id);
    if let Some(flight) = link_pq.flights.remove(link_id) {
        if !flight.is_done() {
            pq_upgrade::report_failure(
                events_tx,
                flight.dest,
                Some(*link_id),
                crate::link::pq::LinkPqFailure::LinkClosed,
            );
        }
    }
    // `PKT-F10b-UPLOAD-REJECT-SILENT`: the binding "an upload is flying on this Link"
    // is a fifth satellite of the same class. On a dead Link the refusal will no
    // longer come, and the map has no lifetime of its own. It was set up in wave E
    // separately from the other four, so it was cleaned on only two of the five
    // death paths: exactly the leak the header of this function warns about.
    tracked_uploads.remove(link_id);
    if sync_links.remove(link_id).is_some() {
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::Failed {
                    reason: format!("Link to node died ({reason}) before reply"),
                },
            },
        );
    }
    if let Some(mut rctx) = resource_links.remove(link_id) {
        // `LINK-BUDGET-PRODUCT`: return the global budget held by this Link's incoming
        // Resources. The MOST dangerous spot of the slice: without this return an
        // attacker takes the budget 256 times, gets evicted 256 times, and the node
        // stays forever with an exhausted global budget and an empty map. The new
        // ceiling would become a permanent refusal at the cost of 256 packets of
        // 94 B. The return is here, not in `route`: eviction tears down the whole
        // context outside the sans-io path. The watchdog is `GlobalRxBudget::reconcile`
        // on the tick: a skipped return turns red as `drift`.
        resource_budget.release(rctx.incoming_declared_bytes());
        for (sid, oid) in rctx.drain_outgoing() {
            // PKT-F9: the queue row survives a Link drop, but it must not stay silent,
            // otherwise the send hangs in the UI as "in transit" forever.
            fail_upload_attempt(store, events_tx, oid, sid, SendFailReason::ConnectionLost);
        }
    }
    note_ratchet_link_closed(ratchet_registry, link_id, events_tx);
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): the `plain` of this stage is a handshake, and it
/// does not fit into one Link frame (`min_packet::mtu::LINK_MDU`). Kept separate from
/// the app body (`PKT-F12-mtu-policy`, tag `0xC5`): the tag and marker there differ.
pub(super) fn oversized_handshake_stage(wrapper_flags: u8, plain: &[u8]) -> bool {
    wrapper_flags & min_crypto::wrapper::flags::F_MLS_HANDSHAKE != 0
        && plain.len() > min_packet::mtu::LINK_MDU
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): send one `RatchetAction::SendOnLink`
/// as a raw frame if it fits, otherwise as a Resource over the already raised Link
/// (the same trick as `PKT-F12-mtu-policy` for the app body, tag `0xC6` instead of
/// `0xC5`). BUNDLE_REQUEST is preceded by an empty raw marker
/// (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`): the only stage for which the receiving side
/// has no `dest_for_link` yet (see `ratchet_session::accepts_resource_handshake`).
/// The common caller for the three production sites (`recv_link_proof.rs`,
/// `recv_data.rs`, `ticks.rs`): the decision "raw or as a Resource" lives in one place.
pub(super) async fn send_ratchet_stage<T: Transport>(
    transport: &T,
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    link_id: [u8; 16],
    dir: u8,
    wrapper_flags: u8,
    plain: &[u8],
    link_key: &[u8; 64],
) {
    if !oversized_handshake_stage(wrapper_flags, plain) {
        let wrapped = wrap_for_ratchet(plain, &link_id, dir, wrapper_flags, link_key);
        let pkt = DataPacket::new_for_link(link_id, wrapped, min_packet::CONTEXT_RATCHET);
        transport.broadcast(pkt.to_bytes()).await;
        return;
    }
    let wire = crate::ratchet_session::wrap_handshake_resource(plain);
    // TASK-788: the receive path answers a peer's copy with the stage it
    // already sent (a RESPONSE once the WELCOME's retransmit is due, while
    // the WELCOME Resource still crosses a slow hop); the tick skips such a
    // stage too (`path_retry.rs`). A second Resource of it would compete
    // with the first, whose own ARQ heals its holes.
    if resource_links
        .get_mut(&link_id)
        .is_some_and(|r| r.stage_in_flight_of(&wire))
    {
        debug!(
            link_id = %hex::encode(link_id),
            "TASK-788: handshake stage already in flight as a Resource — not sent again"
        );
        return;
    }
    if crate::ratchet_session::handshake_stage_needs_announce(plain) {
        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            dir,
            min_crypto::wrapper::flags::F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            link_key,
        );
        let marker_pkt = DataPacket::new_for_link(link_id, marker, min_packet::CONTEXT_RATCHET);
        transport.broadcast(marker_pkt.to_bytes()).await;
    }
    let Some(rctx) = resource_links.get_mut(&link_id) else {
        warn!(
            link_id = %hex::encode(link_id),
            "RELAY-DOES-NOT-CHECK-MTU: oversized handshake stage without Resource context on the \
                Link, drop"
        );
        return;
    };
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..3 {
        match rctx.start_send_stage(&wire, &random4(), &random4()) {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            Ok(None) => break,
            Err(e) if attempt < 2 => {
                warn!(error = %e, attempt, "RELAY-DOES-NOT-CHECK-MTU: handshake start_send collision, retry")
            }
            Err(e) => warn!(error = %e, "RELAY-DOES-NOT-CHECK-MTU: handshake start_send failed"),
        }
    }
    if let Some((ctx, payload)) = adv {
        let pkt = DataPacket::new_for_link(link_id, payload, ctx);
        transport.broadcast(pkt.to_bytes()).await;
    }
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R) / ANNOUNCE-A4: the common gate for the
/// single-packet (`on_ratchet_data`) and Resource-delivered (`on_resource_data`)
/// handshake receives. The `link_id` may have just received a fresh binding
/// (`dest_for_link`): if the PQ identity of this peer is not yet verified, remove
/// the just-created `PendingResponder` and fetch the bundle instead of answering
/// with RESPONSE_AND_KP. `drop_pending_responder` is the single self-gate: for
/// PendingInitiator/Established it is `false`, so the call is safe after ANY stage,
/// not only BUNDLE_REQUEST. `true` ⇒ the caller must discard the actions of the
/// parse it has just finished (the record they refer to no longer exists).
pub(super) async fn announce_a4_gate<T: Transport>(
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let Some(peer) = state.ratchet_registry.dest_for_link(&link_id) else {
        return false;
    };
    // TASK-365: this Link's upgrade already proved the peer. A core-only row
    // from an announce that landed after M3 must not throw the
    // `PendingResponder` away: the initiator's next stage would find none.
    if state
        .link_registry
        .verified_peer(&link_id)
        .is_some_and(|p| p.address == peer)
    {
        return false;
    }
    let PqReadiness::NeedsBundle(core) = pq_readiness(&peer, &state.paths.path_table, &state.store)
    else {
        return false;
    };
    if !state.ratchet_registry.drop_pending_responder(&peer) {
        return false;
    }
    info!(
        peer = %hex::encode(peer),
        "A4: handshake from an unverified identity — its PQ bundle first"
    );
    // The peer is alive and has just written: the Link must not go stale because we
    // deferred the answer.
    state.link_registry.note_inbound(&link_id, clock.now());
    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
    initiate_bundle_pull(
        peer,
        core,
        PqBundleWant::Verify,
        noted,
        transport,
        &state.bundles.bundle_relay,
        &mut state.bundles.bundle_pulls,
        &mut state.rendezvous,
        events_tx,
    )
    .await;
    true
}

/// Apply the actions returned from parsing a ratchet message (single-packet OR
/// Resource-delivered, `RELAY-DOES-NOT-CHECK-MTU` R): the common tail of
/// `on_ratchet_data` and the handshake branch of `on_resource_data`. `rhash_hex` is
/// meaningful only for a completed Resource receive (progress attribution in
/// `ingest_secure_app_body`); `None` for the single-packet path.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_ratchet_actions<T: Transport>(
    actions: Vec<RatchetAction>,
    my_dir: u8,
    link_key: &[u8; 64],
    rhash_hex: Option<String>,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let mut pending_acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])> = Vec::new();
    for a in actions {
        match a {
            RatchetAction::SendOnLink {
                link_id: lid,
                wrapper_flags,
                plain,
            } => {
                send_ratchet_stage(
                    transport,
                    &mut state.resources.resource_links,
                    lid,
                    my_dir,
                    wrapper_flags,
                    &plain,
                    link_key,
                )
                .await;
            }
            RatchetAction::Established { dest_hash, role } => {
                // MSGR-DELIVERY (SIM-FIND-8): the session with the peer was established
                // AGAIN ⇒ the saved frames were made with the previous ratchet and belong
                // to the past MLS epoch: the recipient will reject them ("Wrong Epoch").
                // We reset them so that the delivery tick re-encrypts the row with the
                // current session.
                if let Err(e) = state.store.outbox_clear_retry_frames(dest_hash) {
                    warn!(error = %e,
                        "MSGR-DELIVERY: frame reset after establish failed");
                }
                // PKT-F19: this peer's rows are sendable again: lift the backoff
                // and push them through with the nearest flush tick.
                redrive_after_session_up(&state.store, dest_hash, clock.unix_ms_i64());
                state.delivery.node_letters.note_session_up(dest_hash);
                // TASK-712: a new session, not the restore a relink waits for.
                state.delivery.relinked_from.remove(&dest_hash);
                state.delivery.delivery_kick = true;
                emit(
                    events_tx,
                    NodeEvent::SecureSessionEstablished { dest_hash, role },
                );
            }
            RatchetAction::Failed { dest_hash, reason } => {
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed { dest_hash, reason },
                );
            }
            RatchetAction::DecryptedApp {
                dest_hash: peer_dest,
                plaintext,
            } => {
                // A single packet has no proof to withhold; a refusal only
                // keeps the ACK back (TASK-299).
                ingest_secure_app_body(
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
            }
            RatchetAction::DesyncDetected {
                dest_hash,
                peer_credential_pk,
                own_epoch,
                peer_epoch,
            } => emit_session_desync(
                events_tx,
                dest_hash,
                peer_credential_pk,
                own_epoch,
                peer_epoch,
            ),
            RatchetAction::StaleSender { dest_hash } => {
                start_over_with_stale_sender(dest_hash, me, transport, events_tx, state).await;
            }
            RatchetAction::DeliveryAcks {
                dest_hash,
                msg_hashes,
            } => {
                for msg_hash in msg_hashes {
                    let row =
                        apply_incoming_delivery_ack(events_tx, &state.store, dest_hash, msg_hash);
                    if let Some(row) = row {
                        let now = tokio::time::Instant::now();
                        state.delivery.ack_waits.acked(row, dest_hash, now);
                    }
                }
            }
        }
    }
    queue_delivery_acks(&mut state.delivery, pending_acks);
}

/// A-S4c2: the common seam for "bring up a direct Link under the PQXDH→MLS handshake".
/// Called from `EstablishSecureSession` (HIT) and from the MISS resume (after the path
/// resolution on `AnnounceReceived`). On an error, `start_initiator` emits
/// `SecureSessionFailed`. A mirror of the R4b-integ HIT large-attach initiator.
#[allow(clippy::too_many_arguments)]
pub(super) async fn initiate_ratchet_link<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: PublicIdentity,
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    events_tx: &Option<EventSink>,
    // `&mut` (not `&`): Store is not Sync (RefCell), so `&Store` is !Send and the
    // future would be !Send at an await inside node_loop. `&mut Store` is Send (Store: Send).
    store: &mut min_store::Store,
    allow_restore: bool,
    // `PKT-F16`: a fresh RAM table of paths, for the distance to the addressee
    // (`link::budget::hops_to`) and for its key (§16.5 D5).
    path_table: &PathTable,
    client_legs: &crate::client_channel::ClientLegs,
    // TASK-598: the rendezvous address the LR goes to and the key its LP is
    // signed with. `dest_hash` stays the peer's identity address: sessions
    // are keyed by it and the Link's upgrade binds it, off the wire.
    via: Option<crate::rendezvous::Found>,
    // TASK-604: what the Link asked on `via` mixes into its key.
    pair_psk: Option<min_crypto::rendezvous::RendezvousLinkPsk>,
) {
    let (link_dest, link_key) = match via {
        Some(found) => (found.addr, found.key),
        None => (dest_hash, recipient_pub.to_bytes()),
    };
    // §16.5 D5: past its LP the attempt waits for its upgrade in
    // `client_legs`, where the callers' «LR in flight» checks do not look. A
    // second LR here would be a second handshake to the same peer, and the
    // SIM-FIND-9 sweep below would take the first one's `PendingInitiator`
    // for an orphan.
    if client_legs.chat_in_flight(&dest_hash) {
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            "LINK-PQ-DELIVERY-LEGS: chat Link already upgrading — no second LR"
        );
        return;
    }
    // §16.5 D5: the chat's Link carries nothing before its upgrade, so the
    // key of the peer's `lxmf.delivery` is checked before the LR — a refused
    // attempt sends nothing.
    let key = match pq_upgrade::responder_facts(
        &dest_hash,
        crate::link::pq::PqLeg::Delivery,
        path_table,
        store,
    ) {
        Ok(facts) => facts.into_key(),
        Err(reason) => {
            pq_upgrade::report_failure(events_tx, Some(dest_hash), None, reason);
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: format!("PQ upgrade impossible: {reason:?}"),
                },
            );
            return;
        }
    };
    let hops = crate::link::budget::hops_to(&link_dest, Some(path_table), Some(&*store));
    let lp_wait = crate::link::budget::link_proof_wait(RATCHET_LINK_TTL_BASE, hops);
    // A-S1 S3c: if a persisted MLS session with the peer exists, try a resume without
    // a BUNDLE, via restore-LR (epoch + fingerprint marker). The responder looks for
    // a match through `resolve_restore_marker`; no match ⇒ a refusal LP ⇒ the
    // BUNDLE runs on that Link at once (TASK-469, `recv_link_proof`). Only a peer
    // without the refusal (or a lost answer) leaves the RATCHET_LINK_TTL to fall
    // back to vanilla (allow_restore=false). A locked
    // store or a broken snapshot ⇒ silently vanilla. We do NOT call start_initiator
    // in restore mode (the BUNDLE handshake is not used; on the LP the
    // `restore_established`).
    if allow_restore {
        if let Ok(Some(row)) = store.mls_state_load(&dest_hash).inspect_err(
            |e| warn!(error = %e, "restore-LR: mls_state unreadable, vanilla handshake"),
        ) {
            // Session (!Send): drop it right after extracting the fingerprint, otherwise
            // holding it across transport.broadcast().await would make the future !Send.
            let fp_opt = min_ratchet::Session::from_snapshot(&row.blob)
                .ok()
                .map(|s| s.state_fingerprint());
            if let Some(fp) = fp_opt {
                let mut built =
                    crate::link::initiator::build_restore_link_request(link_dest, link_key, fp);
                built.pending.dest_hash = dest_hash;
                built.pending.pair_psk = pair_psk;
                let expected_link_id = built.pending.expected_link_id;
                let lr_wire = built.lr.to_bytes();
                transport.broadcast(lr_wire.clone()).await;
                let sent_at = tokio::time::Instant::now();
                pending_ratchet_links.insert(
                    expected_link_id,
                    PendingRatchetLink {
                        pending: built.pending,
                        peer_dest_hash: dest_hash,
                        created_at: sent_at,
                        restore: Some(crate::client_channel::RatchetResume {
                            blob: row.blob,
                            version: row.version,
                        }),
                        key,
                        lr_wire,
                        last_lr_sent: sent_at,
                        attempts: 0,
                        lp_wait,
                        via,
                    },
                );
                info!(
                    dest = %hex::encode(dest_hash),
                    link_id = %hex::encode(expected_link_id),
                    epoch = fp.epoch,
                    hops = ?hops,
                    lp_wait_s = lp_wait.as_secs(),
                    "A-S1 S3c: secure session → restore-Link initiated (resume on match)"
                );
                return;
            }
        }
    }
    // Vanilla path: fresh BUNDLE handshake.
    // SIM-FIND-9: if the previous LR died by TTL (there is no pending_ratchet_links
    // entry for this dest), its pre-LP PendingInitiator in the registry is an orphan
    // (no one left to process the LP) and only blocks start_initiator until the 30 s GC.
    // We remove it.
    let lr_in_flight = pending_ratchet_links
        .values()
        .any(|p| p.peer_dest_hash == dest_hash);
    if !lr_in_flight && ratchet_registry.clear_orphaned_initiator(&dest_hash) {
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            "SIM-FIND-9: orphaned PendingInitiator removed (LR died by TTL)"
        );
    }
    match ratchet_registry.start_initiator(dest_hash, me) {
        Ok(crate::ratchet_session::StartInitiator::Started) => {}
        Ok(crate::ratchet_session::StartInitiator::AlreadyInFlight) => {
            // ANNOUNCE-A5: not a refusal but "already coming up". A second LR here
            // would mean a second handshake to the same peer.
            tracing::debug!(
                dest = %hex::encode(dest_hash),
                "handshake already in flight — repeated establish skipped"
            );
            return;
        }
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: format!("start_initiator: {e}"),
                },
            );
            return;
        }
    }
    let mut built_lr = crate::link::initiator::build_direct_link_request(link_dest, link_key);
    built_lr.pending.dest_hash = dest_hash;
    built_lr.pending.pair_psk = pair_psk;
    let expected_link_id = built_lr.pending.expected_link_id;
    let lr_wire = built_lr.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let sent_at = tokio::time::Instant::now();
    pending_ratchet_links.insert(
        expected_link_id,
        PendingRatchetLink {
            pending: built_lr.pending,
            peer_dest_hash: dest_hash,
            created_at: sent_at,
            restore: None,
            key,
            lr_wire,
            last_lr_sent: sent_at,
            attempts: 0,
            lp_wait,
            via,
        },
    );
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(expected_link_id),
        hops = ?hops,
        lp_wait_s = lp_wait.as_secs(),
        rendezvous = via.is_some(),
        "A-S4c2: secure session → direct-Link initiated"
    );
}

/// ANNOUNCE-A3b: raise a classic Link for the peer's PQ-bundle fetch.
///
/// A map separate from `pending_ratchet_links`: the post-LP action is different: not a
/// handshake but a request and a wait for the reply.
///
/// The classic Link is sufficient here and creates no chicken-and-egg problem: it
/// rests on X25519 + Ed25519, and ML-DSA is not needed on this path.
/// That is exactly why the bundle can be pulled from a peer about whom ONLY the
/// core keys are known.
/// `BUNDLE-B-LAZY-PULL`: proof that the intent for this peer is already recorded in
/// the Store. Only [`note_prekey_intent`] can construct it, so a new pull site
/// physically cannot "forget" to answer the question "why are we pulling": the type
/// will not compile.
#[derive(Debug, Clone, Copy)]
pub(super) struct IntentNoted(pub(super) PullIntent);

/// Record the intent before a bundle pull. **Synchronous, and before any `.await`:**
/// `min_store::Store` is not `Sync`, and a reference to it living across a wait point
/// would make the whole `node_loop` !Send.
///
/// The mark is set BEFORE the idempotent exit of [`initiate_bundle_pull`]: otherwise
/// "already pulling for the signature check" would consume the intent "now I write to
/// him myself", and part B would never arrive.
#[must_use]
pub(super) fn note_prekey_intent(
    store: &min_store::Store,
    dest_hash: [u8; ADDRESS_LEN],
    intent: PullIntent,
) -> IntentNoted {
    if intent == PullIntent::ToSend {
        if let Err(e) = store.prekey_wanted_mark(dest_hash, min_store::now_ms()) {
            warn!(
                dest = %hex::encode(dest_hash),
                error = %e,
                "BUNDLE-B-LAZY-PULL: intent not saved (locked store?) — part B will arrive at \
                    the next meeting"
            );
        }
    }
    IntentNoted(intent)
}

/// TASK-654: the BLE neighbour `gone` that `links` went through left. A
/// secure session whose Link ran through it, to a peer farther than that
/// neighbour, is stranded: the relay drops what it kept under the one-off
/// label (TASK-488) and, by that task's security review, may not move the
/// transit to another address of ours, so every frame on the Link is lost
/// until the TASK-371 window (~30 s) drops the session. This unbinds the
/// session now, as a Link teardown does (the app is told), and raises the
/// restore-Link at once; the peer resumes on the new Link.
///
/// TASK-739: a TCP or UDP address of a neighbour that `stays` connected
/// over another interface ([`crate::relay::NeighbourAliases`]) is handled
/// the same way. The relay's transit stays under the gone address, and the
/// TASK-371 window cost the first writer 30.5–33.5 s
/// (`dual_interface_neighbour_sim`, 5 seeds of 5); the other interface
/// carries the restore-Link now. A false tie costs one restore handshake
/// and moves no traffic.
///
/// Left alone: a TCP or UDP neighbour gone from every interface (a TCP one
/// is handled when it is back, [`relink_returned_sessions`]); a peer heard
/// directly, whose frames reach it over any other radio the two share; a
/// peer of unknown distance. A peer heard directly that is out of reach is
/// found by the first send left unanswered (TASK-643, `delivery_tick`).
pub(super) async fn relink_stranded_sessions<T: Transport>(
    gone: &TransportAddr,
    stays: bool,
    links: &[[u8; min_packet::LINK_ID_LEN]],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let why = match gone {
        TransportAddr::Ble(_) => Through::BleGone,
        _ if stays => Through::OtherInterfaceStays,
        _ => return,
    };
    relink_through(links, why, me, transport, events_tx, state).await;
}

/// TASK-709: the TCP neighbour `back` that `links` went through when it
/// left is connected again. The address returns only on a connection this
/// node dialled, and the far end knows this node by the source port of the
/// connection that dropped: a relay there keeps the Link's transit under
/// that dead port and, by TASK-488's security review, may not move it to
/// the new one, so every frame the peer sends on the Link is lost. Nothing
/// on this side notices while it owes the peer nothing: the keepalive is
/// 360 s and the Link goes stale only at 720 s. As at a BLE neighbour's
/// loss, the session is unbound and the restore-Link raised now, over the
/// new connection; the peer resumes on it.
///
/// Raised on the return rather than on the loss: before it there is no
/// connection to carry the request. Only a Link whose establishing packet
/// came through a relay is raised again
/// (`LinkSession::established_hops`): a Link to the neighbour itself has
/// no transit to lose, and raising it splits what is in flight on it
/// (`delivery_ack_bytes_sim`). Not the peer's distance, as for a BLE loss:
/// a Link to a contact met by card runs on the pair's rendezvous address,
/// so the distance read for the contact's own address is the card's 0
/// (measured in `hub_reconnect_e2e`: `Some(0)` for a Link whose LinkProof
/// came at 1 hop), and that false 0 would leave the Link dead.
pub(super) async fn relink_returned_sessions<T: Transport>(
    back: &TransportAddr,
    links: &[[u8; min_packet::LINK_ID_LEN]],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if !matches!(back, TransportAddr::Tcp(_)) {
        return;
    }
    relink_through(links, Through::TcpBack, me, transport, events_tx, state).await;
}

/// TASK-654 / TASK-709: what happened to the neighbour a Link went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Through {
    /// A BLE neighbour left; a peer heard directly is left alone.
    BleGone,
    /// A TCP connection this node dialled is back; a Link that did not
    /// run through a relay is left alone.
    TcpBack,
    /// TASK-739: a TCP or UDP address went while the neighbour stays on
    /// another interface; a Link that did not run through a relay is left
    /// alone, as for [`Self::TcpBack`].
    OtherInterfaceStays,
}

/// TASK-654 / TASK-709: unbinds each secure session whose Link is in `links`
/// and ran beyond the neighbour, and raises its restore-Link at once.
async fn relink_through<T: Transport>(
    links: &[[u8; min_packet::LINK_ID_LEN]],
    why: Through,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    for link_id in links {
        let Some(dest) = state.ratchet_registry.dest_for_link(link_id) else {
            debug!(link_id = %hex::encode(link_id), ?why, "relink: no secure session on the Link");
            continue;
        };
        if state.ratchet_registry.established_link_id(&dest) != Some(*link_id) {
            debug!(link_id = %hex::encode(link_id), ?why, "relink: the session is on another Link");
            continue;
        }
        let hops =
            crate::link::budget::hops_to(&dest, Some(&state.paths.path_table), Some(&state.store));
        // `hops` comes from the peer's announce, unsigned: a false 0 leaves
        // the session to the TASK-371 window, as before; a false count above
        // 0 costs one restore handshake. Neither moves traffic anywhere.
        // TASK-709: for a TCP return, the hops the Link's own establishing
        // packet arrived with, not the peer's distance: a card-met contact's
        // Link runs on the pair's rendezvous address, and the distance read
        // for the contact's own address is the card's 0. A Link of unknown
        // hops is left alone, as before.
        let established = state
            .link_registry
            .get(link_id)
            .and_then(|session| session.established_hops);
        let beyond = match why {
            Through::BleGone => hops.is_some_and(|h| h > DIRECT_NEIGHBOUR_HOPS),
            Through::TcpBack | Through::OtherInterfaceStays => {
                established.is_some_and(|h| h > DIRECT_LINK_HOPS)
            }
        };
        debug!(link_id = %hex::encode(link_id), ?why, ?hops, ?established, beyond, "relink: a secure session's Link");
        if !beyond {
            continue;
        }
        info!(
            peer = %hex::encode(dest),
            ?hops,
            ?established,
            ?why,
            "TASK-654: the neighbour a secure session's Link went through dropped it — \
                restore-Link at once"
        );
        note_ratchet_link_closed(&mut state.ratchet_registry, link_id, events_tx);
        // TASK-712: what went on it and is unacknowledged goes again once
        // the restore-Link resumes the session.
        state.delivery.relinked_from.insert(dest, *link_id);
        super::command::request_secure_session(dest, me, transport, events_tx, state).await;
    }
}

/// The session with `peer` leaves its Link `link_id`, taken for dead, and is
/// raised on a new one now. What is unanswered goes again once it is up
/// (`DeliveryState::relinked_from`).
pub(super) async fn give_up_link<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    link_id: [u8; min_packet::LINK_ID_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    super::delivery::drop_unanswered_on(&mut state.resources.resource_links, &link_id);
    note_ratchet_link_closed(&mut state.ratchet_registry, &link_id, events_tx);
    state.delivery.relinked_from.insert(peer, link_id);
    super::command::request_secure_session(peer, me, transport, events_tx, state).await;
}

/// TASK-917: gives up each Link on which nothing has come since a message
/// went into it and again with its early retry. A peer whose Min was
/// restarted forgot the Link, and over Wi-Fi nothing tells this side. The
/// probes of TASK-233 find that out only at the end that raised the Link, the
/// other one waited for the idle limit (677 s in
/// `restarted_peer_message_sim`). A transfer is watched the same way: the
/// peer asks for its parts, and any packet of its ends the silence. A peer
/// that is away costs no more air than before: the rows then ask for a path
/// on their ladder where they repeated the message into the Link.
pub(super) async fn give_up_silent_links<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let at = tokio::time::Instant::now();
    for (peer, span) in state.delivery.ack_waits.take_silence_due(at) {
        let Some(link_id) = state.ratchet_registry.established_link_id(&peer) else {
            continue;
        };
        let Some(silent) = state.link_registry.unanswered_for(&link_id, clock.now()) else {
            continue;
        };
        if silent < span {
            let left = span - silent;
            state.delivery.ack_waits.look_again(peer, at + left, span);
            continue;
        }
        info!(
            peer = %hex::encode(peer),
            link_id = %hex::encode(link_id),
            silent_ms = silent.as_millis() as u64,
            "TASK-917: no answer on the Link, not to the early retry either — session raised again"
        );
        give_up_link(peer, link_id, me, transport, events_tx, state).await;
    }
}

/// TASK-654: the distance [`crate::link::budget::hops_to`] gives a peer
/// heard directly (measured in `dual_interface_neighbour_sim`: 0 for the
/// direct arm, 1 through a relay).
const DIRECT_NEIGHBOUR_HOPS: u8 = 0;

/// TASK-709: the `hops` a Link's establishing packet arrives with from a
/// peer that is the neighbour itself, with no relay between.
const DIRECT_LINK_HOPS: u8 = 0;

/// TASK-753: how long after a restore-Link comes up the other end's
/// restore-Link to the same peer counts as crossing it.
pub(super) const RESTORE_CROSSING_WINDOW: Duration = Duration::from_secs(30);

/// TASK-753: the restore-Link that wins a crossing with `offered`, when it is
/// not `offered`.
///
/// Both ends of a Link lose the relay it ran through at once (a BLE phone
/// leaves both of them, TASK-654; a TCP neighbour comes back to both,
/// TASK-709), and each raises its own restore-Link. Each end resumes the
/// session on its own Link as initiator and on the peer's as responder,
/// whichever upgrade lands last wins, and the ends could stay on different
/// Links: every frame was refused as "not bound" for good
/// (`churn_ring5`, BLE: 9 seeds of 10 delivered nothing after the relay
/// left). Both ends keep the lower `link_id` — one choice, whichever lands
/// first.
///
/// The other Link is ours when `offered` is the peer's (a restore in
/// flight — before its LinkProof or waiting for its upgrade — or one we
/// resumed on within [`RESTORE_CROSSING_WINDOW`]), and
/// the peer's when `offered` is ours (a session resumed on it within the
/// window). A later restore by the peer replaces a live Link as before.
///
/// TASK-789: the window runs from the bound Link coming up to `offered`
/// coming up, not to `offered`'s upgrade landing; a bound Link younger than
/// `offered` always counts (an older restore landing late is no later
/// restore). Crossing Links come up together (measured: 36 ms apart), but
/// an upgrade on BLE can land half a minute and more later (34.3 s, 50.1 s); measured to the upgrade, a late
/// one missed the crossing whenever the lower Link resumed first, and the
/// pair stayed on different Links (`restore_crossing_sim`, seed 2: 51 of
/// 120 in the processes that drew that order). `now` stands in for
/// `offered`'s coming up only if it is not in the table.
pub(super) fn crossed_restore_winner(
    state: &NodeLoopState,
    peer: &[u8; ADDRESS_LEN],
    offered: [u8; min_packet::LINK_ID_LEN],
    offered_is_ours: bool,
    now: std::time::Instant,
) -> Option<[u8; min_packet::LINK_ID_LEN]> {
    use crate::link::state::LinkRole;
    let offered_at = state
        .link_registry
        .get(&offered)
        .map_or(now, |s| s.activated_at);
    let recent = |link_id: &[u8; min_packet::LINK_ID_LEN], role: LinkRole| {
        state.link_registry.get(link_id).is_some_and(|s| {
            s.role == role
                && offered_at.saturating_duration_since(s.activated_at) <= RESTORE_CROSSING_WINDOW
        })
    };
    let bound = state
        .ratchet_registry
        .established_link_id(peer)
        .filter(|cur| *cur != offered);
    let other = if offered_is_ours {
        bound.filter(|cur| recent(cur, LinkRole::Responder))
    } else {
        state
            .pending_ratchet_links
            .iter()
            .find(|(_, p)| p.peer_dest_hash == *peer && p.restore.is_some())
            .map(|(id, _)| *id)
            .or_else(|| state.client_legs.restore_in_flight(peer))
            .filter(|id| *id != offered)
            .or_else(|| bound.filter(|cur| recent(cur, LinkRole::Initiator)))
    };
    other.filter(|other| *other < offered)
}
