// SPDX-License-Identifier: Apache-2.0
//! Handler for the `Announce` packet of `node_loop`'s `transport.recv()` arm.
//!
//! Moved out of `node.rs` (`NODE-LOOP-IS-THE-ONLY-HUB`, phase 2). The dispatch
//! (`match *packet`) stays in `node_loop`; each function here is one leaf's body.

use super::*;

/// `TransportEvent::PeerConnected`: the start leg of propagation auto-sync
/// (`PKT-F10d-G1-AUTOSYNC`). The first time a peer is connected after start,
/// ask for a path to our propagation node.
///
/// Nothing is synced here. The node, or a neighbour that knows its path,
/// answers with the node's announce, and [`on_announce`] turns that announce
/// into the sync: it accepts exactly the paths a fresh start has, none at all
/// or one loaded from disk. The announce trigger thus stays the only automatic
/// caller of `begin_propagation_sync`, so the start and the node's next
/// announce cannot both sync. Before this a restarted client whose node was
/// silent waited for the node's next periodic announce, 240 s by default.
///
/// Once per start, not once per peer: a new neighbour is not a new path to the
/// node, and asking on every connect would broadcast our choice of node each
/// time. If this one request goes unanswered, the node's own announce still
/// starts the sync when it comes.
pub(super) async fn request_node_path_at_start<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv { config, .. } = *env;
    if state.propagation.node_path_requested {
        return;
    }
    let Some(node_dest) = config.propagation.node_dest() else {
        return;
    };
    state.propagation.node_path_requested = true;
    tracing::info!(
        node = %hex::encode(node_dest),
        "PKT-F10d G1: start — path request to the propagation node"
    );
    broadcast_path_request(
        node_dest,
        transport,
        &mut state.announce.neighbour_announces,
    )
    .await;
}

/// TASK-598: an address this node seeks a contact on takes one key, the
/// pair's. `false` — the announce carries another and must not be recorded:
/// the first key seen for an address is pinned, and whoever saw the path
/// request could otherwise answer first and shut the contact out. With the
/// pair's key, a slot an earlier announce took for the address is released,
/// so the pin cannot refuse the true answer. Any other announce passes.
fn admit_rendezvous_answer(
    rendezvous: &crate::rendezvous::Rendezvous,
    store: &min_store::Store,
    table: &mut min_path::PathTable,
    announce: &min_packet::AnnouncePacket,
) -> bool {
    let dest = announce.destination_hash;
    match rendezvous.expects(&dest, &announce.public_key) {
        None => true,
        Some(false) => false,
        Some(true) => {
            let ours = table
                .get(&dest)
                .is_some_and(|entry| entry.public_identity.to_bytes() == announce.public_key);
            if !ours {
                crate::handlers::drop_unverified_slot(store, table, dest);
                table.remove(&dest);
            }
            true
        }
    }
}

/// TASK-592: the contact `peer` answered on the pair's rendezvous address:
/// what its announce said before — it is in reach — and the read cursor and
/// "heard" stamps owed to it go now (TASK-418, TASK-426). The debt is
/// cleared by it, as by the announce. A peer that answers right after a
/// live receipt was in reach for it and is sent nothing again, as a peer
/// heard all along is not on its announce.
async fn send_owed_receipts<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let in_reach = state
        .delivery
        .receipt_sent_live_at
        .remove(&peer)
        .is_some_and(|at| at.elapsed() < super::state::OWED_RECEIPT_REACH_WINDOW);
    if in_reach {
        state.delivery.read_receipts_owed.remove(&peer);
        state.delivery.heard_receipts_owed.remove(&peer);
        return;
    }
    if let Some(read_to_f64) = state.delivery.read_receipts_owed.remove(&peer) {
        super::command::push_read_receipt(
            clock,
            me,
            transport,
            events_tx,
            state,
            peer,
            read_to_f64,
        )
        .await;
    }
    if let Some(heard) = state.delivery.heard_receipts_owed.remove(&peer) {
        super::command::push_heard_receipt(clock, me, transport, events_tx, state, peer, &heard)
            .await;
    }
}

/// `IncomingPacket::Announce`: records the path, resumes the sends and secure sessions that waited
/// for it, re-drives the delivery queue, and starts propagation sync when the announce opens the
/// path to our propagation node.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_announce<T: Transport>(
    announce: min_packet::AnnouncePacket,
    from: TransportAddr,
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    tracing::debug!(?from, "announce from peer");
    // `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: read
    // BEFORE `handle_incoming_announce` records this
    // announce. Auto-sync fires only when this announce
    // gives us a live path to our propagation node:
    // none in the table (never heard, or evicted by
    // path GC), or one only loaded from disk at start
    // (`announce_wire == None`, see `PathEntry`). Every
    // later announce of the node is a refresh, and
    // syncing on it would be the periodic sync the
    // user rejected (`PKT-F10d-G1-AUTOSYNC`).
    let opens_node_path = config.propagation.node_dest() == Some(announce.destination_hash)
        && !state
            .paths
            .path_table
            .get(&announce.destination_hash)
            .is_some_and(|entry| entry.announce_wire.is_some());
    // TASK-170 §7.3: B's stamp before this announce, so a fresh one is told
    // from one already seen.
    let stamp_before = state.paths.path_table.emitted(&announce.destination_hash);
    if !admit_rendezvous_answer(
        &state.rendezvous,
        &state.store,
        &mut state.paths.path_table,
        &announce,
    ) {
        tracing::debug!(
            dest = %hex::encode(announce.destination_hash),
            "an answer for a sought rendezvous address with a foreign key — dropped"
        );
        return;
    }
    if let Some(outcome) = handle_incoming_announce(
        clock,
        &announce,
        &mut state.paths.path_table,
        Some(&state.store),
    ) {
        if outcome.path_written {
            state
                .relay
                .note_next_hop(outcome.destination_hash, from, clock.now());
        }
        // TASK-598: the answer to our path request for a rendezvous address.
        // It names no identity and is nobody's card: the Link goes up and
        // nothing below, which reacts to a peer's card, runs for it.
        if let Some(found) = state
            .rendezvous
            .found(&announce.destination_hash, &announce.public_key)
        {
            // TASK-602: a packet outside a Link asked only so that the relays
            // learn the key; nothing is raised for it.
            if found.for_link {
                super::secure_establish::rendezvous_found(found, me, transport, events_tx, state)
                    .await;
            }
            send_owed_receipts(found.peer, clock, me, transport, events_tx, state).await;
            // TASK-835: the rendezvous answer opened the path too.
            super::command::send_owed_diag_pairs(clock, me, transport, events_tx, state).await;
            return;
        }
        state.pairs.proofs.note_announce(
            &outcome.destination_hash,
            stamp_before,
            state.paths.path_table.emitted(&outcome.destination_hash),
            tokio::time::Instant::now(),
        );
        // TASK-464: the journal hears each verified address once a run.
        match state.announce.diag.heard(outcome.destination_hash) {
            super::announce_diag::Heard::First => tracing::info!(
                dest = %hex::encode(outcome.destination_hash),
                hops = announce.hops,
                relayed = announce.relayed,
                "first announce heard from this address"
            ),
            super::announce_diag::Heard::Full => tracing::info!(
                max = super::announce_diag::HEARD_MAX as u64,
                "first-heard addresses past the cap are not logged"
            ),
            super::announce_diag::Heard::Again => {}
        }
        // TASK-395: a neighbour's own card ends its wait for a start hello.
        // One it sent as a hello gets one card back, so a side our transport
        // saw no new connection from (it restarted) hears us too.
        let neighbours = &mut state.announce.neighbour_announces;
        let answers = !announce.relayed
            && neighbours.on_neighbour_card(from)
            && neighbours.is_hello(&announce, tokio::time::Instant::now());
        if answers {
            let who = super::neighbour_announce::Me {
                clock,
                me,
                my_lxmf_dest,
                events_tx,
                personal: config.announce.personal,
            };
            let why = super::neighbour_announce::Why::Hello(announce.destination_hash);
            super::neighbour_announce::announce_to_neighbour(from, why, who, transport, state)
                .await;
        }
        // PKT-F15: this addressee's card is already on the air
        // — a neighbour answered, or it announced itself. Our
        // deferred reply is now superfluous.
        //
        // `PATH-ANSWER-CANCELLED-BY-UNVERIFIED-ANNOUNCE`:
        // we clear it AFTER `verify()`, which lives
        // inside `handle_incoming_announce`. The earlier
        // comment justified clearing before the check
        // by the fact that \"a reply is already flying on the air\"
        // holds for a broken card too — for a forgery this premise is
        // false: no other node will accept such a card as a reply, and
        // our real reply has already been cleared. The class is
        // the same as that of `LP-FORGED-DROPS-PENDING-HANDSHAKE`
        // below.
        //
        // TASK-376: only a copy another relay sent (HEADER_2) cancels. The addressee's own card, an
        // answer included, travels one hop: our neighbours on the
        // asker's side never hear it, and dropping our reply for it
        // left them without one. RNS cancels on the same sign
        // (`Transport.py:1700-1722`).
        if announce.relayed {
            state
                .paths
                .pending_path_answers
                .remove(&outcome.destination_hash);
        }
        answer_waiting_path_request(outcome.destination_hash, clock, transport, events_tx, state)
            .await;
        // `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`:
        // the card is credited to its author HERE, after
        // `verify()` inside `handle_incoming_announce`,
        // not at the admission above. Until the signature is checked,
        // `destination_hash` is the sender's claim, and
        // crediting on it handed the attacker a lever: 30
        // forgeries with a foreign address, sent from
        // changing sources, burned the victim's budget,
        // and the victim's real card was dropped for
        // 60 s. The reference counts it the same way.
        // (`Transport.py:1676-1679`).
        // TASK-343: a copy of a card already credited is not a second card.
        if !outcome.repeat {
            state
                .announce
                .announce_per_source_rl
                .charge_originator(outcome.destination_hash, clock.now());
        }
        // P0: announce is the only path that grows the table,
        // so it is also the only source of cap evictions.
        // We sync right here (rather than on the 60 s gc tick),
        // otherwise a short run loses its tail.
        if let Some(sink) = &events_tx {
            sink.note_path_evictions(state.paths.path_table.evictions());
        }
        // Pathfinder resume: if state.pending_path is waiting for
        // this destination — we take pub_id from verify()
        // and send the deferred LXMF.
        if let Some(resolve) = state.paths.pending_path.remove(&outcome.destination_hash) {
            if let Some(entry) = state.paths.path_table.get(&outcome.destination_hash) {
                let recipient_pub = entry.public_identity.clone();
                let attempt = resolve.attempt;
                for waiter in resolve.waiters {
                    resume_pending_send(
                        clock,
                        waiter,
                        attempt,
                        outcome.destination_hash,
                        &recipient_pub,
                        me,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                }
            }
        }
        // A-S4c2-miss-resume: the deferred
        // EstablishSecureSession was waiting for a path to this
        // dest — now it is resolved, so we bring up the Link.
        if state
            .delivery
            .pending_secure_establish
            .remove(&outcome.destination_hash)
            .is_some()
        {
            let started = begin_secure_establish(
                outcome.destination_hash,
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
            // BUG-ESTABLISH-LOST-ON-PULL: the rule lives in
            // `keeps_request_pending`; what matters here is that
            // the outcome is NO LONGER discarded.
            if started.keeps_request_pending() {
                state
                    .delivery
                    .pending_secure_establish
                    .insert(outcome.destination_hash, tokio::time::Instant::now());
            }
        }
        // TASK-343: everything below reacts to the peer's news (it is back, its
        // card changed), and a copy of the card carries none: the original
        // already did all of it. Above stand the waits a copy may still end.
        // On the stand each announce came twice, over UDP and over TCP: 64
        // pairs in 126 min, each a second `AnnounceReceived`, queue redrive
        // and limiter charge.
        if outcome.repeat {
            // TASK-423: one copy is still news to the app — the announcer's
            // own, when the copy passed up came through a node. Nearby lists
            // a peer by his own card only (TASK-406), so when the relayed copy
            // won the race the neighbour stayed off the list until a card of
            // his won one. Once per announce: a replay of the own copy is a
            // plain copy (`PathTable::pass_own_copy`).
            if crate::channel::card::decode_pointer(&outcome.app_data).is_none()
                && state.paths.path_table.pass_own_copy(&announce)
            {
                emit(
                    events_tx,
                    NodeEvent::AnnounceReceived {
                        destination_hash: outcome.destination_hash,
                        identity_hash: outcome.identity_hash,
                        app_data: outcome.app_data,
                        hops: announce.hops,
                        from,
                    },
                );
                return;
            }
            tracing::debug!(
                destination = %hex::encode(outcome.destination_hash),
                "announce heard again — a copy, no news"
            );
            return;
        }
        let was_away = peer_was_away(
            outcome.silent_for,
            super::state::self_announce_interval(config),
        );
        // TASK-418: the read cursor owed to this peer. A peer heard all
        // along had it; one that was away, or that this node had no path
        // to, gets it now.
        if let Some(read_to_f64) = state
            .delivery
            .read_receipts_owed
            .remove(&outcome.destination_hash)
        {
            if was_away {
                super::command::push_read_receipt(
                    clock,
                    me,
                    transport,
                    events_tx,
                    state,
                    outcome.destination_hash,
                    read_to_f64,
                )
                .await;
            }
        }
        // TASK-426: the "heard" stamps owed to this peer, the same way:
        // all of them in one receipt to a peer that was away.
        if let Some(heard) = state
            .delivery
            .heard_receipts_owed
            .remove(&outcome.destination_hash)
        {
            if was_away {
                super::command::push_heard_receipt(
                    clock,
                    me,
                    transport,
                    events_tx,
                    state,
                    outcome.destination_hash,
                    &heard,
                )
                .await;
            }
        }
        // TASK-835: a pair bug-report request that waited for this path.
        super::command::send_owed_diag_pairs(clock, me, transport, events_tx, state).await;
        // MSGR-DELIVERY (SIM-FIND-8): the peer is back on
        // the network ⇒ its queue rows become
        // ready immediately, without waiting for the
        // backoff (otherwise a message would sit for an hour
        // after its return a minute later).
        if was_away {
            redrive_delivery_queue(
                &state.store,
                outcome.destination_hash,
                clock.unix_ms_i64(),
                delivery_policy,
                events_tx,
            );
        }
        // SIM-FIND-9: the peer came back (its announce)
        // while an LR was in flight — we re-send the stored LR
        // at once, without waiting for the RATCHET_LINK_TTL-
        // fallback (≈9.3 s of lag). A duplicate LR is safe:
        // the responder is idempotent (SIM-FIND-4);
        // a min-gap suppresses the multiple neighbour copies of
        // the announce wave.
        {
            let rl_now = tokio::time::Instant::now();
            for prl in state.pending_ratchet_links.values_mut() {
                if prl.peer_dest_hash == outcome.destination_hash
                    && rl_now.duration_since(prl.last_lr_sent) >= LR_ANNOUNCE_RESEND_MIN_GAP
                {
                    transport.broadcast(prl.lr_wire.clone()).await;
                    prl.last_lr_sent = rl_now;
                    // The peer proved liveness — we give the
                    // re-send the full LP window.
                    prl.created_at = rl_now;
                    info!(
                        dest = %hex::encode(outcome.destination_hash),
                        link_id = %hex::encode(prl.pending.expected_link_id),
                        "SIM-FIND-9: announce from a peer — re-send in-flight LR"
                    );
                }
            }
            // ANNOUNCE-A5: the same for the LR of the bundle
            // pull. After the slim, the first contact
            // STARTS from it, and without a re-send a lost
            // LR would cost the whole
            // PQ_BUNDLE_PULL_TTL (30 s) of silence —
            // exactly the lag that SIM-FIND-9 removed
            // for the handshake.
            for bp in state.bundles.bundle_pulls.values_mut() {
                if bp.peer == outcome.destination_hash
                    && matches!(bp.phase, BundlePullPhase::AwaitingLinkProof(_))
                    && rl_now.duration_since(bp.last_lr_sent) >= LR_ANNOUNCE_RESEND_MIN_GAP
                {
                    transport.broadcast(bp.lr_wire.clone()).await;
                    bp.last_lr_sent = rl_now;
                    bp.created_at = rl_now;
                    info!(
                        dest = %hex::encode(outcome.destination_hash),
                        "A5: announce from a peer — re-send LR for the bundle pull"
                    );
                }
            }
        }
        // SIM-FIND-9: a non-empty secure queue without any
        // establishment (the in-flight LR expired
        // to the TTL sweep before the peer returned) — a new
        // establish; the queue is drained by the flush tick.
        {
            // MSGR-DELIVERY (SIM-FIND-8): the queue
            // is now durable at times — rows
            // survived both the peer's departure and our restart.
            // Without this condition a retry would run into
            // a dead Link: the session dropped
            // together with the addressee's departure, and there was
            // no one to bring it up.
            let has_queue = state
                .delivery
                .pending_secure_send
                .get(&outcome.destination_hash)
                .is_some_and(|q| !q.is_empty())
                || state
                    .store
                    .outbox_has_unacked(outcome.destination_hash)
                    .inspect_err(
                        |e| warn!(error = %e, "outbox unreadable — no establish on this announce"),
                    )
                    .unwrap_or(false);
            let in_flight = state
                .delivery
                .pending_secure_establish
                .contains_key(&outcome.destination_hash)
                || state
                    .pending_ratchet_links
                    .values()
                    .any(|p| p.peer_dest_hash == outcome.destination_hash);
            if has_queue
                && !in_flight
                && !state
                    .ratchet_registry
                    .is_established(&outcome.destination_hash)
            {
                begin_secure_establish(
                    outcome.destination_hash,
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
        // Propagation delivery (Step 4.5 Phase 2b-3):
        // when an Announce of a recipient with a queue arrives, the node
        // delivers the deferred items. ack = optimistic
        // delete (PROP-ACK-MVP).
        if config.propagation.enabled
            && state
                .paths
                .path_table
                .get(&outcome.destination_hash)
                .is_some()
        {
            // §16.4 D4: the recipient's announce ends any pause its failed
            // upgrades put it in.
            state
                .delivery
                .delivery_retry
                .remove(&outcome.destination_hash);
            let in_flight = delivery_in_flight_transient_ids(
                &state.client_legs,
                &state.resources.resource_links,
            );
            let more = deliver_propagation_queue(
                outcome.destination_hash,
                clock,
                my_lxmf_dest,
                transport,
                in_flight,
                &config.propagation,
                events_tx,
                state,
            )
            .await;
            if more {
                state
                    .delivery
                    .delivery_backlog
                    .insert(outcome.destination_hash);
            } else {
                state
                    .delivery
                    .delivery_backlog
                    .remove(&outcome.destination_hash);
            }
        }
        // `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`:
        // when a client gets an Announce of ITS configured
        // propagation node, it pulls the deferred
        // mail itself — before, `sync_propagation` was called by
        // no one (the FFI path is dead, not called from Kotlin,
        // no timer). The trigger = AnnounceReceived, not
        // LinkEstablished (from the 2026-09-04 record):
        // `begin_propagation_sync` brings up the Link itself
        // and is gated on `state.path_table`, which
        // is filled by exactly the Announce — waiting for
        // LinkEstablished to call a function that
        // brings it up itself would be circular
        // (decision 2026-09-08, confirmed
        // after working through the circularity).
        // The anti-duplicate gate (no second Link while one
        // is already in progress) lives INSIDE
        // `begin_propagation_sync` — shared by this
        // and the manual `NodeCommand::SyncPropagation`
        // call, rather than duplicated here.
        // Which announce qualifies: `opens_node_path`
        // at the top of this arm (not every one).
        if opens_node_path {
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
        // `PROP-ACK-MVP`: parsing happens BEFORE the `AnnounceReceived` emit below — that
        // one takes `outcome.app_data` by value, so afterwards the reference to app_data can
        // no longer be taken (the `PROP-ACK-MVP` design says \"after\" in its text, but
        // `AnnounceOutcome::app_data` is not `Copy` — here the order is reversed out of
        // necessity: decode works through a shared reference to the same `outcome.app_data`,
        // so a second parse of the announce is
        // not needed.
        if let Some(pn) = crate::pn_announce::decode(&outcome.app_data) {
            // `PROP-PEER-SYNC-DRIVER`, step 9: the card of a peer is the only
            // thing that tells this node the peer is there — decision F1(b)
            // forbids asking the network for a route to it. So the card
            // clears the backoff (parity `LXMRouter.py:1904-1918`) and
            // carries the flag that says whether the peer is taking mail at
            // all. The list itself is the operator's and does not change here.
            if let Some(peer) = state
                .propagation
                .peer_table
                .get_mut(&outcome.destination_hash)
            {
                peer.note_card(clock.unix_ms_i64().max(0) as u64, pn.enabled);
                tracing::debug!(
                    peer = %hex::encode(outcome.destination_hash),
                    serving = pn.enabled,
                    "PROP-PEER-SYNC: peer card — backoff cleared"
                );
            }
            emit(
                events_tx,
                NodeEvent::PropagationNodeAnnounced {
                    destination_hash: outcome.destination_hash,
                    enabled: pn.enabled,
                    stamp_cost: pn.stamp_cost,
                    name: pn.name,
                },
            );
        }
        // `CHANNEL-S1`: a channel is not a contact, so no `AnnounceReceived`.
        if let Some(pointer) = crate::channel::card::decode_pointer(&outcome.app_data) {
            // `CHANNEL-S7`: a channel that has not paid for its address is
            // neither found nor announced up.
            if !crate::channel::card::card_stamp_valid(
                &outcome.destination_hash,
                &pointer.stamp,
                config.channels.card_stamp_cost,
            ) {
                debug!(
                    channel = %hex::encode(outcome.destination_hash),
                    "CHANNEL-S7: pointer stamp short of the cost — dropped"
                );
                return;
            }
            // `CHANNEL-S4`: kept in the found list; the pointer proves
            // nothing, the card fetched later does.
            if let Err(e) = state.store.channel_discovered_heard(
                &outcome.destination_hash,
                pointer.kind.to_byte(),
                &pointer.card_hash,
                &pointer.name,
                state
                    .paths
                    .path_table
                    .emitted(&outcome.destination_hash)
                    .unwrap_or(0),
                clock.unix_ms_i64(),
            ) {
                warn!(error = %e, "CHANNEL-S4: found channel not recorded");
            }
            emit(
                events_tx,
                NodeEvent::ChannelAnnounced {
                    destination_hash: outcome.destination_hash,
                    kind: pointer.kind,
                    card_hash: pointer.card_hash,
                    name: pointer.name,
                },
            );
            return;
        }
        emit(
            events_tx,
            NodeEvent::AnnounceReceived {
                destination_hash: outcome.destination_hash,
                identity_hash: outcome.identity_hash,
                app_data: outcome.app_data,
                hops: announce.hops,
                from,
            },
        );
    }
}

/// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`: an announce refused by the per-source limiter is
/// held instead of dropped (see [`crate::announce_hold`]); [`on_held_announce_release`] feeds it
/// back later.
pub(super) fn hold_refused_announce(
    announce: &min_packet::AnnouncePacket,
    from: TransportAddr,
    state: &mut NodeLoopState,
) {
    let outcome = state.announce.held_announces.hold(announce.clone(), from);
    tracing::trace!(?from, ?outcome, "ANNOUNCE-HOLD: limiter-refused announce");
}

/// `held_announce_tick`: releases at most one held announce per
/// [`crate::announce_hold::HELD_ANNOUNCE_RELEASE_INTERVAL`] into the path a limiter-admitted
/// announce takes — relay when the transport mode relays, then [`on_announce`], whose verify
/// decides. The limiter is not asked again: it already refused this announce once, and the
/// release pacing is what bounds the extra verify work.
pub(super) async fn on_held_announce_release<T: Transport>(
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
    let Some((announce, from)) = state.announce.held_announces.release(clock.now()) else {
        return;
    };
    tracing::trace!(
        ?from,
        destination = %hex::encode(announce.destination_hash),
        "ANNOUNCE-HOLD: releasing held announce"
    );
    // `TRANSPORT-BATTERY-AWARE`: same combined gate as the main receive loop
    // (`node::node_loop`) — see its comment for the rationale.
    let egress = crate::power::relay_egress_noted(
        config.transport.mode,
        &mut state.device.power_state,
        Duration::from_secs(config.power.stale_after_mins * 60),
        clock.now(),
    );
    if !egress.is_empty() {
        let packet = IncomingPacket::Announce(announce.clone());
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

/// TASK-376: a card for an address someone asked us the path to, while we
/// knew none, goes to that neighbour at once, as a path response from our
/// table (RNS `Transport.py:1969-1995`). Airtime comes from the same
/// `announce_limiter` as the F15 replies: it is the same kind of card.
async fn answer_waiting_path_request<T: Transport>(
    target: [u8; ADDRESS_LEN],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = clock.now();
    let askers = state.relay.discovery.take(&target, now);
    if askers.is_empty() {
        return;
    }
    // Each asker is checked below against the neighbour the card came from.
    let answer = crate::relay::path_answer_from_table(state.paths.path_table.get(&target), false);
    let crate::relay::PathAnswer::Send(wire) = answer else {
        tracing::debug!(target = %hex::encode(target), reason = ?answer,
            "TASK-376: nothing to answer a waiting path request with");
        return;
    };
    let bytes = wire.len() as u64;
    // TASK-610: an answer is not relayed, so every neighbour that asked
    // gets its own copy, each paid for from the same budget.
    for via in askers {
        // TASK-625: the neighbour that brought the card has it already.
        if state.relay.next_hop_is(&target, &via) {
            continue;
        }
        if !state.announce.announce_limiter.can_send(now, bytes) {
            if let Some(sink) = events_tx {
                sink.note_announce_tx_capped();
            }
            tracing::debug!(target = %hex::encode(target),
                "TASK-376: the waiting path request's answer was eaten by the rate cap");
            return;
        }
        match transport.send_to(via, wire.clone()).await {
            Ok(()) => {
                state.announce.announce_limiter.record_sent(now, bytes);
                tracing::debug!(target = %hex::encode(target), ?via,
                    "TASK-376: answered a waiting path request");
            }
            Err(e) => tracing::debug!(?via, error = %e,
                "TASK-376: waiting path request answer send failed"),
        }
    }
}

#[cfg(test)]
mod rendezvous_answer_tests {
    use super::*;
    use crate::handlers::build_rendezvous_path_response;
    use crate::rendezvous::{Rendezvous, Seek};

    const ALICE: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
    const BOB: [u8; ADDRESS_LEN] = [0xB2; ADDRESS_LEN];
    const NAME: [u8; min_identity::NAME_HASH_LEN] = [0x4E; min_identity::NAME_HASH_LEN];

    /// A sought rendezvous address takes the pair's key and no other, even
    /// when a foreign key got to the address first. Since TASK-600 the true
    /// answer releases the slot on every node, the address being the hash of
    /// its key (`relay::tests::a_forged_answer_does_not_hold_a_rendezvous_address`);
    /// the gate here keeps refusing a foreign key before anything is
    /// recorded.
    #[tokio::test(start_paused = true)]
    async fn a_sought_rendezvous_address_takes_only_the_pairs_key() {
        let clock = Clock::virtual_paused(3_600_000 * 500 + 17_000);
        let secret = || zeroize::Zeroizing::new([7u8; 32]);
        let mut alice = Rendezvous::new(ALICE, clock);
        alice.set(BOB, secret());
        let mut bob = Rendezvous::new(BOB, clock);
        bob.set(ALICE, secret());
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = min_path::PathTable::new();

        // Somebody guessed nothing, it only answers what it overheard: a
        // stranger's key for an address nobody here asked about yet passes
        // as any announce does and takes the slot.
        let Some(Seek::Ask(addr)) = alice.seek(&BOB, Duration::from_secs(15)) else {
            panic!("scene: Alice asks for Bob");
        };
        let stranger = PrivateIdentity::generate();
        let forged = build_rendezvous_path_response(&stranger, addr, NAME, clock);
        let key = bob.answer_key(&addr).expect("scene: Bob listens on it");
        let genuine = build_rendezvous_path_response(&key, addr, NAME, clock);

        // Asked for: the foreign key is refused before anything is recorded.
        assert!(!admit_rendezvous_answer(
            &alice, &store, &mut table, &forged
        ));
        assert!(table.get(&addr).is_none());

        // The slot taken beforehand, as by an announce that came when the
        // address was not sought.
        handle_incoming_announce(clock, &forged, &mut table, Some(&store))
            .expect("scene: the forged announce is a valid one of its own key");

        assert!(admit_rendezvous_answer(
            &alice, &store, &mut table, &genuine
        ));
        handle_incoming_announce(clock, &genuine, &mut table, Some(&store))
            .expect("the true answer is recorded");
        assert_eq!(
            table.get(&addr).map(|e| e.public_identity.to_bytes()),
            Some(key.public_bytes())
        );

        // An address this node does not seek is none of the gate's business.
        let other = build_rendezvous_path_response(&stranger, [0x77; ADDRESS_LEN], NAME, clock);
        assert!(admit_rendezvous_answer(&alice, &store, &mut table, &other));
    }
}
