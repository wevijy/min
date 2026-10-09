// SPDX-License-Identifier: Apache-2.0
//! Handling of `NodeCommand` — commands that arrive at the node from outside.
//!
//! Moved out of `node.rs`. Visibility is widened only for `on_command`, called
//! by `node_loop`'s command arm, and `handle_command`, called from `node.rs`.
//! `dispatch_member_block` stays private: only this module calls it.

use super::*;

/// Starts a secure session with `dest_hash` on behalf of an explicit request
/// (`NodeCommand::EstablishSecureSession`, or a send that must not go out
/// without one). The caller has already checked that no session is Established.
///
/// Path HIT: the ratchet Link is initiated at once. Path MISS: a PathRequest
/// goes out and `pending_secure_establish` remembers the request, resumed on
/// `AnnounceReceived` (A-S4c2-miss-resume). A HIT without a verified identity
/// pulls the PQ bundle first (ANNOUNCE-A4).
pub(super) async fn request_secure_session<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let started = begin_secure_establish(
        dest_hash,
        me,
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        &mut state.bundle_relay,
        &mut state.bundle_pulls,
        events_tx,
        &mut state.store,
        &state.path_table,
        &state.client_legs,
        true,
    )
    .await;
    match started {
        SecureEstablishStart::Unknown => {
            broadcast_path_request(dest_hash, transport).await;
            state
                .pending_secure_establish
                .insert(dest_hash, tokio::time::Instant::now());
            info!(
                dest = %hex::encode(dest_hash),
                "A-S4c2-miss-resume: no path — PathRequest broadcast, waiting for resolve"
            );
        }
        // ANNOUNCE-A5: a bundle pull started, so the handshake request stays
        // pending (the rule and its cost live in `keeps_request_pending`).
        other => {
            if other.keeps_request_pending() {
                state
                    .pending_secure_establish
                    .insert(dest_hash, tokio::time::Instant::now());
            }
        }
    }
}

/// A `NodeCommand` from `node_loop`'s command arm: handles the commands that need loop-local state
/// or an owned `Store`/`RatchetRegistry`, and passes the rest to [`handle_command`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_command<T: Transport>(
    command: NodeCommand,
    clock: Clock,
    config: &Config,
    delivery_policy: DeliveryPolicy,
    identity_name: &str,
    me: &Arc<PrivateIdentity>,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    pathfinder_cfg: &PathfinderConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `LINK-PQ-UPGRADE`: the initiator's entry (§9 boundary). It needs the
    // node's propagation destination and the upgrade engine, which
    // `handle_command` does not see.
    if let NodeCommand::OpenPqLink { dest_hash, leg } = command {
        // The outcome is the events; the boundary below is what reads it.
        let facts =
            super::pq_upgrade::responder_facts(&dest_hash, leg, &state.path_table, &state.store);
        let _ = super::pq_upgrade::open_pq_link(
            dest_hash,
            leg,
            facts,
            clock,
            my_lxmf_dest,
            my_propagation_dest,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // `PROP-PEER-PQ-CHANNEL`: the boundary to a peer, from outside the loop.
    // Intercepted here for the same reason as `OpenPqLink` — it needs this
    // node's `lxmf.propagation` and the upgrade engine.
    if let NodeCommand::SendToPeer { dest_hash, body } = command {
        super::peer_channel::send(
            dest_hash,
            body,
            clock,
            my_lxmf_dest,
            my_propagation_dest,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // FT-net4 bug-2/7 (M3): the toggle lives as loop-local
    // (mutated only here, read on the receive path) —
    // intercepted before dispatch, without threading &mut through
    // the god signature handle_command.
    if let NodeCommand::SetBackgroundDelivery { enabled } = command {
        state.background_delivery = enabled;
        info!(enabled, "FT-net4: state.background_delivery toggle applied");
        return;
    }
    // MSGR-DELIVERY: the toggle for background resend of outgoing
    // (mirror of SetBackgroundDelivery — loop-local, read
    // only by the delivery tick).
    if let NodeCommand::SetBackgroundResend { enabled } = command {
        state.background_resend = enabled;
        info!(
            enabled,
            "MSGR-DELIVERY: state.background_resend toggle applied"
        );
        return;
    }
    // `TRANSPORT-BATTERY-AWARE`: mirror `SetBackgroundDelivery` — loop-local
    // (mutated only here, read only by the relay gate at the receive path
    // and in `recv_announce::on_held_announce_release`).
    if let NodeCommand::SetPowerState {
        charging,
        battery_percent,
        on_wifi,
    } = command
    {
        state.power_state.update(
            crate::power::BatteryReading {
                charging,
                battery_percent,
                on_wifi,
            },
            clock.now(),
        );
        info!(
            charging,
            battery_percent, on_wifi, "TRANSPORT-BATTERY-AWARE: power state pushed"
        );
        return;
    }
    // `PKT-F10d` G1: "fetch my mail". Intercepted here,
    // and not in `handle_command` — it needs two more
    // loop-local things (`config.propagation` and the map of
    // sync Links), and its signature is already a god one without them.
    if let NodeCommand::SyncPropagation = command {
        begin_propagation_sync(
            clock,
            my_lxmf_dest,
            &config.propagation,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // MSGR-DELIVERY: manual retry — revive the queue row;
    // the nearest delivery tick will send it by the same
    // path as the original (without a transport downgrade).
    if let NodeCommand::ResendOutbox { send_id } = command {
        let now_ms = clock.unix_ms_i64();
        match state.store.outbox_revive_for_resend(&send_id, now_ms) {
            Ok(Some(id)) => {
                info!(outbox_id = id, %send_id,
                                "MSGR-DELIVERY: manual retry — row revived");
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Queued,
                    },
                );
            }
            Ok(None) => {
                // No row, or it is already delivered —
                // nothing to retry (not an error: the user
                // may have pressed on a stale screen).
                debug!(%send_id,
                                "MSGR-DELIVERY: retry without a matching row");
            }
            Err(e) => warn!(error = %e, %send_id,
                            "MSGR-DELIVERY: retry failed"),
        }
        return;
    }
    // `CHANNEL-S1`: both need loop-local state and the transport.
    if let NodeCommand::HostChannel { key, card } = command {
        super::channel::host(key, card, clock, transport, events_tx, state).await;
        return;
    }
    if let NodeCommand::FetchChannelCard {
        destination_hash,
        card_hash,
    } = command
    {
        super::channel::fetch(destination_hash, card_hash, transport, events_tx, state).await;
        return;
    }
    // `CHANNEL-S2`: the same loop-local state.
    if let NodeCommand::PublishChannelPost {
        destination_hash,
        publisher,
        body,
    } = command
    {
        super::channel::publish(destination_hash, &publisher, &body, clock, events_tx, state);
        return;
    }
    if let NodeCommand::PullChannelPosts {
        destination_hash,
        card,
        cursor,
        from,
    } = command
    {
        super::channel::pull(
            destination_hash,
            &card,
            &cursor,
            from,
            me,
            clock,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    if let NodeCommand::ArchiveChannelPost {
        destination_hash,
        node,
        post,
    } = command
    {
        super::channel::archive(
            destination_hash,
            node,
            post,
            &config.propagation,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    // `CHANNEL-S4`: the same loop-local state.
    if let NodeCommand::FetchChannelCatalog { node } = command {
        super::channel::fetch_catalog(node, transport, events_tx, state).await;
        return;
    }
    // `CHANNEL-S5`: the same loop-local state; a join is signed as `me`.
    if let NodeCommand::JoinChannel {
        destination_hash,
        card,
        invite,
    } = command
    {
        super::channel::join(
            destination_hash,
            &card,
            invite.as_deref(),
            me,
            transport,
            events_tx,
            state,
        )
        .await;
        return;
    }
    if let NodeCommand::RemoveChannelMember {
        destination_hash,
        member,
    } = command
    {
        super::channel::remove_member(destination_hash, &member, clock, events_tx, state);
        return;
    }
    // `CHANNEL-S8`: the same loop-local state.
    if let NodeCommand::CountChannelReaders {
        destination_hash,
        from,
    } = command
    {
        super::channel::count_readers(destination_hash, from, clock, transport, events_tx, state)
            .await;
        return;
    }
    // MSGR-PROFILE: update self-status → rebuild
    // state.announce_app_data (mirror SetBackgroundDelivery: loop-local,
    // interception before the god signature of handle_command). The next
    // announce tick carries the new status.
    if let NodeCommand::SetProfileStatus { status } = command {
        state.profile_status = status;
        state.announce_app_data = crate::profile::encode_with_endpoint(
            identity_name,
            &state.profile_status,
            None,
            config.announce.endpoint.as_ref(),
        );
        info!(
            status_len = state.profile_status.len(),
            "MSGR-PROFILE: self status updated"
        );
        return;
    }
    // OPT-2-followup: MLS encrypt + CAS-save go into
    // spawn_blocking, which needs owned Store/RatchetRegistry
    // — unreachable through &mut in the god signature of handle_command.
    // Interception before dispatch (mirror of SetBackgroundDelivery),
    // ownership returns from the helper.
    if let NodeCommand::SendLxmfSecure {
        send_id,
        recipient_hash,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    } = command
    {
        let (st, reg) = handle_send_secure(
            clock,
            SendRequest {
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            },
            me,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            transport,
            events_tx,
            // The explicit P1a path of an outbox row does not create
            // ⇒ neither history nor retry (the UI no longer goes there —
            // it sends through SendLxmf).
            None,
            None,
            delivery_policy,
            state,
        )
        .await;
        state.store = st;
        state.ratchet_registry = reg;
        return;
    }
    // C1: DekUnlock — draining the spool after unlock is heavy
    // (blocking IO per row) ⇒ moved into spawn_blocking
    // with an owned Store move (unreachable through &mut in the god signature
    // handle_command). Interception before dispatch (mirror of
    // SendLxmfSecure), ownership of Store returns from the helper.
    if let NodeCommand::DekUnlock { dek } = command {
        state.store = handle_dek_unlock(
            dek,
            Arc::clone(me),
            std::mem::take(&mut state.store),
            events_tx,
        )
        .await;
        // TASK-170 §6: a node booted locked reads its pair sidecar now.
        state.pairs.load(&state.store, clock.unix_ms() / 1000);
        // TASK-252: group state a locked store refused reaches the disk.
        state.group_registry.persist_unsaved(&mut state.store);
        state.group_registry.persist_prejoin(me, &mut state.store);
        // TASK-261: so does a 1:1 session reached while locked.
        state.ratchet_registry.persist_unsaved(&mut state.store);
        return;
    }
    // PQ-BODY-1 P1b: flip of the default — a 1-1 body is routed through secure MLS
    // (fail-closed, WITHOUT opportunistic fallback); what counts as a 1-1 body is
    // `sends_secure`. Plain channel posts fall through to handle_command →
    // the pairs funnel. Interception here — mirror of SendLxmfSecure:
    // the secure send needs owned Store/RatchetRegistry for spawn_blocking
    // encrypt (unreachable through &mut of the god signature handle_command).
    if sends_secure(&command) {
        let NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            ..
        } = command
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
                reply_quote,
                image,
                files,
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
        return;
    }
    handle_command(
        clock,
        command,
        me,
        my_lxmf_dest,
        transport,
        events_tx,
        pathfinder_cfg,
        state,
    )
    .await;
}

/// PQ-BODY-1 P1b, TASK-170 §8: whether a command goes through secure-MLS.
/// Every `SendLxmf` but a pure channel post does: a 1-1 body, and a post
/// with an attachment, which leaves without its channel field. Only a pure
/// post goes through the pair funnel ([`handle_command`]).
pub(super) fn sends_secure(command: &NodeCommand) -> bool {
    matches!(
        command,
        NodeCommand::SendLxmf { channel_id_hex, image, files, .. }
            if channel_id_hex.is_none() || image.is_some() || !files.is_empty()
    )
}

/// MSGR-CHANNEL: the signed LXMF of a channel post copy to `dest` —
/// relayed (`G-S1`) when `rel_from_hex` is set.
fn build_post(
    me: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    timestamp: f64,
    content: &[u8],
    channel_id_hex: &str,
    rel_from_hex: Option<&str>,
) -> Vec<u8> {
    match rel_from_hex {
        Some(rf) => {
            min_lxmf::build_channel_post_relayed(me, dest, timestamp, content, channel_id_hex, rf)
        }
        None => min_lxmf::build_channel_post(me, dest, timestamp, content, channel_id_hex),
    }
}

/// Dispatch of an incoming command from the caller. Stage-4 Phase 3b: PathTable hit →
/// build a DataPacket and send it; PathTable miss → broadcast a PathRequest,
/// create/extend `PendingResolve` in `pending_path` (Phase 3d: several
/// waiters on one dest), wait for AnnounceReceived (resume) or exhaustion of
/// retries (Failed{NoPath}).
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_command<T: Transport>(
    clock: Clock,
    cmd: NodeCommand,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    state: &mut NodeLoopState,
) {
    match cmd {
        NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            channel_id_hex,
            rel_from_hex,
        } => {
            let now_ms = clock.unix_ms_i64();
            // MSGR-CHANNEL C-S1, TASK-170 §8: only a pure channel post gets
            // here; the command arm routes the rest secure (`sends_secure`).
            // A direct call with anything else is refused, since there is no
            // classic envelope to build it with. G-S1: rel_from_hex is mandatory
            // in a pair with channel_id_hex for relay posts.
            let Some(cid) = channel_id_hex.filter(|_| image.is_none() && files.is_empty()) else {
                warn!(send_id = %send_id, "SendLxmf: not a channel post — refused");
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: "not-a-channel-post".into(),
                        },
                    },
                );
                return;
            };

            // --- HIT: the path is known — send at once. ---
            if let Some(path_entry) = state.path_table.get(&recipient_hash) {
                let recipient_pub = path_entry.public_identity.clone();
                let timestamp = clock.unix_secs_f64();

                // TASK-170 §7.1: the post goes through the funnel. Its row
                // keeps the signed LXMF, so a replay seals it afresh.
                let signed_lxmf = build_post(
                    me,
                    recipient_hash,
                    timestamp,
                    &content,
                    &cid,
                    rel_from_hex.as_deref(),
                );
                let row = min_store::outbox::OutboxInsertFull {
                    send_id: &send_id,
                    dest_hash: recipient_hash,
                    payload: &signed_lxmf,
                    payload_kind: min_store::outbox::PayloadKind::SignedLxmf,
                    title: if title.is_empty() {
                        None
                    } else {
                        Some(&title[..])
                    },
                    content: &content,
                    now_ms,
                    expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                    reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                    lxmf_timestamp_f64: Some(timestamp),
                    image_bytes: None,
                    image_type: None,
                    file_name: None,
                    file_bytes: None,
                };
                let outbox_id = match state.store.outbox_insert_full(row) {
                    Ok(id) => id,
                    Err(e) => {
                        warn!(error = %e, send_id = %send_id, "post: outbox insert failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("store: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };
                emit(
                    events_tx,
                    NodeEvent::OutboxLxmfTimestampSet {
                        send_id: send_id.clone(),
                        ts_f64: timestamp,
                    },
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: send_id.clone(),
                        status: SendStatus::Queued,
                    },
                );
                super::send_signed_row(
                    send_id,
                    outbox_id,
                    recipient_hash,
                    &recipient_pub,
                    signed_lxmf,
                    me,
                    transport,
                    events_tx,
                    now_ms,
                    state,
                )
                .await;
                return;
            }

            // --- MISS: the path is unknown — start the pathfinder state machine. ---
            // TASK-188, TASK-170 §7.1: a post is signed now, without B's key,
            // so its row keeps the channel while the path resolves.
            let timestamp = clock.unix_secs_f64();
            let post = build_post(
                me,
                recipient_hash,
                timestamp,
                &content,
                &cid,
                rel_from_hex.as_deref(),
            );
            let outbox_id =
                match state
                    .store
                    .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                        send_id: &send_id,
                        dest_hash: recipient_hash,
                        payload: &post,
                        payload_kind: min_store::outbox::PayloadKind::SignedLxmf,
                        title: if title.is_empty() {
                            None
                        } else {
                            Some(&title[..])
                        },
                        content: &content,
                        now_ms,
                        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                        lxmf_timestamp_f64: Some(timestamp),
                        image_bytes: None,
                        image_type: None,
                        file_name: None,
                        file_bytes: None,
                    }) {
                    Ok(id) => id,
                    Err(e) => {
                        warn!(error = %e, send_id = %send_id,
                        "post: outbox insert failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("store: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };
            emit(
                events_tx,
                NodeEvent::OutboxLxmfTimestampSet {
                    send_id: send_id.clone(),
                    ts_f64: timestamp,
                },
            );
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: send_id.clone(),
                    status: SendStatus::Queued,
                },
            );

            let waiter = PathWaiter {
                send_id: send_id.clone(),
                outbox_id,
                post,
            };
            match state.pending_path.entry(recipient_hash) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    // An in-flight path resolution for this dest already exists —
                    // join as a waiter. Do NOT re-broadcast the PR and do NOT
                    // touch attempt/phase: the common retry clock will finish the path.
                    e.get_mut().waiters.push(waiter);
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    broadcast_path_request(recipient_hash, transport).await;
                    let deadline = tokio::time::Instant::now()
                        + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                    e.insert(PendingResolve {
                        waiters: vec![waiter],
                        attempt: 0,
                        phase: PathPhase::AwaitingResponse { deadline },
                    });
                }
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Resolving,
                },
            );
        }
        NodeCommand::SendEdit {
            send_id,
            recipient_hash,
            target_ts_f64,
            new_content,
        } => {
            handle_send_edit_or_delete(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                Some(new_content),
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::SendDelete {
            send_id,
            recipient_hash,
            target_ts_f64,
        } => {
            handle_send_edit_or_delete(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                None,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::DekLock => {
            // SEC-9: APPLOCK lock — zero the DEK in the live Store, so that the
            // reactive path does not write plaintext to disk (Err(Locked) → drop).
            state.store.lock();
            info!("SEC-9: Store locked — DEK zeroed, new seal/open will be rejected");
        }
        NodeCommand::DekUnlock { .. } => {
            // C1: intercepted in node_loop before dispatch (owned Store move into
            // spawn_blocking for the heavy spool drain — unreachable through
            // &mut in the god signature handle_command). It does not get here; the arm is
            // only for exhaustiveness (mirror of SetBackgroundDelivery/SetProfileStatus).
            debug_assert!(false, "DekUnlock must be intercepted in node_loop");
        }
        NodeCommand::SetBackgroundDelivery { .. } => {
            // FT-net4 bug-2/7 (M3): intercepted in node_loop before dispatch
            // (mutates loop-local). It does not get here; the arm is only for
            // exhaustiveness. debug_assert catches a regression in tests, release
            // — a silent no-op (the node survives).
            debug_assert!(
                false,
                "SetBackgroundDelivery must be intercepted in node_loop"
            );
        }
        NodeCommand::SetBackgroundResend { .. } => {
            // MSGR-DELIVERY: also intercepted in node_loop (mirror of
            // SetBackgroundDelivery) — the arm is only for exhaustiveness.
            debug_assert!(
                false,
                "SetBackgroundResend must be intercepted in node_loop"
            );
        }
        NodeCommand::SetPowerState { .. } => {
            // `TRANSPORT-BATTERY-AWARE`: also intercepted in node_loop
            // (mirror SetBackgroundDelivery) — arm exists only for
            // exhaustiveness.
            debug_assert!(false, "SetPowerState must be intercepted in node_loop");
        }
        NodeCommand::ResendOutbox { .. } => {
            // MSGR-DELIVERY: intercepted in node_loop (needs owned Store).
            debug_assert!(false, "ResendOutbox must be intercepted in node_loop");
        }
        NodeCommand::SetProfileStatus { .. } => {
            // MSGR-PROFILE: intercepted in node_loop before dispatch (mutates
            // loop-local profile_status/announce_app_data). It does not get here;
            // the arm is only for exhaustiveness (mirror of SetBackgroundDelivery).
            debug_assert!(false, "SetProfileStatus must be intercepted in node_loop");
        }
        NodeCommand::ForgetContact { peer_hash } => {
            // Contact-delete S2: atomic hard-wipe of the per-peer state
            // (Store + state.path_table + state.ratchet_registry). Step by step, not
            // transactionally across all three (the Store transaction guarantees its own
            // atomicity; the in-memory state inherits the Store outcome);
            // partial failure (Locked Store) → in-memory cleanup is still done
            // anyway, so that the peer does not "come back to life" via a path hit.
            let store_stats = match state.store.forget_contact(&peer_hash) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!(
                        peer = %hex::encode(peer_hash),
                        error = %e,
                        "ForgetContact: Store wipe failed (locked?); in-memory cleanup happens \
                            anyway"
                    );
                    None
                }
            };
            let path_removed = state.path_table.remove(&peer_hash);
            let ratchet_removed = state.ratchet_registry.remove(&peer_hash);
            info!(
                peer = %hex::encode(peer_hash),
                inbox = ?store_stats.map(|s| s.inbox_deleted),
                outbox = ?store_stats.map(|s| s.outbox_deleted),
                known_dest = ?store_stats.map(|s| s.known_dest_deleted),
                path_removed,
                ratchet_removed,
                "Contact-delete S2: ForgetContact complete"
            );
        }
        NodeCommand::ResetRatchet { peer_credential_pk } => {
            // A-S1 S4a: user-initiated reset of the persisted MLS state after
            // SessionDesyncDetected. Idempotent: no row → Ok(false), not an
            // error. Locked Store → silent log + drop (the UI will get a fresh
            // drift event at the next restore-LR attempt).
            match state.store.mls_state_delete(&peer_credential_pk) {
                Ok(true) => info!(
                    cred = %hex::encode(&peer_credential_pk),
                    "A-S1 S4a: mls_state deleted (ResetRatchet); the UI must call \
                        EstablishSecureSession for a fresh handshake"
                ),
                Ok(false) => info!(
                    cred = %hex::encode(&peer_credential_pk),
                    "A-S1 S4a: ResetRatchet — no persisted mls_state, idempotent ok"
                ),
                Err(e) => warn!(
                    cred = %hex::encode(&peer_credential_pk),
                    error = %e,
                    "A-S1 S4a: ResetRatchet failed (Store error)"
                ),
            }
        }
        NodeCommand::EstablishSecureSession { dest_hash } => {
            // A-S4c2: idempotent if already Established.
            if state.ratchet_registry.is_established(&dest_hash) {
                info!(
                    dest = %hex::encode(dest_hash),
                    "EstablishSecureSession: already Established, idempotent ignore"
                );
                return;
            }
            request_secure_session(dest_hash, me, transport, events_tx, state).await;
        }
        NodeCommand::RequestPqBundle { dest_hash } => {
            // ANNOUNCE-A3b: the peer's core keys are needed both for the Link (verify LP), and
            // for checking the bundle. Taken from the path table (RAM) or from
            // `known_destinations` (disk) — the second branch matters: after the slim-down
            // (A5) a peer record may well be core-only and survive a
            // restart. A peer about whom nothing is known is an honest refusal, and not
            // a PathRequest: fetching the bundle is for someone we have already seen
            // (lazy trigger on send — A4).
            let peer_pub = state
                .path_table
                .get(&dest_hash)
                .map(|e| e.public_identity.clone())
                .or_else(|| {
                    state
                        .store
                        .known_dest_get(dest_hash)
                        .ok()
                        .flatten()
                        .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                });
            match peer_pub {
                Some(p) => {
                    // An explicit command "give me this peer's keys" is a conscious
                    // action of the user (QR/NFC/"add to contacts",
                    // `meet_over_air` in the scenes). The full set, including
                    // part B.
                    let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
                    initiate_bundle_pull(
                        dest_hash,
                        p,
                        PqBundleWant::Verify,
                        noted,
                        transport,
                        &state.bundle_relay,
                        &mut state.bundle_pulls,
                        events_tx,
                    )
                    .await
                }
                None => {
                    warn!(
                        dest = %hex::encode(dest_hash),
                        "A3b: RequestPqBundle for an unknown peer — no core keys"
                    );
                    emit(
                        events_tx,
                        NodeEvent::PqBundleFailed {
                            dest_hash,
                            reason: "peer identity unknown".to_string(),
                        },
                    );
                }
            }
        }
        NodeCommand::InitiatePqLink {
            dest_hash,
            responder_pub64,
            responder_mldsa_pub,
        } => {
            // S6-A4c: build the PQ-LR (X25519+ML-KEM-1024), slice it into
            // framed fragments under a random hs_id, broadcast it. The responder
            // reassembles → respond_pq_link → sends LP fragments back;
            // on their reassembly the initiator finishes the session (see the recv arm).
            let hs_id: [u8; 16] = {
                use rand::Rng;
                let mut h = [0u8; 16];
                rand::rng().fill_bytes(&mut h);
                h
            };
            let init = state.pq_link_state.initiate(
                dest_hash,
                responder_pub64,
                responder_mldsa_pub,
                hs_id,
                clock.now(),
            );
            for f in init.framed_fragments {
                transport.broadcast(f).await;
            }
            info!(
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(init.expected_link_id),
                "S6-A4c: PQ-Link initiated (suite 0x02, fragmented)"
            );
        }
        NodeCommand::ResolveContact { dest_hash } => {
            // FT-1: bootstrap of the identity exchange at QR-add. (1) self-announce —
            // the peer learns our pub-key (verify on the incoming one); (2) PathRequest —
            // we learn the path/identity of the peer (it will answer with a self-announce
            // via the own-dest PathRequest handler). If a HIT already exists → no PathRequest
            // is needed (path known), but the self-announce is still useful, so that the peer
            // learns us if it does not yet. Lightweight: does NOT bring up a Link.
            // Self-announce via the shared `state.announce_limiter` (invariant "rate-cap
            // shared", node.rs tick/propagation) — we do not spawn uncapped announces.
            let now_rc = clock.now();
            let raw = crate::handlers::announce_wire_observed(
                &build_self_announce(me, &state.announce_app_data, my_lxmf_dest, clock),
                "resolve-contact",
            );
            let bytes = raw.len() as u64;
            let n_ann = if state.announce_limiter.can_send(now_rc, bytes) {
                let n = transport.broadcast(raw).await;
                state.announce_limiter.record_sent(now_rc, bytes);
                n
            } else {
                if let Some(sink) = &events_tx {
                    sink.note_announce_tx_capped();
                }
                tracing::debug!("ResolveContact self-announce skipped (announce rate-cap)");
                0
            };
            let had_path = state.path_table.get(&dest_hash).is_some();
            if !had_path {
                broadcast_path_request(dest_hash, transport).await;
            }
            // `BUNDLE-B-LAZY-PULL`: adding to contacts is exactly the conscious
            // action for which the offline pre-key is needed. The intent is noted here;
            // part B arrives either at once (identity already verified ⇒ catch-up),
            // or attached to the first bundle fetch.
            // There is no "pull the key" button in the UI on purpose: the meaning of the action is
            // "this is my correspondent", not "download 5003 bytes".
            let noted = note_prekey_intent(&state.store, dest_hash, PullIntent::ToSend);
            if let Some((bound_pub, noted)) =
                plan_prekey_top_up(dest_hash, &state.store, &state.path_table, noted)
            {
                initiate_bundle_pull(
                    dest_hash,
                    bound_pub,
                    PqBundleWant::Prekey,
                    noted,
                    transport,
                    &state.bundle_relay,
                    &mut state.bundle_pulls,
                    events_tx,
                )
                .await;
            }
            info!(
                dest = %hex::encode(dest_hash),
                announce_receivers = n_ann,
                had_path,
                "ResolveContact: self-announce + (MISS) PathRequest broadcast + prekey intent"
            );
        }
        NodeCommand::SendLxmfSecure { .. } => {
            // OPT-2-followup: intercepted in node_loop before dispatch
            // (handle_send_secure — spawn_blocking requires owned Store/
            // RatchetRegistry, unreachable through &mut of this signature).
            // It does not get here; the arm is only for exhaustiveness. debug_assert
            // catches a regression in tests, release — a silent no-op.
            debug_assert!(false, "SendLxmfSecure must be intercepted in node_loop");
        }
        NodeCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        } => {
            // MSGR-READ: empty-content LXMF read receipt. HIT-only (no
            // path ⇒ silent drop; the volatile cursor goes stale faster than
            // propagation delivery). We do NOT insert into outbox (a meta message,
            // statusless — the UI does not see it) and do NOT wait for PROOF.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendReadReceipt: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_read_receipt(me, peer_hash, now_f64, read_to_f64);
            send_opportunistic(
                transport,
                me,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                read_to_f64,
                "SendReadReceipt: sent opportunistic",
            );
        }
        NodeCommand::SendReaction {
            peer_hash,
            target_ts_f64,
            emoji,
        } => {
            // MSGR-REACT: (1) local echo — apply to our state.store BEFORE
            // wire send, the UI updates instantly (advisor #2: REACT differs from a
            // READ receipt — the reactor sees its own reaction at once, without waiting
            // for the delivery loop). (2) HIT-only opportunistic
            // wire send (no path ⇒ silent drop; we do not fall back to propagation —
            // a reaction is volatile).
            //
            // Lookup order for local echo: inbox first (the more frequent
            // scenario — reacting to a peer's message), outbox as fallback
            // (self-react to one's own). Symmetric to apply_incoming_reaction.
            let now = clock.unix_ms_i64();
            let mut applied = 0u64;
            match state.store.inbox_set_reaction(
                peer_hash,
                target_ts_f64,
                min_store::ReactionSide::Mine,
                &emoji,
                now,
            ) {
                Ok(n) if n > 0 => applied = n,
                Ok(_) => {
                    // Fallback: self-react to our own outbox.
                    match state.store.outbox_set_reaction(
                        peer_hash,
                        target_ts_f64,
                        min_store::ReactionSide::Mine,
                        &emoji,
                        now,
                    ) {
                        Ok(n) => applied = n,
                        Err(e) => {
                            warn!(error = %e, "outbox_set_reaction local-echo failed");
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "inbox_set_reaction local-echo failed");
                }
            }
            emit(
                events_tx,
                NodeEvent::ReactionApplied {
                    peer_hash,
                    target_ts_f64,
                    emoji: emoji.clone(),
                    side: min_store::ReactionSide::Mine,
                    count: applied,
                },
            );

            // Wire send (HIT-only).
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendReaction: no path — silent drop (local-echo OK)",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf =
                min_lxmf::build_reaction(me, peer_hash, now_f64, target_ts_f64, &emoji);
            send_opportunistic(
                transport,
                me,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                target_ts_f64,
                "SendReaction: sent opportunistic",
            );
        }
        NodeCommand::SendTyping { peer_hash } => {
            // MSGR-TYPING: meta-LXMF typing indicator. The send-side debounce ≥5s
            // is done on the UI side; here it is HIT-only opportunistic — typing
            // is volatile, we do not fall back to propagation. We do NOT insert into the outbox.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendTyping: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_typing(me, peer_hash, now_f64);
            send_opportunistic(
                transport,
                me,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                "SendTyping: sent opportunistic",
            );
        }
        NodeCommand::SendAvatar { peer_hash, avatar } => {
            // MSGR-PROFILE (unit 16): the micro-avatar — meta-LXMF, HIT-only
            // opportunistic (mirror of SendScreenPolicy). The ceiling overrun
            // is cut off HERE and loudly: a packet without bytes would reach the peer as
            // an "empty avatar", and it would not understand that the photo did not fit.
            if avatar.len() > min_lxmf::MAX_AVATAR_BYTES || avatar.is_empty() {
                tracing::warn!(
                    peer = %hex::encode(peer_hash),
                    len = avatar.len(),
                    cap = min_lxmf::MAX_AVATAR_BYTES,
                    "SendAvatar: avatar over the ceiling — not sent",
                );
                return;
            }
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendAvatar: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_avatar(me, peer_hash, now_f64, &avatar);
            send_opportunistic(
                transport,
                me,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                len = avatar.len(),
                "SendAvatar: sent opportunistic",
            );
        }
        NodeCommand::SendScreenPolicy {
            peer_hash,
            no_screenshot,
            no_forward,
        } => {
            // SCRSEC-2 A: meta-LXMF with the current policy A. HIT-only
            // opportunistic (volatile sync); path-miss → silent drop.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendScreenPolicy: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf =
                min_lxmf::build_screen_policy(me, peer_hash, now_f64, no_screenshot, no_forward);
            send_opportunistic(
                transport,
                me,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                no_screenshot,
                "SendScreenPolicy: sent opportunistic",
            );
        }
        NodeCommand::SendScreenshotTaken { peer_hash } => {
            // SCRSEC-2 notification: meta-LXMF "I took a screenshot". HIT-only
            // opportunistic (mirror SendTyping); path-miss → silent drop.
            let path_entry = match state.path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendScreenshotTaken: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_screenshot_taken(me, peer_hash, now_f64);
            send_opportunistic(
                transport,
                me,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                "SendScreenshotTaken: sent opportunistic",
            );
        }
        NodeCommand::SendRosterLeave {
            owner_hash,
            roster_id_hex,
        } => {
            // GROUP-leave-wire S2: HIT-only opportunistic; Android has already
            // done roster_delete locally, here only the wire notification to the
            // owner. Path miss → silent drop (volatile membership sync).
            let Some(path_entry) = state.path_table.get(&owner_hash) else {
                tracing::debug!(
                    owner = %hex::encode(owner_hash),
                    roster = %roster_id_hex,
                    "SendRosterLeave: no path — silent drop",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let timestamp = clock.unix_secs_f64();
            let signed_lxmf =
                min_lxmf::build_roster_leave(me, owner_hash, timestamp, &roster_id_hex);
            let outcome = super::send_kept(
                transport,
                me,
                owner_hash,
                &recipient_pub,
                signed_lxmf,
                events_tx,
                clock.unix_ms_i64(),
                &mut state.store,
                &mut state.blocked_sends,
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                owner = %hex::encode(owner_hash),
                roster = %roster_id_hex,
                ?outcome,
                "SendRosterLeave: sent opportunistic",
            );
        }
        NodeCommand::SendRosterJoin {
            roster_id_hex,
            invite_sig,
        } => {
            // `ONBOARD-3`: someone who joined by link asks the owner to enter him
            // as a member. `roster_accept` has already recorded the roster locally, here
            // only the wire.
            let Ok(sig) = <[u8; min_lxmf::ROSTER_JOIN_SIG_LEN]>::try_from(invite_sig.as_slice())
            else {
                warn!(
                    len = invite_sig.len(),
                    "SendRosterJoin: signature has the wrong length — drop",
                );
                return;
            };
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(roster = %roster_id_hex, "SendRosterJoin: invalid roster_id");
                return;
            };
            // The owner's key is taken from OUR OWN roster row, not from
            // `state.path_table`: it arrived together with the link. A path gate would take
            // away the only chance to join from someone who has just scanned the link —
            // `broadcast` in `send_opportunistic` needs no path; it was only for
            // another's public key (same reasoning as the `SendRosterRemove` fan-out below).
            // the same reasoning as for the fan-out of `SendRosterRemove` below).
            let owner_identity = match state.store.roster_get(&roster_id) {
                Ok(Some(row)) => row.owner_identity,
                Ok(None) => {
                    warn!(roster = %roster_id_hex, "SendRosterJoin: roster not found locally");
                    return;
                }
                Err(e) => {
                    warn!(error = %e, "SendRosterJoin: roster_get failed");
                    return;
                }
            };
            let owner_pub = match min_identity::PublicIdentity::from_hybrid_bytes(&owner_identity) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "SendRosterJoin: owner_identity invalid");
                    return;
                }
            };
            let owner_hash =
                match min_identity::Destination::single_input(&owner_pub, "lxmf", &["delivery"]) {
                    Ok(d) => d.hash,
                    Err(e) => {
                        warn!(error = %e, "SendRosterJoin: owner's dest cannot be built");
                        return;
                    }
                };
            let timestamp = clock.unix_secs_f64();
            let signed =
                min_lxmf::build_roster_join(me, owner_hash, timestamp, &roster_id_hex, &sig);
            // `send_opportunistic`, not our own `identity_encrypt`: only it
            // keeps the fail-closed ANNOUNCE-A5 and holds the request until
            // `PqBundleBound`, if the owner's bundle has not yet been fetched
            // (`ROSTER-REMOVE-A5-UNBOUND` — the same class).
            let sent = send_opportunistic(
                transport,
                me,
                owner_hash,
                &owner_pub,
                &signed,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                owner = %hex::encode(owner_hash),
                roster = %roster_id_hex,
                outcome = ?sent,
                "SendRosterJoin: join-request sent",
            );
        }
        NodeCommand::SendRosterInvite {
            send_id,
            target_dest_hash,
            roster_id_hex,
        } => {
            // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushes a signed
            // invite straight to a known contact instead of an out-of-band QR or
            // link. Our own store is not touched: membership appears only through
            // the `SendRosterJoin` round-trip once the target accepts, the same
            // path a self-served join by link takes (`ONBOARD-3`).
            //
            // Every refusal is reported as a `Failed` receipt under `send_id`:
            // the FFI call returns before this arm runs, so a log line alone
            // would be a silent drop for the user.
            let fail = |reason: String| {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: send_id.clone(),
                        status: SendStatus::Failed { reason },
                    },
                );
            };
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(roster = %roster_id_hex, "SendRosterInvite: invalid roster_id");
                fail(format!("invalid roster id: {roster_id_hex}"));
                return;
            };
            let row = match state.store.roster_get(&roster_id) {
                Ok(Some(row)) => row,
                Ok(None) => {
                    warn!(roster = %roster_id_hex, "SendRosterInvite: roster not found locally");
                    fail(format!("roster not found: {roster_id_hex}"));
                    return;
                }
                Err(e) => {
                    warn!(error = %e, "SendRosterInvite: roster_get failed");
                    fail(format!("store: {e}"));
                    return;
                }
            };
            // Owner-only v1: the invite carries the owner's signature over the
            // roster, so nobody else can mint one. The gate lives here and not
            // only in the UI, because this command is the whole FFI surface.
            if row.my_role != min_store::roster::RosterRole::Owner {
                warn!(roster = %roster_id_hex, "SendRosterInvite: caller is not the roster owner");
                fail(ROSTER_INVITE_NOT_OWNER.into());
                return;
            }
            // PQ-BODY-1: the invite rides only inside an established secure-MLS
            // session, never the opportunistic X25519-only envelope. Without a
            // session we start one through the same funnel as the explicit
            // `EstablishSecureSession` command and let the user retry; this
            // arm keeps no queue of its own.
            if !state.ratchet_registry.is_established(&target_dest_hash) {
                request_secure_session(target_dest_hash, me, transport, events_tx, state).await;
                fail(ROSTER_INVITE_NO_SECURE_SESSION.into());
                return;
            }
            // SIM-FIND-8: a dead Link must be detected before `encrypt_app`,
            // which advances the ratchet; a generation spent on a frame that
            // never leaves would desynchronise the peers.
            let link_alive = state
                .ratchet_registry
                .established_link_id(&target_dest_hash)
                .is_some_and(|lid| state.link_registry.derived_key(&lid).is_some());
            if !link_alive {
                fail(ROSTER_INVITE_LINK_DOWN.into());
                return;
            }
            let invite_blob = match min_store::roster_invite::sign_invite(
                me,
                &row.name,
                row.policy,
                row.created_at_ms,
            ) {
                Ok(b) => b,
                Err(e) => {
                    warn!(error = ?e, "SendRosterInvite: sign_invite failed");
                    fail(format!("sign invite: {e:?}"));
                    return;
                }
            };
            let lxmf_wire = min_lxmf::build_roster_invite(
                me,
                target_dest_hash,
                clock.unix_secs_f64(),
                &invite_blob,
            );
            debug!(
                target = %hex::encode(target_dest_hash),
                roster = %roster_id_hex,
                len = lxmf_wire.len(),
                "SendRosterInvite: invite handed to the secure Link",
            );
            let (store, registry) = transmit_secure_lxmf(
                clock,
                send_id,
                target_dest_hash,
                lxmf_wire,
                false,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                transport,
                events_tx,
                None,
                state,
            )
            .await;
            state.store = store;
            state.ratchet_registry = registry;
        }
        NodeCommand::SendRosterRemove {
            member_hash,
            roster_id_hex,
            member_identity_hex,
        } => {
            // GROUP-remove-wire: the owner has already removed the member locally
            // (`RosterViewScreen.kt` calls `rosterRemoveMember` before this
            // command), here only the wire. There are TWO notifications, and they are
            // independent:
            //   (1) to the excluded one — its UI will close the roster (RosterRemovedSelf);
            //   (2) fan-out to the other members — otherwise the excluded one stays in
            //       THEIR copy of the roster until a full re-share
            //       (`ROSTER-REMOVE-NO-FANOUT`). Before this fix the
            //       `RosterMemberRemoved` branch of the receiver was produced by nobody.
            //
            // Both go through `send_opportunistic`, not through our own
            // `identity_encrypt`: only it keeps the fail-closed ANNOUNCE-A5.
            // A peer known only by a slim card (core-only, PQ bundle not yet
            // fetched) is NOT addressed physically — `min_crypto::pair_envelope::seal` salts
            // HKDF with the hash of the core keys, the recipient salts with its real one, and
            // the AEAD tag does not match. Our own cipher here put onto the air a packet
            // that was certainly unopenable: a measurement on a freshly raised node gave
            // `is_pq_bound = false`, and the notification to the excluded one did not
            // arrive AT ALL (`ROSTER-REMOVE-A5-UNBOUND`). `send_opportunistic`
            // instead holds it and retries on `PqBundleBound`.
            let timestamp = clock.unix_secs_f64();

            // (1) The excluded one is no longer in the roster ⇒ we take his public key
            //     from state.path_table (HIT-only, as before). A path miss = skip,
            //     and NOT an exit from the handler: the unavailability of the excluded one
            //     must not deprive the others of their notifications.
            match state.path_table.get(&member_hash) {
                Some(path_entry) => {
                    let recipient_pub = path_entry.public_identity.clone();
                    let signed = min_lxmf::build_roster_remove(
                        me,
                        member_hash,
                        timestamp,
                        &roster_id_hex,
                        &member_identity_hex,
                    );
                    let sent = send_opportunistic(
                        transport,
                        me,
                        member_hash,
                        &recipient_pub,
                        &signed,
                        &mut state.blocked_sends,
                        events_tx,
                        &mut state.store,
                        clock.unix_ms_i64(),
                        &mut MetaResourcePush::new(
                            &state.ratchet_registry,
                            &state.link_registry,
                            &mut state.resource_links,
                            &mut state.pairs,
                        ),
                    )
                    .await;
                    tracing::debug!(
                        member = %hex::encode(member_hash),
                        roster = %roster_id_hex,
                        outcome = ?sent,
                        "SendRosterRemove: notification to the removed member",
                    );
                }
                None => tracing::debug!(
                    member = %hex::encode(member_hash),
                    roster = %roster_id_hex,
                    "SendRosterRemove: no path to removed member — skip (fan-out continues)",
                ),
            }

            // (2) Fan-out to the other members. Keys are taken from the roster, not from
            //     state.path_table: the addressee is known to us by membership, and the path gate
            //     gives nothing here — `broadcast` does not require a path,
            //     it was needed only for another's public key. It mirrors the
            //     owner relay of channel posts (`relay_channel_post`), which
            //     also fans out by stored identity without a path gate.
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(
                    roster = %roster_id_hex,
                    "SendRosterRemove: invalid roster_id — fan-out skipped",
                );
                return;
            };
            let members = match state.store.roster_list_members(&roster_id) {
                Ok(m) => m,
                Err(e) => {
                    warn!(
                        error = %e,
                        "SendRosterRemove: roster_list_members failed — fan-out skipped",
                    );
                    return;
                }
            };
            let me_identity = me.public().to_bytes();
            // The excluded one is already absent from the list in the normal order; the check
            // by core-64 guards against a caller who fired the wire BEFORE the
            // local removal — otherwise he would get the packet twice.
            let removed_core = parse_member_identity_hex(&member_identity_hex);
            for member in members {
                if member.member_identity.get(..64) == Some(&me_identity[..]) {
                    continue;
                }
                if let Some(removed) = removed_core {
                    if member.member_identity.get(..64) == Some(&removed[..]) {
                        continue;
                    }
                }
                // S8c: member_identity = hybrid (2016B) ⇒ BOUND identity ⇒
                // dest = the binding address on which the member actually listens.
                let member_pub = match min_identity::PublicIdentity::from_hybrid_bytes(
                    &member.member_identity,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "SendRosterRemove fan-out: member identity invalid");
                        continue;
                    }
                };
                let dest = match min_identity::Destination::single_input(
                    &member_pub,
                    "lxmf",
                    &["delivery"],
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        warn!(error = %e, "SendRosterRemove fan-out: dest build failed");
                        continue;
                    }
                };
                let signed = min_lxmf::build_roster_remove(
                    me,
                    dest.hash,
                    timestamp,
                    &roster_id_hex,
                    &member_identity_hex,
                );
                let sent = send_opportunistic(
                    transport,
                    me,
                    dest.hash,
                    &member_pub,
                    &signed,
                    &mut state.blocked_sends,
                    events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    &mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                        &mut state.pairs,
                    ),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest.hash),
                    roster = %roster_id_hex,
                    outcome = ?sent,
                    "SendRosterRemove: fan-out to a roster member",
                );
            }
        }
        NodeCommand::CreateGroup {
            name,
            initial_members,
        } => {
            // GROUP-FS F4: create the MLS group + emit GroupCreated + send
            // kp_req to each initial_member opportunistic HIT-only (mirror of
            // SendTyping). The pending-invite TTL (1h) is registered inside
            // state.group_registry.create_group; the tick prune emits
            // GroupMemberInviteFailed on TTL expiry.
            let _ = name; // F4-scope: name is not yet persisted at the wire level
            let now_ms = clock.unix_ms_i64();
            let group_id = match state.group_registry.create_group(
                me,
                &initial_members,
                &mut state.store,
                now_ms,
            ) {
                Ok(gid) => gid,
                Err(e) => {
                    warn!(error = ?e, "CreateGroup: registry.create_group failed");
                    return;
                }
            };
            // Save-before-emit: persist has already been done inside create_group.
            // At this moment the owner sees himself as the only member;
            // the invited ones are added through the GroupCreated-after-Welcome flow.
            // `F4-PREJOIN`: the group itself is persisted inside, but the
            // pending invites for its initial_members are not; without them a restart before
            // the arrival of the kp_resp's would leave the group with not a single invited member.
            state.group_registry.persist_prejoin(me, &mut state.store);
            emit(
                events_tx,
                NodeEvent::GroupCreated {
                    group_id: group_id.clone(),
                    members: vec![my_lxmf_dest_hash(me)],
                    // The owner path is always fresh — create_group emits a new entry.
                    previous_membership: false,
                },
            );
            // Opportunistic kp_req to each initial member.
            let now_f64 = clock.unix_secs_f64();
            for peer_hash in &initial_members {
                let Some(path_entry) = state.path_table.get(peer_hash) else {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "CreateGroup kp_req: no path — silent drop (pending TTL handles retry)",
                    );
                    continue;
                };
                let recipient_pub = path_entry.public_identity.clone();
                let signed_lxmf = min_lxmf::build_kp_request(me, *peer_hash, now_f64);
                send_opportunistic(
                    transport,
                    me,
                    *peer_hash,
                    &recipient_pub,
                    &signed_lxmf,
                    &mut state.blocked_sends,
                    events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    &mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                        &mut state.pairs,
                    ),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(peer_hash),
                    group = %hex::encode(&group_id),
                    "CreateGroup: kp_req sent opportunistic",
                );
            }
        }
        NodeCommand::SendGroupMessage {
            send_id,
            group_id,
            plaintext,
        } => {
            // GROUP-FS F5: MLS encrypt → HIT-only fan-out to the known members.
            // Encrypt ONCE (the common MLS group key); the same ciphertext
            // goes to each. Per-member ack (read-receipt aggregation) — F6.
            //
            // `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: a post written with
            // the transport off already has its history row
            // (`group_inbox_insert_pending`), and the startup drain hands it
            // here under that row's `send_id`. `true` below means the row
            // exists, so the outgoing insert at the end of this arm is skipped.
            // Taken off before the early returns: a post that fails here stays
            // in history as written, not as waiting forever. On a store error
            // the insert still happens — a duplicate row beats a lost one.
            let already_in_history = state
                .store
                .group_inbox_clear_pending(&group_id, &send_id)
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, %send_id, "group_inbox_clear_pending failed");
                    false
                });
            let Some(session) = state.group_registry.session_mut(&group_id) else {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: format!("group {} unknown", hex::encode(&group_id)),
                        },
                    },
                );
                return;
            };
            // TASK-170 §5: stamped once, here; every copy carries it and the
            // outgoing history row takes the same time.
            let msg_ts_ms = clock.unix_ms_i64();
            let encrypted = session.encrypt(&crate::group_app::frame_live(msg_ts_ms, &plaintext));
            if let Some(sink) = events_tx.as_ref() {
                sink.note_group_mls_encrypted();
            }
            let ciphertext = match encrypted {
                Ok(ct) => ct,
                Err(e) => {
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed {
                                reason: format!("MLS encrypt: {e}"),
                            },
                        },
                    );
                    return;
                }
            };
            // GROUP-WIRE-NO-SIZE-GATE: when `encode_payload` exceeds the cap
            // it SILENTLY does not write the `min:mls_app_msg` field and returns a valid
            // empty meta-LXMF (`min-lxmf/src/lib.rs`, the `app_msg` filter).
            // The recipient ignores such a packet, and before this fix the sender
            // got `Delivered`. A guaranteed loss with a lie in the UI ⇒
            // an honest `Failed` BEFORE sending and before writing to history.
            if (ciphertext.len() as u64) > min_lxmf::MAX_GROUP_MSG_BYTES {
                warn!(
                    group = %hex::encode(&group_id),
                    ciphertext_len = ciphertext.len(),
                    cap = min_lxmf::MAX_GROUP_MSG_BYTES,
                    "GROUP-WIRE-NO-SIZE-GATE: group message over the cap of min:mls_app_msg — \
                        the field would have been cut silently, send cancelled"
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: format!(
                                "group message too large: {} B ciphertext > {} B cap",
                                ciphertext.len(),
                                min_lxmf::MAX_GROUP_MSG_BYTES
                            ),
                        },
                    },
                );
                return;
            }
            let recipients = session.other_members_credentials();
            if recipients.is_empty() {
                // Owner before Welcome: only we are in the group. Encrypt passed,
                // but there is nowhere to fan out — an honest UX `Failed`.
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: "no known members yet (pending invites)".into(),
                        },
                    },
                );
                return;
            }
            let now_f64 = clock.unix_secs_f64();
            // Resolve the member credential (32B Ed25519 sign-pub from MLS) →
            // (lxmf_dest_hash, full_public_identity). The credential does NOT
            // contain the X25519 enc-half, so the PublicIdentity cannot be restored
            // directly — we take it from the state.path_table
            // entries, where the full identity was saved from the announce
            // (mirror of the F4 source_resolved pattern node.rs:200-205).
            let mut wire_sent: usize = 0;
            // ANNOUNCE-A5: how many recipients are waiting for their PQ bundle. Their copies
            // are held and will go on `PqBundleBound` — this is "queued", not
            // "delivered" and not "did not arrive".
            let mut held: usize = 0;
            // `QUEUE-1`: but these copies will NEVER go — the queue of those held
            // for the recipient was full. Counting them together with `held` would mean
            // telling the user "queued" about what has already been destroyed.
            let mut dropped: usize = 0;
            // TASK-170 §5 step 5: a member who waits for its part B gets the
            // plaintext, shared by all who wait, and a catch-up on release —
            // the ciphertext would not open after a Commit or five newer
            // messages of ours. The same plaintext is what a dead pair
            // resends (§7.3).
            let waiting_group_id: Arc<[u8]> = Arc::from(group_id.as_slice());
            let waiting_body: Arc<[u8]> = Arc::from(plaintext.as_slice());
            // TASK-220: the members the ciphertext went to, or waits to go
            // to; one of them that cannot open it names it back.
            let mut ct_recipients: Vec<Vec<u8>> = Vec::new();
            // TASK-245: the member's address comes from the group's own map
            // and its identity from the path table or the disk, both by
            // address. Only a member the map lacks costs a scan of the path
            // table. A member known on disk but with no path goes as one with
            // a path: unproven, its copy is parked on a storage node.
            let member_dests = state.group_registry.dests_by_credential(&group_id);
            for cred in &recipients {
                let mapped = member_dests.get(cred).and_then(|dest| {
                    crate::pq_bundle_session::bound_identity(
                        dest,
                        &state.path_table,
                        Some(&state.store),
                    )
                    .map(|identity| (*dest, identity))
                });
                let resolved = mapped.or_else(|| {
                    state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    })
                });
                let Some((dest_hash, recipient_pub)) = resolved else {
                    if let Some(sink) = events_tx {
                        sink.note_group_fanout_no_path();
                    }
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "SendGroupMessage: no path for member (announce not yet arrived) — \
                            silent drop",
                    );
                    continue;
                };
                let outcome = if super::waits_for_bundle(
                    &state.store,
                    &state.pairs,
                    dest_hash,
                    &recipient_pub,
                    clock.unix_ms_i64(),
                ) {
                    super::wait_for_bundle(
                        &mut state.pairs.wait,
                        events_tx,
                        dest_hash,
                        crate::pair_wait::WaitPayload::GroupApp {
                            group_id: Arc::clone(&waiting_group_id),
                            msg_ts_ms,
                            body: Arc::clone(&waiting_body),
                        },
                    )
                } else {
                    let signed_lxmf =
                        min_lxmf::build_mls_app_msg(me, dest_hash, now_f64, &group_id, &ciphertext);
                    let sent = send_opportunistic(
                        transport,
                        me,
                        dest_hash,
                        &recipient_pub,
                        &signed_lxmf,
                        &mut state.blocked_sends,
                        events_tx,
                        &mut state.store,
                        clock.unix_ms_i64(),
                        &mut MetaResourcePush::new(
                            &state.ratchet_registry,
                            &state.link_registry,
                            &mut state.resource_links,
                            &mut state.pairs,
                        ),
                    )
                    .await;
                    // TASK-170 §7.3: if it went under a pair, a dead pair
                    // resends it as a catch-up; the plaintext is the one Arc.
                    let recorded = state.pairs.proofs.attach_resend(
                        &dest_hash,
                        &min_identity::full_hash(&signed_lxmf),
                        crate::pair_wait::WaitPayload::GroupApp {
                            group_id: Arc::clone(&waiting_group_id),
                            msg_ts_ms,
                            body: Arc::clone(&waiting_body),
                        },
                    );
                    if let Some(sink) = events_tx {
                        sink.note_unproven(&recorded, state.pairs.proofs.bytes());
                    }
                    if !matches!(sent, OpportunisticSend::Dropped) {
                        ct_recipients.push(cred.clone());
                    }
                    sent
                };
                let copy = match outcome {
                    OpportunisticSend::Sent => {
                        wire_sent += 1;
                        crate::events::GroupCopy::Sent
                    }
                    OpportunisticSend::Held => {
                        held += 1;
                        crate::events::GroupCopy::WaitingForBundle
                    }
                    // `QUEUE-1`: before this fix it fell into `held` and through it
                    // set `SendStatus::Queued` — that is, the thrown-away
                    // copy was shown to the user as "queued".
                    OpportunisticSend::Dropped => {
                        dropped += 1;
                        crate::events::GroupCopy::Lost
                    }
                };
                emit(
                    events_tx,
                    NodeEvent::GroupCopyStatus {
                        group_id: group_id.clone(),
                        msg_ts_ms,
                        member_dest_hash: dest_hash,
                        status: copy,
                    },
                );
                // `GROUP-FANOUT-LOG-SAYS-SENT-WHEN-HELD`: the line stood AFTER the
                // `match` and said "sent" identically for all three outcomes —
                // the held and the thrown-away copies looked like sent ones in the log.
                // The actual outcome is printed now; the three outcomes were introduced
                // precisely for this distinction.
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    ?outcome,
                    "GROUP-FS F5: app_msg fanout",
                );
            }
            if !ct_recipients.is_empty() {
                state.group_registry.keep_sent(
                    Arc::clone(&waiting_group_id),
                    &ciphertext,
                    msg_ts_ms,
                    Arc::clone(&waiting_body),
                    ct_recipients,
                    clock.unix_ms_i64(),
                );
            }
            let status = if wire_sent > 0 {
                SendStatus::Delivered {
                    kind: ProofKind::Packet,
                }
            } else if held > 0 {
                // A5: no copy has gone out, but none is lost either — all recipients
                // are waiting for the bundle fetch. Saying `Delivered` would be a lie
                // toward the UI, `Failed` a lie in the other direction.
                //
                // `QUEUE-1`: `held > 0` is checked BEFORE `dropped > 0`
                // on purpose. If even one copy is really held, the message
                // it still goes, and `Queued` is true; a partial loss is shown by the
                // `warn!` below. `Queued` was a lie only in the case where
                // there are no held copies at all, and `held` was inflated by the thrown-away ones.
                SendStatus::Queued
            } else if dropped > 0 {
                // Not a single held copy — everyone to whom it did not go was thrown away
                // by overflow. Previously this gave `Queued`.
                SendStatus::Failed {
                    reason: format!(
                        "held-send queue full for all {dropped} reachable member(s) \
                         — message dropped, no retry exists for group fan-out"
                    ),
                }
            } else {
                SendStatus::Failed {
                    reason: "all members unreachable (no paths)".into(),
                }
            };
            if dropped > 0 {
                tracing::warn!(
                    group = %hex::encode(&group_id),
                    wire_sent,
                    held,
                    dropped,
                    "QUEUE-1: some copies of the group message were dropped by overflow of the \
                        held queue"
                );
            }
            // F5-group-history-ffi: persist the outgoing message — even if not a single
            // recipient was reached (wire_sent == 0), we **did send** this message
            // ⇒ the UI must show it in history as mine.
            // ts = the message's stamp (`msg_ts_ms`).
            // Sender = my_lxmf_dest_hash(me) (our LXMF dest, for consistency;
            // mine=true ⇒ the UI draws it on the right regardless of the sender).
            if !already_in_history {
                if let Err(e) = state.store.group_inbox_insert(
                    &group_id,
                    my_lxmf_dest_hash(me),
                    &me.public().sign_pub_bytes(),
                    true,
                    &plaintext,
                    msg_ts_ms,
                    msg_ts_ms,
                ) {
                    tracing::warn!(error = %e, "F5 group_inbox_insert (outgoing) failed");
                }
            }
            emit(events_tx, NodeEvent::SendReceipt { send_id, status });
        }
        NodeCommand::AddGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-FS F6 S2: add a new member to an existing group.
            // Register a pending invite (TTL 1h) and send kp_req to the new
            // member opportunistic HIT-only (mirror of the CreateGroup invite path).
            // On kp_resp, `handle_kp_response` does add_member → produces
            // (welcome to the new one, commit to existing_members) — the fan-out of the
            // commit lives in `handle_incoming_group_meta` below.
            //
            // GROUP-FS F10 S2: admin-block reject. If the target ∈ blocked
            // in this group — reject the invite before register_pending_invite
            // and the kp_req fan-out (without side effects on the group).
            if state
                .group_registry
                .is_blocked(&group_id, &member_dest_hash)
            {
                tracing::info!(
                    peer = %hex::encode(member_dest_hash),
                    group = %hex::encode(&group_id),
                    "GROUP-FS F10 S2: AddGroupMember reject — target is blocked",
                );
                emit(
                    events_tx,
                    NodeEvent::GroupMemberBlockedReject {
                        group_id,
                        member_dest_hash,
                    },
                );
                return;
            }
            let now_ms = clock.unix_ms_i64();
            if let Err(e) = state.group_registry.register_pending_invite(
                me,
                &group_id,
                member_dest_hash,
                now_ms,
            ) {
                warn!(error = ?e, "AddGroupMember: register_pending_invite failed");
                emit(
                    events_tx,
                    NodeEvent::GroupMemberInviteFailed {
                        group_id,
                        member_source_hash: member_dest_hash,
                        reason: format!("{e}"),
                    },
                );
                return;
            }
            let now_f64 = clock.unix_secs_f64();
            let Some(path_entry) = state.path_table.get(&member_dest_hash) else {
                tracing::debug!(
                    peer = %hex::encode(member_dest_hash),
                    group = %hex::encode(group_id),
                    "AddGroupMember kp_req: no path — pending TTL handles retry",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let signed_lxmf = min_lxmf::build_kp_request(me, member_dest_hash, now_f64);
            send_opportunistic(
                transport,
                me,
                member_dest_hash,
                &recipient_pub,
                &signed_lxmf,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(member_dest_hash),
                group = %hex::encode(group_id),
                "AddGroupMember: kp_req sent opportunistic",
            );
        }
        NodeCommand::RemoveGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-FS F8 S1: remove a member. Commit fan-out HIT-only to the
            // remaining ones (mirror of F6 S2 add). A refusal (unknown group / dest_hash /
            // self / the target is the owner) goes up as an event: previously here there was
            // only a `warn!`, and the admin pressed "remove" without getting either a change
            // or an explanation — the refusal existed only in the device log.
            let outcome = match state.group_registry.remove_member(
                me,
                &group_id,
                member_dest_hash,
                &mut state.store,
            ) {
                Ok(o) => o,
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        member = %hex::encode(member_dest_hash),
                        "RemoveGroupMember failed",
                    );
                    emit(
                        events_tx,
                        NodeEvent::GroupMemberRemoveFailed {
                            group_id,
                            member_dest_hash,
                            reason: e.to_string(),
                        },
                    );
                    return;
                }
            };

            let now_ms = clock.unix_ms_i64();
            let now_f64 = clock.unix_secs_f64();

            // Commit fan-out HIT-only to the remaining members. Path miss =
            // silent drop (the S3 retry heals it — the outstanding queue below).
            for cred in &outcome.fanout_targets {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, member_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "F8 commit fan-out (remove): no path — silent drop (S3 retry)",
                    );
                    continue;
                };
                let signed_lxmf =
                    match min_lxmf::build_mls_commit(me, dest_hash, now_f64, &outcome.commit_bytes)
                    {
                        Ok(w) => w,
                        Err(e) => {
                            crate::node::note_group_meta_refused(
                                events_tx, &group_id, &dest_hash, e,
                            );
                            continue;
                        }
                    };
                send_opportunistic(
                    transport,
                    me,
                    dest_hash,
                    &member_pub,
                    &signed_lxmf,
                    &mut state.blocked_sends,
                    events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    &mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                        &mut state.pairs,
                    ),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    new_epoch = outcome.new_epoch,
                    "F8 commit fan-out (remove): sent opportunistic",
                );
            }

            // S3 retry queue: Commit to the remaining ones, target_epoch = new_epoch.
            let commit: std::sync::Arc<[u8]> = outcome.commit_bytes.as_slice().into();
            for cred in &outcome.fanout_targets {
                state.group_registry.record_outstanding(
                    group_id.clone(),
                    cred.clone(),
                    crate::group_session::FanoutKind::Commit(commit.clone()),
                    outcome.new_epoch,
                    now_ms,
                );
            }

            // GROUP-FS F9 S3: min:mls_kicked hint to the removed one (best-effort
            // HIT-only opportunistic, mirror F8 mls_left fan-out). Receiver
            // marks previous_membership=true + drops the local entry.
            // It is NOT an MLS Commit by itself; the epoch advances on the
            // remaining ones through the Commit above. The removed one learns of the fact via
            // (a) apply_commit (if it receives our Commit — it cannot decrypt it after
            // the removal) or (b) this mls_kicked notification.
            let kicked_dest = outcome.removed_dest_hash;
            let kicked_pub = state
                .path_table
                .destinations()
                .find_map(|(d, entry)| (*d == kicked_dest).then(|| entry.public_identity.clone()));
            if let Some(target_pub) = kicked_pub {
                let signed_lxmf = min_lxmf::build_mls_kicked(me, kicked_dest, now_f64, &group_id);
                send_opportunistic(
                    transport,
                    me,
                    kicked_dest,
                    &target_pub,
                    &signed_lxmf,
                    &mut state.blocked_sends,
                    events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    &mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                        &mut state.pairs,
                    ),
                )
                .await;
                tracing::debug!(
                    target = %hex::encode(kicked_dest),
                    group = %hex::encode(&group_id),
                    "F9 mls_kicked hint sent opportunistic",
                );
            } else {
                tracing::debug!(
                    target = %hex::encode(kicked_dest),
                    group = %hex::encode(&group_id),
                    "F9 mls_kicked: no path — silent drop (best-effort hint)",
                );
            }

            emit(
                events_tx,
                NodeEvent::GroupMemberRemoved {
                    group_id,
                    member_dest_hash: outcome.removed_dest_hash,
                    new_epoch: outcome.new_epoch,
                },
            );
        }
        NodeCommand::LeaveGroup { group_id } => {
            // GROUP-FS F8 S2: voluntary leave. Snapshot the fan-out targets
            // BEFORE the drop, broadcast the min:mls_left hint, then drop the local
            // delete row. Failure (unknown group / state.store-error) — silent
            // log + emit nothing (idempotent).
            let outcome = match state
                .group_registry
                .leave_group(&group_id, &mut state.store)
            {
                Ok(o) => o,
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        "LeaveGroup failed",
                    );
                    return;
                }
            };
            if let Some(sink) = events_tx.as_ref() {
                sink.note_group_catchup_held_expired_left(outcome.held_catchups);
            }
            let now_f64 = clock.unix_secs_f64();
            for cred in &outcome.fanout_targets {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, member_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "F8 mls_left fan-out: no path — silent drop (best-effort hint)",
                    );
                    continue;
                };
                let signed_lxmf = min_lxmf::build_mls_left(me, dest_hash, now_f64, &group_id);
                send_opportunistic(
                    transport,
                    me,
                    dest_hash,
                    &member_pub,
                    &signed_lxmf,
                    &mut state.blocked_sends,
                    events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    &mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                        &mut state.pairs,
                    ),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    "F8 mls_left hint sent opportunistic",
                );
            }
            emit(events_tx, NodeEvent::GroupLeft { group_id });
        }
        NodeCommand::BlockGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-ROLES S6c: signed admin-block.
            dispatch_member_block(
                clock,
                group_id,
                member_dest_hash,
                /* blocked = */ true,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::UnblockGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-ROLES S6c: signed admin-unblock (mirror).
            dispatch_member_block(
                clock,
                group_id,
                member_dest_hash,
                /* blocked = */ false,
                me,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        NodeCommand::GenerateInviteToken { group_id } => {
            // GROUP-FS F10 S4: the owner generates a 32-byte token + saves it into the
            // pending table (TTL=1h, mirror of pending_invites). Emits
            // InviteTokenGenerated; the UI assembles the min://invite URL for the QR.
            let now_ms = clock.unix_ms_i64();
            match state
                .group_registry
                .generate_invite_token(&group_id, now_ms)
            {
                Ok(token) => {
                    // `F4-PREJOIN`: the token went into the QR, which is already shown on the
                    // screen. A restart before the scan would make this QR dead.
                    state.group_registry.persist_prejoin(me, &mut state.store);
                    emit(
                        events_tx,
                        NodeEvent::InviteTokenGenerated {
                            group_id,
                            // `GROUP-FABRICATED-IN-OWNERS-NAME`: the same key
                            // with which this node will sign the GroupInfo of its
                            // Welcomes (`Identity::from_min_identity` puts
                            // `sign_pub_bytes` both into the credential and into the signer).
                            inviter_key: me.public().sign_pub_bytes(),
                            token,
                        },
                    )
                }
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        "GenerateInviteToken failed (unknown group?)",
                    );
                }
            }
        }
        NodeCommand::AcceptInviteByQr {
            inviter_dest_hash,
            inviter_key,
            group_id,
            token,
        } => {
            // GROUP-FS F10 S4: scanner side. Send to the inviter an LXMF
            // with `min:qr_invite=<token>`. The inviter validates the token →
            // triggers AddGroupMember(self). The Welcome arrives through the usual
            // kp_req/kp_resp/Welcome flow; the UI will get GroupCreated.
            let now_f64 = clock.unix_secs_f64();
            // `GROUP-FABRICATED-IN-OWNERS-NAME`: the pin is armed BEFORE any
            // send and regardless of whether the token goes out. The person has already
            // read the key from the inviter's screen — from this moment any
            // Welcome must be checked against it, whichever path it came by.
            // Arming the pin only on a successful send would mean: no path found ⇒
            // nothing to check against ⇒ accept from anyone.
            state.group_registry.expect_welcome_owner(
                inviter_dest_hash,
                inviter_key,
                group_id,
                clock.unix_ms_i64(),
            );
            // `F4-PREJOIN`: the pin must survive a restart, and this is not a convenience but a
            // security matter. `welcome_owner_allowed` lets everything through when the map
            // is EMPTY (no QR session ⇒ nothing to check against), so the loss of the map
            // reads as "no expectations" — that is, fail-OPEN: a Welcome arriving after a
            // restart would stop being checked against the scanned inviter.
            state.group_registry.persist_prejoin(me, &mut state.store);
            let Some(path_entry) = state.path_table.get(&inviter_dest_hash) else {
                tracing::debug!(
                    inviter = %hex::encode(inviter_dest_hash),
                    "AcceptInviteByQr: no path to inviter — UI retries when announce arrives",
                );
                return;
            };
            // `GROUP-FABRICATED-IN-OWNERS-NAME`, second half (S-a): a slim card
            // does not carry the PQ key, so the address cannot be recomputed from it —
            // anyone may name ANY address in a card and honestly
            // sign it with their key (`min-packet/src/announce.rs`).
            // Whoever took the slot is further protected by `pinned_core_key`
            // (`handlers.rs`), and Alice's honest card after the forgery is
            // rejected forever. A token that went into such a slot would reach the
            // forger — he would join through it himself.
            //
            // The key from the QR was read by a person from the screen, so this is a second
            // proof that the record is wrong, no weaker than the already accepted
            // `PqBundleError::AddressMismatch`. We remove the unverified slot on
            // BOTH carriers (`known_dest_forget_unverified` does not touch the
            // hybrid row — the condition is in the SQL itself) and wait for an honest
            // card; the pin meanwhile stays armed, and the UI sees the same
            // state as when there is no path.
            if path_entry.public_identity.sign_pub_bytes() != inviter_key {
                // Removing both carriers is one operation, and the link in it is "and":
                // the verdict on verification is made by the storage, and the path is removed
                // only by it. The reasoning on why two independent calls here
                // are wrong is in the doc block of `drop_unverified_slot`.
                let (forgotten, path_removed) = crate::handlers::drop_unverified_slot(
                    &state.store,
                    &mut state.path_table,
                    inviter_dest_hash,
                );
                warn!(
                    inviter = %hex::encode(inviter_dest_hash),
                    forgotten,
                    path_removed,
                    "AcceptInviteByQr: the announce holding this address carries another \
                     signing key than the QR — token withheld, unverified slot dropped",
                );
                return;
            }
            let recipient_pub = path_entry.public_identity.clone();
            let signed = min_lxmf::build_qr_invite(me, inviter_dest_hash, now_f64, &token);
            send_opportunistic(
                transport,
                me,
                inviter_dest_hash,
                &recipient_pub,
                &signed,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                clock.unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                    &mut state.pairs,
                ),
            )
            .await;
            tracing::debug!(
                inviter = %hex::encode(inviter_dest_hash),
                "GROUP-FS F10 S4: qr_invite acceptance sent (S6b owner-pin armed)",
            );
        }
        NodeCommand::AnswerGroupInvite { sender, accept } => {
            // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the user answered a
            // question `accept_welcome` filed instead of joining. On "yes" the
            // join runs from the bytes held for this sender and from the
            // singleton identity, whose private init key the question was
            // careful not to spend; on "no" the row and that key are released
            // together. Nothing is sent to the sender either way — he is not
            // told whether the address is even live.
            let now_ms = clock.unix_ms_i64();
            match state.group_registry.answer_group_invite(
                me,
                &sender,
                accept,
                &mut state.store,
                now_ms,
            ) {
                Ok(crate::group_session::InviteAnswer::Joined(out)) => {
                    let joined = crate::node::finish_join(
                        events_tx,
                        &mut state.store,
                        me,
                        &state.path_table,
                        &mut state.group_registry,
                        *out,
                        sender,
                    );
                    // `GROUP-CONTROL-NO-APPLY-ACK`: the ack belongs to the
                    // moment the Welcome is actually applied, and with a
                    // question in between that moment is here, not on
                    // arrival. Without it the inviter keeps retrying a
                    // Welcome we have already used.
                    if let Some((group_id, epoch)) = joined {
                        if let Some(path_entry) = state.path_table.get(&sender) {
                            let recipient_pub = path_entry.public_identity.clone();
                            let signed = min_lxmf::build_group_ack(
                                me,
                                sender,
                                clock.unix_secs_f64(),
                                &group_id,
                                epoch,
                            );
                            send_opportunistic(
                                transport,
                                me,
                                sender,
                                &recipient_pub,
                                &signed,
                                &mut state.blocked_sends,
                                events_tx,
                                &mut state.store,
                                clock.unix_ms_i64(),
                                &mut MetaResourcePush::new(
                                    &state.ratchet_registry,
                                    &state.link_registry,
                                    &mut state.resource_links,
                                    &mut state.pairs,
                                ),
                            )
                            .await;
                        }
                        tracing::info!(
                            sender = %hex::encode(sender),
                            group = %hex::encode(&group_id),
                            "unpinned invitation accepted by the user",
                        );
                    }
                }
                Ok(crate::group_session::InviteAnswer::Refused) => {
                    tracing::info!(
                        sender = %hex::encode(sender),
                        "unpinned invitation declined by the user",
                    );
                }
                Ok(crate::group_session::InviteAnswer::Unknown) => {
                    tracing::debug!(
                        sender = %hex::encode(sender),
                        "AnswerGroupInvite: no question waiting — expired or already answered",
                    );
                }
                Err(e) => warn!(error = ?e, "AnswerGroupInvite failed"),
            }
        }
        NodeCommand::ChangeGroupRole {
            group_id,
            target_dest_hash,
            new_role,
        } => {
            // A role change is a commit that installs the new role
            // registry; members read the role off the group state, so it
            // travels and retries exactly like any other commit.
            let Some(role) = crate::roles::Role::from_u8(new_role) else {
                warn!(new_role, "ChangeGroupRole: reserved role byte refused");
                return;
            };
            match state.group_registry.change_role(
                &group_id,
                target_dest_hash,
                role,
                &mut state.store,
            ) {
                Ok(Some(outcome)) => {
                    for (dest, changed) in &outcome.role_changes {
                        emit(
                            events_tx,
                            NodeEvent::GroupRoleChanged {
                                group_id: group_id.clone(),
                                target_dest_hash: *dest,
                                new_role: changed.to_u8(),
                            },
                        );
                    }
                    fan_out_group_commit(
                        clock,
                        &group_id,
                        &outcome.commit_bytes,
                        outcome.new_epoch,
                        &outcome.fanout_targets,
                        me,
                        transport,
                        events_tx,
                        state,
                    )
                    .await;
                    state.group_registry.persist_prejoin(me, &mut state.store);
                }
                Ok(None) => {
                    tracing::debug!(
                        group = %hex::encode(&group_id),
                        target = %hex::encode(target_dest_hash),
                        "ChangeGroupRole no-op: the target already holds this role",
                    );
                }
                Err(reason) => {
                    warn!(
                        group = %hex::encode(&group_id),
                        target = %hex::encode(target_dest_hash),
                        new_role,
                        reason = ?reason,
                        "ChangeGroupRole refused",
                    );
                }
            }
        }
        NodeCommand::RequestGroupRoles { group_id, dests } => {
            // GROUP-ROLES S7: the snapshot of roles for UI hydration. `role_of`
            // is authoritative (`F` over the group state, survives a restart). Unknown
            // group ⇒ role_of=None for all ⇒ an empty `members`. `openness_of`
            // gives the invite policy of Member (Open ⇒ allowed). Command→event (without
            // oneshot: NodeCommand=Clone). Live deltas go as a separate GroupRoleChanged.
            let (members, open, my_invite_role) =
                group_roles_snapshot(&state.group_registry, &group_id, &dests);
            let only_inviter_vouches = state.group_registry.only_inviter_vouches(&group_id);
            emit(
                events_tx,
                NodeEvent::GroupRolesSnapshot {
                    group_id,
                    members,
                    open,
                    my_invite_role,
                    only_inviter_vouches,
                },
            );
        }
        NodeCommand::RequestGroupBlocklist { group_id } => {
            // `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: hydration of the live-only block map
            // into the UI. We hand it over as an existing event, one per
            // blocked entry — `inserted = false`, because the state
            // has not changed here (the handler on the UI side is idempotent and
            // ignores this field).
            let events = group_blocklist_events(&state.group_registry, &group_id);
            debug!(
                group = %hex::encode(&group_id),
                count = events.len(),
                "GROUP-FS F10 S2: blocklist snapshot handed to the UI",
            );
            for ev in events {
                emit(events_tx, ev);
            }
        }
        // `PKT-F10d` G1: intercepted in `node_loop` before dispatch (it needs the
        // loop-local `config.propagation` and the map of sync Links). The command reaches
        // here only if the interception was removed — then the sync would silently stop
        // working, so here it is not `{}` but a loud string.
        NodeCommand::SyncPropagation => {
            warn!(
                "SyncPropagation reached handle_command — the interception in node_loop was lost"
            );
        }
        // `LINK-PQ-UPGRADE`: intercepted in `on_command` (it needs the
        // propagation destination and the upgrade engine); reaching here means
        // that intercept was lost.
        NodeCommand::OpenPqLink { .. } => {
            warn!("OpenPqLink reached handle_command — the on_command intercept is lost");
        }
        // `PROP-PEER-PQ-CHANNEL`: intercepted in `on_command` for the same
        // reason; reaching here means that intercept was lost.
        NodeCommand::SendToPeer { .. } => {
            warn!("SendToPeer reached handle_command — the on_command intercept is lost");
        }
        // `CHANNEL-S1`: intercepted in `on_command`.
        NodeCommand::HostChannel { .. }
        | NodeCommand::FetchChannelCard { .. }
        | NodeCommand::PublishChannelPost { .. }
        | NodeCommand::PullChannelPosts { .. }
        | NodeCommand::ArchiveChannelPost { .. }
        | NodeCommand::FetchChannelCatalog { .. }
        | NodeCommand::JoinChannel { .. }
        | NodeCommand::RemoveChannelMember { .. }
        | NodeCommand::CountChannelReaders { .. } => {
            warn!("a channel command reached handle_command — the on_command intercept is lost");
        }
    }
}

/// GROUP-ROLES S6c: local admin-block/unblock as
/// signed action. actor=self (owner-pin / role by `F`);
/// `apply_member_block` enforces `can(actor, Kick, target)` + hierarchy and
/// atomically persists blob V6 (LWW by signed ts). On a real state change
/// — emits ack-event (`GroupMemberBlocked`/`GroupMemberUnblocked`,
/// `inserted`/`removed`=true) + opportunistic fan-out signed `min:member_block`
/// to the remaining members (HIT-only). On reject/unknown —
/// silent warn; no-op (already in this state / stale ts) — ack without fan-out.
#[allow(clippy::too_many_arguments)]
async fn dispatch_member_block<T: Transport>(
    clock: Clock,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
    blocked: bool,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let group_registry = &mut state.group_registry;
    let path_table = &state.path_table;
    let store = &mut state.store;
    let blocked_sends = &mut state.blocked_sends;
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
        &mut state.pairs,
    );
    let actor_dest = lxmf_dest_hash_of(&me.public());
    let actor_identity = me.public().hash();
    // S6c: a single ts for self-apply and fan-out ⇒ the nodes converge to an identical
    // `(blocked, ts)` (LWW). Signed inside build_member_block.
    let now_f64 =
        group_registry.own_member_block_ts(&group_id, &member_dest_hash, clock.unix_secs_f64());
    let applied = match group_registry.apply_member_block(
        &group_id,
        &actor_dest,
        &actor_identity,
        &member_dest_hash,
        blocked,
        now_f64,
        store,
    ) {
        Ok(a) => a,
        Err(reason) => {
            warn!(
                group = %hex::encode(&group_id),
                member = %hex::encode(member_dest_hash),
                blocked,
                reason = ?reason,
                "GROUP-ROLES S6c: member_block rejected (fail-closed)",
            );
            return;
        }
    };
    // A real state change ⇒ ack with inserted/removed=true + fan-out;
    // a no-op (Ok(None)) ⇒ ack with false, without fan-out.
    let changed = applied == Some(blocked);
    emit(
        events_tx,
        if blocked {
            NodeEvent::GroupMemberBlocked {
                group_id: group_id.clone(),
                member_dest_hash,
                inserted: changed,
            }
        } else {
            NodeEvent::GroupMemberUnblocked {
                group_id: group_id.clone(),
                member_dest_hash,
                removed: changed,
            }
        },
    );
    if !changed {
        return;
    }
    // Fan-out of the signed min:member_block to the remaining members (HIT-only opportunistic,
    // mirror of role_change S4). Path miss = silent drop: convergence by ts heals
    // the divergence at the next action.
    for cred in group_registry.other_members_credentials(&group_id) {
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
            path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(&cred),
                group = %hex::encode(&group_id),
                "GROUP-ROLES S6c: member_block fan-out — no path, silent drop",
            );
            continue;
        };
        let signed_lxmf = min_lxmf::build_member_block(
            me,
            dest_hash,
            now_f64,
            &group_id,
            &member_dest_hash,
            blocked,
        );
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            blocked_sends,
            events_tx,
            store,
            clock.unix_ms_i64(),
            &mut push,
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&group_id),
            target = %hex::encode(member_dest_hash),
            blocked,
            "GROUP-ROLES S6c: member_block fan-out sent opportunistic",
        );
    }
}

/// Sends a group commit to each of `targets` and queues it for retry up to
/// `new_epoch` — recorded before the send, since a lost opportunistic send
/// and a missing path look the same to the sender.
#[allow(clippy::too_many_arguments)]
async fn fan_out_group_commit<T: Transport>(
    clock: Clock,
    group_id: &[u8],
    commit_bytes: &[u8],
    new_epoch: u64,
    targets: &[Vec<u8>],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    let now_f64 = clock.unix_secs_f64();
    let commit: std::sync::Arc<[u8]> = commit_bytes.into();
    for cred in targets {
        state.group_registry.record_outstanding(
            group_id.to_vec(),
            cred.clone(),
            crate::group_session::FanoutKind::Commit(commit.clone()),
            new_epoch,
            now_ms,
        );
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
            state.path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(cred),
                group = %hex::encode(group_id),
                "group commit fan-out: no path, the retry queue holds it",
            );
            continue;
        };
        let signed_lxmf = match min_lxmf::build_mls_commit(me, dest_hash, now_f64, commit_bytes) {
            Ok(w) => w,
            Err(e) => {
                crate::node::note_group_meta_refused(events_tx, group_id, &dest_hash, e);
                continue;
            }
        };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            &mut state.blocked_sends,
            events_tx,
            &mut state.store,
            clock.unix_ms_i64(),
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resource_links,
                &mut state.pairs,
            ),
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(group_id),
            new_epoch,
            "group commit fan-out: sent opportunistic",
        );
    }
}

/// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: the roles of the group's members + its
/// openness for UI hydration.
///
/// Moved out of the arm for the same reason as [`group_blocklist_events`]:
/// `handle_command` cannot be set up from a test.
fn group_roles_snapshot(
    group_registry: &crate::group_session::GroupRegistry,
    group_id: &[u8],
    dests: &[[u8; ADDRESS_LEN]],
) -> (Vec<([u8; ADDRESS_LEN], u8)>, bool, u8) {
    // `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: merging the list sent in
    // with what the node knows itself. Previously the filter ran ONLY on the
    // list sent in, so the answer reflected the same departed copy, and
    // a lost member never returned to the mirror. A merge, not a replacement:
    // the caller may hold addresses the node does not know (a member that did not
    // announce — the `known_member_dests` boundary), and losing them on hydration
    // would trade one skew for another.
    let mut wanted: Vec<[u8; ADDRESS_LEN]> = dests.to_vec();
    wanted.extend(group_registry.known_member_dests(group_id));
    wanted.sort_unstable();
    wanted.dedup();
    let members: Vec<([u8; ADDRESS_LEN], u8)> = wanted
        .iter()
        .filter_map(|d| group_registry.role_of(group_id, d).map(|r| (*d, r.to_u8())))
        .collect();
    let open = group_registry
        .openness_of(group_id)
        .map(|o| matches!(o, crate::roles::Openness::Open))
        .unwrap_or(false);
    let my_invite_role = group_registry
        .own_invite_role(group_id)
        .map(|r| r.to_u8())
        .unwrap_or(crate::roles::Role::Member.to_u8());
    (members, open, my_invite_role)
}

/// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: hydration events for one group.
///
/// Moved out of the arm as a separate function not for beauty's sake: `handle_command`
/// has a god signature of two dozen parameters and cannot be set up from a test,
/// so without the extraction a green arm could assert only "it compiled",
/// and not "the path was executed".
fn group_blocklist_events(
    group_registry: &crate::group_session::GroupRegistry,
    group_id: &[u8],
) -> Vec<NodeEvent> {
    group_registry
        .blocked_snapshot(group_id)
        .into_iter()
        .map(|member_dest_hash| NodeEvent::GroupMemberBlocked {
            group_id: group_id.to_vec(),
            member_dest_hash,
            // The state did not change — this is hydration, not a new action.
            inserted: false,
        })
        .collect()
}

#[cfg(test)]
mod roster_snapshot_tests {
    use super::*;
    use crate::group_session::GroupRegistry;
    use crate::roles::Role;
    use min_identity::PrivateIdentity;

    fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`, the third leg: the snapshot of roles
    /// must be authoritative, not a reflection of the departed copy.
    ///
    /// Scene: the owner knows three members (himself, Bob, Carol), while the UI mirror
    /// after backgrounding remembers only himself — exactly what event losses do on
    /// both sides. The previous arm filtered by the list sent in, so it answered
    /// the hydration request with the same single address: resync was
    /// impossible — there was no one to resync with.
    #[test]
    fn the_snapshot_is_authoritative_not_a_mirror_of_the_caller() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let carol_dest = lxmf_dest(&carol);

        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
            .expect("create_group");

        for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
            let mut reg = GroupRegistry::new();
            let kp = reg
                .handle_kp_request(who, alice_dest, 1_000)
                .expect("kp_req");
            alice_reg
                .handle_kp_response(dest, &kp, &mut store)
                .expect("kp_resp")
                .expect("pending found");
        }
        assert_eq!(
            alice_reg.known_member_dests(&gid).len(),
            3,
            "execution proof: the node really knows three",
        );

        // The UI mirror after backgrounding: it remembers only itself.
        let drifted_mirror = [alice_dest];
        let (members, _open, _my_invite_role) =
            group_roles_snapshot(&alice_reg, &gid, &drifted_mirror);
        assert_eq!(
            members.len(),
            3,
            "snapshot returned {} of 3: no one to resync with",
            members.len(),
        );
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5: `my_invite_role` is the
    /// owner for the binding's own node, and for anyone else the role the
    /// group state gives them: Member until the promotion commit
    /// lands, Admin once it has.
    #[test]
    fn my_invite_role_follows_the_group_state() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice_dest, 1_000)
            .expect("bob kp_req");
        let add_bob = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("add bob")
            .expect("bob's pending invite");
        bob_reg
            .handle_welcome(&bob, &add_bob.welcome_bytes, None, &mut bob_store)
            .expect("bob join");

        let (_, _, owner_role) = group_roles_snapshot(&alice_reg, &gid, &[]);
        assert_eq!(
            owner_role,
            Role::Owner.to_u8(),
            "the binding's own node reads as Owner regardless of role_table",
        );

        let (_, _, before) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(before, Role::Member.to_u8(), "no promotion yet");

        let promotion = alice_reg
            .change_role(&gid, bob_dest, Role::Admin, &mut alice_store)
            .expect("owner promotes bob")
            .expect("the role changes");
        let (_, _, not_landed) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(
            not_landed,
            Role::Member.to_u8(),
            "the promotion has not reached bob's state yet",
        );
        bob_reg
            .apply_commit_for_group(
                &bob,
                &promotion.commit_bytes,
                &alice_dest,
                &alice.public().hash(),
                &alice.public().sign_pub_bytes(),
                &mut bob_store,
                1_000,
            )
            .expect("bob applies the promotion")
            .expect("the commit lands");
        let (_, _, promoted) = group_roles_snapshot(&bob_reg, &gid, &[]);
        assert_eq!(promoted, Role::Admin.to_u8());
    }
}

#[cfg(test)]
mod blocklist_snapshot_tests {
    use super::*;
    use crate::group_session::GroupRegistry;
    use min_identity::PrivateIdentity;

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`. Before the fix, there was nothing to ask "who is
    /// blocked" with: only predicates were exposed, so one could check only
    /// a guess. A UI whose block map is live-only and empty at process start
    /// did not show "Unblock" after a restart.
    #[test]
    fn the_snapshot_lists_exactly_those_blocked_now() {
        let owner = PrivateIdentity::generate();
        let owner_dest =
            min_identity::Destination::single_input(&owner.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let owner_identity = owner.public().hash();
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&owner, &[], &mut store, 1_000)
            .expect("create_group");

        let spammer = [0x71u8; ADDRESS_LEN];
        let forgiven = [0x72u8; ADDRESS_LEN];
        for (target, blocked, ts) in [
            (spammer, true, 10.0),
            (forgiven, true, 11.0),
            (forgiven, false, 12.0),
        ] {
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_identity,
                &target,
                blocked,
                ts,
                &mut store,
            )
            .expect("block/unblock accepted");
        }

        let events = group_blocklist_events(&reg, &gid);
        let listed: Vec<[u8; ADDRESS_LEN]> = events
            .iter()
            .map(|ev| match ev {
                NodeEvent::GroupMemberBlocked {
                    member_dest_hash, ..
                } => *member_dest_hash,
                other => panic!("wrong event variant: {other:?}"),
            })
            .collect();
        assert_eq!(
            listed,
            vec![spammer],
            "the snapshot must carry exactly the currently blocked: a lifted block keeps the \
                `(false, ts)` record for LWW replay, but is not a block",
        );

        assert!(
            group_blocklist_events(&reg, b"no such group").is_empty(),
            "unknown group ⇒ no events",
        );
    }
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`, the SENDING half.
///
/// The receiving half (the queue of deferred commits, `a74d711`) taught
/// a late member to unwind the chain WHEN the role reaches it. Here
/// we measure whether it reaches it at all: the `min:role_change` broadcast was
/// one-shot, a path miss = silent drop, and after the arm the node had nothing
/// with which to repeat it.
///
/// The scene is the production arm as a whole (`handle_command`), not an excerpt from it:
/// the record that had to be kept lives precisely in the arm, and an extracted
/// helper would prove only itself.
#[cfg(test)]
mod role_change_fanout_retry_tests {
    use super::*;
    use crate::group_session::{FanoutKind, GroupRegistry, OUTSTANDING_RETRY_MIN_MS};
    use crate::roles::Role;
    use min_identity::PrivateIdentity;
    use min_transport::{Transport, TransportAddr, TransportEvent};

    /// An air into which nothing goes out: the scene measures the node's MEMORY of
    /// the unsent, not the fact of sending.
    struct NullTransport;
    impl Transport for NullTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// The owner plus two members in an MLS group. `path_table` is NOT filled —
    /// this is exactly the record's path miss: neither broadcast addressee has a path.
    struct Scene {
        alice: PrivateIdentity,
        alice_dest: [u8; ADDRESS_LEN],
        bob_dest: [u8; ADDRESS_LEN],
        gid: Vec<u8>,
        reg: GroupRegistry,
        store: min_store::Store,
    }

    fn build_scene() -> Scene {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let carol_dest = lxmf_dest(&carol);

        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
            .expect("create_group");

        for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
            let mut joiner = GroupRegistry::new();
            let kp = joiner
                .handle_kp_request(who, alice_dest, 1_000)
                .expect("kp_req");
            reg.handle_kp_response(dest, &kp, &mut store)
                .expect("kp_resp")
                .expect("pending found");
        }
        assert_eq!(
            reg.other_members_credentials(&gid).len(),
            2,
            "scene precondition: exactly two broadcast recipients",
        );

        Scene {
            alice,
            alice_dest,
            bob_dest,
            gid,
            reg,
            store,
        }
    }

    /// Run the production arm `ChangeGroupRole` over the scene.
    ///
    /// `handle_command` takes `state: &mut NodeLoopState` whole, while `Scene`
    /// lives on its two fields (`store`, `reg`) through the whole test file —
    /// so for the duration of the call they are moved out into `state` via
    /// `mem::replace` (the placeholder is replaced right away) and returned to
    /// `s` after `.await`. The other 34 fields of `NodeLoopState` are not needed
    /// by this arm — a fresh minimum that has never been read after the call.
    async fn promote_bob_to_admin(s: &mut Scene) {
        let my_lxmf_dest =
            min_identity::Destination::single_input(&s.alice.public(), "lxmf", &["delivery"])
                .unwrap();

        let store = std::mem::replace(
            &mut s.store,
            min_store::Store::open_in_memory().expect("placeholder store"),
        );
        let group_registry = std::mem::take(&mut s.reg);

        let mut state = NodeLoopState {
            path_table: PathTable::new(),
            group_registry,
            store,
            link_registry: crate::link_state::LinkRegistry::new(),
            ratchet_registry: RatchetRegistry::new(s.alice_dest),
            resource_links: HashMap::new(),
            sync_links: HashMap::new(),
            sync_debt: Default::default(),
            pending_ratchet_links: HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            pending_path: HashMap::new(),
            pending_path_answers: HashMap::new(),
            relay: RelayState::<TransportAddr>::new(s.alice_dest),
            announce_limiter: AnnounceRateLimiter::new(
                9_600,
                2.0,
                std::time::Duration::from_secs(60),
            ),
            announce_per_source_rl: IncomingPerSourceLimiter::new(),
            announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
            ),
            held_announces: Default::default(),
            path_answer_rl: IncomingPerSourceLimiter::new(),
            resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                usize::MAX,
                u64::MAX,
            ),
            propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            tracked_uploads: HashMap::new(),
            bundle_pulls: HashMap::new(),
            bundle_served: std::collections::HashSet::new(),
            awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
            held_driven_at: tokio::time::Instant::now(),
            blocked_sends: HashMap::new(),
            blocked_since: HashMap::new(),
            delivery_backlog: std::collections::HashSet::new(),
            delivery_retry: std::collections::HashMap::new(),
            pending_secure_establish: HashMap::new(),
            pending_secure_send: HashMap::new(),
            background_delivery: false,
            background_resend: false,
            power_state: crate::power::PowerState::new(
                crate::power::Platform::NoBattery,
                std::time::Instant::now(),
            ),
            profile_status: String::new(),
            announce_app_data: Vec::new(),
            delivery_kick: false,
            node_path_requested: false,
            link_pq: Default::default(),
            peer_channels: Default::default(),
            peer_table: Default::default(),
            peer_rounds: Default::default(),
            peer_origins: Default::default(),
            client_legs: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
            bundle_relay: Default::default(),
            bundle_serve: Default::default(),
        };

        handle_command(
            Clock::real(),
            NodeCommand::ChangeGroupRole {
                group_id: s.gid.clone(),
                target_dest_hash: s.bob_dest,
                new_role: Role::Admin.to_u8(),
            },
            &s.alice,
            &my_lxmf_dest,
            &NullTransport,
            &None,
            &PathfinderConfig::default(),
            &mut state,
        )
        .await;

        s.store = state.store;
        s.reg = state.group_registry;
    }

    /// The main arm. On the defective revision `outstanding_count()` = 0: a role change
    /// that did not arrive the first time is forgotten forever.
    #[tokio::test]
    async fn a_promotion_that_missed_every_path_is_still_remembered() {
        let mut s = build_scene();
        promote_bob_to_admin(&mut s).await;

        // Execution proof: without it, "0 outstanding" would mean "the arm did not
        // reach the broadcast", and not "there is nothing left after the broadcast".
        assert_eq!(
            s.reg.role_of(&s.gid, &s.bob_dest),
            Some(Role::Admin),
            "execution proof: the arm reached apply — role applied locally",
        );

        // The promotion is one commit, fanned out to each of the
        // two other members and recorded the same way as any other commit.
        assert_eq!(
            s.reg.outstanding_count(),
            2,
            "a path miss must leave one record for each of the two members",
        );
    }

    /// The second half of the cure: what was recorded really is repeated, and
    /// the repeat carries THE SAME commit at the same epoch. A commit rebuilt on
    /// retry would be a second commit for the same epoch, which the members
    /// could not both apply.
    #[tokio::test]
    async fn the_repeat_carries_the_original_commit() {
        let mut s = build_scene();
        promote_bob_to_admin(&mut s).await;

        // Ticks are counted from real clocks: `record_outstanding` puts
        // `last_sent_ms` from them too, and a synthetic zero would give "no repeats"
        // by a negative delta, and not by substance.
        let t_after_ms = Clock::real().unix_ms_i64();
        let mut seen: Vec<(u64, std::sync::Arc<[u8]>)> = Vec::new();
        for tick in 1..=2 {
            let (retries, expired) = s
                .reg
                .tick_outstanding(t_after_ms + tick * OUTSTANDING_RETRY_MIN_MS);
            assert!(expired.is_empty(), "TTL has not expired yet");
            assert_eq!(
                retries.len(),
                2,
                "execution proof: tick #{tick} really returned repeats",
            );
            for r in retries {
                match r.kind {
                    FanoutKind::Commit(bytes) => seen.push((r.target_epoch, bytes)),
                    other => panic!("a role-change repeat must be a Commit, not {other:?}"),
                }
            }
        }
        assert!(
            seen.iter().all(|c| c == &seen[0]),
            "all four repeats must carry ONE commit in ONE epoch",
        );
    }
}
