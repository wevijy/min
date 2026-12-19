// SPDX-License-Identifier: Apache-2.0
//! One-to-one message commands: pure channel posts and the signals
//! that ride beside a chat (receipts, reactions, typing, avatar, screen policy).

use super::super::owed::Service;
use super::*;

/// [`NodeCommand::SendLxmf`] that is a pure channel post. Stage-4 Phase 3b:
/// PathTable hit → build a DataPacket and send it; PathTable miss → broadcast
/// a PathRequest, create/extend `PendingResolve` in `pending_path` (Phase 3d:
/// several waiters on one dest), wait for AnnounceReceived (resume) or
/// exhaustion of retries (Failed{NoPath}).
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_channel_post<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
    channel_id_hex: Option<String>,
    rel_from_hex: Option<String>,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        pathfinder_cfg,
        ..
    } = cx;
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
                    reason: SendFailReason::NotAChannelPost,
                },
            },
        );
        return;
    };

    // --- HIT: the path is known — send at once. ---
    if let Some(path_entry) = state.paths.path_table.get(&recipient_hash) {
        let recipient_pub = path_entry.public_identity.clone();
        let timestamp = state.delivery.wire_clock.next(clock);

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
            reply_to: None,
            reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
            lxmf_timestamp_f64: Some(timestamp),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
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
                            reason: SendFailReason::DeviceError,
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
    let timestamp = state.delivery.wire_clock.next(clock);
    let post = build_post(
        me,
        recipient_hash,
        timestamp,
        &content,
        &cid,
        rel_from_hex.as_deref(),
    );
    let outbox_id = match state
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
            reply_to: None,
            reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
            lxmf_timestamp_f64: Some(timestamp),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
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
                        reason: SendFailReason::DeviceError,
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
    match state.paths.pending_path.entry(recipient_hash) {
        std::collections::hash_map::Entry::Occupied(mut e) => {
            // An in-flight path resolution for this dest already exists —
            // join as a waiter. Do NOT re-broadcast the PR and do NOT
            // touch attempt/phase: the common retry clock will finish the path.
            e.get_mut().waiters.push(waiter);
        }
        std::collections::hash_map::Entry::Vacant(e) => {
            broadcast_path_request(
                recipient_hash,
                transport,
                &mut state.announce.neighbour_announces,
            )
            .await;
            let deadline = tokio::time::Instant::now()
                + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
            e.insert(PendingResolve {
                waiters: vec![waiter],
                attempt: 0,
                phase: PathPhase::AwaitingResponse { deadline },
                made: next_resolve_made(),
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

/// [`NodeCommand::SendReadReceipt`]. TASK-836: owed until its packet is
/// proved, so a cursor sent with no path, or into a stale one, still goes.
pub(super) async fn send_read_receipt<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    read_to_f64: f64,
) {
    owe(
        cx,
        state,
        peer_hash,
        Service::Read {
            read_to: read_to_f64,
        },
    )
    .await;
}

/// [`NodeCommand::SendHeardReceipt`]. TASK-836: owed as the read cursor;
/// the marks owed together go in one receipt.
pub(super) async fn send_heard_receipt<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    voice_ts_f64: f64,
) {
    owe(
        cx,
        state,
        peer_hash,
        Service::Heard {
            voice_ts: voice_ts_f64,
        },
    )
    .await;
}

/// TASK-836: owe `peer_hash` a service message ([`super::super::owed`]);
/// `false` when there is no path and it waits.
async fn owe<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    service: Service,
) -> bool {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    super::super::owed::owe(clock, me, transport, events_tx, state, peer_hash, service).await
}

/// [`NodeCommand::SendReaction`].
pub(super) async fn send_reaction<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    target_ts_f64: f64,
    emoji: String,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // MSGR-REACT: (1) local echo — apply to our state.store BEFORE
    // wire send, the UI updates instantly (advisor #2: REACT differs from a
    // READ receipt — the reactor sees its own reaction at once, without waiting
    // for the delivery loop). (2) The wire send, owed until proved
    // (TASK-836); still not via propagation.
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

    // TASK-836: owed until proved; it waits for its target if that is
    // this node's own message still on its way.
    super::super::owed::owe(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer_hash,
        Service::Reaction {
            target_ts: target_ts_f64,
            emoji,
        },
    )
    .await;
}

/// [`NodeCommand::SendTyping`].
pub(super) async fn send_typing<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // MSGR-TYPING: meta-LXMF typing indicator. The send-side debounce ≥5s
    // is done on the UI side; here it is HIT-only opportunistic — typing
    // is volatile, we do not fall back to propagation. We do NOT insert into the outbox.
    // TASK-842: a path to the pair's rendezvous address is a path, as for
    // an owed mark (`owed::has_path`): a contact known by its card has no
    // other. Its identity is then the one its card left on disk.
    let readiness = if super::super::owed::has_path(state, &peer_hash) {
        crate::pq_bundle_session::pq_readiness(&peer_hash, &state.paths.path_table, &state.store)
    } else {
        crate::pq_bundle_session::PqReadiness::Unknown
    };
    let recipient_pub = match readiness {
        crate::pq_bundle_session::PqReadiness::Bound(id)
        | crate::pq_bundle_session::PqReadiness::NeedsBundle(id) => id,
        crate::pq_bundle_session::PqReadiness::Unknown => {
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                "SendTyping: no path — silent drop",
            );
            return;
        }
    };
    let now_f64 = clock.unix_secs_f64();
    let signed_lxmf = min_lxmf::build_typing(me, peer_hash, now_f64);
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
        "SendTyping: sent opportunistic",
    );
}

/// [`NodeCommand::SendAvatar`].
pub(super) async fn send_avatar<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    avatar: Vec<u8>,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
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
    // TASK-619: a contact of a pair is reached inside the pair's session
    // on its Link; the avatar waits for it there (`profile_push`).
    // TASK-836: that wait lives in memory, so the avatar is owed as well:
    // whichever route carries it first takes it from the other.
    if state.rendezvous.has(&peer_hash) {
        state.profile_push.avatar(peer_hash, avatar.clone());
    }
    super::super::owed::owe(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer_hash,
        Service::Avatar(avatar),
    )
    .await;
}

/// [`NodeCommand::SendScreenPolicy`].
pub(super) async fn send_screen_policy<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    no_screenshot: bool,
    no_forward: bool,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // SCRSEC-2 A: meta-LXMF with the current policy A; TASK-836: owed
    // until proved, the latest policy replacing an older one.
    super::super::owed::owe(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer_hash,
        Service::ScreenPolicy {
            no_screenshot,
            no_forward,
        },
    )
    .await;
}

/// [`NodeCommand::SendDiagPair`]. TASK-835: with no path the request
/// waits, as a message does, and the asker is told so
/// ([`NodeEvent::DiagPairWaiting`]); it goes once a path is there, and the
/// asker is told then ([`NodeEvent::DiagPairSent`]). TASK-836: the wait is
/// an owed row, so it survives a restart.
pub(super) async fn send_diag_pair<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    code: [u8; min_lxmf::DIAG_PAIR_CODE_LEN],
) {
    let events_tx = cx.events_tx;
    if !owe(cx, state, peer_hash, Service::DiagPair(code)).await {
        tracing::info!(
            peer = %hex::encode(peer_hash),
            "SendDiagPair: no path — waits for the peer",
        );
        emit(events_tx, NodeEvent::DiagPairWaiting { peer_hash });
    }
}

/// [`NodeCommand::SendScreenshotTaken`].
pub(super) async fn send_screenshot_taken<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // SCRSEC-2 notification: meta-LXMF "I took a screenshot"; TASK-836:
    // owed until proved, each one counted.
    super::super::owed::owe(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer_hash,
        Service::Screenshot,
    )
    .await;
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
