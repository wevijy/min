// SPDX-License-Identifier: Apache-2.0
//! One-to-one message commands: pure channel posts and the signals
//! that ride beside a chat (receipts, reactions, typing, avatar, screen policy).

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

/// TASK-592: a receipt is about to go live to `peer_hash`. Only one that has
/// a path goes at all (`push_read_receipt`, `push_heard_receipt`).
fn note_live_receipt(state: &mut NodeLoopState, peer_hash: [u8; ADDRESS_LEN]) {
    if state.paths.path_table.get(&peer_hash).is_some() {
        state
            .delivery
            .receipt_sent_live_at
            .insert(peer_hash, tokio::time::Instant::now());
    } else {
        state.delivery.receipt_sent_live_at.remove(&peer_hash);
    }
}

/// [`NodeCommand::SendReadReceipt`].
pub(super) async fn send_read_receipt<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    read_to_f64: f64,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // TASK-418: owed until the peer's next announce, which sends it again
    // if the peer was away or had no path (`recv_announce`).
    state
        .delivery
        .read_receipts_owed
        .insert(peer_hash, read_to_f64);
    note_live_receipt(state, peer_hash);
    push_read_receipt(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer_hash,
        read_to_f64,
    )
    .await;
}

/// MSGR-READ: one empty-content LXMF read receipt to `peer_hash`, on the
/// path this node holds. No path: nothing goes (the cursor goes stale
/// faster than propagation delivery); TASK-418: the cursor stays owed and
/// the peer's announce sends it. Not in the outbox (a meta message, no
/// status for the UI) and no PROOF is awaited.
pub(in crate::node) async fn push_read_receipt<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    read_to_f64: f64,
) {
    let path_entry = match state.paths.path_table.get(&peer_hash) {
        Some(p) => p,
        None => {
            // TASK-834: info, as each step of the read tick, so the bug
            // report's journal says where a receipt stopped.
            tracing::info!(
                peer = %hex::encode(peer_hash),
                "SendReadReceipt: no path — owed until the peer's announce",
            );
            return;
        }
    };
    let recipient_pub = path_entry.public_identity.clone();
    let now_f64 = clock.unix_secs_f64();
    let signed_lxmf = min_lxmf::build_read_receipt(me, peer_hash, now_f64, read_to_f64);
    let outcome = send_opportunistic(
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
    tracing::info!(
        peer = %hex::encode(peer_hash),
        ?outcome,
        "SendReadReceipt: opportunistic",
    );
}

/// [`NodeCommand::SendHeardReceipt`].
pub(super) async fn send_heard_receipt<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    voice_ts_f64: f64,
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    // TASK-426: owed until the peer's next announce, as the read cursor
    // (TASK-418): the live receipt names this voice only, and the owed
    // stamps go together once, from the announce of a peer that was away
    // (`recv_announce`), which is also the only place the debt is cleared.
    let owed = state
        .delivery
        .heard_receipts_owed
        .entry(peer_hash)
        .or_default();
    if !owed.contains(&voice_ts_f64) {
        owed.push(voice_ts_f64);
    }
    note_live_receipt(state, peer_hash);
    push_heard_receipt(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer_hash,
        &[voice_ts_f64],
    )
    .await;
}

/// TASK-426: the "heard" receipts naming `heard` to `peer_hash`, on the path
/// this node holds; [`min_lxmf::MAX_HEARD_PER_RECEIPT`] stamps a receipt, so
/// a longer list goes as more than one. No path: nothing goes, the stamps
/// stay owed for the peer's announce. Like the read receipt: not in the
/// outbox, no PROOF awaited.
pub(in crate::node) async fn push_heard_receipt<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    heard: &[f64],
) {
    let Some(path_entry) = state.paths.path_table.get(&peer_hash) else {
        tracing::debug!(
            peer = %hex::encode(peer_hash),
            owed = heard.len(),
            "SendHeardReceipt: no path — owed until the peer's announce",
        );
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    for chunk in heard.chunks(min_lxmf::MAX_HEARD_PER_RECEIPT) {
        let signed_lxmf =
            min_lxmf::build_heard_receipt(me, peer_hash, clock.unix_secs_f64(), chunk);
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
    }
    tracing::debug!(
        peer = %hex::encode(peer_hash),
        heard = heard.len(),
        "SendHeardReceipt: sent opportunistic",
    );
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
    let path_entry = match state.paths.path_table.get(&peer_hash) {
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
    let now_f64 = state.delivery.wire_clock.next(clock);
    let signed_lxmf = min_lxmf::build_reaction(me, peer_hash, now_f64, target_ts_f64, &emoji);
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
        target_ts_f64,
        "SendReaction: sent opportunistic",
    );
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
    let path_entry = match state.paths.path_table.get(&peer_hash) {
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
    if state.rendezvous.has(&peer_hash) {
        state.profile_push.avatar(peer_hash, avatar);
        return;
    }
    let path_entry = match state.paths.path_table.get(&peer_hash) {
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
        len = avatar.len(),
        "SendAvatar: sent opportunistic",
    );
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
    // SCRSEC-2 A: meta-LXMF with the current policy A. HIT-only
    // opportunistic (volatile sync); path-miss → silent drop.
    let path_entry = match state.paths.path_table.get(&peer_hash) {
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
        no_screenshot,
        "SendScreenPolicy: sent opportunistic",
    );
}

/// [`NodeCommand::SendDiagPair`]. TASK-835: with no path the request
/// waits, as a message does ([`NodeLoopState::delivery`]'s `diag_pairs_owed`),
/// and the asker is told so ([`NodeEvent::DiagPairWaiting`]); it goes once
/// a path is there ([`send_owed_diag_pairs`]). It was dropped silently,
/// and the peer and the person who asked never knew.
pub(super) async fn send_diag_pair<T: Transport>(
    cx: CommandCtx<'_, T>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    code: [u8; min_lxmf::DIAG_PAIR_CODE_LEN],
) {
    let CommandCtx {
        clock,
        me,
        transport,
        events_tx,
        ..
    } = cx;
    if state.paths.path_table.get(&peer_hash).is_none() {
        state.delivery.diag_pairs_owed.insert(peer_hash, code);
        tracing::info!(
            peer = %hex::encode(peer_hash),
            "SendDiagPair: no path — waits for the peer",
        );
        emit(events_tx, NodeEvent::DiagPairWaiting { peer_hash });
        return;
    }
    // A fresh ask with a path replaces one still waiting: one request, one report.
    state.delivery.diag_pairs_owed.remove(&peer_hash);
    push_diag_pair(clock, me, transport, events_tx, state, peer_hash, code).await;
}

/// TASK-835: the pair bug-report requests that waited for a path and have
/// one now go, and each asker is told ([`NodeEvent::DiagPairSent`]). Run
/// on the outbox tick and on an announce, so a path found by either way
/// sends what waited.
pub(in crate::node) async fn send_owed_diag_pairs<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state.delivery.diag_pairs_owed.is_empty() {
        return;
    }
    let mut ready: Vec<[u8; ADDRESS_LEN]> = state
        .delivery
        .diag_pairs_owed
        .keys()
        .filter(|peer| state.paths.path_table.get(peer).is_some())
        .copied()
        .collect();
    ready.sort_unstable();
    for peer in ready {
        let Some(code) = state.delivery.diag_pairs_owed.remove(&peer) else {
            continue;
        };
        push_diag_pair(clock, me, transport, events_tx, state, peer, code).await;
        emit(events_tx, NodeEvent::DiagPairSent { peer_hash: peer });
    }
}

/// TASK-361: one pair bug-report request to `peer_hash` on the path this
/// node holds. Opportunistic, like the rest of 1-1 meta.
async fn push_diag_pair<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer_hash: [u8; ADDRESS_LEN],
    code: [u8; min_lxmf::DIAG_PAIR_CODE_LEN],
) {
    let Some(path_entry) = state.paths.path_table.get(&peer_hash) else {
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    let now_f64 = clock.unix_secs_f64();
    let signed_lxmf = min_lxmf::build_diag_pair(me, peer_hash, now_f64, &code);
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
    tracing::info!(peer = %hex::encode(peer_hash), "SendDiagPair: sent opportunistic");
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
    // SCRSEC-2 notification: meta-LXMF "I took a screenshot". HIT-only
    // opportunistic (mirror SendTyping); path-miss → silent drop.
    let path_entry = match state.paths.path_table.get(&peer_hash) {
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
        "SendScreenshotTaken: sent opportunistic",
    );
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
