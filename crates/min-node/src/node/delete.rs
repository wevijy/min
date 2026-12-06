// SPDX-License-Identifier: Apache-2.0
//! TASK-417: deleting a 1:1 message. It is erased here
//! (`min_store::erase`), and "for everyone" asks the peer to erase its copy.
//!
//! The request is a signed meta LXMF naming the message by its stamp:
//! `min:del_t` for our message, `min:del_r` for one the peer sent us. It
//! goes as an outbox row of its own, so it survives a restart and waits for
//! a peer who is away; the outbox tick seals it under the pair like any
//! signed row. The store keeps which requests are still due, so a delete
//! made while the node was not running goes at its next start.

use super::*;
use min_store::erase::ChatMessage;

/// Requests turned into outbox rows per pass. The rest wait for the next.
const REQUESTS_PER_PASS: usize = 64;

/// The user deletes one message of the chat with `peer`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_delete_message<T: Transport>(
    clock: Clock,
    peer: [u8; ADDRESS_LEN],
    target: ChatMessage,
    for_everyone: bool,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    let erasure = match state
        .store
        .erase_direct(peer, &target, for_everyone, now_ms)
    {
        Ok(erasure) => erasure,
        Err(e) => {
            warn!(error = %e, peer = %hex::encode(peer), "delete: erase failed");
            return;
        }
    };
    if erasure.mine {
        drop_queued_send(state, peer, &target, erasure.lxmf_ts);
    }
    send_delete_requests(clock, me, transport, events_tx, state).await;
}

/// A send still waiting for its session would go out after the row is
/// gone: drop it with the row.
fn drop_queued_send(
    state: &mut NodeLoopState,
    peer: [u8; ADDRESS_LEN],
    target: &ChatMessage,
    lxmf_ts: Option<f64>,
) {
    let Some(queue) = state.delivery.pending_secure_send.get_mut(&peer) else {
        return;
    };
    queue.retain(|queued| {
        let by_id = matches!(target, ChatMessage::SentId(id) if *id == queued.send_id);
        !(by_id || lxmf_ts == Some(queued.wire_ts))
    });
    if queue.is_empty() {
        state.delivery.pending_secure_send.remove(&peer);
    }
}

/// Turn the requests still due into outbox rows and send them.
pub(super) async fn send_delete_requests<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let due = match state.store.delete_requests_due(REQUESTS_PER_PASS) {
        Ok(due) => due,
        Err(e) => {
            warn!(error = %e, "delete: reading the requests due failed");
            return;
        }
    };
    for request in due {
        let now_ms = clock.unix_ms_i64();
        let timestamp = state.delivery.wire_clock.next(clock);
        let signed_lxmf = if request.mine {
            min_lxmf::build_delete_message(me, request.peer, timestamp, request.lxmf_ts)
        } else {
            min_lxmf::build_delete_received_message(me, request.peer, timestamp, request.lxmf_ts)
        };
        let outbox_id = match state
            .store
            .delete_request_enqueue(&request, &signed_lxmf, now_ms)
        {
            Ok(Some(id)) => id,
            Ok(None) => continue,
            Err(e) => {
                // Still due: the next pass (unlock, start) tries again.
                warn!(error = %e, "delete: queueing the request failed");
                return;
            }
        };
        send_sealed_row(
            SealRow {
                send_id: request.send_id(),
                outbox_id,
                dest: request.peer,
                signed_lxmf,
            },
            me,
            transport,
            events_tx,
            now_ms,
            state,
        )
        .await;
    }
}

/// Erase what tombstones left pending while the store was locked, then send
/// the requests due. Called at the start and after the unlock.
pub(super) async fn resume<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state.store.is_locked() {
        return;
    }
    if let Err(e) = state.store.erase_pending() {
        warn!(error = %e, "delete: erasing the pending tombstones failed");
    }
    send_delete_requests(clock, me, transport, events_tx, state).await;
}

/// The peer asks to delete a message of the chat with it. Nothing outside
/// that chat is touched; a locked store erases it at the unlock.
pub(super) fn apply_incoming(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    target: ChatMessage,
) {
    let now = clock.unix_ms_i64();
    let target_ts_f64 = match target {
        ChatMessage::SentAt(ts) | ChatMessage::ReceivedAt(ts) => ts,
        ChatMessage::SentId(_) => return,
    };
    match store.erase_direct_for_peer(peer, &target, now) {
        // TASK-551: the message is not here — its tombstone keeps it out
        // if it comes, and there is no bubble or notification to drop, so
        // a foreign node gets no event in the unbounded reliable lane.
        // Under a locked store a row that waits for the unlock (`waiting`)
        // is told, with 0, since the UI still shows it; with none waiting
        // the request names nothing here either.
        Ok(erasure) if erasure.rows == 0 && erasure.waiting == 0 => {
            debug!("delete: the peer's request names no message here")
        }
        Ok(erasure) => emit(
            tx,
            NodeEvent::DeleteApplied {
                peer_hash: peer,
                target_ts_f64,
                deleted_at_ms: now,
                count: erasure.rows as u64,
                mine: erasure.mine,
            },
        ),
        Err(e) => warn!(error = %e, "delete: the peer's request failed (dropped)"),
    }
}
