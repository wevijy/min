// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-DRIVER` (design `PROP-PEER-SYNC`): the node
//! half of side A. The rules and the round state are [`crate::peer_sync`];
//! here are the things that need a clock, a store and a transport.
//!
//! The shape of one tick, and every decision it makes is counted:
//!
//! 1. a peer that said `enabled = false` in its card is stepped over (step 9);
//! 2. a peer whose round is already running is left to that round — the round
//!    drives the bodies, not the tick;
//! 3. a peer that is not due yet is left alone (backoff, [`crate::propagation::peer`]);
//! 4. a peer with nothing after its cursor costs **no Link at all** — an empty
//!    round would pay a post-quantum handshake to say nothing;
//! 5. otherwise a round begins and asks [`crate::node::peer_channel`] for a
//!    session. Everything beyond this line goes through that boundary
//!    (`PROP-PEER-PQ-CHANNEL`), never around it.
//!
//! **No path request is ever sent to a peer** (decision F1(b) of §6.0): the
//! route to a peer comes from its card or not at all, and a peer this node has
//! no key for is counted as [`PeerSyncCounter::NoPath`] instead. That refusal
//! is the boundary's own `PeerUnknown`, and it costs no packet.

use super::*;
use crate::link::pq::LinkPqFailure;
use crate::peer_channel::Acquire;
use crate::peer_sync::{
    NextBody, PeerSyncCounter, VerdictStep, PEER_SYNC_PAGE_ROWS, PEER_SYNC_THROTTLE_PAUSE_MS,
};
use crate::propagation::sync::TRANSIENT_ID_LEN;
use crate::propagation::{UploadReject, UploadVerdict};

fn count(events_tx: &Option<EventSink>, counter: PeerSyncCounter) {
    if let Some(sink) = events_tx.as_ref() {
        sink.note_peer_sync(counter);
    }
}

/// The peer tick: one pass over the operator's list.
///
/// Peers are taken in the order of the config — the list is written by hand
/// and small, so a "fastest N plus a random one" choice
/// (`LXMRouter.py:2027-2081`) would only make the order harder to read against
/// what the operator wrote.
pub(super) async fn on_peer_sync_tick<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let LoopEnv {
        clock,
        my_lxmf_dest,
        my_propagation_dest,
        events_tx,
        ..
    } = *env;
    let now_ms = clock.unix_ms_i64().max(0) as u64;
    let peers: Vec<[u8; ADDRESS_LEN]> = state
        .propagation
        .peer_table
        .iter()
        .map(|p| *p.dest_hash())
        .collect();
    for peer in peers {
        drive_peer(
            peer,
            now_ms,
            clock,
            my_lxmf_dest,
            my_propagation_dest,
            transport,
            events_tx,
            state,
        )
        .await;
    }
}

/// One peer, one tick.
#[allow(clippy::too_many_arguments)]
async fn drive_peer<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    now_ms: u64,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state.propagation.peer_rounds.has_round(&peer) {
        // A round that has outstayed its deadline is written off here, and
        // only here: without it one lost verdict would park the peer for good
        // (`PEER_SYNC_BODY_DEADLINE_MS`).
        if state.propagation.peer_rounds.overdue(&peer, now_ms) {
            // `PROP-OFFER-WIRE` (risk R8): an offer that went unanswered is
            // the ONLY signal a node that does not speak `/offer` gives —
            // it drops the unknown path in silence. Counting it apart from
            // every other write-off is what tells "old peer" from "peer that
            // is not there".
            if state.propagation.peer_rounds.awaits_offer(&peer) {
                warn!(
                    peer = %hex::encode(peer),
                    "PROP-OFFER-WIRE: the offer went unanswered — round written off"
                );
                super::prop_offer::note_offer_timeout(peer, now_ms, events_tx, state);
                return;
            }
            warn!(
                peer = %hex::encode(peer),
                "PROP-PEER-SYNC: round written off by its deadline"
            );
            end_round_unreachable(peer, now_ms, events_tx, state);
            return;
        }
        if state.propagation.peer_rounds.awaits_offer(&peer) {
            // `PROP-OFFER-WIRE`: the answer arrives on the Link, not on the
            // tick. Asking the boundary again here would raise nothing and
            // could send a second offer over the same page.
            return;
        }
        if state.propagation.peer_rounds.awaits_session(&peer) {
            // The session may have arrived (or been refused) since the last
            // tick; asking again is what turns `Opening` into a body.
            let answer = crate::node::peer_channel::acquire(
                peer,
                clock,
                my_lxmf_dest,
                my_propagation_dest,
                transport,
                events_tx,
                state,
            )
            .await;
            on_acquired(
                peer,
                answer,
                now_ms,
                clock,
                my_lxmf_dest,
                my_propagation_dest,
                transport,
                events_tx,
                state,
                false,
            )
            .await;
        }
        return;
    }

    let Some(entry) = state.propagation.peer_table.get_mut(&peer) else {
        return;
    };
    if !entry.is_serving() {
        debug!(
            peer = %hex::encode(peer),
            "PROP-PEER-SYNC: the peer's card says it is not taking mail — skipped"
        );
        return;
    }
    if !entry.is_due(now_ms) {
        return;
    }

    let cursor = match state.store.propagation_peer_cursor(&peer) {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, peer = %hex::encode(peer), "PROP-PEER-SYNC: cursor unreadable");
            return;
        }
    };
    let page = match state
        .store
        .propagation_page_after(cursor, PEER_SYNC_PAGE_ROWS)
    {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, peer = %hex::encode(peer), "PROP-PEER-SYNC: page unreadable");
            return;
        }
    };
    let page = to_ids(page);
    if page.is_empty() {
        // Nothing after the cursor: no Link, no handshake, no packet. A peer
        // with nothing to receive must cost nothing.
        return;
    }
    // F4: what this peer itself gave us is cleared without a Link. For a pair
    // of nodes this is the common case — everything B holds came from A — and
    // without it each side would pay a handshake per round to send nothing.
    let trimmed = {
        let origins = &state.propagation.peer_origins;
        crate::peer_sync::trim_echoes(page, |tid| origins.is_from(tid, &peer))
    };
    if let Some(seq) = trimmed.cleared_through {
        advance_cursor(peer, seq, state);
    }
    if trimmed.rows.is_empty() {
        return;
    }

    state
        .propagation
        .peer_rounds
        .begin(peer, trimmed.rows, now_ms);
    count(events_tx, PeerSyncCounter::Started);
    let answer = crate::node::peer_channel::acquire(
        peer,
        clock,
        my_lxmf_dest,
        my_propagation_dest,
        transport,
        events_tx,
        state,
    )
    .await;
    on_acquired(
        peer,
        answer,
        now_ms,
        clock,
        my_lxmf_dest,
        my_propagation_dest,
        transport,
        events_tx,
        state,
        true,
    )
    .await;
}

/// What the boundary answered about a peer this node wants to push to.
#[allow(clippy::too_many_arguments)]
async fn on_acquired<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    answer: Acquire,
    now_ms: u64,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    fresh_round: bool,
) {
    match answer {
        Acquire::Ready(session) => {
            if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
                // A session is the proof of reachability this table means:
                // the Link stood up and the upgrade proved who answered.
                entry.record_reachable(now_ms);
            }
            // `PROP-OFFER-WIRE`: the page is offered before a single body
            // moves, and offered **once** per round. A round that has
            // already been answered is back in `AwaitingSession`, which is
            // indistinguishable from a fresh one by state alone — hence the
            // flag rather than the state.
            if !state.propagation.peer_rounds.has_offered(&peer) {
                if !super::prop_offer::send_offer(
                    peer,
                    session.link_id,
                    now_ms,
                    clock,
                    transport,
                    events_tx,
                    state,
                )
                .await
                {
                    // Nothing went out: there is no half-offered round, so
                    // the round ends and the next tick starts a fresh one.
                    end_round_unreachable(peer, now_ms, events_tx, state);
                }
                return;
            }
            push_next_body(
                peer,
                now_ms,
                clock,
                my_lxmf_dest,
                my_propagation_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
        Acquire::Opening => {
            if fresh_round {
                debug!(peer = %hex::encode(peer), "PROP-PEER-SYNC: session opening");
            }
        }
        // `PeerUnknown` is the one refusal that means "no card of this peer
        // ever reached us": decision F1(b) forbids asking the network for a
        // route, so this is where an unreachable peer becomes visible.
        Acquire::Refused(LinkPqFailure::PeerUnknown) => {
            count(events_tx, PeerSyncCounter::NoPath);
            end_round_silently(peer, now_ms, state);
        }
        Acquire::Refused(reason) => {
            info!(
                peer = %hex::encode(peer),
                ?reason,
                "PROP-PEER-SYNC: no session with the peer"
            );
            end_round_unreachable(peer, now_ms, events_tx, state);
        }
    }
}

/// Send the next body of the round, skipping what needs no sending.
///
/// One body is in flight at a time, because the verdict packet names a Link
/// and not an envelope (`PROP_VERDICT_LEN`). Rows that need no body — an echo
/// of this very peer (F4), or a row that left the queue since the page was
/// taken — move the cursor without a transfer.
#[allow(clippy::too_many_arguments)]
pub(super) async fn push_next_body<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    now_ms: u64,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    loop {
        let origins = &state.propagation.peer_origins;
        let next = state
            .propagation
            .peer_rounds
            .next_body(&peer, |tid| origins.is_from(tid, &peer));
        match next {
            NextBody::Done => {
                state.propagation.peer_rounds.end(&peer);
                return;
            }
            NextBody::Skip { seq } => {
                advance_cursor(peer, seq, state);
            }
            NextBody::Send { seq, tid } => {
                let body = match state.store.propagation_body(&tid) {
                    Ok(Some(body)) => body,
                    Ok(None) => {
                        // Delivered and deleted, expired, or evicted between
                        // the page and now: the peer needs nothing for it.
                        advance_cursor(peer, seq, state);
                        continue;
                    }
                    Err(e) => {
                        warn!(error = %e, "PROP-PEER-SYNC: body unreadable — round ends");
                        state.propagation.peer_rounds.end(&peer);
                        return;
                    }
                };
                let answer = crate::node::peer_channel::send(
                    peer,
                    body,
                    clock,
                    // The peer leg claims this node's own propagation
                    // address; the delivery one is passed for the signature
                    // the boundary shares with the client leg.
                    my_lxmf_dest,
                    my_propagation_dest,
                    transport,
                    events_tx,
                    state,
                )
                .await;
                match answer {
                    Acquire::Ready(_) => {
                        state
                            .propagation
                            .peer_rounds
                            .note_sent(&peer, seq, tid, now_ms);
                        count(events_tx, PeerSyncCounter::BodySent);
                    }
                    // The session went away between the two calls; the body
                    // was held or dropped by the boundary, and the round
                    // waits for the next tick rather than guessing.
                    Acquire::Opening => {}
                    Acquire::Refused(_) => {
                        end_round_unreachable(peer, now_ms, events_tx, state);
                    }
                }
                return;
            }
        }
    }
}

/// `PROP-PEER-SYNC-DRIVER`: the peer answered about the body in flight.
///
/// Reached from the upload-verdict arm of `recv_data`, which routes a verdict
/// here when the Link it arrived on is a peer session of ours and not a
/// client upload of ours.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_peer_verdict<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    verdict: UploadVerdict,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64().max(0) as u64;
    // `Throttled` is the only non-terminal answer: it is about this moment,
    // not about this envelope, so the row stays for the next round
    // (`LXMPeer.py:417-421`).
    let throttled = verdict == UploadVerdict::Rejected(UploadReject::Throttled);
    match state
        .propagation
        .peer_rounds
        .note_verdict(&peer, !throttled, now_ms)
    {
        VerdictStep::Unexpected => {
            debug!(
                peer = %hex::encode(peer),
                ?verdict,
                "PROP-PEER-SYNC: a verdict with no body of ours in flight"
            );
        }
        VerdictStep::Pause => {
            count(events_tx, PeerSyncCounter::Throttled);
            if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
                entry.record_throttled(now_ms, PEER_SYNC_THROTTLE_PAUSE_MS);
            }
        }
        VerdictStep::Clear { seq } => {
            match verdict {
                UploadVerdict::Accepted => count(events_tx, PeerSyncCounter::BodyAccepted),
                // Named refusals are terminal for this pair: the peer checks
                // a body at its own price (F2(a)), and an envelope it refuses
                // once it refuses always. The row is cleared anyway, or the
                // cursor would stand on it for ever (`LXMPeer.py:370-373`).
                UploadVerdict::Rejected(reason) => {
                    info!(
                        peer = %hex::encode(peer),
                        ?reason,
                        "PROP-PEER-SYNC: the peer refused a body — the row is cleared for it"
                    );
                    count(events_tx, PeerSyncCounter::BodyRefused);
                }
            }
            advance_cursor(peer, seq, state);
            // The Link is held while the bodies go: the next one follows at
            // once rather than waiting for the next tick.
            push_next_body(
                peer,
                now_ms,
                clock,
                my_lxmf_dest,
                my_propagation_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        }
    }
}

/// The cursor of `peer` has dealt with everything through `seq`.
fn advance_cursor(peer: [u8; ADDRESS_LEN], seq: i64, state: &mut NodeLoopState) {
    if let Err(e) = state.store.propagation_peer_cursor_advance(&peer, seq) {
        warn!(
            error = %e,
            peer = %hex::encode(peer),
            seq,
            "PROP-PEER-SYNC: cursor did not move — the row will be offered again"
        );
    }
}

/// End the round and write the attempt off as unreachable (backoff grows).
fn end_round_unreachable(
    peer: [u8; ADDRESS_LEN],
    now_ms: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.propagation.peer_rounds.end(&peer);
    if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
        entry.record_unreachable(now_ms);
    }
    count(events_tx, PeerSyncCounter::LinkFailed);
}

/// End the round without calling the attempt a failed Link: nothing was sent
/// and no packet left this node ([`PeerSyncCounter::NoPath`] already says so).
/// The backoff still grows, or the tick would retry a peer it cannot reach
/// every interval.
fn end_round_silently(peer: [u8; ADDRESS_LEN], now_ms: u64, state: &mut NodeLoopState) {
    state.propagation.peer_rounds.end(&peer);
    if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
        entry.record_unreachable(now_ms);
    }
}

/// `PROP-PEER-SYNC-DRIVER` (F4): this envelope arrived over a session with
/// `peer`, so it is not to be offered back to it.
///
/// In memory only, and only for as long as the row is in the queue: decision
/// F4(b) kept the origin off the disk, so a seized node does not say which
/// peer handed it which envelope.
pub(super) fn note_peer_origin(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    envelope: &[u8],
    state: &mut NodeLoopState,
) {
    let Some(peer) =
        crate::peer_channel::peer_of(link_id, &state.link_registry, &state.propagation.peer_table)
    else {
        return;
    };
    let tid = crate::propagation::transient_id_of(envelope);
    state.propagation.peer_origins.note(tid, peer);
}

fn to_ids(page: Vec<(i64, Vec<u8>)>) -> Vec<(i64, [u8; TRANSIENT_ID_LEN])> {
    page.into_iter()
        .filter_map(|(seq, tid)| {
            <[u8; TRANSIENT_ID_LEN]>::try_from(tid.as_slice())
                .ok()
                .map(|t| (seq, t))
        })
        .collect()
}
