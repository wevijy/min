// SPDX-License-Identifier: Apache-2.0
//! `PROP-OFFER-WIRE` (design `PROP-PEER-SYNC`): the node half of
//! `/offer` — the parts that need a store, a clock and a transport. The
//! format and the gate's decision are [`crate::propagation::offer`].
//!
//! Three entry points, one per side of the exchange:
//!
//! - [`serve_offer_request`] — side B answers a peer's offer with a mask, and
//!   answers everybody else with a status and no mask (risk R3);
//! - [`send_offer`] — side A puts its page on the wire once it has a session;
//! - [`on_peer_offer_response`] — side A reads the mask, marks the rows the
//!   peer already holds, and hands the round back to the body phase.
//!
//! **What the mask means, on the side that builds it.** A bit is set exactly
//! when the id is in neither the queue nor the seen table. Both halves are
//! needed: the queue says "I am holding it", and seen says "I held it and it
//! has since been delivered or expired" — an envelope that only the queue
//! knew about would be asked for again on every round for the whole of
//! `SEEN_TTL` after it was delivered, which is the echo the seen table was
//! added to stop.

use super::*;
use crate::link::state::LinkRegistry;
use crate::peer_sync::PeerSyncCounter;
use crate::propagation::offer::{
    authorize_offer, offer_path_hash, want_mask, OfferAuth, OfferCounter, OfferRequest,
    OfferResponse, MAX_OFFER_IDS,
};
use crate::propagation::peer::PeerTable;
use crate::propagation::sync::{SyncStatus, TRANSIENT_ID_LEN};
use crate::propagation::PropagationThrottle;

fn count(events_tx: &Option<EventSink>, counter: OfferCounter) {
    if let Some(sink) = events_tx.as_ref() {
        sink.note_peer_offer(counter);
    }
}

/// Side B: answer an incoming `/offer`.
///
/// The arguments are the pieces of the loop's state this needs and no more,
/// so the arm can be driven in a unit test without a whole `NodeLoopState`.
/// That is not tidiness: the guard of risk R3 has to read the **bytes** that
/// go back to an admitted client, and a test that cannot build the scene
/// cannot read them.
///
/// The throttle is fed by refusals, exactly as `/get`'s arm feeds it: an
/// identity that keeps asking and keeps being refused is the shape a probe
/// has, and `PROP-NO-ADMISSION-NO-THROTTLE` already owns the lever. A refusal
/// of `Throttled` does **not** feed it back — that is a verdict already
/// passed, not a new attempt.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_offer_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    req: &min_packet::request::Request,
    transport: &T,
    links: &LinkRegistry,
    peers: &PeerTable,
    // `&Store` is not `Send`, yet this arm `.await`s on the broadcast, so the reference
    // lives across the await point, which forces `&mut` (the same reason as for
    // `serve_sync_request` and `begin_propagation_sync`).
    store: &mut min_store::Store,
    throttle: &mut PropagationThrottle,
    now: f64,
    events_tx: &Option<EventSink>,
) {
    let (Some(dk), Some(session)) = (links.derived_key(&link_id), links.get(&link_id)) else {
        return;
    };
    let dir = session.role.tx_dir();
    let vi = links.verified_identity(&link_id);

    let respond = |resp: OfferResponse| {
        crate::link::state::build_response_packet(
            link_id,
            &dk,
            dir,
            request_id,
            Some(resp.encode()),
        )
    };
    let deny = |status: SyncStatus| respond(OfferResponse::error(status));

    if throttle.is_throttled(vi, now) {
        count(events_tx, OfferCounter::Denied);
        transport
            .broadcast(deny(SyncStatus::Throttled).to_bytes())
            .await;
        return;
    }

    // The gate first, the payload second. An offer from somebody who is not a
    // peer is refused whether or not its payload parses, because parsing it
    // would be the node beginning to work for an asker it has no business
    // working for; and a refusal that depended on the payload would tell the
    // asker which of the two walls it hit.
    let peer = crate::peer_channel::peer_of(&link_id, links, peers);
    let peer = match authorize_offer(vi.is_some(), peer) {
        OfferAuth::Peer(address) => address,
        OfferAuth::Refused(status) => {
            warn!(
                link_id = %hex::encode(link_id),
                ?status,
                "PROP-OFFER-WIRE: /offer refused — the asker is not a peer of this node"
            );
            throttle.record_reject(vi, now);
            count(events_tx, OfferCounter::Denied);
            transport.broadcast(deny(status).to_bytes()).await;
            return;
        }
    };

    let payload = req.data.clone().unwrap_or_default();
    let parsed = match OfferRequest::decode(&payload) {
        Ok(p) => p,
        Err(e) => {
            warn!(
                link_id = %hex::encode(link_id), error = %e,
                "PROP-OFFER-WIRE: /offer payload not decoded"
            );
            throttle.record_reject(vi, now);
            count(events_tx, OfferCounter::Denied);
            transport
                .broadcast(deny(SyncStatus::InvalidData).to_bytes())
                .await;
            return;
        }
    };

    let mask = want_mask(&parsed.ids, |id| is_new_here(store, id));
    debug!(
        peer = %hex::encode(peer),
        offered = parsed.ids.len(),
        mask = format!("{mask:#06x}"),
        "PROP-OFFER-WIRE: /offer answered"
    );
    count(events_tx, OfferCounter::Served);
    transport
        .broadcast(respond(OfferResponse::ok(mask)).to_bytes())
        .await;
}

/// Is this envelope new to this node: absent from the queue **and** from the
/// seen table?
///
/// A store that cannot answer is read as "not new". That direction is the
/// safe one: a false "I have it" costs one envelope that does not travel and
/// will be offered again on the next round, while a false "send it" costs the
/// transfer and tells the asker something about this node's storage it did
/// not earn.
fn is_new_here(store: &min_store::Store, id: &[u8; TRANSIENT_ID_LEN]) -> bool {
    let in_queue = store.propagation_contains(id).unwrap_or_else(|e| {
        warn!(error = %e, "PROP-OFFER-WIRE: queue unreadable — answering \"I have it\"");
        true
    });
    if in_queue {
        return false;
    }
    let seen = store.propagation_seen_contains(id).unwrap_or_else(|e| {
        warn!(error = %e, "PROP-OFFER-WIRE: seen table unreadable — answering \"I have it\"");
        true
    });
    !seen
}

/// Side A: put this round's page on the wire as an offer.
///
/// Returns `false` when nothing went out, which the caller reads as "this
/// round is over" — there is no half-offered round.
pub(super) async fn send_offer<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    link_id: [u8; min_packet::LINK_ID_LEN],
    now_ms: u64,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let ids = state.propagation.peer_rounds.offer_ids(&peer);
    if ids.is_empty() {
        return false;
    }
    let Some(dk) = state.link_registry.derived_key(&link_id) else {
        return false;
    };
    let Some(dir) = state.link_registry.get(&link_id).map(|s| s.role.tx_dir()) else {
        return false;
    };
    let offered = ids.len().min(MAX_OFFER_IDS);
    let (pkt, _request_id) = crate::link::state::build_request_packet(
        link_id,
        &dk,
        dir,
        clock.unix_secs_f64(),
        offer_path_hash(),
        Some(OfferRequest::new(ids).encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    state.propagation.peer_rounds.note_offer_sent(&peer, now_ms);
    count(events_tx, OfferCounter::Sent);
    count(events_tx, OfferCounter::Offered(offered as u16));
    debug!(
        peer = %hex::encode(peer),
        offered,
        "PROP-OFFER-WIRE: page offered to the peer"
    );
    true
}

/// Side A: the peer answered the offer.
///
/// Anything other than a readable `Ok` ends the round without pushing a
/// single body. That is deliberate and it is the conservative direction: the
/// phase exists to stop bodies travelling to nodes that already hold them, so
/// an answer this node cannot read is not a licence to fall back to sending
/// everything — the next tick will offer the same page again.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_peer_offer_response<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    resp: &min_packet::request::Response,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64().max(0) as u64;
    if !state.propagation.peer_rounds.awaits_offer(&peer) {
        debug!(
            peer = %hex::encode(peer),
            "PROP-OFFER-WIRE: a response with no offer of ours outstanding"
        );
        return;
    }
    let offered = state.propagation.peer_rounds.offer_ids(&peer).len();
    let decoded = resp
        .response
        .as_deref()
        .ok_or_else(|| "empty response".to_string())
        .and_then(|bytes| OfferResponse::decode(bytes).map_err(|e| e.to_string()))
        .and_then(|answer| {
            if answer.status != SyncStatus::Ok {
                return Err(format!("peer refused: {:?}", answer.status));
            }
            answer.wanted(offered).map_err(|e| e.to_string())
        });
    let wanted = match decoded {
        Ok(w) => w,
        Err(reason) => {
            info!(
                peer = %hex::encode(peer),
                reason,
                "PROP-OFFER-WIRE: the offer was not answered with a mask — round ends"
            );
            count(events_tx, OfferCounter::Refused);
            end_round_unreachable(peer, now_ms, events_tx, state);
            return;
        }
    };

    let wanted_count = wanted.iter().filter(|w| **w).count();
    count(events_tx, OfferCounter::Wanted(wanted_count as u16));
    let left = state
        .propagation
        .peer_rounds
        .apply_offer(&peer, &wanted, now_ms);
    if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
        // An answered offer is proof the peer is there, and a proof that cost
        // one packet rather than a body.
        entry.record_reachable(now_ms);
    }
    if left == 0 {
        // The round paid a Link, an upgrade and a packet to be told the peer
        // needs nothing. This is the price of the phase in its own right —
        // the number §3.5 of the plan left UNCONFIRMED — and it is counted
        // rather than argued about.
        count(events_tx, OfferCounter::Empty);
    }
    debug!(
        peer = %hex::encode(peer),
        offered,
        wanted = wanted_count,
        "PROP-OFFER-WIRE: mask applied"
    );
    // Even an empty mask goes through the body phase: `next_body` walks the
    // declined rows as skips, and that is what moves the cursor past them.
    super::peer_sync::push_next_body(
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

/// The offer went unanswered for the whole of its deadline (risk R8: a node
/// that does not speak `/offer` drops the path in silence, so there is no
/// refusal to read).
pub(super) fn note_offer_timeout(
    peer: [u8; ADDRESS_LEN],
    now_ms: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    count(events_tx, OfferCounter::Timeout);
    end_round_unreachable(peer, now_ms, events_tx, state);
}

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
    if let Some(sink) = events_tx.as_ref() {
        sink.note_peer_sync(PeerSyncCounter::LinkFailed);
    }
}

#[cfg(test)]
mod tests;
