// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-PQ-CHANNEL`: the node half of the boundary to a peer
//! (design `PROP-PEER-SYNC`). The rules and the state are
//! [`crate::peer_channel`]; this module is what needs a transport and the
//! rest of the loop's state:
//!
//! - [`acquire`] — an address in, a session or a named refusal out. It raises
//!   the Link on the peer leg when there is nothing in flight, and the
//!   mechanism (`node::pq_upgrade`) stays behind it;
//! - [`send`] — the fail-closed hand-off: a body goes now if there is a
//!   session, is held if one is being established, and never leaves the node
//!   if the attempt fails;
//! - [`on_upgraded`] — the deferred action of §5.3 item 1: what was held goes
//!   out over the key the switch installed;
//! - [`note_failure`] — the upgrade's own named reason, on its way to the
//!   caller.

use super::*;
use crate::link::pq::{LinkPqFailure, PqLeg};
use crate::peer_channel::{Acquire, PeerSession};

/// Starts of a held body's Resource, mirroring the upgrade's own retry: a
/// start fails only on a resource-hash collision, which fresh randomness
/// resolves (`ResourceLinkState::start_send`).
const PEER_SEND_ATTEMPTS: usize = 3;

/// A session with `peer`, or why there is none.
///
/// Nothing in flight means one is raised here, on the peer leg (`PqLeg::Peer`:
/// to the peer's `lxmf.propagation`, from ours, with the claim of §6.4). The
/// refusals a check before the Link decides — no common version, no key of
/// the peer, a key whose address is not the peer's — come back named and cost
/// no packet.
#[allow(clippy::too_many_arguments)]
pub(super) async fn acquire<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Acquire {
    if let Some(answer) =
        state
            .propagation
            .peer_channels
            .look_up(&peer, &state.link_registry, &state.link_pq)
    {
        return answer;
    }
    // Read before the `&mut state` below: the two answers are owned, so the
    // shared borrow of the path table and the store ends here.
    let facts = super::pq_upgrade::responder_facts(
        &peer,
        PqLeg::Peer,
        &state.paths.path_table,
        &state.store,
    );
    match super::pq_upgrade::open_pq_link(
        peer,
        PqLeg::Peer,
        None,
        facts,
        clock,
        my_lxmf_dest,
        my_propagation_dest,
        None,
        transport,
        events_tx,
        state,
    )
    .await
    {
        Ok(link_id) => {
            state.propagation.peer_channels.opening(peer, link_id);
            Acquire::Opening
        }
        Err(reason) => Acquire::Refused(reason),
    }
}

/// Hand `body` to `peer`. Fail-closed (the decision of 2026-09-19):
/// the bytes leave this node only over a session, so a body handed over
/// first is held until the upgrade completes and dropped if it does not.
///
/// What the body is, the boundary does not read: what the Link carries is the
/// caller's (§9 of the design).
#[allow(clippy::too_many_arguments)]
pub(super) async fn send<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    body: Vec<u8>,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Acquire {
    let answer = acquire(
        peer,
        clock,
        my_lxmf_dest,
        my_propagation_dest,
        transport,
        events_tx,
        state,
    )
    .await;
    match answer {
        Acquire::Ready(session) => send_body(session, body, transport, state).await,
        Acquire::Opening => {
            let bytes = body.len();
            if !state.propagation.peer_channels.hold(peer, body) {
                warn!(
                    peer = %hex::encode(peer),
                    bytes,
                    "PROP-PEER-PQ-CHANNEL: the hold for this attempt is full — the body is dropped"
                );
            }
        }
        Acquire::Refused(reason) => info!(
            peer = %hex::encode(peer),
            ?reason,
            bytes = body.len(),
            "PROP-PEER-PQ-CHANNEL: no session — the body does not leave this node"
        ),
    }
    answer
}

/// The upgrade of `link_id` proved `peer`: the deferred action of §5.3
/// item 1 runs now.
pub(super) async fn on_upgraded<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    link_id: [u8; min_packet::LINK_ID_LEN],
    transport: &T,
    state: &mut NodeLoopState,
) {
    for body in state.propagation.peer_channels.upgraded(peer, link_id) {
        send_body(PeerSession { peer, link_id }, body, transport, state).await;
    }
}

/// An attempt of this node's own ended without a session; `dest` names the
/// peer it was for (`None` at R, whose failures are not this boundary's).
///
/// Every named reason comes through here. An attempt whose Link died without
/// one is caught by [`crate::peer_channel::PeerChannels::look_up`] instead
/// and named `LinkClosed`, so a missed call here costs the name, not the
/// channel.
pub(super) fn note_failure(
    state: &mut NodeLoopState,
    dest: Option<[u8; ADDRESS_LEN]>,
    reason: LinkPqFailure,
) {
    if let Some(peer) = dest {
        state.propagation.peer_channels.failed(&peer, reason);
    }
}

/// §5.3 item 1, the whole of it in one place: a deferred action takes the
/// Link's key **from the registry at the moment it runs** and the Resource
/// context the switch installed. No copy of a key is made before the upgrade,
/// and the context is never inserted over — `or_insert_with` leaves `base'`
/// where the switch put it.
///
/// The `or_insert_with` half is the shape §5.3 item 1 prescribes, and it is
/// what a body finding no context does — a finished transfer can take the
/// whole context with it (`link_resource_context_is_idle`,
/// `recv_resource.rs`). Whether anything in this slice reaches that branch is
/// **UNCONFIRMED**: an arm that refuses to rebuild left every test green,
/// including the two-body one, so the branch is a safe landing and not a
/// measured path.
async fn send_body<T: Transport>(
    session: PeerSession,
    body: Vec<u8>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let link_id = session.link_id;
    let Some(role) = state.link_registry.get(&link_id).map(|s| s.role) else {
        return;
    };
    let Some(key) = state.link_registry.derived_key(&link_id) else {
        return;
    };
    let rctx = state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(key, link_id, role, state.link_registry.mtu(&link_id))
        });
    for _ in 0..PEER_SEND_ATTEMPTS {
        match rctx.start_send_untracked(&body, &random4(), &random4()) {
            Ok(Some((context, payload))) => {
                let pkt = DataPacket::new_for_link(link_id, payload, context);
                transport.broadcast(pkt.to_bytes()).await;
                info!(
                    peer = %hex::encode(session.peer),
                    link_id = %hex::encode(link_id),
                    bytes = body.len(),
                    "PROP-PEER-PQ-CHANNEL: body sent over the session"
                );
                return;
            }
            // The link is busy; the context sends it when the one in flight
            // finishes (`RES-SERIALIZE`).
            Ok(None) => return,
            Err(e) => debug!(error = %e, "PROP-PEER-PQ-CHANNEL: transfer start refused"),
        }
    }
    warn!(
        peer = %hex::encode(session.peer),
        link_id = %hex::encode(link_id),
        "PROP-PEER-PQ-CHANNEL: body not sent"
    );
}
