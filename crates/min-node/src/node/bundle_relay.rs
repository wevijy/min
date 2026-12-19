// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.0 step 4b: the node's side of the bundle relay — a client's
//! push taken off its sync Link at the storage node, and at the asker the
//! questions to its storage node and their answers. The rules live in
//! [`crate::bundle_relay`]; here only what the Link proved is fed to them.

use super::*;
use crate::bundle_relay::RelayCounter;

/// A completed Resource `raw` with the shape of a cache answer: the answer
/// to a question this node asked on `link_id`, or else a client's push.
/// `Some(raw)` hands it back to the normal path.
#[allow(clippy::too_many_arguments)]
pub(super) async fn take_cached<T: Transport>(
    link_id: [u8; 16],
    raw: Vec<u8>,
    propagation: bool,
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Option<Vec<u8>> {
    let raw = take_answer(
        link_id,
        raw,
        propagation,
        clock,
        me,
        transport,
        events_tx,
        state,
    )
    .await?;
    take_push(
        link_id,
        raw,
        propagation,
        clock.unix_secs(),
        events_tx,
        state,
    )
}

/// Bind `raw` if it answers a question this node asked on `link_id`;
/// `Some(raw)` when it answers none.
#[allow(clippy::too_many_arguments)]
async fn take_answer<T: Transport>(
    link_id: [u8; 16],
    raw: Vec<u8>,
    propagation: bool,
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Option<Vec<u8>> {
    let Some(peer) = min_ratchet::pq_bundle::PqBundleCached::from_bytes(&raw)
        .and_then(|cached| cached.address())
        .ok()
    else {
        return Some(raw);
    };
    let Some(challenge) = state.bundles.bundle_relay.take_answer(&link_id, &peer) else {
        return Some(raw);
    };
    let now_ms = clock.unix_ms_i64();
    match crate::pq_bundle_session::bind_verified_cached(
        &raw,
        peer,
        &challenge,
        &mut state.paths.path_table,
        &state.store,
        now_ms,
    ) {
        Ok(bound) => {
            let from_owner = bound.from_owner;
            if let Some(sink) = events_tx {
                sink.note_bundle_relay(RelayCounter::CachedBound);
            }
            keep(
                &bound.row,
                from_owner,
                propagation,
                clock.unix_secs(),
                state,
            );
            info!(
                peer = %hex::encode(peer),
                link_id = %hex::encode(link_id),
                from_owner,
                "TASK-170: bundle from the storage node bound"
            );
            emit(events_tx, NodeEvent::PqBundleBound { dest_hash: peer });
            emit(events_tx, NodeEvent::PqPrekeyBound { dest_hash: peer });
            if from_owner {
                super::note_part_b_from_owner(peer, state);
            }
            super::release_bundle_wait(peer, me, transport, events_tx, now_ms, state).await;
            super::resume_send_after_bundle(peer, me, transport, events_tx, state).await;
            // TASK-836: the service messages owed to it can be sealed now.
            super::owed::on_bound(clock, me, transport, events_tx, state, peer).await;
        }
        Err(e) => {
            note_bind_refused(events_tx, &e);
            warn!(
                peer = %hex::encode(peer),
                error = %e,
                "TASK-170: bundle from the storage node refused"
            );
        }
    }
    None
}

/// A direct pull of `peer` completed: part A it bound and part B `part_b`
/// (`checked`) make a bundle for the cache (§3.0 "what is kept").
pub(super) fn keep_direct(
    peer: [u8; ADDRESS_LEN],
    part_a: Vec<u8>,
    part_b: &[u8],
    checked: crate::pq_bundle_session::PartBBound,
    propagation: bool,
    now_s: u64,
    state: &mut NodeLoopState,
) {
    let row = min_store::bundle_cache::CachedBundle {
        dest_hash: peer,
        core_pub: checked.identity.to_bytes(),
        part_a,
        part_b: part_b.to_vec(),
        valid_until: checked.valid_until,
    };
    keep(&row, checked.from_owner, propagation, now_s, state);
}

fn keep(
    row: &min_store::bundle_cache::CachedBundle,
    from_owner: bool,
    propagation: bool,
    now_s: u64,
    state: &mut NodeLoopState,
) {
    match crate::bundle_relay::keep_bound(&state.store, row, from_owner, propagation, now_s) {
        Ok(put) => debug!(
            peer = %hex::encode(row.dest_hash),
            ?put,
            from_owner,
            "TASK-170: verified bundle kept in the cache"
        ),
        Err(e) => warn!(
            peer = %hex::encode(row.dest_hash),
            error = %e,
            "TASK-170: verified bundle not kept in the cache"
        ),
    }
}

/// Take `raw` as the push of the client the Link proved. `Some(raw)` hands
/// it back to the normal path: this node keeps no pushes, the Link is not a
/// client's sync Link, or the bundle is not the proved client's.
fn take_push(
    link_id: [u8; 16],
    raw: Vec<u8>,
    propagation: bool,
    now_s: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Option<Vec<u8>> {
    let on_sync_link = state.link_registry.get(&link_id).map(|s| s.target_kind)
        == Some(crate::link::state::LinkTargetKind::Propagation);
    if !propagation || !on_sync_link {
        return Some(raw);
    }
    let Some(client) = state
        .link_registry
        .verified_peer(&link_id)
        .map(|peer| peer.address)
    else {
        return Some(raw);
    };
    match crate::bundle_relay::take_client_push(&raw, &client, &state.store, now_s) {
        Ok(put) => {
            info!(
                client = %hex::encode(client),
                ?put,
                "TASK-170: client's bundle taken from its sync Link"
            );
            None
        }
        Err(
            crate::bundle_relay::PushRefused::Parse(_)
            | crate::bundle_relay::PushRefused::Verify(_),
        ) => Some(raw),
        Err(e) => {
            if let (Some(sink), crate::bundle_relay::PushRefused::Full) = (events_tx, &e) {
                sink.note_bundle_relay(RelayCounter::CacheRefusedFull);
            }
            warn!(client = %hex::encode(client), error = %e, "TASK-170: client's bundle push refused");
            None
        }
    }
}

/// §3.0 order item 2: ask the storage node, over its live sync Link, about
/// each peer that waits for its bundle where no direct pull reaches —
/// without a path, or with the direct pull stalled — once per
/// [`crate::bundle_relay::CACHED_ASK_WINDOW`]. Without a live sync Link the
/// node is asked at the next sync. A peer waits so for a send to it under
/// a pair, for a send held until its bundle seals it, or for its bundle to
/// verify a message held from it (TASK-170 (e)).
pub(super) async fn ask_storage_node<T: Transport>(
    now: tokio::time::Instant,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(link_id) = state.bundles.bundle_relay.sync_link else {
        return;
    };
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        state.bundles.bundle_relay.sync_link = None;
        return;
    };
    let peers: Vec<[u8; ADDRESS_LEN]> = waiting_peers(state)
        .into_iter()
        .filter(|peer| {
            state.bundles.bundle_relay.may_ask(peer, now) && past_owner(peer, now, state)
        })
        .collect();
    if peers.is_empty() {
        return;
    }
    state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(
                key.clone(),
                link_id,
                role,
                state.link_registry.mtu(&link_id),
            )
        });
    for peer in peers {
        let challenge = crate::pq_bundle_session::new_pull_challenge();
        let req = seal_split_request(
            &peer,
            PqBundleWant::Cached,
            &challenge,
            &link_id,
            role,
            &key,
        );
        let pkt = DataPacket::new_for_link(link_id, req, min_packet::CONTEXT_PQ_BUNDLE_REQ);
        transport.broadcast(pkt.to_bytes()).await;
        state
            .bundles
            .bundle_relay
            .note_asked(peer, link_id, challenge, now);
        if let Some(sink) = events_tx {
            sink.note_bundle_relay(RelayCounter::CachedAsked);
        }
        info!(
            peer = %hex::encode(peer),
            link_id = %hex::encode(link_id),
            "TASK-170: storage node asked for a waiting peer's bundle"
        );
    }
}

/// The peers that wait for their bundle, once each: for a send under a
/// pair, for a send held until the bundle seals it, for a 1-1 send that
/// needs a secure session, or for the bundle to verify a message held from
/// them.
fn waiting_peers(state: &NodeLoopState) -> Vec<[u8; ADDRESS_LEN]> {
    let mut peers: Vec<[u8; ADDRESS_LEN]> = state
        .pairs
        .wait
        .peers()
        .chain(state.holds.blocked_sends.keys())
        .chain(state.bundles.bundle_relay.send_waiters())
        .copied()
        .chain(state.holds.awaiting_sender_bundle.senders())
        .collect();
    peers.sort_unstable();
    peers.dedup();
    peers
}

/// Whether `peer` is still one of [`waiting_peers`].
fn waits(state: &NodeLoopState, peer: &[u8; ADDRESS_LEN]) -> bool {
    state.pairs.wait.holds(peer)
        || state.holds.blocked_sends.contains_key(peer)
        || state.bundles.bundle_relay.send_waits_since(peer).is_some()
        || state.holds.awaiting_sender_bundle.since(peer).is_some()
}

/// Ends the 1-1 send waits that are over: the peer bound, or no send to it
/// waits for a session any more.
pub(super) fn end_finished_send_waits(state: &mut NodeLoopState) {
    let over: Vec<[u8; ADDRESS_LEN]> = state
        .bundles
        .bundle_relay
        .send_waiters()
        .filter(|peer| {
            matches!(
                pq_readiness(peer, &state.paths.path_table, &state.store),
                PqReadiness::Bound(_)
            ) || !super::send_waits_for_session(state, peer)
        })
        .copied()
        .collect();
    for peer in over {
        state.bundles.bundle_relay.end_send_wait(&peer);
    }
}

/// Whether the wait for `peer` is past its owner (§3.0 order item 1): no
/// path, a direct pull stalled for [`crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL`],
/// or the owner said "busy".
fn past_owner(peer: &[u8; ADDRESS_LEN], now: tokio::time::Instant, state: &NodeLoopState) -> bool {
    let stalled = state
        .pairs
        .wait
        .progress_at(peer)
        .or_else(|| state.holds.awaiting_sender_bundle.since(peer))
        .or_else(|| state.holds.blocked_since.get(peer).copied())
        .or_else(|| state.bundles.bundle_relay.send_waits_since(peer))
        .map_or(std::time::Duration::ZERO, |at| {
            now.saturating_duration_since(at)
        });
    crate::bundle_relay::wants_storage_node(
        state.paths.path_table.get(peer).is_some(),
        stalled,
        state.bundles.bundle_relay.is_owner_busy(peer, now),
    )
}

/// §3.0 order item 3: a waiting peer past its owner and its storage node —
/// for a send or a held message alike (TASK-170 (e)) — is
/// asked of a member of a group shared with it, the nearest with a path, over
/// a post-quantum Link raised for the purpose (`ClientLeg::BundlePull`).
/// Peers that pick the same member share one Link; a member with a pull
/// already in flight is passed over until it ends.
#[allow(clippy::too_many_arguments)]
pub(super) async fn ask_members<T: Transport>(
    now: tokio::time::Instant,
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.bundles.bundle_relay.members.prune(now);
    let me = my_lxmf_dest.hash;
    let waiting: Vec<[u8; ADDRESS_LEN]> = waiting_peers(state)
        .into_iter()
        .filter(|peer| {
            past_owner(peer, now, state)
                && !state.bundles.bundle_relay.storage_node_pending(peer, now)
        })
        .collect();
    let mut batches: Vec<([u8; ADDRESS_LEN], Vec<[u8; ADDRESS_LEN]>)> = Vec::new();
    for peer in waiting {
        let mut candidates: Vec<([u8; ADDRESS_LEN], u8)> = state
            .group_registry
            .co_members_of(&peer)
            .into_iter()
            .filter(|member| *member != me && !state.client_legs.pulling_from(member))
            .filter_map(|member| {
                state
                    .paths
                    .path_table
                    .get(&member)
                    .map(|p| (member, p.hops))
            })
            .collect();
        candidates.sort_by_key(|(member, hops)| (*hops, *member));
        let candidates: Vec<_> = candidates.into_iter().map(|(member, _)| member).collect();
        let Some(member) = state
            .bundles
            .bundle_relay
            .members
            .pick(&peer, &candidates, now)
        else {
            continue;
        };
        match batches.iter_mut().find(|(m, _)| *m == member) {
            Some((_, peers)) => peers.push(peer),
            None => batches.push((member, vec![peer])),
        }
    }
    for (member, peers) in batches {
        for peer in &peers {
            state
                .bundles
                .bundle_relay
                .members
                .note_opened(*peer, member, now);
        }
        let facts = super::pq_upgrade::responder_facts(
            &member,
            crate::link::pq::PqLeg::Delivery,
            &state.paths.path_table,
            &state.store,
        );
        let leg = crate::client_channel::ClientLeg::BundlePull {
            member,
            peers: peers.clone(),
        };
        let opened = super::client_channel::open(
            member,
            leg,
            facts,
            clock,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await;
        if opened.is_err() {
            for peer in &peers {
                state.bundles.bundle_relay.members.note_failed(peer);
            }
        }
    }
}

/// §3.0 order item 3 once the Link to `member` is post-quantum: each of
/// `peers` that still waits is asked for, `want = Cached`.
pub(super) async fn ask_member<T: Transport>(
    link_id: [u8; 16],
    member: [u8; ADDRESS_LEN],
    peers: Vec<[u8; ADDRESS_LEN]>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now = tokio::time::Instant::now();
    let (Some(role), Some(key)) = (
        state.link_registry.get(&link_id).map(|s| s.role),
        state.link_registry.derived_key(&link_id),
    ) else {
        for peer in &peers {
            state.bundles.bundle_relay.members.note_failed(peer);
        }
        return;
    };
    state
        .resources
        .resource_links
        .entry(link_id)
        .or_insert_with(|| {
            ResourceLinkContext::new(
                key.clone(),
                link_id,
                role,
                state.link_registry.mtu(&link_id),
            )
        });
    let still: Vec<_> = peers
        .into_iter()
        .filter(|peer| waits(state, peer))
        .collect();
    for peer in still {
        let challenge = crate::pq_bundle_session::new_pull_challenge();
        let req = seal_split_request(
            &peer,
            PqBundleWant::Cached,
            &challenge,
            &link_id,
            role,
            &key,
        );
        let pkt = DataPacket::new_for_link(link_id, req, min_packet::CONTEXT_PQ_BUNDLE_REQ);
        transport.broadcast(pkt.to_bytes()).await;
        state
            .bundles
            .bundle_relay
            .members
            .note_asked(&peer, member, link_id, challenge, now);
        if let Some(sink) = events_tx {
            sink.note_bundle_relay(RelayCounter::MemberAsked);
        }
        info!(
            peer = %hex::encode(peer),
            member = %hex::encode(member),
            link_id = %hex::encode(link_id),
            "TASK-170: group member asked for a waiting peer's bundle"
        );
    }
}

/// §3.0 at the asker: a "busy" answer on `link_id`. Taken only on a Link
/// of this node's direct pull or of its open questions to the storage node;
/// for the waits they serve it is progress, not "no bundle": the owner's
/// "busy" sends the wait on to the storage node, the node's one is asked
/// again when it said.
pub(super) fn take_busy(
    link_id: [u8; 16],
    retry_after: u16,
    now: tokio::time::Instant,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let until = now + std::time::Duration::from_secs(retry_after.into());
    let peers = match state.bundles.bundle_pulls.get(&link_id) {
        Some(pull) => {
            state
                .bundles
                .bundle_relay
                .note_owner_busy(pull.peer, now, until);
            vec![pull.peer]
        }
        None => state
            .bundles
            .bundle_relay
            .note_busy_on_link(&link_id, until),
    };
    if peers.is_empty() {
        debug!(
            link_id = %hex::encode(link_id),
            "TASK-170: bundle busy on a Link of no pull or question, drop"
        );
        return;
    }
    for peer in &peers {
        state.pairs.wait.note_progress(peer, now);
    }
    if let Some(sink) = events_tx {
        sink.note_bundle_relay(RelayCounter::BusyHeard);
    }
    info!(
        link_id = %hex::encode(link_id),
        retry_after,
        peers = peers.len(),
        "TASK-170: bundle source busy"
    );
}

/// §3.0 "who is given a foreign bundle", the right to answer `want = Cached`
/// about `wanted`, not this node: a storage node answers about its clients
/// to anyone with a Link; a phone answers from its cache to a member of a
/// group it shares with `wanted`, identified on the Link. `None`: no right,
/// and silence — a "busy" would tell a stranger who is in a group with whom.
pub(super) fn foreign_answer(
    wanted: &[u8; ADDRESS_LEN],
    link_id: [u8; 16],
    propagation: bool,
    now_s: u64,
    state: &NodeLoopState,
) -> Option<super::recv_data::BundleAnswer<'static>> {
    if propagation {
        if let Some(wire) = crate::bundle_relay::client_answer(&state.store, wanted, now_s) {
            return Some(super::recv_data::BundleAnswer::Client(wire));
        }
    }
    let asker = state.link_registry.verified_peer(&link_id)?.address;
    if !state.group_registry.share_a_group(&asker, wanted) {
        return None;
    }
    crate::bundle_relay::member_answer(&state.store, wanted, now_s)
        .map(super::recv_data::BundleAnswer::Member)
}

/// §3.0 serve limits, asked once the right to answer is settled: whether
/// `answer` on `link_id` from the previous hop `from` fits its share.
/// `Some(seconds)` when it does not and the asker is told "busy".
pub(super) fn serve_busy(
    answer: &super::recv_data::BundleAnswer<'_>,
    link_id: [u8; 16],
    from: TransportAddr,
    limits: &crate::config::BundleServeConfig,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) -> Option<u16> {
    use crate::bundle_serve::{Asker, Serve};
    let hop = crate::anon_key::AnonKey::of(Some(from));
    let serve = match answer {
        super::recv_data::BundleAnswer::Own(_) => {
            state.bundles.bundle_serve.take_own(limits, hop, now)
        }
        super::recv_data::BundleAnswer::Client(wire) => {
            let asker = state
                .link_registry
                .verified_peer(&link_id)
                .map_or(Asker::Anon(hop), |peer| Asker::Identified(peer.address));
            state
                .bundles
                .bundle_serve
                .take_client(limits, asker, link_id, wire.len() as u64, now)
        }
        super::recv_data::BundleAnswer::Member(_) => {
            state.bundles.bundle_serve.take_member(limits, link_id, now)
        }
    };
    match serve {
        Serve::Answer => None,
        Serve::Busy { retry_after } => Some(retry_after),
    }
}

/// The packet telling the asker on `link_id` "busy" for `retry_after`
/// seconds, as Link data in the request's own context: the answer is 3
/// bytes. Built apart from the send so no state is held across it.
pub(super) fn busy_packet(
    link_id: [u8; 16],
    retry_after: u16,
    events_tx: &Option<EventSink>,
    state: &NodeLoopState,
) -> Option<Vec<u8>> {
    let role = state.link_registry.get(&link_id)?.role;
    let key = state.link_registry.derived_key(&link_id)?;
    let wire = min_crypto::seal_link(
        &key,
        &link_id,
        role.tx_dir(),
        min_packet::CONTEXT_PQ_BUNDLE_REQ,
        0,
        &min_ratchet::pq_bundle::encode_bundle_busy(retry_after),
    );
    if let Some(sink) = events_tx {
        sink.note_bundle_relay(RelayCounter::BusySent);
    }
    info!(
        link_id = %hex::encode(link_id),
        retry_after,
        "TASK-170: bundle request past its share, answered busy"
    );
    Some(DataPacket::new_for_link(link_id, wire, min_packet::CONTEXT_PQ_BUNDLE_REQ).to_bytes())
}

/// The counter of a refused part B, when its refusal has one.
pub(super) fn note_bind_refused(
    events_tx: &Option<EventSink>,
    refused: &crate::pq_bundle_session::BundleBindError,
) {
    use crate::pq_bundle_session::BundleBindError as E;
    let counter = match refused {
        E::Future { .. } => RelayCounter::PartBFuture,
        E::Rollback { .. } => RelayCounter::PartBRollback,
        _ => return,
    };
    if let Some(sink) = events_tx {
        sink.note_bundle_relay(counter);
    }
}
