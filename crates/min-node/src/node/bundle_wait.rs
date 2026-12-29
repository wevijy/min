// SPDX-License-Identifier: Apache-2.0
//! Sends that wait for the peer's prekey bundle, and their release (TASK-170 §7.1).
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// TASK-170 §7.1: send what waits for `peer` if a message to it seals now
/// (`pair::send::sealable`). `true` when released.
pub(super) async fn release_bundle_wait<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &mut NodeLoopState,
) -> bool {
    if !state.pairs.wait.holds(&peer) {
        return false;
    }
    let Some(identity) = crate::pq_bundle_session::bound_identity(
        &peer,
        &state.paths.path_table,
        Some(&state.store),
    ) else {
        return false;
    };
    let prekey = fit_prekey(
        state.store.known_dest_prekey(peer).ok().flatten(),
        &state.pairs.proofs,
        &peer,
    );
    let target = crate::pair::send::SealTarget {
        dest: peer,
        identity: &identity,
        prekey: prekey.as_ref(),
        // Only asks whether a seal is possible; the mailbox does not decide it.
        mailbox: None,
    };
    let now_s = u64::try_from(now_ms).unwrap_or(0) / 1000;
    if !crate::pair::send::sealable(&target, &state.pairs.registry, now_s) {
        return false;
    }
    let waiting = state.pairs.wait.take(&peer);
    let (wires, released) = wires_to_release(
        me,
        peer,
        &identity,
        waiting,
        &state.group_registry,
        events_tx,
        now_ms,
        Release::Bundle,
    );
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resources.resource_links,
        &mut state.pairs,
        &mut state.rendezvous,
    );
    for wire in wires {
        send_opportunistic(
            transport,
            me,
            peer,
            &identity,
            &wire,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            now_ms,
            &mut push,
        )
        .await;
        // §7.3: what went under a pair is kept, so a dead pair sends it
        // again — a release is no exception.
        let key = min_identity::full_hash(&wire);
        let recorded = push.pairs.proofs.attach_resend(
            &peer,
            &key,
            crate::pair::wait::WaitPayload::Wire(wire),
        );
        if let Some(sink) = events_tx {
            sink.note_unproven(&recorded, push.pairs.proofs.bytes());
        }
    }
    if let Some(sink) = events_tx {
        sink.note_bundle_wait(crate::pair::wait::WaitCounter::Released, released);
    }
    info!(
        dest = %hex::encode(peer),
        released,
        "TASK-170: the peer seals now, waiting sends released"
    );
    true
}

/// Why [`wires_to_release`] runs: the drops of a resend count apart (§7.3).
#[derive(Clone, Copy)]
pub(super) enum Release {
    /// Part B came (§7.1).
    Bundle,
    /// The pair died (§7.3).
    Resend,
    /// A member named messages it cannot open (TASK-220).
    Nack,
}

/// TASK-170 §5 step 5, §7.1: what `peer` gets of its `waiting` sends — the
/// signed LXMFs as they are, then its group messages as catch-ups, by group
/// in the order they waited — and how many messages that carries. A group
/// this node no longer holds, or one whose tree has no leaf signed by
/// `identity`, drops its messages by name; so does a batch the builder
/// refuses.
#[allow(clippy::too_many_arguments)]
pub(super) fn wires_to_release(
    me: &PrivateIdentity,
    peer: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    waiting: Vec<crate::pair::wait::WaitPayload>,
    groups: &crate::group::session::GroupRegistry,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    cause: Release,
) -> (Vec<Arc<[u8]>>, usize) {
    use crate::pair::proof::ResendCounter;
    use crate::pair::wait::{WaitCounter, WaitPayload};
    let note = |counter: WaitCounter, count: usize| {
        let Some(sink) = events_tx.as_ref().filter(|_| count > 0) else {
            return;
        };
        match (cause, counter) {
            (Release::Nack, _) => {
                sink.note_group_nack(crate::group::nack::NackCounter::Refused, count)
            }
            (Release::Resend, WaitCounter::DroppedGroup) => {
                sink.note_resend(ResendCounter::DroppedGroup, count)
            }
            (Release::Resend, WaitCounter::DroppedMember) => {
                sink.note_resend(ResendCounter::DroppedMember, count)
            }
            _ => sink.note_bundle_wait(counter, count),
        }
    };
    let mut wires = Vec::new();
    let mut by_group: Vec<(Arc<[u8]>, Vec<min_lxmf::CatchupMessage>)> = Vec::new();
    for payload in waiting {
        match payload {
            WaitPayload::Wire(wire) => wires.push(wire),
            WaitPayload::GroupApp {
                group_id,
                msg_ts_ms,
                body,
            } => {
                let message = min_lxmf::CatchupMessage {
                    msg_ts_ms,
                    body: body.to_vec(),
                };
                match by_group.iter_mut().find(|(gid, _)| *gid == group_id) {
                    Some((_, messages)) => messages.push(message),
                    None => by_group.push((group_id, vec![message])),
                }
            }
        }
    }
    let mut released = wires.len();
    let sign_key = identity.sign_pub_bytes();
    for (group_id, messages) in by_group {
        let Some(session) = groups.session(&group_id) else {
            note(WaitCounter::DroppedGroup, messages.len());
            warn!(
                dest = %hex::encode(peer),
                group = %hex::encode(&group_id),
                dropped = messages.len(),
                "TASK-170: the group is gone, waiting messages dropped"
            );
            continue;
        };
        if !session.has_member_signature_key(&sign_key, None) {
            note(WaitCounter::DroppedMember, messages.len());
            warn!(
                dest = %hex::encode(peer),
                group = %hex::encode(&group_id),
                dropped = messages.len(),
                "TASK-170: the peer is no longer a member, waiting messages dropped"
            );
            continue;
        }
        let lens: Vec<usize> = messages.iter().map(|m| m.body.len()).collect();
        let timestamp = now_ms as f64 / 1000.0;
        for batch in crate::group::app::catchup_batches(group_id.len(), &lens) {
            let count = batch.len();
            let catchup = min_lxmf::GroupCatchup {
                group_id: group_id.to_vec(),
                messages: messages[batch].to_vec(),
            };
            match min_lxmf::build_group_catchup(me, peer, timestamp, &catchup) {
                Ok(wire) => {
                    wires.push(Arc::from(wire));
                    released += count;
                }
                Err(e) => {
                    note(WaitCounter::CatchupTooLarge, count);
                    warn!(
                        dest = %hex::encode(peer),
                        error = %e,
                        dropped = count,
                        "TASK-170: catch-up refused by its builder"
                    );
                }
            }
        }
    }
    (wires, released)
}

/// TASK-170 §7.1: a peer that seals no message now holds `payload` until its
/// part B comes. `Dropped` past the queue's caps, else `Held`.
pub(super) fn wait_for_bundle(
    wait: &mut crate::pair::wait::BundleWait,
    events_tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    payload: crate::pair::wait::WaitPayload,
) -> OpportunisticSend {
    use crate::pair::wait::{WaitCounter, WaitDropped};
    let counter = match wait.push(dest_hash, payload, tokio::time::Instant::now()) {
        Ok(()) => WaitCounter::Queued,
        Err(WaitDropped::Cap) => WaitCounter::DroppedCap,
    };
    if let Some(sink) = events_tx {
        sink.note_bundle_wait(counter, 1);
    }
    if counter == WaitCounter::DroppedCap {
        warn!(
            dest_hash = %hex::encode(dest_hash),
            "TASK-170: the bundle wait is full, send dropped"
        );
        return OpportunisticSend::Dropped;
    }
    debug!(
        dest_hash = %hex::encode(dest_hash),
        "TASK-170: no prekey fit to carry a pair, the send waits for part B"
    );
    OpportunisticSend::Held
}

/// TASK-170 §7.1: whether a send to `dest_hash` now would wait for its part
/// B — the funnel's `NeedsBundle`, asked before the message is built, for a
/// sender that queues something other than the wire (§5 step 5).
pub(super) fn waits_for_bundle(
    store: &min_store::Store,
    pairs: &crate::pair::store::NodePairs,
    dest_hash: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    now_ms: i64,
) -> bool {
    if !identity.is_pq_bound() {
        return false;
    }
    let prekey = fit_prekey(
        store.known_dest_prekey(dest_hash).ok().flatten(),
        &pairs.proofs,
        &dest_hash,
    );
    let target = crate::pair::send::SealTarget {
        dest: dest_hash,
        identity,
        prekey: prekey.as_ref(),
        // Only asks whether a seal is possible; the mailbox does not decide it.
        mailbox: None,
    };
    let now_s = u64::try_from(now_ms).unwrap_or(0) / 1000;
    !crate::pair::send::sealable(&target, &pairs.registry, now_s)
}

/// TASK-170 §7.3: `prekey` of `peer` as the funnel takes it. An SPK found
/// stale is unfit, so a send waits and part B is pulled from the peer.
pub(super) fn fit_prekey(
    prekey: Option<min_store::known_dest::PeerPrekey>,
    proofs: &crate::pair::proof::ProofWait,
    peer: &[u8; ADDRESS_LEN],
) -> Option<min_store::known_dest::PeerPrekey> {
    prekey.filter(|k| !proofs.spk_stale(peer, &k.x25519_pub))
}

/// TASK-170 §7.3: part B of `peer` bound from the peer itself — a pull goes
/// to the owner directly; the cache is not asked (step 4c) — ends a dead SPK
/// suspicion.
pub(super) fn note_part_b_from_owner(peer: [u8; ADDRESS_LEN], state: &mut NodeLoopState) {
    state.delivery.node_letters.note_checked(peer);
    if let Some(prekey) = state.store.known_dest_prekey(peer).ok().flatten() {
        state.pairs.proofs.note_part_b(&peer, &prekey.x25519_pub);
    }
}

/// TASK-170 §7.1: the tick of the bundle wait. Drops what waited past its
/// term, releases the peers that seal now, and pulls part B for the rest —
/// one pull per peer at a time. A pull's progress restarts its peer's term;
/// a pull that restarts does not.
pub(super) async fn drive_bundle_wait<T: Transport>(
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    bundle_relay::end_finished_send_waits(state);
    if state.pairs.wait.is_empty() {
        // A message held for its sender's bundle waits on the storage node
        // too (TASK-170 (e)).
        bundle_relay::ask_storage_node(now, transport, events_tx, state).await;
        return;
    }
    for pull in state.bundles.bundle_pulls.values() {
        if pull.last_progress > pull.created_at {
            state
                .pairs
                .wait
                .note_progress(&pull.peer, pull.last_progress);
        }
    }
    let dropped = state.pairs.wait.expire(now);
    if dropped > 0 {
        if let Some(sink) = events_tx {
            sink.note_bundle_wait(crate::pair::wait::WaitCounter::DroppedTtl, dropped);
        }
        warn!(
            dropped,
            "TASK-170: part B never came, waiting sends dropped"
        );
    }
    let peers: Vec<_> = state.pairs.wait.peers().copied().collect();
    for peer in peers {
        if release_bundle_wait(peer, me, transport, events_tx, now_ms, state).await {
            continue;
        }
        ask_for_part_b(peer, now, transport, events_tx, state).await;
    }
    bundle_relay::ask_storage_node(now, transport, events_tx, state).await;
}

/// Pull part B of `peer` from the peer itself, unless a pull of it runs, it
/// said "busy" or it serves none.
pub(super) async fn ask_for_part_b<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    now: tokio::time::Instant,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if state.bundles.bundle_pulls.values().any(|p| p.peer == peer) {
        return;
    }
    // The owner said "busy": it is asked again only when it said so (TASK-170 (e)).
    if state.bundles.bundle_relay.is_owner_busy(&peer, now) {
        return;
    }
    let (identity, want) = match pq_readiness(&peer, &state.paths.path_table, &state.store) {
        PqReadiness::Bound(identity) => {
            if !crate::pq_bundle_session::serves_prekey(&peer, &identity) {
                return;
            }
            (identity, PqBundleWant::Prekey)
        }
        PqReadiness::NeedsBundle(core) => (core, PqBundleWant::Verify),
        PqReadiness::Unknown => return,
    };
    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToSend);
    initiate_bundle_pull(
        peer,
        identity,
        want,
        noted,
        transport,
        &state.bundles.bundle_relay,
        &mut state.bundles.bundle_pulls,
        &mut state.rendezvous,
        events_tx,
    )
    .await;
}
