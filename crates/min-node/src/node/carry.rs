// SPDX-License-Identifier: Apache-2.0
//! Carrying envelopes: the direct leg, the leg via a node, and parking on a node (TASK-170 §3.1, TASK-245, TASK-256).
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// TASK-170 §3.1: the direct leg. A Link to `dest_hash` raised here that
/// proved carries `envelope` at once; otherwise it waits for the Link being
/// raised, or a classic Link is raised for it. `false`: none can take it.
pub(super) async fn carry_direct<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    envelope: Vec<u8>,
    events_tx: &Option<EventSink>,
) -> bool {
    let note = |counter| {
        if let Some(sink) = events_tx {
            sink.note_pair(counter);
        }
    };
    if let Some(link_id) = push.pairs.carry.open_link(&dest_hash) {
        if push_resource_on_link(
            transport,
            push,
            link_id,
            dest_hash,
            &envelope,
            "pair-carry-direct",
        )
        .await
        {
            note(crate::pair_intake::PairCounter::CarrySentDirect);
            return true;
        }
        push.pairs.carry.forget_open(&dest_hash);
    }
    let envelope = match push.pairs.carry.enqueue(dest_hash, envelope) {
        crate::pair_carry::Enqueued::Joined => return true,
        crate::pair_carry::Enqueued::Full => {
            note(crate::pair_intake::PairCounter::CarryLost);
            return false;
        }
        crate::pair_carry::Enqueued::NoLink(envelope) => envelope,
    };
    // TASK-256: past the Links being raised the envelope waits for a slot
    // (`raise_waiting_carries`); a group of new members fills the cap at once.
    if !push.pairs.carry.has_slot() {
        let waits = push
            .pairs
            .carry
            .wait(dest_hash, recipient_pub.to_bytes(), envelope);
        note(if waits {
            crate::pair_intake::PairCounter::CarryWaiting
        } else {
            crate::pair_intake::PairCounter::CarryLost
        });
        return waits;
    }
    let built =
        crate::link_initiator::build_direct_link_request(dest_hash, recipient_pub.to_bytes());
    let lr_wire = built.lr.to_bytes();
    if !push.pairs.carry.raise(
        dest_hash,
        built.pending,
        envelope,
        tokio::time::Instant::now(),
    ) {
        note(crate::pair_intake::PairCounter::CarryLost);
        return false;
    }
    transport.broadcast(lr_wire).await;
    note(crate::pair_intake::PairCounter::CarryLinkRaised);
    true
}

/// TASK-256: raise the Links of the envelopes that waited for a slot, while
/// slots are free; called where a slot frees.
pub(super) async fn raise_waiting_carries<T: Transport>(
    transport: &T,
    carry: &mut crate::pair_carry::CarryLegs,
    events_tx: &Option<EventSink>,
) {
    while let Some(waiting) = carry.next_waiting() {
        let mut envelopes = waiting.envelopes.into_iter();
        let Some(first) = envelopes.next() else {
            continue;
        };
        let built =
            crate::link_initiator::build_direct_link_request(waiting.dest, waiting.identity);
        let lr_wire = built.lr.to_bytes();
        carry.raise(
            waiting.dest,
            built.pending,
            first,
            tokio::time::Instant::now(),
        );
        for envelope in envelopes {
            carry.enqueue(waiting.dest, envelope);
        }
        transport.broadcast(lr_wire).await;
        if let Some(sink) = events_tx {
            sink.note_pair(crate::pair_intake::PairCounter::CarryLinkRaised);
        }
    }
}

/// TASK-170 §3.1: the envelopes of a direct leg whose Link got no proof go to
/// the storage node, over the same post-quantum client leg as an upload. The
/// envelope was sealed once; a node that charges a stamp gets its stamped
/// body (`stamped_body_of`) with the work paid over it.
///
/// TASK-245: `true` when the client leg to the node opened with them; the
/// group copies parked for a member who showed no life go the same way.
#[allow(clippy::too_many_arguments)]
pub(super) async fn carry_via_node<T: Transport>(
    dest: [u8; ADDRESS_LEN],
    carried_envelopes: Vec<Vec<u8>>,
    clock: Clock,
    propagation_cfg: &crate::config::PropagationConfig,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let held = carried_envelopes.len();
    let (node_hash, node_stamp_cost) =
        match propagation_node(dest, &state.paths.path_table, propagation_cfg) {
            Ok(node) => node,
            Err(why) => {
                debug!(
                    dest = %hex::encode(dest),
                    envelopes = held,
                    why = why.as_str(),
                    "TASK-170: direct Link got no proof and no storage node takes the envelopes"
                );
                client_channel::note_carry_lost(events_tx, held);
                return false;
            }
        };
    let stamped = propagation_cfg.upload_auth == crate::config::UploadAuth::Stamp;
    let cost = node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost);
    if stamped && cost > crate::config::MAX_ACCEPTED_STAMP_COST {
        warn!(
            announced = cost,
            max = crate::config::MAX_ACCEPTED_STAMP_COST,
            "TASK-170: the storage node asks a stamp above the cap, envelopes not carried"
        );
        client_channel::note_carry_lost(events_tx, held);
        return false;
    }
    let mut envelopes = Vec::with_capacity(held);
    for envelope in carried_envelopes {
        let envelope = if stamped {
            let Some(mut body) = min_ratchet::offline_envelope::stamped_body_of(&envelope) else {
                client_channel::note_carry_lost(events_tx, 1);
                continue;
            };
            let material = crate::stamp::envelope_stamp_material(&body);
            match tokio::task::spawn_blocking(move || {
                crate::stamp::generate_envelope_stamp(&material, cost)
            })
            .await
            {
                Ok(stamp) => body.extend_from_slice(&stamp),
                Err(e) => {
                    warn!(error = %e, "TASK-170: carry stamp join failed");
                    client_channel::note_carry_lost(events_tx, 1);
                    continue;
                }
            }
            body
        } else {
            envelope
        };
        envelopes.push(envelope);
    }
    if envelopes.is_empty() {
        return false;
    }
    let carried = envelopes.len();
    let facts = pq_upgrade::responder_facts(
        &node_hash,
        crate::link_pq::PqLeg::Client,
        &state.paths.path_table,
        &state.store,
    );
    let leg = crate::client_channel::ClientLeg::Carry { dest, envelopes };
    if let Err(reason) = client_channel::open(
        node_hash,
        leg,
        facts,
        clock,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await
    {
        info!(
            dest = %hex::encode(dest),
            node = %hex::encode(node_hash),
            ?reason,
            "TASK-170: no post-quantum Link to the storage node, envelopes not carried"
        );
        client_channel::note_carry_lost(events_tx, carried);
        return false;
    }
    true
}

/// TASK-245: the group copies to a member who showed no life since they
/// went ([`crate::pair_proof::ProofWait::park`]) go to a storage node once,
/// as catch-ups in an offline envelope to the member's prekey, after the
/// membership check of a resend. Each copy reports `OnNode` or `Lost`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn park_on_node<T: Transport>(
    me: &PrivateIdentity,
    clock: Clock,
    propagation_cfg: &crate::config::PropagationConfig,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    for parked in state.pairs.proofs.park(now) {
        let peer = parked.peer;
        let copies: Vec<(Vec<u8>, i64)> = parked
            .resend
            .iter()
            .filter_map(|payload| match payload {
                crate::pair_wait::WaitPayload::GroupApp {
                    group_id,
                    msg_ts_ms,
                    ..
                } => Some((group_id.to_vec(), *msg_ts_ms)),
                crate::pair_wait::WaitPayload::Wire(_) => None,
            })
            .collect();
        let envelopes = park_envelopes(me, peer, parked.resend, events_tx, now_ms, state);
        let on_node = !envelopes.is_empty()
            && carry_via_node(
                peer,
                envelopes,
                clock,
                propagation_cfg,
                my_lxmf_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        if let Some(sink) = events_tx {
            sink.note_group_parked(on_node, copies.len());
        }
        info!(
            dest = %hex::encode(peer),
            copies = copies.len(),
            on_node,
            "TASK-245: group copies to a member with no life parked on a storage node"
        );
        let status = if on_node {
            crate::events::GroupCopy::OnNode
        } else {
            crate::events::GroupCopy::Lost
        };
        for (group_id, msg_ts_ms) in copies {
            emit(
                events_tx,
                NodeEvent::GroupCopyStatus {
                    group_id,
                    msg_ts_ms,
                    member_dest_hash: peer,
                    status,
                },
            );
        }
    }
}

/// TASK-245: `waiting` to `peer` as catch-ups sealed to its prekey; empty
/// when the peer has no bound identity or no prekey fit to seal to.
pub(super) fn park_envelopes(
    me: &PrivateIdentity,
    peer: [u8; ADDRESS_LEN],
    waiting: Vec<crate::pair_wait::WaitPayload>,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &NodeLoopState,
) -> Vec<Vec<u8>> {
    let Some(identity) = crate::pq_bundle_session::bound_identity(
        &peer,
        &state.paths.path_table,
        Some(&state.store),
    ) else {
        return Vec::new();
    };
    let prekey = fit_prekey(
        state.store.known_dest_prekey(peer).ok().flatten(),
        &state.pairs.proofs,
        &peer,
    );
    let Some((prekey, mlkem_ek)) = prekey.as_ref().and_then(|k| {
        <&[u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN]>::try_from(k.mlkem_ek.as_slice())
            .ok()
            .map(|ek| (k, ek))
    }) else {
        return Vec::new();
    };
    let (wires, _) = wires_to_release(
        me,
        peer,
        &identity,
        waiting,
        &state.group_registry,
        events_tx,
        now_ms,
        Release::Resend,
    );
    wires
        .iter()
        .filter_map(|wire| {
            min_ratchet::offline_envelope::seal_offline_envelope(
                &peer,
                &prekey.x25519_pub,
                mlkem_ek,
                wire,
            )
            .map_err(|e| warn!(error = %e, "TASK-245: parked copy not sealed"))
            .ok()
        })
        .collect()
}
