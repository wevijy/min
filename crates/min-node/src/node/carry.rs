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
            note(crate::pair::intake::PairCounter::CarrySentDirect);
            return true;
        }
        push.pairs.carry.forget_open(&dest_hash);
    }
    let envelope = match push.pairs.carry.enqueue(dest_hash, envelope) {
        crate::pair::carry::Enqueued::Joined => return true,
        crate::pair::carry::Enqueued::Full => {
            note(crate::pair::intake::PairCounter::CarryLost);
            return false;
        }
        crate::pair::carry::Enqueued::NoLink(envelope) => envelope,
    };
    // TASK-256: past the Links being raised the envelope waits for a slot
    // (`raise_waiting_carries`); a group of new members fills the cap at once.
    if !push.pairs.carry.has_slot() {
        let waits = push
            .pairs
            .carry
            .wait(dest_hash, recipient_pub.to_bytes(), envelope);
        note(if waits {
            crate::pair::intake::PairCounter::CarryWaiting
        } else {
            crate::pair::intake::PairCounter::CarryLost
        });
        return waits;
    }
    let built = super::secure_establish::link_request_to_contact(
        transport,
        push.rendezvous,
        dest_hash,
        recipient_pub.to_bytes(),
    )
    .await;
    let lr_wire = built.lr.to_bytes();
    if !push.pairs.carry.raise(
        dest_hash,
        built.pending,
        envelope,
        tokio::time::Instant::now(),
    ) {
        note(crate::pair::intake::PairCounter::CarryLost);
        return false;
    }
    transport.broadcast(lr_wire).await;
    note(crate::pair::intake::PairCounter::CarryLinkRaised);
    true
}

/// TASK-256: raise the Links of the envelopes that waited for a slot, while
/// slots are free; called where a slot frees.
pub(super) async fn raise_waiting_carries<T: Transport>(
    transport: &T,
    carry: &mut crate::pair::carry::CarryLegs,
    rendezvous: &mut crate::rendezvous::Rendezvous,
    events_tx: &Option<EventSink>,
) {
    while let Some(waiting) = carry.next_waiting() {
        let mut envelopes = waiting.envelopes.into_iter();
        let Some(first) = envelopes.next() else {
            continue;
        };
        let built = super::secure_establish::link_request_to_contact(
            transport,
            rendezvous,
            waiting.dest,
            waiting.identity,
        )
        .await;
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
            sink.note_pair(crate::pair::intake::PairCounter::CarryLinkRaised);
        }
    }
}

/// TASK-170 §3.1: the envelopes of a direct leg whose Link got no proof go to
/// the storage node, over the same post-quantum client leg as an upload. The
/// envelope was sealed once; a node that charges a stamp gets its stamped
/// body (`stamped_body_of`) with the work paid over it.
///
/// TASK-245: the group copies parked for a member who showed no life go the
/// same way, and `report` tells their fate once it is known: when the client
/// leg to the node opened with them, or did not. TASK-279: with a stamp that
/// is after the work, in the loop's stamp arm.
#[allow(clippy::too_many_arguments)]
pub(super) async fn carry_via_node<T: Transport>(
    dest: [u8; ADDRESS_LEN],
    carried_envelopes: Vec<Vec<u8>>,
    report: Option<ParkReport>,
    clock: Clock,
    propagation_cfg: &crate::config::PropagationConfig,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // TASK-798: only what is filed under a pair's mailbox goes to a node: an
    // envelope under the peer's permanent address (no meeting secret when it
    // was sealed) would tell the node whose mail it holds (TASK-617).
    let (carried_envelopes, addressed): (Vec<Vec<u8>>, Vec<Vec<u8>>) =
        carried_envelopes.into_iter().partition(|e| {
            e.get(1)
                .is_some_and(|v| min_ratchet::offline_envelope::is_mailbox_version(*v))
        });
    if !addressed.is_empty() {
        debug!(
            dest = %hex::encode(dest),
            envelopes = addressed.len(),
            "TASK-798: envelopes under the permanent address not carried to the node"
        );
        client_channel::note_carry_lost(events_tx, addressed.len());
    }
    if carried_envelopes.is_empty() {
        note_direct_leg_lost(state, &dest, &report);
        return report_parked(events_tx, dest, report, false);
    }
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
                note_direct_leg_lost(state, &dest, &report);
                return report_parked(events_tx, dest, report, false);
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
        note_direct_leg_lost(state, &dest, &report);
        return report_parked(events_tx, dest, report, false);
    }
    if !stamped {
        let carry = StampedCarry {
            dest,
            node_hash,
            bodies: carried_envelopes,
            report,
            unnamed: false,
        };
        return open_carry(carry, clock, my_lxmf_dest, transport, events_tx, state).await;
    }
    let mut bodies = Vec::with_capacity(held);
    for envelope in carried_envelopes {
        match min_ratchet::offline_envelope::stamped_body_of(&envelope) {
            Some(body) => bodies.push(body),
            None => client_channel::note_carry_lost(events_tx, 1),
        }
    }
    if bodies.is_empty() {
        note_direct_leg_lost(state, &dest, &report);
        return report_parked(events_tx, dest, report, false);
    }
    let materials = bodies
        .iter()
        .map(|body| crate::stamp::envelope_stamp_material(body))
        .collect();
    let carry = StampedCarry {
        dest,
        node_hash,
        bodies,
        report,
        unnamed: true,
    };
    state
        .propagation
        .stamps
        .spawn(materials, cost, FollowUp::Carry(carry));
}

/// TASK-279: envelopes to carry via `node_hash`, waiting for their stamps
/// (or, unstamped, going at once).
pub(super) struct StampedCarry {
    dest: [u8; ADDRESS_LEN],
    node_hash: [u8; ADDRESS_LEN],
    bodies: Vec<Vec<u8>>,
    report: Option<ParkReport>,
    /// TASK-798: the envelopes pay with a stamp, so the Link is raised
    /// under a throwaway identity and the node is not told who wrote
    /// (as an upload, TASK-617).
    unnamed: bool,
}

/// TASK-245: the group copies a parked carry stands for.
pub(super) struct ParkReport {
    copies: Vec<(Vec<u8>, i64)>,
}

/// The stamps of `carry` are worked: append each to its body and carry them.
pub(super) async fn finish_carry<T: Transport>(
    mut carry: StampedCarry,
    stamps: Result<Vec<[u8; crate::stamp::STAMP_SIZE]>, String>,
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    match stamps {
        Ok(stamps) if stamps.len() == carry.bodies.len() => {
            for (body, stamp) in carry.bodies.iter_mut().zip(stamps) {
                body.extend_from_slice(&stamp);
            }
        }
        other => {
            warn!(outcome = ?other.err(), "TASK-170: carry stamp work failed");
            client_channel::note_carry_lost(events_tx, carry.bodies.len());
            note_direct_leg_lost(state, &carry.dest, &carry.report);
            return report_parked(events_tx, carry.dest, carry.report, false);
        }
    }
    open_carry(carry, clock, my_lxmf_dest, transport, events_tx, state).await;
}

/// Raise the client leg to the node with the final envelopes of `carry`.
async fn open_carry<T: Transport>(
    carry: StampedCarry,
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let StampedCarry {
        dest,
        node_hash,
        bodies: envelopes,
        report,
        unnamed,
    } = carry;
    if envelopes.is_empty() {
        return report_parked(events_tx, dest, report, false);
    }
    let carried = envelopes.len();
    let facts = pq_upgrade::responder_facts(
        &node_hash,
        crate::link::pq::PqLeg::Client,
        &state.paths.path_table,
        &state.store,
    );
    let leg = crate::client_channel::ClientLeg::Carry {
        dest,
        envelopes,
        unnamed,
    };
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
        note_direct_leg_lost(state, &dest, &report);
        return report_parked(events_tx, dest, report, false);
    }
    report_parked(events_tx, dest, report, true);
}

/// TASK-245: the group copies to a member who showed no life since they
/// went ([`crate::pair::proof::ProofWait::park`]) go to a storage node once,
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
                crate::pair::wait::WaitPayload::GroupApp {
                    group_id,
                    msg_ts_ms,
                    ..
                } => Some((group_id.to_vec(), *msg_ts_ms)),
                crate::pair::wait::WaitPayload::Wire(_) => None,
            })
            .collect();
        let envelopes = park_envelopes(me, peer, parked.resend, events_tx, now_ms, state);
        let report = Some(ParkReport { copies });
        if envelopes.is_empty() {
            report_parked(events_tx, peer, report, false);
            continue;
        }
        carry_via_node(
            peer,
            envelopes,
            report,
            clock,
            propagation_cfg,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await;
    }
}

/// TASK-245: the fate of the parked group copies `report` names, once known.
/// TASK-653: the envelopes of a direct leg (`report` is `None`; a parked
/// carry has one) are lost, so the transfers they carried are not with B.
fn note_direct_leg_lost(
    state: &mut NodeLoopState,
    dest: &[u8; ADDRESS_LEN],
    report: &Option<ParkReport>,
) {
    if report.is_none() {
        state.pairs.proofs.note_leg_lost(dest);
    }
}

fn report_parked(
    events_tx: &Option<EventSink>,
    peer: [u8; ADDRESS_LEN],
    report: Option<ParkReport>,
    on_node: bool,
) {
    let Some(ParkReport { copies }) = report else {
        return;
    };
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

/// TASK-245: `waiting` to `peer` as catch-ups sealed to its prekey; empty
/// when the peer has no bound identity or no prekey fit to seal to.
///
/// TASK-798: filed under the pair's mailbox, as pair mail is (TASK-594):
/// they go only to a storage node, which must not learn whose they are, and
/// a hidden peer pulls only its mailboxes. Empty with no meeting secret
/// (TASK-617): nothing is filed under the permanent address.
pub(super) fn park_envelopes(
    me: &PrivateIdentity,
    peer: [u8; ADDRESS_LEN],
    waiting: Vec<crate::pair::wait::WaitPayload>,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &NodeLoopState,
) -> Vec<Vec<u8>> {
    let Some(mailbox) = state.rendezvous.mailbox_to(&peer) else {
        debug!(
            peer = %hex::encode(peer),
            "TASK-798: no mailbox with the member — parked copies not filed"
        );
        return Vec::new();
    };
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
            min_ratchet::offline_envelope::seal_mailbox_envelope(
                &mailbox,
                &prekey.x25519_pub,
                mlkem_ek,
                wire,
                false,
            )
            .map_err(|e| warn!(error = %e, "TASK-245: parked copy not sealed"))
            .ok()
        })
        .collect()
}
