// SPDX-License-Identifier: Apache-2.0
//! The proof registry of sends under a pair (TASK-170 §7.3).
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// TASK-170 §7.3: `signed_lxmf` went to `dest_hash` under its confirmed pair
/// in `packets`, and waits for `need` of their proofs.
pub(super) fn note_unproven(
    push: &mut MetaResourcePush<'_>,
    events_tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    packets: Vec<[u8; min_identity::TRUNCATED_HASH_LEN]>,
    need: usize,
) {
    let key = min_identity::full_hash(signed_lxmf);
    debug!(
        dest = %hex::encode(dest_hash),
        key = %hex::encode(&key[..8]),
        packets = ?packets.iter().map(hex::encode).collect::<Vec<_>>(),
        need,
        "TASK-475: sent under the pair, waits for its proof"
    );
    let recorded =
        push.pairs
            .proofs
            .record(dest_hash, key, packets, need, tokio::time::Instant::now());
    if let Some(sink) = events_tx {
        sink.note_unproven(&recorded, push.pairs.proofs.bytes());
    }
}

/// TASK-170 §7.3: `signed_lxmf` went to `dest_hash` in a carrying envelope
/// on its SPK `spk`, and waits for B's ack.
pub(super) fn note_transfer(
    push: &mut MetaResourcePush<'_>,
    events_tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    spk: [u8; 32],
) {
    let recorded = push.pairs.proofs.record_transfer(
        dest_hash,
        min_identity::full_hash(signed_lxmf),
        spk,
        tokio::time::Instant::now(),
    );
    if let Some(sink) = events_tx {
        sink.note_unproven(&recorded, push.pairs.proofs.bytes());
    }
}

/// TASK-170 §7.3: a frame that opened on an upgraded Link of B is B's sign of
/// life. A propagation node's Link proves the node, not B.
///
/// TASK-866: whatever the frame carries. A file and a long message come as
/// Resource parts and nothing else, and they used to count for nothing: a
/// peer that only sends files and never announces kept its dead pair.
pub(super) fn note_link_life(link_id: &[u8; 16], state: &mut NodeLoopState) {
    if let Some(peer) = state.link_registry.verified_peer(link_id) {
        state
            .pairs
            .proofs
            .note_life(&peer.address, tokio::time::Instant::now());
    }
}

/// TASK-170 §7.3: a proof of a packet that went under a pair, checked
/// against the peer it went to.
pub(super) fn prove_unproven(
    proof: &min_packet::ProofPacket,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(peer) = state.pairs.proofs.peer_of(&proof.packet_hash) else {
        return;
    };
    let identity = crate::pq_bundle_session::bound_identity(
        &peer,
        &state.paths.path_table,
        Some(&state.store),
    );
    // TASK-602: or with the key of the pair's rendezvous address, when the
    // packet went there.
    if !identity.is_some_and(|identity| proof.verify(&identity))
        && !state.rendezvous.proves(&peer, proof)
    {
        debug!(peer = %hex::encode(peer), "TASK-170: a proof not by its peer — ignored");
        return;
    }
    let proved = state.pairs.proofs.on_proof(&proof.packet_hash);
    debug!(
        peer = %hex::encode(peer),
        packet = %hex::encode(proof.packet_hash),
        proved,
        "TASK-475: proof of a packet under the pair"
    );
    if let Some(sink) = events_tx {
        sink.set_unproven_bytes(state.pairs.proofs.bytes());
    }
    // TASK-245: a group copy proved by its member.
    for (member, payload) in state.pairs.proofs.take_proved() {
        if let crate::pair::wait::WaitPayload::GroupApp {
            group_id,
            msg_ts_ms,
            ..
        } = payload
        {
            emit(
                events_tx,
                NodeEvent::GroupCopyStatus {
                    group_id: group_id.to_vec(),
                    msg_ts_ms,
                    member_dest_hash: member,
                    status: crate::events::GroupCopy::Proven,
                },
            );
        }
    }
}

/// TASK-170 §7.3: the tick of the proof registry. Drops what is past the
/// horizon; a pair found dead is dropped, so the next send to its peer
/// carries a new seed, and what the classes of §5 step 5 keep goes again —
/// group messages as catch-ups after the same membership check as a
/// release. A 1-1 message resends from its outbox.
pub(super) async fn drive_proof_wait<T: Transport>(
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    use crate::pair::proof::ResendCounter;
    if state.pairs.proofs.is_empty() {
        return;
    }
    let expired = state.pairs.proofs.expire(now);
    // A stale SPK: what went on it waits for part B, which the bundle wait
    // pulls from the peer itself. Judged before the verdict, which takes
    // the transfers left below the threshold (TASK-231).
    for stale in state.pairs.proofs.stale_spks(now) {
        if let Some(sink) = events_tx {
            sink.note_resend(ResendCounter::SpkStale, 1);
            sink.set_unproven_bytes(state.pairs.proofs.bytes());
        }
        warn!(
            dest = %hex::encode(stale.peer),
            waiting = stale.resend.len(),
            "TASK-170: the peer's SPK is stale, part B is pulled from the peer"
        );
        // TASK-921: the rows owed to it go now, and wait for part B.
        if stale.service {
            super::owed::due_now(state, stale.peer, now_ms);
        }
        for payload in stale.resend {
            wait_for_bundle(&mut state.pairs.wait, events_tx, stale.peer, payload);
        }
    }
    // TASK-478: by the distance of the address its packets go to.
    let dead = state.pairs.proofs.verdict(now, |peer| {
        let dest = state.rendezvous.wire_address(peer).unwrap_or(*peer);
        crate::pair::proof::pair_proof_wait(crate::link::budget::hops_to(
            &dest,
            Some(&state.paths.path_table),
            Some(&state.store),
        ))
    });
    if let (Some(sink), true) = (events_tx, expired > 0 || !dead.is_empty()) {
        sink.set_unproven_bytes(state.pairs.proofs.bytes());
    }
    for dead in dead {
        state.pairs.registry.drop_outbound(&dead.peer);
        state.rendezvous.unproved(&dead.peer);
        // TASK-231: B lives and did not answer, so the Links A holds to it
        // are suspect — B forgets its Links when it restarts, and A would
        // learn that only from the watchdog, `STALE_TIME` later. The resend
        // raises a new one.
        state.pairs.carry.distrust(dead.peer, now);
        if let Some(sink) = events_tx {
            sink.note_resend(ResendCounter::Dead, 1);
        }
        warn!(
            dest = %hex::encode(dead.peer),
            resend = dead.resend.len(),
            lost = dead.lost,
            service = dead.service,
            "TASK-170: the pair is dead, dropped; its messages go again"
        );
        for taken in &dead.taken {
            debug!(
                dest = %hex::encode(dead.peer),
                key = %hex::encode(&taken.key[..8]),
                packets = ?taken.packets.iter().map(hex::encode).collect::<Vec<_>>(),
                sent_ago_ms = taken.sent_ago.as_millis(),
                life_ago_ms = ?taken.life_ago.map(|d| d.as_millis()),
                judged = taken.judged,
                "TASK-475: taken by the dead pair"
            );
        }
        // TASK-866: the marks owed to it went under the same pair; they go
        // with the new one instead of waiting out their ladder.
        super::owed::due_now(state, dead.peer, now_ms);
        if dead.resend.is_empty() {
            continue;
        }
        let Some(identity) = crate::pq_bundle_session::bound_identity(
            &dead.peer,
            &state.paths.path_table,
            Some(&state.store),
        ) else {
            continue;
        };
        let (wires, resent) = wires_to_release(
            me,
            dead.peer,
            &identity,
            dead.resend,
            &state.group_registry,
            events_tx,
            now_ms,
            Release::Resend,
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
                dead.peer,
                &identity,
                &wire,
                &mut state.holds.blocked_sends,
                events_tx,
                &mut state.store,
                now_ms,
                &mut push,
            )
            .await;
            // TASK-231: a resend lost again goes again — it keeps its
            // payload like the first send.
            let key = min_identity::full_hash(&wire);
            let recorded = push.pairs.proofs.attach_resend(
                &dead.peer,
                &key,
                crate::pair::wait::WaitPayload::Wire(wire),
            );
            if let Some(sink) = events_tx {
                sink.note_unproven(&recorded, push.pairs.proofs.bytes());
            }
        }
        if let Some(sink) = events_tx {
            sink.note_resend(ResendCounter::Resent, resent);
        }
    }
}
