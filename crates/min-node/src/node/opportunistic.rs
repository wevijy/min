// SPDX-License-Identifier: Apache-2.0
//! Opportunistic LXMF sends and the fast 1-1 queue ceilings (REFACTOR-2, QUEUE-1..3).
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;

/// REFACTOR-2: best-effort opportunistic LXMF hint send. Seals the already
/// signed LXMF bytes to `recipient_pub` under a pair
/// (`pair::send::seal_for_peer`), wraps in a `DataPacket{dest, CONTEXT_NONE}` and
/// hands it to the transport for broadcast. Per-site tracing stays at the
/// call-site so it can carry site-specific fields (group/peer/role/etc).
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_opportunistic<T: Transport>(
    transport: &T,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: our own identity is needed here, because splitting
    // an
    // oversize group meta SIGNS each fragment. Splitting earlier, before placing into the queue of
    // the held-back, is not allowed: `MAX_BLOCKED_SENDS_PER_PEER` = 8, while Welcome@6 and the
    // add-burst give dozens of parts, that is, the very first split would knock the queue out
    // entirely.
    me: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    events_tx: &Option<EventSink>,
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the durable mirror of the queue. Threading it through
    // all
    // the calls is a deliberate price, and the neighbouring comment at `drive_blocked_sends`
    // explains
    // why it was not worth it for the TIME MAP, but here it is: the hold happens exactly here, and
    // there is no other place in the node that sees EVERY held-back send. The engine cannot be the
    // synchronisation point: its arm goes out as soon as the pull has started, and a send held back
    // while a pull was already under way would never get into the mirror.
    //
    // `&mut`, not `&`: `Store` is not `Sync`, and a shared reference across `.await` would make the
    // node's future non-`Send`.
    store: &mut min_store::Store,
    now_ms: i64,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: the Resource sender over an already raised
    // Link, if the site has one at hand. `None` is a legitimate answer "there is no context", not a
    // forgotten argument: at some sites (module tests, paths without Links) there cannot be one,
    // and
    // then the floor of part 1, the split, works.
    push: &mut MetaResourcePush<'_>,
) -> OpportunisticSend {
    // ANNOUNCE-A5, fail-closed: an addressee known only by a slim card cannot be sent to
    // PHYSICALLY,
    // not "undesirably". `min_crypto::pair_envelope::seal` salts the HKDF with the value
    // `recipient.hash()`, and for a core-only identity that is the hash of the core keys, not the
    // address: the recipient salts with its real hash and gets a different key ⇒ the AEAD tag does
    // not match. Before A5 no such state existed (keys came in the card), so there was no check,
    // and
    // without it every such call put a packet on the air that was certain not to open. Whoever can
    // pulls the bundle and retries (see the `kp_req` retry tick).
    // TASK-836: an owed service message is not held for the bundle: its
    // row waits in the store and goes on its ladder once there is one.
    if !recipient_pub.is_pq_bound() && push.service.is_some() {
        return OpportunisticSend::Held;
    }
    if !recipient_pub.is_pq_bound() {
        // We hold it back: opportunistic streams (group meta, group app messages, receipts) have no
        // retry at all, and "skipping" would mean losing the first message to each new contact,
        // that
        // is, the group invitation. The queue is drained on `PqBundleBound`, when there is
        // something
        // to encrypt with.
        // `QUEUE-3`: the depth per peer was capped from the very beginning, but the number of peers
        // was not. A new peer past the cap does not evict an old one:
        // eviction would trade a queue already taken for one not yet taken.
        //
        // TASK-256: it waits in the bundle wait instead of losing the send —
        // a group of more than 64 peers new to its creator is the ordinary
        // case. Memory only, unlike `blocked_sends`. A peer already waiting
        // there keeps its later sends there, in order.
        if push.pairs.wait.holds(&dest_hash)
            || (!blocked.contains_key(&dest_hash) && blocked.len() >= MAX_BLOCKED_SEND_PEERS)
        {
            return wait_for_bundle(
                &mut push.pairs.wait,
                events_tx,
                dest_hash,
                crate::pair::wait::WaitPayload::Wire(Arc::from(signed_lxmf)),
            );
        }
        let q = blocked.entry(dest_hash).or_default();
        // `QUEUE-1`: previously there was an `if` WITHOUT an `else` here, and an overflow silently
        // dropped the send: the same `debug!` with the same `held`, the same `false`. The cap is
        // deliberate (`MAX_BLOCKED_SENDS_PER_PEER`), the distinguisher was missing.
        if q.len() >= MAX_BLOCKED_SENDS_PER_PEER {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_queue_full();
            }
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                held = q.len(),
                cap = MAX_BLOCKED_SENDS_PER_PEER,
                "QUEUE-1: held queue for the peer full — send LOST (this flow has no retry)"
            );
            return OpportunisticSend::Dropped;
        }
        q.push(signed_lxmf.to_vec());
        // The mirror is written AFTER the queue in RAM has accepted the send: both ceilings above
        // have
        // already said their word, and nothing that did not fit into memory reaches the disk. A
        // mirror
        // error does NOT drop the send: the working set is still in RAM, only durability is lost,
        // but
        // one must not stay silent about it. TASK-542: a locked Store has no DEK, so there the
        // row is sealed to our own identity instead (`mirror_held_send`).
        if let Err(error) = mirror_held_send(me, store, &dest_hash, signed_lxmf, now_ms) {
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                error = %error,
                "A5-HOLD: held send not written to the durable mirror — survives the hold, but \
                    not a restart"
            );
        }
        tracing::debug!(
            dest_hash = %hex::encode(dest_hash),
            held = q.len(),
            "A5: recipient without PQ bundle — send held until binding"
        );
        return OpportunisticSend::Held;
    }
    // TASK-170 §7.1: the seal goes through the funnel. A peer with no prekey
    // fit to carry a pair — epoch 0 included — waits for its part B; a
    // carrying envelope no leg takes is lost, and counted where it was
    // refused (§8: there is no classic fallback).
    let prekey = store.known_dest_prekey(dest_hash).unwrap_or_else(|e| {
        warn!(error = %e, "TASK-170: peer prekey unreadable, sealing without it");
        None
    });
    let prekey = fit_prekey(prekey, &push.pairs.proofs, &dest_hash);
    let target = crate::pair::send::SealTarget {
        dest: dest_hash,
        identity: recipient_pub,
        prekey: prekey.as_ref(),
        mailbox: push.rendezvous.mailbox_to(&dest_hash),
    };
    let now_s = u64::try_from(now_ms).unwrap_or(0) / 1000;
    let (envelope, pair_seed) = match crate::pair::send::seal_for_peer(
        me,
        &target,
        &mut push.pairs.registry,
        signed_lxmf,
        now_s,
    ) {
        crate::pair::send::PeerSeal::Packet(envelope, seed) => (envelope, seed),
        crate::pair::send::PeerSeal::Envelope(carrying) => {
            // TASK-839: a held Link the peer forgot by restarting takes the
            // Resource and answers nothing until the watchdog, 725 s on. An
            // owed envelope on it is watched; one with no proof in its time
            // (`owed::CARRY_PROOF_WAIT`) bars that Link from carrying.
            let held = push
                .ratchet
                .established_link_id(&dest_hash)
                .filter(|link_id| {
                    push.pairs.carry.trusts_held(&dest_hash)
                        && push.pairs.carry.trusts_held_link(link_id)
                });
            let watch = push
                .service
                .is_some()
                .then(rand::random::<[u8; crate::resource_session::WATCH_TOKEN_LEN]>);
            let mut on_held = None;
            if let Some(link_id) = held {
                if push_resource_watched(
                    transport,
                    push,
                    link_id,
                    dest_hash,
                    &carrying,
                    "pair-carry",
                    watch,
                )
                .await
                {
                    on_held = Some(link_id);
                }
            }
            if on_held.is_some()
                || carry_direct(
                    transport,
                    push,
                    dest_hash,
                    recipient_pub,
                    carrying,
                    events_tx,
                )
                .await
            {
                // TASK-836: no packet proves a carrying envelope; an owed
                // service row goes again on its ladder, a packet once the
                // pair is up.
                let spk = prekey.as_ref().map(|k| k.x25519_pub);
                if let Some(sent) = push.service.as_deref_mut() {
                    sent.reached = sent.reached.max(1);
                    sent.carried = watch.zip(on_held);
                    // TASK-921: B's ack proves it too.
                    if let Some(spk) = spk {
                        let now = tokio::time::Instant::now();
                        let proofs = &mut push.pairs.proofs;
                        proofs.record_service_transfer(dest_hash, spk, now);
                    }
                } else if let Some(spk) = spk {
                    note_transfer(push, events_tx, dest_hash, signed_lxmf, spk);
                }
                return OpportunisticSend::Sent;
            }
            return OpportunisticSend::Dropped;
        }
        crate::pair::send::PeerSeal::NeedsBundle => {
            return wait_for_bundle(
                &mut push.pairs.wait,
                events_tx,
                dest_hash,
                crate::pair::wait::WaitPayload::Wire(Arc::from(signed_lxmf)),
            );
        }
    };
    // TASK-602: a pair with a rendezvous secret is named on the air by the
    // address of the pair, never by the contact's own.
    let wire_dest = push
        .rendezvous
        .wire_address(&dest_hash)
        .unwrap_or(dest_hash);
    // The path request first: its answer passes the relays before the proof
    // of this packet does, and gives them the key to check the proof with.
    if let Some(addr) = push.rendezvous.seek_for_packet(&dest_hash) {
        transport
            .broadcast(PathRequest::new(addr, random_tag()).to_bytes())
            .await;
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            "TASK-602: path request for the pair's rendezvous address before a packet"
        );
    }
    let pkt = DataPacket::new(wire_dest, envelope, min_packet::CONTEXT_NONE);
    let wire = pkt.to_bytes();
    // GROUP-WIRE-NO-SIZE-GATE: before this fix the opportunistic path called `to_bytes()` and
    // checked
    // the size budget NOT ONCE: all group traffic (app-msg, Welcome, Commit, kp_resp) went beyond
    // the
    // MTU silently. Measured: a short group text ("hello mesh") = 439 B, the text ceiling in one
    // packet
    // is exactly 46 bytes (`ORIGINATOR_WIRE_MAX` = 475), a Welcome for 2 members = 847 B. The
    // numbers
    // are not frozen by the comment: they are pinned by
    // `tests/group_wire_size_gate.rs` (`GROUP-WIRE-SIZE-GATE-STALE-432`).
    //
    // Why warn and not refusal: exceeding here is not a loss. Our transports survive it (TCP: an
    // HDLC
    // frame of any length; BLE: its own fragmentation, `ble::fragment`, assembly ceiling 64 KiB),
    // and it
    // becomes a loss only on an RNS interface with a hard MTU of 500 (LoRa/RNode). Dropping the
    // send
    // would mean refusing the user an ordinary group message: the same decision, for the same
    // reason,
    // as `sender::build_ratchet_datapacket` on the 1-1 path. The split of large group traffic by
    // Resource is a separate slice.
    if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: from this point the excess is not only
        // recorded but
        // also cured, where the receiver knows how to assemble the split back. The point is chosen
        // here,
        // and not at the meta assembly sites, precisely because the held-back sends released from
        // the
        // queue go through the same path: there are 26 assembly sites, and this is one point.
        //
        // Part 2 stands BEFORE part 1 and only inside this branch: a Resource is taken when the
        // Link to
        // the addressee is already raised, and then, instead of N separate Data frames, one
        // transfer
        // with a proof-of-receipt goes. An oversize meta does not enter here at all: a short group
        // message remains one cheap packet, as before.
        //
        // The class gate is shared with the split (`is_segmentable_group_meta`), and this is not
        // decoration: on the receiving side the assembled Resource hands the wire to
        // `handle_incoming_group_meta`, that is, to exactly the dispatcher for which the list of
        // fields
        // is written. If the gates diverged, the meta would go as a Resource to a place where
        // nobody
        // would parse it.
        // TASK-170 §5 step 5, TASK-229: group meta rides a Resource only under
        // an upgraded Link's key. A catch-up carries group plaintext, and a
        // Commit or a Welcome has only MLS under the Link, which is X25519 in
        // Min too: a classical Link key would be the hole on the PQ axis.
        // Otherwise the fragments go under the pair.
        //
        // `GROUP-META-RESOURCE-UNTRACKED`: the Resource waits for its proof in
        // the proof registry like the fragments do, so a Link B forgot by
        // restarting ends in a dead-pair verdict, and the retry of what was
        // lost goes on a new pair instead of riding that Link again.
        let watch: [u8; crate::resource_session::WATCH_TOKEN_LEN] = rand::random();
        if push.link_upgraded(&dest_hash)
            && min_lxmf::parse_carried(signed_lxmf)
                .ok()
                .is_some_and(|m| is_segmentable_group_meta(&m))
            && push_group_meta_via_resource(
                transport,
                push,
                dest_hash,
                signed_lxmf,
                "group-meta",
                Some(watch),
            )
            .await
        {
            note_unproven(push, events_tx, dest_hash, signed_lxmf, vec![watch], 1);
            return OpportunisticSend::Sent;
        }
        if let Some(cut) = send_group_meta_segmented(
            transport,
            me,
            dest_hash,
            wire_dest,
            recipient_pub,
            signed_lxmf,
            now_ms,
            &pair_seed,
        )
        .await
        {
            note_unproven(
                push,
                events_tx,
                dest_hash,
                signed_lxmf,
                cut.packets,
                cut.need,
            );
            return OpportunisticSend::Sent;
        }
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            len = e.len,
            budget = e.max,
            "GROUP-WIRE-NO-SIZE-GATE: opportunistic packet over the size budget — will pass over \
                TCP/BLE, but not over an RNS interface with MTU 500"
        );
    }
    // Observability (the silent-drop class, cf. HDLC frame loss): broadcast returns the number of
    // peers
    // to whom the frame managed to be put in the queue. `sent==0` = the best-effort hint went
    // nowhere.
    // Not an error (real messages go through the reliable outbox), but WHY exactly zero is a
    // question
    // with different cures, and until `QUEUE-2` it stayed unanswered.
    // TASK-170 §7.3: what went under the confirmed pair waits for its proof.
    let packets: Vec<_> = min_packet::compute_packet_hash(&wire).into_iter().collect();
    // TASK-836: an owed service packet waits for its proof in the owed
    // rows, not among the sixteen entries a peer has in `ProofWait`; the
    // pair is judged by one probe a peer (`record_service`, TASK-866).
    let service = push.service.is_some();
    if !service {
        note_unproven(push, events_tx, dest_hash, signed_lxmf, packets.clone(), 1);
    }
    let dropped_before = transport.dropped_frames();
    let sent = transport.broadcast(wire).await;
    if let Some(record) = push.service.as_deref_mut() {
        record.packets.extend(packets);
        record.reached += sent;
    }
    if sent == 0 {
        let delta = transport.dropped_frames().saturating_sub(dropped_before);
        tracing::debug!(
            dest_hash = %hex::encode(dest_hash),
            dropped = delta,
            why = explain_zero_sent(delta),
            "opportunistic hint reached 0 peers (best-effort, no reliable path used)"
        );
    }
    OpportunisticSend::Sent
}

/// `QUEUE-3`: hold the fast 1-1 queue within two ceilings before inserting `recipient`. Returns how
/// many messages were evicted.
///
/// **We evict, we do not refuse** — and this is safe by measurement, not by taste: the durable
/// outbox
/// row is written BEFORE the placement into RAM (together with `msg_hash`), so the evicted message
/// goes by the slow path via `outbox_tick`. The very same thing, at the same price, is already done
/// by the `SECURE_SEND_ESTABLISH_TTL` eviction. A fresh send matters more than an old one here: the
/// user is making it right now.
///
/// The victim is chosen by the **earliest placement into the queue**, not by the order of walking
/// the
/// `HashMap`: the walk is nondeterministic (`SIM-FIND-2`), and eviction by it would not be
/// reproducible from run to run.
pub(super) fn enforce_secure_send_caps(
    pending: &mut HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    recipient: [u8; ADDRESS_LEN],
) -> usize {
    let mut evicted = 0usize;
    if !pending.contains_key(&recipient) && pending.len() >= MAX_PENDING_SECURE_SEND_PEERS {
        let victim = pending
            .iter()
            .filter_map(|(d, q)| q.iter().map(|i| i.enqueued_at).min().map(|t| (*d, t)))
            .min_by_key(|(_, t)| *t)
            .map(|(d, _)| d);
        if let Some(v) = victim {
            let n = pending.remove(&v).map_or(0, |q| q.len());
            evicted += n;
            warn!(
                victim = %hex::encode(v),
                evicted = n,
                cap = MAX_PENDING_SECURE_SEND_PEERS,
                "QUEUE-3: fast 1-1 queue full by number of recipients — oldest evicted to the \
                    durable path"
            );
        }
    }
    let queue = pending.entry(recipient).or_default();
    while queue.len() >= MAX_PENDING_SECURE_SEND_PER_PEER {
        queue.remove(0);
        evicted += 1;
        warn!(
            dest = %hex::encode(recipient),
            cap = MAX_PENDING_SECURE_SEND_PER_PEER,
            "QUEUE-3: fast queue to the recipient full — oldest message evicted to the durable \
                path"
        );
    }
    evicted
}

/// `QUEUE-2`: why `broadcast` reached no one.
///
/// `sent == 0` by itself answers nothing: "there are no neighbours", "the queues of all links are
/// full"
/// and "the interfaces are dead" look the same, and they are cured differently: the first waits for
/// an
/// announce, the second for relief, the third for a radio restart. The distinguisher is taken as
/// the
/// delta of [`Transport::dropped_frames`] around the send itself: a transport that dropped
/// something
/// has just said so.
///
/// The instrument works exactly as far as the transports implement it, so BLE got its own counter
/// in
/// this same slice, and `AutoInterface` declared its zero explicitly.
pub(super) fn explain_zero_sent(dropped_delta: u64) -> &'static str {
    if dropped_delta > 0 {
        "link queues full — frame dropped by the transport"
    } else {
        "no live neighbour (the transport dropped nothing)"
    }
}

/// `QUEUE-1`: the outcome of an opportunistic send. It used to be a `bool`, and this lied NOT ONLY
/// in the log.
///
/// The group fan-out (`NodeCommand::SendGroupMessage`) took `false` to mean "held back", and on a
/// non-zero counter raised `SendStatus::Queued`, which goes out to the UI. That is, a copy
/// discarded
/// by overflow was shown to the user as "in the queue": a refusal indistinguishable from success,
/// reaching the screen. Three outcomes instead of two exist for the sake of this distinction, not
/// for
/// the beauty of the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OpportunisticSend {
    /// Handed to the transport (how many peers accepted it is a separate question,
    /// see `sent == 0` above).
    Sent,
    /// Held back until the PQ bundle is pulled; it goes out on `PqBundleBound`.
    Held,
    /// Lost. Opportunistic streams have no retry.
    Dropped,
}
