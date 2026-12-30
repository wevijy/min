// SPDX-License-Identifier: Apache-2.0
//! Data receive: a single DATA packet, plain or under a pair envelope, with the delivery proofs it owes.
//!
//! Moved out of `handlers.rs` verbatim (TASK-167 row N); only visibility changed.

use super::*;
use crate::own_addr::{OwnDests, OwnKind};

/// Nonce domain of a one-packet envelope under a pair (TASK-170 §5). The
/// Link path leaves bytes `[24..32]` zero, so a non-zero domain keeps the two
/// receivers' spaces apart; `0x01` was the retired classic envelope's.
pub(super) const NONCE_DOMAIN_PAIR: u8 = 0x02;

/// TASK-695: the contexts a
/// single packet to one of the node's addresses is read on here — the
/// envelope under a pair (or to the propagation address) and the pair ack.
/// `CONTEXT_NEARBY` is the third single-path context; the dispatcher in
/// `node::recv` takes it before this handler.
const SINGLE_PATH_CONTEXTS: [u8; 2] = [min_packet::CONTEXT_NONE, min_packet::CONTEXT_PAIR_ACK];

/// What an inbound pair made of a single packet (TASK-170 §5).
pub(super) enum PairOpen {
    /// Opened under a live pair of `sender` that expires at `expires_at`.
    Opened {
        sender: [u8; ADDRESS_LEN],
        expires_at: u64,
        plaintext: Vec<u8>,
    },
    /// Shaped as an envelope to us, but its hint names no live pair.
    Unknown,
    /// Not a pair envelope: too short, non-contributory, or failed AEAD.
    NotPair,
}

/// The address a single packet came on, as far as pairs go.
struct PairArrival<'a> {
    /// The contact whose rendezvous address the packet names; `None` on one
    /// of the node's own destinations.
    via_pair: Option<[u8; ADDRESS_LEN]>,
    rendezvous: Option<&'a crate::rendezvous::Rendezvous>,
}

impl PairArrival<'_> {
    /// Whether an envelope of `sender` belongs on this address: on a
    /// rendezvous address, the one of its pair; on the node's own, only for
    /// a sender with no rendezvous secret.
    fn is_of(&self, sender: &[u8; ADDRESS_LEN]) -> bool {
        match self.via_pair {
            Some(peer) => peer == *sender,
            None => !self.rendezvous.is_some_and(|r| r.has(sender)),
        }
    }
}

/// Open `token` as a one-packet envelope under a live inbound pair of
/// `registry`; a pair past `expires_at` (unix seconds) opens nothing.
pub(super) fn open_under_pair(
    me: &PrivateIdentity,
    token: &[u8],
    registry: &mut PairRegistry,
    now: u64,
) -> PairOpen {
    let mut sender = None;
    let opened = min_crypto::pair_envelope::open(me, token, |id| {
        let held = registry.inbound(id).filter(|held| held.expires_at > now)?;
        sender = Some((held.sender, held.expires_at));
        Some(held.seed.clone())
    });
    match (opened, sender) {
        (Ok(opened), Some((sender, expires_at))) => {
            registry.inbound_seed(&opened.pair_id, now);
            PairOpen::Opened {
                sender,
                expires_at,
                plaintext: opened.plaintext,
            }
        }
        (Err(min_crypto::pair_envelope::PairEnvelopeError::UnknownPair { .. }), _) => {
            PairOpen::Unknown
        }
        _ => PairOpen::NotPair,
    }
}

/// Whether the LXMF carries the meta payload it was built for. Such a packet
/// is empty by `content`/`title` — the whole point lies in `fields[0xFD]` — and it
/// must not get into the 1-1 history: there it is visible to the user as an empty
/// line.
///
/// The enumeration is ONE for both receivers (`handle_incoming_data` —
/// the single packet, [`ingest_link_lxmf`] — the payload assembled by a Resource).
/// Previously the list was copied into both places and edited one field at a time:
/// the comments next to it keep two such passes — "an empty line on each chat-open/flip"
/// (added `noss`/`ss_taken`) and "on each role-change/block fan-out" (added `role_change`/
/// `member_block`). None of them added the group and roster fields,
/// so here the whole class is enumerated at once: 1-1, roster and MLS.
/// so the whole class is listed here at once: 1-1, roster and MLS.
///
/// `channel_id` is deliberately not here — a channel post carries non-empty content and
/// is cut off by the separate `is_channel_post` (it is roster history, not an empty
/// placeholder).
pub(super) fn carries_meta_payload(lxmf: &min_lxmf::LxmfMessage) -> bool {
    // 1-1 meta.
    lxmf.read_to.is_some()
        || lxmf.delivery_ack.is_some()
        || lxmf.file_got.is_some()
        || !lxmf.heard.is_empty()
        || lxmf.reaction.is_some()
        || lxmf.edit_ref.is_some()
        || lxmf.delete_target_ts.is_some()
        || lxmf.delete_received_ts.is_some()
        || lxmf.typing
        || lxmf.noss.is_some()
        || lxmf.nofwd.is_some()
        || lxmf.avatar.is_some()
        || lxmf.profile.is_some()
        || lxmf.photo.is_some()
        || lxmf.ss_taken
        || lxmf.diag_pair.is_some()
        // Roster: membership and moderation.
        || lxmf.member_block.is_some()
        || lxmf.roster_leave.is_some()
        || lxmf.roster_remove.is_some()
        || lxmf.roster_join_sig.is_some()
        || lxmf.roster_invite_blob.is_some()
        // Group (MLS): one list with the spool gate (TASK-255: this copy
        // missed `group_ack` and `group_meta_frag`, and each left an empty
        // letter in the 1-1 history).
        || carries_group_meta(lxmf)
}

/// TASK-498: a meta message whose apply reads or writes a sealed column, so
/// a locked store refuses it with `Err(Locked)`: an edit, a reaction (both
/// sealed in their rows), a channel post and every roster message (each
/// reads the roster, whose name is sealed; `roster_join_sig` rides with
/// `channel_id`). Such a message is proved to its sender like a DM, so a
/// locked store spools it for the unlock or refuses it (the DM rule), and
/// the live apply does not drop it after the proof.
///
/// Left out by design: the receipts (`delivery_ack`, `read_to`, `file_got`,
/// `heard`) write plain columns and apply under a lock; a delete tombstones
/// under a lock and erases at the unlock (TASK-417); typing, the screen
/// policy, the avatar, the profile, `diag_pair` and `ss_taken` are events with no store
/// write; group meta has its own spool (TASK-219/252) and is never deferred
/// here.
pub(super) fn deferred_under_lock(lxmf: &min_lxmf::LxmfMessage) -> bool {
    !carries_group_meta(lxmf)
        && (lxmf.edit_ref.is_some()
            || lxmf.reaction.is_some()
            || lxmf.channel_id.is_some()
            || lxmf.roster_leave.is_some()
            || lxmf.roster_remove.is_some()
            || lxmf.roster_invite_blob.is_some())
}

/// TASK-498: spool a meta message [`deferred_under_lock`] names while the
/// store is locked. `None` — not such a message, or no locked store: it is
/// applied live. `Some(true)` — spooled for the unlock; `Some(false)` —
/// refused, and the proof is withheld as for a DM.
pub(super) fn defer_locked_meta(
    clock: Clock,
    me: &PrivateIdentity,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    lxmf: &min_lxmf::LxmfMessage,
    signed_lxmf: &[u8],
) -> Option<bool> {
    let s = store.filter(|s| s.is_locked() && deferred_under_lock(lxmf))?;
    Some(spool_locked_meta(
        s,
        me,
        background_delivery,
        signed_lxmf,
        clock.unix_ms_i64(),
    ))
}

/// The delivery proof for `packet_hash`: one, of the LXMF kind.
///
/// TASK-351: a transport proof used to go with it. Both went out at the same
/// point, after the signature check and the write, so the transport one
/// claimed nothing the LXMF one did not; the sender's outbox takes the LXMF
/// kind straight from `in_flight`, and the pair registry ignores the kind. A
/// relay forwards only the first proof of a hash (its reverse record is
/// one-shot), so beyond one hop the second never arrived: 83 B per packet
/// spent for nothing.
pub(super) fn push_delivery_proof(
    out: &mut DataOutcome,
    packet_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
    me: &PrivateIdentity,
) {
    out.proofs.push(
        min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Lxmf, me).to_bytes(),
    );
}

/// Process an incoming DATA packet (single destination).
///
/// Returns the PROOF bytes + an optional `LxmfOutcome` (if the payload turned out to be
/// a correct LXMF message, not necessarily verified).
///
/// Holds no pairs, so a single packet to the delivery address opens nothing
/// here (TASK-170 §8); it still takes a pair ack and propagation traffic.
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
) -> DataOutcome {
    handle_incoming_data_paired(
        clock,
        data,
        me,
        my_lxmf_dest_hash,
        my_propagation_dest_hash,
        table,
        store,
        background_delivery,
        gate,
        nonce_tracker,
        None,
    )
}

/// [`handle_incoming_data_at`] for a packet that names one of the node's own
/// destinations.
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data_paired(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
    pairs: Option<&mut PairRegistry>,
) -> DataOutcome {
    handle_incoming_data_at(
        clock,
        data,
        me,
        my_lxmf_dest_hash,
        my_propagation_dest_hash,
        table,
        store,
        background_delivery,
        gate,
        nonce_tracker,
        pairs,
        None,
    )
}

/// [`handle_incoming_data`] that also opens one-packet envelopes under the
/// inbound pairs of `pairs` (TASK-170 §5).
///
/// TASK-602: a packet that names a rendezvous address of `rendezvous` is a
/// delivery to us, and its proof is signed with the key of that address: the
/// node's own would tell whoever holds its contact card who answered.
///
/// An envelope is taken only on the address of its own pair: one from a
/// contact with a rendezvous secret opens on that pair's addresses and
/// nowhere else. Otherwise whoever recorded it on the pair's address could
/// send it again to the node's permanent one, or to another pair's, and read
/// from the proof that the two addresses are one node.
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data_at(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
    pairs: Option<&mut PairRegistry>,
    rendezvous: Option<&crate::rendezvous::Rendezvous>,
) -> DataOutcome {
    let mut out = DataOutcome::default();
    // Link-addressed packets do not belong here — they are parsed by
    // `handle_incoming_link_data`.
    let Some(dest_hash) = data.target.as_single() else {
        return out;
    };
    let own = OwnDests {
        delivery: *my_lxmf_dest_hash,
        propagation: my_propagation_dest_hash.copied(),
    }
    .kind(dest_hash);
    let listening = rendezvous.and_then(|r| r.pair_listening(dest_hash));
    // TASK-595: the address of an own card nobody has used takes a Link
    // alone. Its first contact is whoever the Link's upgrade proves
    // (`pair_admits`); a single packet proves nobody, and taking one here by
    // the rules of the node's own address would let any holder of the card
    // in beside that check, a spent card's holder included.
    if own.is_none() && listening.as_ref().is_some_and(|pair| pair.peer.is_none()) {
        out.not_our_destination = true;
        return out;
    }
    let rendezvous_key = rendezvous.and_then(|r| r.answer_key(dest_hash));
    let prover = rendezvous_key.as_ref().unwrap_or(me);
    let arrival = PairArrival {
        via_pair: listening.and_then(|pair| pair.peer),
        rendezvous,
    };
    let dest_is_delivery = own == Some(OwnKind::Delivery) || rendezvous_key.is_some();
    let dest_is_propagation = own == Some(OwnKind::Propagation);
    if !dest_is_delivery && !dest_is_propagation {
        // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the gate was completely silent.
        // The behaviour does not change — the packet is still dropped here and now,
        // only the mark that it was dropped HERE goes outwards.
        out.not_our_destination = true;
        return out;
    }
    // TASK-695: a context this build does not read is a newer build's
    // packet. Its body may well open under the pair, and read as LXMF it
    // would be delivered and proved under a meaning it does not carry; it is
    // refused before the open, with no proof, and counted.
    if !SINGLE_PATH_CONTEXTS.contains(&data.context) {
        out.unknown_context = Some(data.context);
        tracing::debug!(
            context = format!("{:#04x}", data.context),
            "single data with a context this build does not read, drop"
        );
        return out;
    }

    let raw = data.to_bytes();
    let packet_hash = match min_packet::compute_packet_hash(&raw) {
        Some(h) => h,
        None => {
            warn!("compute_packet_hash: buffer too short");
            return out;
        }
    };

    // C-S2 SEC-3: a single packet to the propagation destination may carry
    // an envelope — the node queues it as opaque (it has nothing to decrypt it with, and
    // that is the invariant). We recognise it by parsing the outer header (prefix + version +
    // length), NOT by the first byte.
    //
    // The former one-byte hint was wrong on every 256-th classical
    // packet (the ephemeral X25519 is uniformly random and started with 0xC0), and for the sake of
    // this the branch "not opened as an envelope — try classical" was kept.
    // Together with `ver=2` (`PKT-F18`) it disappeared too: this path has
    // nothing left with which to open an envelope — a live `ver=3` opens the delivery
    // Resource by the static ML-KEM key (`node.rs`, P3-D), which is not here. That is why
    // destination.
    let looks_like_envelope = dest_is_propagation
        && min_crypto::propagation::parse_envelope_outer(&data.encrypted_token).is_ok();

    if looks_like_envelope {
        ingest_single_envelope(clock, data, me, store, gate, packet_hash, &mut out);
        return out;
    }
    let Some(SingleOpened {
        sender: pair_sender,
        nonce: single_nonce,
        plaintext,
    }) = open_single_under_pair(
        clock,
        data,
        me,
        prover,
        &arrival,
        store,
        nonce_tracker,
        pairs,
        dest_is_delivery,
        packet_hash,
        &mut out,
    )
    else {
        return out;
    };
    // TASK-348: the packet carried the LXMF without the destination its
    // header names; it opened only for ours.
    let plaintext = min_lxmf::from_opportunistic(my_lxmf_dest_hash, &plaintext);

    let lxmf = match min_lxmf::parse(&plaintext) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "could not parse LXMF");
            return out;
        }
    };
    // TASK-170 §5 step 4: a pair opens only its sender's messages. Its id is
    // public once acked, so the hint alone names nobody.
    if pair_sender != lxmf.source_hash {
        out.pair_envelope = Some(PairCounter::EnvelopeSourceMismatch);
        warn!(
            pair_sender = %hex::encode(pair_sender),
            source = %hex::encode(lxmf.source_hash),
            "pair envelope from a source other than the pair's sender, drop"
        );
        return out;
    }
    out.pair_envelope = Some(PairCounter::EnvelopeOpened);

    let Some(verified) = verify_single_source(&lxmf, &plaintext, table, store, &mut out) else {
        return out;
    };

    let (spooled, duplicate, file_id, deferred, received_at_ms, inbox_id) = if verified {
        let StoreFate {
            spooled,
            duplicate,
            not_stored,
            file_id,
            deferred,
            received_at_ms,
            inbox_id,
        } = store_verified_single(clock, me, store, background_delivery, &lxmf, &plaintext);
        // TASK-282: a DM nothing kept is neither proven nor shown. The proof
        // used to go out before the write, and a refused row reached the
        // sender as "delivered": no retry, and the message gone after a
        // restart.
        if not_stored {
            warn!("DM not stored — proof withheld, the sender will resend");
            return out;
        }
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK`: the proof goes out HERE, that is,
        // after `parse`, after the sender's signature has matched, and after
        // the write.
        push_delivery_proof(&mut out, packet_hash, prover);
        nonce_tracker.mark_proven(&single_nonce);
        (
            spooled,
            duplicate,
            file_id,
            deferred,
            received_at_ms,
            inbox_id,
        )
    } else {
        (false, false, None, false, None, None)
    };

    // SEC-5: with verified=false the plaintext content does NOT go up
    // (see `LxmfOutcome::from_parsed` — the single construction point).
    let mut outcome = LxmfOutcome::from_parsed(lxmf, verified);
    // UX-D-3: the packet arrived via relays — the flag lives even with
    // verified=false (it is path metadata, not plaintext content; SEC-5
    // is NOT violated).
    outcome.via_relay = data.hops > 0;
    outcome.duplicate = duplicate;
    outcome.file_id = file_id;
    outcome.received_at_ms = received_at_ms;
    outcome.inbox_id = inbox_id;
    // FT-net4 bug-2/7: if it went into the spool (locked) — do NOT hand out
    // the live outcome, so node.rs does not emit LxmfReceived now (drain emits on unlock).
    // PROOFs (out.proofs) are already sent — the sender sees delivery, retransmit
    // will not fire; that is exactly why the spool is mandatory (single-shot opportunistic).
    // TASK-498: a meta message deferred to the unlock is neither applied nor
    // announced now; it is no new message, so no notification either.
    if deferred {
        return out;
    }
    if !spooled {
        out.lxmf = Some(outcome);
    } else {
        // FT-net4 bug-2/7 (M4): signal node.rs to emit a content-less
        // BackgroundMessageSpooled (the FGS notification is still collapsed). source_hash =
        // the sender's delivery-dest (for the name lookup on the notification side).
        // `outcome.source_hash` is metadata (not SEC-5-stripped), intact at
        // verified=false; `lxmf` has already been moved into `from_parsed`.
        out.spooled_sender = Some(outcome.source_hash);
    }
    out
}

/// A single packet to the propagation destination that parsed as an
/// envelope: queued opaque, and proven only once the node accepted it.
fn ingest_single_envelope(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    store: Option<&min_store::Store>,
    gate: &crate::propagation::PropagationGate,
    packet_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
    out: &mut DataOutcome,
) {
    let Some(s) = store else {
        warn!("propagation envelope without store — drop");
        return;
    };
    // There is no Link ⇒ `LINKIDENTIFY` could not have happened ⇒ the uploader is anonymous
    // and pays under the general rule.
    let outcome = crate::propagation::ingest_propagation_envelope(
        s,
        &data.encrypted_token,
        clock.unix_ms_i64(),
        gate.anonymous(),
        &mut gate.stamp_work(),
    );
    out.propagation_ingest = Some(outcome);
    // `PKT-F10b-UPLOAD-REJECT-SILENT`: the proof — AFTER the decision, not before it.
    // It used to stand as the first line of the branch, and the uploader received
    // a receipt for an envelope which the node immediately threw away:
    // that is not an absence of a signal but a wrong signal. Mirror of
    // `LXMRouter.py:2129-2136` — `packet.prove()` is called ONLY when
    // all the transfer's messages have passed the stamp check.
    //
    // Nothing here can name the cause: this is a structural boundary, not an
    // unfinished job: a single packet arrives without a Link, there is no return channel to the
    // uploader (the envelope is opaque to the node — not even the sender's address can be
    // taken out of it). The absence of a proof is read by the uploader as
    // "did not get through", and on this path it is the only truth the node
    // can tell.
    if outcome.accepted() {
        out.proofs.push(
            min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, me)
                .to_bytes(),
        );
    } else {
        warn!(
            ?outcome,
            "propagation ingest (single packet) rejected — proof NOT sent"
        );
    }
}

/// What a single packet to the delivery destination opened as.
struct SingleOpened {
    /// TASK-170 §5 step 4: the sender of the pair the packet opened under.
    sender: [u8; ADDRESS_LEN],
    /// TASK-197: the single-packet nonce, recorded once the packet opened and
    /// marked proven once the proof went out.
    nonce: [u8; 32],
    plaintext: Vec<u8>,
}

/// Open a single packet to the delivery destination under an inbound pair
/// and drop a replay; `None` means the packet ends here, with `out` saying why.
#[allow(clippy::too_many_arguments)]
fn open_single_under_pair(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    prover: &PrivateIdentity,
    arrival: &PairArrival<'_>,
    store: Option<&min_store::Store>,
    nonce_tracker: &mut NonceTracker,
    pairs: Option<&mut PairRegistry>,
    dest_is_delivery: bool,
    packet_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
    out: &mut DataOutcome,
) -> Option<SingleOpened> {
    // DELIV-REPLAY-AFTER-ROW-DELETE: replay BEFORE decrypt — a mirror of the
    // Link path (`handle_incoming_link_data`). The only dedup here
    // was the UNIQUE index on `inbox.msg_hash` (migration 0022), but the key
    // lives INSIDE the row: delete the row (TTL of ephemerals, deleting a
    // conversation, the retention cap) — the key is lost — and the packet passes again.
    // The nonce lies in the envelope and does not depend on the row.
    //
    // msg_hash is unsuitable here on principle: it is computed AFTER decrypt,
    // while the point is to drop before it.
    //
    // TASK-170 §3.3: a pair ack travels open — it holds no secret: the
    // tag is a MAC under the seed. It carries no LXMF and is not proved:
    // the ack is itself the answer.
    if dest_is_delivery && data.context == min_packet::CONTEXT_PAIR_ACK {
        out.pair_ack = Some(data.encrypted_token.clone());
        return None;
    }
    // TASK-170 §5, §8: a single packet opens only as a one-packet
    // envelope under an inbound pair; the classic envelope is retired.
    // Its nonce sits behind the hint, so which bytes are the nonce is
    // known only once the format is, and the replay check follows the
    // open.
    let under_pair = match pairs {
        Some(registry) if dest_is_delivery => {
            open_under_pair(me, &data.encrypted_token, registry, clock.unix_secs())
        }
        _ => PairOpen::NotPair,
    };
    let (sender, pair_expires_at, pt) = match under_pair {
        PairOpen::Opened {
            sender,
            expires_at,
            plaintext,
        } => (sender, expires_at, plaintext),
        PairOpen::Unknown => {
            out.pair_envelope = Some(PairCounter::EnvelopeUnknownPair);
            warn!("single data under a pair we do not hold, drop");
            return None;
        }
        PairOpen::NotPair => {
            warn!("could not decrypt data for our destination");
            return None;
        }
    };
    // TASK-602: before the replay check — a copy of a proved packet is
    // proved again, and a copy on a foreign address must not be.
    if !arrival.is_of(&sender) {
        warn!("pair envelope on an address that is not its pair's, drop");
        return None;
    }
    let Some(nonce24) = min_crypto::pair_envelope::pair_nonce_of(&data.encrypted_token) else {
        warn!("single data too short for AEAD nonce, drop");
        return None;
    };
    // The domain byte separates the single space from the link space:
    // Link puts nonce24 into the same low 24 B and leaves the tail as zeros.
    // A live collision risk was absent — it would require a coincidence of 24
    // random bytes (2^-192). The byte's value lies elsewhere and it is greater: it
    // makes the spaces EXPLICITLY disjoint, so if one of the
    // paths ever changes the nonce_id output (say, Link takes
    // `[24..32]`), they will not begin to collide silently.
    let mut nonce_id = [0u8; 32];
    nonce_id[..24].copy_from_slice(&nonce24);
    nonce_id[24] = NONCE_DOMAIN_PAIR;
    if nonce_tracker.is_replay(&nonce_id, clock.unix_ms_i64()) {
        // TASK-197: a byte copy of a packet we proved is the sender's
        // resend after a lost proof — prove it again, or it resends in
        // vain. The proof signs `packet_hash` alone and needs no decrypt.
        if nonce_tracker.was_proven(&nonce_id) {
            tracing::debug!("replay of a proven single data packet, proof resent");
            push_delivery_proof(out, packet_hash, prover);
        } else {
            warn!("replay detected on single data, drop");
        }
        return None;
    }
    // TASK-224: the cache above forgets after an hour or 10k nonces; the
    // pair's record of what it opened lives as long as the pair. The table
    // writes while the store is locked, so a refusal is the database itself
    // (TASK-304 HND-5): the packet is dropped, as `spool_count` does, and the
    // sender resends what nothing kept.
    if let (Some(s), Some(eph)) = (
        store,
        min_crypto::pair_envelope::pair_ephemeral_of(&data.encrypted_token),
    ) {
        match s.pair_seen_insert(&eph, pair_expires_at) {
            Ok(true) => {}
            Ok(false) => {
                warn!("replay of a single data packet its pair opened before, drop");
                return None;
            }
            Err(e) => {
                warn!(error = %e, "pair_seen not written, single data dropped");
                return None;
            }
        }
    }
    // TASK-197: only an opened packet spends its nonce. Recorded before
    // the open, a garbage copy carrying the genuine nonce dropped the
    // genuine packet as a replay for the whole TTL.
    nonce_tracker.record(nonce_id, clock.unix_ms_i64());
    // `PROOF-SENT-BEFORE-SIGNATURE-CHECK`: the proof is REMOVED from here, it moved behind
    // the signature check (below, under `if verified`). Decryption by acquaintance
    // is not that: our core public key travels in every profile card, so anyone who has heard
    // can seal to us — and we answered that with a receipt. The receipt went out even when LXMF
    // did not parse at all (`min_lxmf::parse` below returns from the function), and
    // when the signature of a known sender did not match. In RNS the decision about the
    // proof is made by the addressee's `proof_strategy`, and its default there is
    // not to prove
    // `PROVE_NONE` (`Destination.py:160`).
    //
    // The legacy propagation batch (without an envelope) was removed under CC-1 clean break:
    // the pair is opened only to the delivery destination.
    Some(SingleOpened {
        sender,
        nonce: nonce_id,
        plaintext: pt,
    })
}

/// Check the sender of a parsed single LXMF; `None` holds the message
/// until its sender's binding arrives (`out.needs_bundle`).
fn verify_single_source(
    lxmf: &min_lxmf::LxmfMessage,
    plaintext: &[u8],
    table: &PathTable,
    store: Option<&min_store::Store>,
    out: &mut DataOutcome,
) -> Option<bool> {
    // source_hash is now the sender's LXMF delivery dest (not the identity hash),
    // and path_table is keyed by dest-hash → a direct lookup instead of a scan by identity.
    let from_table: Option<PublicIdentity> = table
        .get(&lxmf.source_hash)
        .map(|entry| entry.public_identity.clone());
    // TASK-840: a PQ-bound row wins; without one, the bound identity on disk,
    // as `link_data.rs`: a contact known by its card has no path to its own
    // address, so no row in RAM.
    let source_pub = match from_table {
        Some(id) if id.is_pq_bound() => Some(id),
        other => store
            .and_then(|s| crate::pq_bundle_session::bound_identity_on_disk(&lxmf.source_hash, s))
            .or(other),
    };

    // `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: a signature alone is too little — it
    // matches also for a core-only alias. `min_lxmf::verify` checks
    // `lxmf_source_hash(pub) == source_hash`, and `PublicIdentity::hash()` for a record without
    // ML-DSA is computed from the core keys alone, that is, the address does NOT
    // commit to a PQ key. So an attacker who takes this very hash as his address is
    // self-consistent: a slim profile card is accepted for him, and an LXMF with this
    // `source_hash` passes `verify`. `verified` would then bypass the hold gate below
    // entirely — together with all the sinks it guards.
    let verified = source_pub.as_ref().is_some_and(|pub_id| {
        pub_id.is_pq_bound() && min_lxmf::verify(lxmf, pub_id, plaintext).is_ok()
    });

    // ANNOUNCE-A5: we know the sender, but only from the slim profile card — there is
    // nothing to check its signature with. `min_lxmf::verify` checks `lxmf_source_hash`,
    // derived from the FULL identity, and for a core-only record it cannot be recomputed.
    //
    // This is exactly the rule A4 introduced for the handshake, at a third entry point:
    // **an unverified identity is a reason to fetch the bundle, not to accept the
    // message halfway.** Halfway would mean: the body is cut by SEC-5, the meta fields
    // (kp_req/welcome/reaction) are zeroed — and yet the proof has ALREADY gone to the
    // sender, so he counts as delivered what we threw away. Hence we exit before any side
    // effects: without a proof the sender will repeat, and by the repeat
    // the bundle will be fetched.
    //
    // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: the condition also covers the third case —
    // a sender whom we do not know AT ALL. Previously it alone went further, and there
    // SEC-5 finished it off: `LxmfOutcome::from_parsed` with `verified = false` zeroes all
    // `verified = false` zeroes all fields, including `group_msg` — and a group fan-out has no
    // repeat, so the message vanished for good, and with an already sent proof at that.
    // The order "a packet from a neighbour arrived before the card of its author" is ordinary
    // in a mesh, not an edge case: a measurement on
    // `group_member_relay_offline_owner` gave 3 failures out of 20.
    //
    // A verified forgery (`source_pub` bound, the signature did not match) does NOT
    // get here — otherwise the held queue would fill with someone else's garbage.
    if !verified && !source_pub.as_ref().is_some_and(|p| p.is_pq_bound()) {
        // `out.proofs.clear()` is no longer needed here and so was removed: before the
        // signature check nothing is put into it
        // (`PROOF-SENT-BEFORE-SIGNATURE-CHECK`).
        out.needs_bundle = Some((lxmf.source_hash, plaintext.to_vec()));
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            known = source_pub.is_some(),
            "A5: sender unverifiable (unknown or core-only) — message held until binding"
        );
        return None;
    }

    let verify_status = if verified {
        "verified"
    } else if source_pub.is_none() {
        "UNKNOWN-SOURCE"
    } else {
        "VERIFY-FAIL"
    };

    // SEC-7: we do NOT log the plaintext content/source in release (filter ≥INFO).
    tracing::debug!(
        status = verify_status,
        timestamp = lxmf.timestamp,
        content_len = lxmf.content.len(),
        "lxmf message"
    );
    Some(verified)
}

/// Where a verified single DM went: the inbox, a duplicate, or the spool.
pub(super) struct StoreFate {
    pub(super) spooled: bool,
    pub(super) duplicate: bool,
    pub(super) not_stored: bool,
    /// TASK-332: the referenced file the inbox row names.
    pub(super) file_id: Option<[u8; min_lxmf::FILE_REF_ID_LEN]>,
    /// TASK-498: a meta message went to the spool for the unlock to apply.
    pub(super) deferred: bool,
    /// TASK-511: the time the inbox row is stored under; `None` if none was.
    pub(super) received_at_ms: Option<i64>,
    /// TASK-812: the inbox row written; `None` if none was.
    pub(super) inbox_id: Option<i64>,
}

const _: () = assert!(min_lxmf::FILE_REF_ID_LEN == min_crypto::file_seal::FILE_ID_LEN);
const _: () = assert!(min_lxmf::FILE_REF_KEY_LEN == min_crypto::file_seal::FILE_KEY_LEN);
const _: () = assert!(min_lxmf::FILE_REF_CHUNK_LEN == min_crypto::file_seal::FILE_CHUNK_LEN);

/// Insert a verified incoming DM, `row` with no file named, together with
/// the file `file` refers to. Returns the file the row names and the
/// insert's own result.
///
/// TASK-490: the reference is recorded only for a row the inbox will take.
/// A copy it refuses (erased here, already stored, oversized) used to
/// bring the file back first: the row, the key, the preview and an offered
/// pull of a message the user deleted. The order stays reference first,
/// so a refused reference leaves the row naming no file.
pub(crate) fn insert_with_file_reference(
    store: &min_store::Store,
    file: Option<&min_lxmf::FileRef>,
    row: min_store::inbox::InboxInsertFull<'_>,
) -> (
    Option<[u8; min_lxmf::FILE_REF_ID_LEN]>,
    min_store::Result<Option<i64>>,
) {
    let file_id = match store.inbox_refuses(&row) {
        Ok(false) => record_file_reference(store, file, &row.from_hash, row.received_at_ms),
        Ok(true) => None,
        Err(e) => {
            tracing::debug!(error = %e, "TASK-490: inbox admission unknown, no file recorded");
            None
        }
    };
    let inserted = store.inbox_insert_full(min_store::inbox::InboxInsertFull {
        file_id: file_id.as_ref(),
        ..row
    });
    (file_id, inserted)
}

/// The storage node a reference names, as the row of its pull keeps it.
pub(crate) fn transfer_holder(holder: &min_lxmf::FileHolder) -> min_store::files::TransferHolder {
    min_store::files::TransferHolder {
        node: holder.node,
        pull_key: holder.pull_key,
    }
}

/// TASK-332: record the file a verified message refers to, before its
/// inbox row names it. `None` when the message refers to none, or when the
/// store refuses: a different file already holds the id (the reference is
/// dropped and the message kept: a peer naming an id it does not own gets
/// no link to it), or the store is locked (the spool carries the reference,
/// and the drain records it).
fn record_file_reference(
    store: &min_store::Store,
    file: Option<&min_lxmf::FileRef>,
    peer: &[u8; ADDRESS_LEN],
    now_ms: i64,
) -> Option<[u8; min_lxmf::FILE_REF_ID_LEN]> {
    let file = file?;
    // TASK-770: a file the store has no row for may have been pulled under
    // the lock from the spooled reference; its row takes that up below.
    let new_file = matches!(store.file_shape(file.file_id()), Ok(None));
    let sealed = min_store::files::SealedFile {
        file_id: *file.file_id(),
        file_key: zeroize::Zeroizing::new(*file.file_key()),
        size: file.size(),
        chunk_len: file.chunk_len(),
        content_hash: *file.content_hash(),
    };
    match store.file_record_reference(&sealed, file.name(), file.mime(), now_ms) {
        Ok(true) => {
            if let Some(preview) = file.preview() {
                let stored = min_store::files::StoredPreview {
                    duration_ms: preview.duration_ms(),
                    image: preview.image().to_vec(),
                };
                if let Err(e) = store.file_set_preview(&sealed.file_id, &stored) {
                    warn!(error = %e, "TASK-335: preview of a referenced file not recorded");
                }
            }
            let holder = file.holder().map(transfer_holder);
            // TASK-333: the pull starts as offered by the message's sender;
            // the download policy decides at the next tick.
            if let Err(e) =
                store.file_transfer_offer(&sealed.file_id, peer, holder.as_ref(), now_ms)
            {
                warn!(error = %e, "TASK-333: pull of a referenced file not recorded");
            }
            if new_file {
                take_up_locked_pull(store, file, peer, now_ms);
            }
            Some(sealed.file_id)
        }
        Ok(false) => {
            warn!(
                file_id = %hex::encode(sealed.file_id),
                "TASK-332: a different file holds this id — reference refused"
            );
            None
        }
        Err(e) => {
            tracing::debug!(error = %e, "TASK-332: file reference not recorded");
            None
        }
    }
}

/// TASK-770: the row of a file just recorded takes up what a pull under the
/// lock left on the disk: the sealed file whole (the pull is recorded done)
/// or a partial one (the pull resumes after the segments it holds).
///
/// Only if those bytes open under the key of the reference recorded now
/// (security review of `7927f2602`): the pull verified them under the
/// reference it read out of the spool, and the id is the sender's choice,
/// so another reference may name it with another key. Bytes that do not
/// open are removed, and the row pulls its own file from nothing.
fn take_up_locked_pull(
    store: &min_store::Store,
    file: &min_lxmf::FileRef,
    peer: &[u8; ADDRESS_LEN],
    now_ms: i64,
) {
    let Ok(dir) = store.files_dir() else {
        return;
    };
    let file_id = file.file_id();
    let holder = file.holder().map(transfer_holder);
    let (size, chunk_len) = (file.size(), file.chunk_len());
    let sealed = min_store::files::sealed_file_path(&dir, file_id);
    let taken = if sealed.exists() {
        let chunks = min_crypto::file_seal::chunk_count(size, chunk_len);
        if !held_chunks_open(&sealed, file, chunks) {
            drop_foreign_bytes(&sealed, file_id);
            if let Err(e) = store.file_transfer_offer(file_id, peer, holder.as_ref(), now_ms) {
                warn!(error = %e, "TASK-333: pull of a referenced file not recorded");
            }
            return;
        }
        let segments = crate::file_pull::segment_count(size, chunk_len);
        store
            .file_transfer_record_done(file_id, peer, holder.as_ref(), segments, now_ms)
            .map(|done| done.then_some(segments))
    } else {
        let partial = min_store::files::pulling_file_path(&dir, file_id);
        let held = std::fs::metadata(&partial).map_or(0, |m| m.len());
        let segments = crate::file_pull::segments_held(size, chunk_len, held);
        if segments == 0 {
            return;
        }
        let chunks =
            crate::file_pull::segment_chunks(size, chunk_len, segments - 1).map_or(0, |c| c.end);
        if !held_chunks_open(&partial, file, chunks) {
            drop_foreign_bytes(&partial, file_id);
            return;
        }
        store
            .file_transfer_advance(file_id, segments, now_ms)
            .map(|advanced| advanced.then_some(segments))
    };
    match taken {
        Ok(Some(segments)) => info!(
            file_id = %hex::encode(file_id),
            segments,
            "TASK-770: segments pulled under the lock taken up"
        ),
        Ok(None) => {}
        Err(e) => warn!(error = %e, "TASK-770: segments pulled under the lock not taken up"),
    }
}

/// TASK-770: bytes on the disk under `file_id` that `file`'s key does not
/// open go, so the pull of this reference does not build on them.
fn drop_foreign_bytes(path: &std::path::Path, file_id: &[u8; min_lxmf::FILE_REF_ID_LEN]) {
    warn!(
        file_id = %hex::encode(file_id),
        "TASK-770: bytes on the disk do not open under this reference — removed"
    );
    if let Err(e) = std::fs::remove_file(path) {
        warn!(error = %e, "TASK-770: foreign bytes not removed");
    }
}

/// TASK-770: whether each of the first `chunks` sealed chunks of the file at
/// `path` opens under `file`'s key, as a pull checks each segment it writes
/// (`write_segment`). `false` when one does not, or the file is short.
pub(crate) fn held_chunks_open(
    path: &std::path::Path,
    file: &min_lxmf::FileRef,
    chunks: u64,
) -> bool {
    use min_crypto::file_seal::{chunk_count, sealed_chunk_offset, sealed_len, FileOpener};
    use std::io::{Read, Seek, SeekFrom};
    let (size, chunk_len) = (file.size(), file.chunk_len());
    let Ok(opener) = FileOpener::new(file.file_key(), file.file_id(), chunk_len, size) else {
        return false;
    };
    let Ok(mut on_disk) = std::fs::File::open(path) else {
        return false;
    };
    let total = chunk_count(size, chunk_len);
    let mut sealed = Vec::new();
    for index in 0..chunks.min(total) {
        let start = sealed_chunk_offset(index, chunk_len);
        let end = if index + 1 == total {
            sealed_len(size, chunk_len)
        } else {
            sealed_chunk_offset(index + 1, chunk_len)
        };
        sealed.resize((end - start) as usize, 0);
        let read = on_disk
            .seek(SeekFrom::Start(start))
            .and_then(|_| on_disk.read_exact(&mut sealed));
        if read.is_err() || opener.open_chunk(index, &sealed).is_err() {
            return false;
        }
    }
    true
}

/// Write a verified single DM: the inbox row, or the sealed spool while
/// the store is locked. Meta messages and channel posts write nothing.
fn store_verified_single(
    clock: Clock,
    me: &PrivateIdentity,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    lxmf: &min_lxmf::LxmfMessage,
    plaintext: &[u8],
) -> StoreFate {
    // FT-net4 bug-2/7: true ⇒ the message went into the sealed spool (the locked-DEK path).
    // Then the live outcome is suppressed (`out.lxmf = None` below): the only emit
    // will be on `drain_inbound_spool` after unlock — otherwise a double LxmfReceived
    // (live now + drain on the foreground).
    let mut spooled = false;
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: the dedup key of incoming — the same
    // `truncated_hash` of the signed wire, which the sender marks the queue row with
    // and which the recipient returns in the delivery ACK.
    let msg_hash = min_identity::truncated_hash(plaintext);
    let mut duplicate = false;
    // TASK-282: the store refused the row and the spool did not take it.
    let mut not_stored = false;
    let mut file_id = None;
    // TASK-511: the time the row went in under, for `LxmfReceived`.
    let mut stored_at = None;
    // TASK-812: the row it went in as.
    let mut inbox_id = None;
    // MSGR-READ/REACT: meta messages (empty content+title + either
    // min:read_to, or min:react_*) do NOT get into the inbox — node.rs
    // applies them to the outbox/inbox through its own dispatcher. The PROOF below
    // goes out all the same (let the sender know we got it).
    // MSGR-CHANNEL C-S2: a channel post (`min:channel` set) is also NOT
    // in the inbox (it is roster history, not a DM thread). Otherwise the subscriber
    // would get BOTH ChannelPostReceived AND LxmfReceived with the same
    // with the content — duplicate display. Persist channel-post = carry
    // (separate roster_posts table; the UI is still live-only).
    let is_meta_msg = lxmf.content.is_empty()
            && lxmf.title.is_empty()
            // TASK-700: a marked message with no body is meta too.
            && (carries_meta_payload(lxmf) || lxmf.not_understood_meta);
    let is_channel_post = lxmf.channel_id.is_some();
    let mut deferred = false;
    if is_meta_msg || is_channel_post {
        if let Some(spooled) =
            defer_locked_meta(clock, me, store, background_delivery, lxmf, plaintext)
        {
            deferred = spooled;
            not_stored = !spooled;
        }
    }
    if !is_meta_msg && !is_channel_post {
        if let Some(s) = store {
            let title: Option<&[u8]> = if lxmf.title.is_empty() {
                None
            } else {
                Some(lxmf.title.as_slice())
            };
            // MSGR-EPHEMERAL E2: one received_at for both insert AND expiry
            // (from-received — the recipient's copy; mesh delay must not
            // expire before delivery, research advisor #4). sweep will delete
            // (E1b-node-1). ttl=None ⇒ does not disappear (as before).
            let received_at = clock.unix_ms_i64();
            // MSGR-ATTACH/FILE persist (v17, bug-2): picture/file survives a
            // restart. MSGR-REPLY: snapshot of the quote. MSGR-READ: sender-set
            // wire-timestamp (receipt cursor). PROD-STORE-TX: everything in one
            // atomic INSERT instead of insert + 4 setters (a crash between them
            // left a partial row).
            let img = lxmf.image.as_ref();
            let f0 = lxmf.files.first();
            let (recorded, inserted) = insert_with_file_reference(
                s,
                lxmf.file_ref.as_ref(),
                min_store::inbox::InboxInsertFull {
                    from_hash: lxmf.source_hash,
                    title,
                    content: &lxmf.content,
                    received_at_ms: received_at,
                    expires_at_ms: ttl_deadline(received_at, lxmf.ttl_secs),
                    reply_to: lxmf.reply_to.map(crate::reply_ref::of_incoming),
                    reply_quote: lxmf.reply_quote.as_deref().map(|q| q.as_bytes()),
                    lxmf_timestamp_f64: Some(lxmf.timestamp),
                    image_bytes: img.map(|(_, b)| b.as_slice()),
                    image_type: img.map(|(t, _)| t.as_str()),
                    file_name: f0.map(|(n, _)| n.as_bytes()),
                    file_bytes: f0.map(|(_, b)| b.as_slice()),
                    msg_hash: Some(&msg_hash),
                    file_id: None,
                    voice: lxmf.voice,
                    attachments_dropped: lxmf.attachments_dropped,
                },
            );
            file_id = recorded;
            match inserted {
                Ok(Some(id)) => {
                    stored_at = Some(received_at);
                    inbox_id = Some(id);
                }
                // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: a copy already sits in the
                // inbox. PROOF below goes out — and that is correct:
                // silence on a duplicate would mean loss for the sender.
                Ok(None) => {
                    duplicate = true;
                    tracing::debug!(
                        msg_hash = %hex::encode(msg_hash),
                        "duplicate incoming 1-1 — rows not added",
                    );
                }
                // FT-net4 bug-2/7: Err(Locked) (background, DEK collapsed) + toggle ON
                // ⇒ into the sealed spool instead of drop; otherwise warn+drop (in the helper).
                // Spool both text DMs AND inline attachments — opportunistic image/files
                // (single packet under the pair, `pair::send::seal_for_peer`) arrive here,
                // and `SpoolRecord` v2 carries them ⇒ drain restores the photo/file.
                // Exclude ONE class — group-meta (kp/welcome/
                // commit/group_msg/...): empty-content also arrives here, but spool+
                // suppress would break `handle_incoming_group_meta` (node.rs gates on
                // `if let Some(lxmf)`), losing the MLS handshake in the background.
                // Resource-over-Link (large attachments) now spools symmetrically —
                // `ingest_link_lxmf` calls the same `spool_locked_inbound`.
                Err(e) => {
                    if carries_group_meta(lxmf) {
                        warn!(error = %e,
                            "inbox_insert Locked for group-meta — drop (spool+suppress would \
                                break the MLS handshake in the background)");
                    } else {
                        spooled = spool_locked_inbound(
                            s,
                            &e,
                            me,
                            background_delivery,
                            lxmf,
                            received_at,
                            msg_hash,
                        );
                        not_stored = !spooled;
                    }
                }
            }
        }
    }
    StoreFate {
        spooled,
        duplicate,
        not_stored,
        file_id,
        deferred,
        received_at_ms: stored_at,
        inbox_id,
    }
}
