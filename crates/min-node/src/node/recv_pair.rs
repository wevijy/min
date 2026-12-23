// SPDX-License-Identifier: Apache-2.0
//! TASK-170 at B (`plans/pq-pair-envelope.md` §3.2 steps 4–7, §3.3): take the
//! pair an opened envelope carried, and send the ack back.

use super::*;
use crate::events::LxmfOutcome;
use crate::pair::intake::{
    sender_trust, AliveVerdict, CarriedPair, IntakeVerdict, PairCounter, TransferSender,
};

/// The sender whose signature on `lxmf` checked, if it did (§3.2 step 3).
pub(super) fn verified_sender(lxmf: Option<&LxmfOutcome>) -> Option<[u8; ADDRESS_LEN]> {
    lxmf.filter(|lxmf| lxmf.verified && !lxmf.needs_bundle)
        .map(|lxmf| lxmf.source_hash)
}

/// Take `pair`, carried by a message from `sender` whose signature checked
/// (`None`: it did not, or the message was dropped), which came over
/// `link_id`. The message goes on either way.
#[allow(clippy::too_many_arguments)]
pub(super) async fn take_carried_pair<T: Transport>(
    pair: CarriedPair,
    sender: Option<[u8; ADDRESS_LEN]>,
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let note = |counter| {
        if let Some(sink) = events_tx {
            sink.note_pair(counter);
        }
    };
    if pair.legacy {
        note(PairCounter::LegacyEpoch);
        return;
    }
    // TASK-840: the bound identity first, in RAM or on disk, the one the
    // message's signature was checked with: a contact known by its card has
    // no path to its own address, so no row in RAM (as `link_data.rs`).
    let Some((sender, identity)) = sender.and_then(|sender| {
        let table = &state.paths.path_table;
        let identity = crate::pq_bundle_session::bound_identity(&sender, table, Some(&state.store))
            .or_else(|| table.get(&sender).map(|e| e.public_identity.clone()))?;
        Some((sender, identity))
    }) else {
        debug!(
            sender = ?sender.map(hex::encode),
            "TASK-170: a carried pair refused, its sender's identity unknown"
        );
        note(PairCounter::Unverified);
        return;
    };
    let transfer_sender = TransferSender {
        identity: &identity,
        dest: sender,
        trust: sender_trust(&state.store, &state.group_registry, &sender),
        blocked: state.group_registry.is_blocked_anywhere(&sender),
    };
    let verdict = state.pairs.intake.take(
        &mut state.pairs.registry,
        &pair.transfer,
        &transfer_sender,
        &pair.my_dest,
        pair.accept_until,
        clock.unix_ms(),
    );
    let ack = match verdict {
        IntakeVerdict::Refused(why) => {
            note(PairCounter::Refused(why));
            // TASK-236: the SPK opened it all the same.
            send_alive(&pair, sender, link_id, clock, transport, events_tx, state).await;
            return;
        }
        IntakeVerdict::AckThrottled => return note(PairCounter::AckThrottled),
        IntakeVerdict::Ack { ack, evicted } => {
            if let Some(trust) = evicted {
                note(PairCounter::Evicted(trust));
            }
            ack
        }
    };
    // TASK-866: on disk before the ack leaves, or a kill right after it
    // loses a pair the sender counts as confirmed.
    let now = tokio::time::Instant::now();
    let pairs = &mut state.pairs;
    if let Some(sealed) = pairs.seal_before_ack(&state.store, clock.unix_secs(), now) {
        pairs.write(sealed, now).await;
    }
    let (wire, sent) = pair_ack_packet(
        &ack,
        &sender,
        link_id,
        &state.link_registry,
        &state.rendezvous,
    );
    transport.broadcast(wire).await;
    note(sent);
}

/// §3.2 step 3: `pair` rode with `wire` from `sender`, which is held for the
/// sender's bundle (`held`) or was refused a place. A held pair waits with
/// its message and is taken when it is released; otherwise it is lost, and
/// A sends it again. Either way B tells A that its SPK opened the transfer
/// (TASK-236).
#[allow(clippy::too_many_arguments)]
pub(super) async fn hold_with_message<T: Transport>(
    pair: CarriedPair,
    sender: [u8; ADDRESS_LEN],
    wire: &[u8],
    link_id: [u8; 16],
    held: bool,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    send_alive(&pair, sender, link_id, clock, transport, events_tx, state).await;
    let counter = if pair.legacy {
        PairCounter::LegacyEpoch
    } else if held && state.pairs.intake.hold_pair(sender, wire, link_id, pair) {
        PairCounter::Held
    } else {
        PairCounter::Unverified
    };
    if let Some(sink) = events_tx {
        sink.note_pair(counter);
    }
}

/// TASK-236: tell `sender` that the SPK which opened `pair` lives. B took no
/// pair from it, and A would count the transfer as a miss of that SPK and
/// stop sealing to it. The receipt confirms no pair, and takes the ack's
/// path.
async fn send_alive<T: Transport>(
    pair: &CarriedPair,
    sender: [u8; ADDRESS_LEN],
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let blocked = state.group_registry.is_blocked_anywhere(&sender);
    let counter = match state
        .pairs
        .intake
        .alive_receipt(pair, sender, blocked, clock.unix_ms())
    {
        AliveVerdict::Withheld => return,
        AliveVerdict::Throttled => PairCounter::AliveThrottled,
        AliveVerdict::Send(receipt) => {
            let (wire, _) = pair_ack_packet(
                &receipt,
                &sender,
                link_id,
                &state.link_registry,
                &state.rendezvous,
            );
            transport.broadcast(wire).await;
            PairCounter::AliveSent
        }
    };
    if let Some(sink) = events_tx {
        sink.note_pair(counter);
    }
}

/// §3.2 step 3: `count` held pairs whose messages were dropped from the hold
/// or did not verify as their sender's. A sends them again.
pub(super) fn note_pairs_lost(count: usize, events_tx: &Option<EventSink>) {
    let Some(sink) = events_tx else {
        return;
    };
    for _ in 0..count {
        sink.note_pair(PairCounter::Unverified);
    }
}

/// §7.3: repeat the acks of `peer`'s live pairs over `link_id`, an upgraded
/// Link that proved `peer`, at most once per `PAIR_REACK_MIN_MS` per peer.
/// An ack lost on its first way is thus carried by the next Link.
pub(super) async fn reack_on_link<T: Transport>(
    link_id: [u8; 16],
    peer: [u8; ADDRESS_LEN],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms();
    let acks = state.pairs.registry.inbound_acks_of(&peer, now_ms / 1000);
    if acks.is_empty() || !state.pairs.intake.may_reack(peer, now_ms) {
        return;
    }
    let links = &state.link_registry;
    let Some((key, dir)) = links
        .derived_key(&link_id)
        .zip(links.get(&link_id).map(|s| s.role.tx_dir()))
    else {
        return;
    };
    for ack in acks {
        let sealed =
            min_crypto::seal_link(&key, &link_id, dir, min_packet::CONTEXT_PAIR_ACK, 0, &ack);
        let pkt = DataPacket::new_for_link(link_id, sealed, min_packet::CONTEXT_PAIR_ACK);
        transport.broadcast(pkt.to_bytes()).await;
        if let Some(sink) = events_tx {
            sink.note_pair(PairCounter::ReackSentLink);
        }
    }
}

/// §3.3: the ack goes over `link_id` when it is a Link to the sender, else
/// as a single Data packet to the sender — open, since it holds no secret.
/// TASK-602: the packet names the pair's rendezvous address when the pair has
/// one, the sender's LXMF address otherwise.
fn pair_ack_packet(
    ack: &[u8],
    sender: &[u8; ADDRESS_LEN],
    link_id: [u8; 16],
    links: &LinkRegistry,
    rendezvous: &crate::rendezvous::Rendezvous,
) -> (Vec<u8>, PairCounter) {
    let to_sender = links
        .verified_peer(&link_id)
        .is_some_and(|peer| peer.address == *sender);
    let sealing = links
        .derived_key(&link_id)
        .zip(links.get(&link_id).map(|s| s.role.tx_dir()));
    if let (true, Some((key, dir))) = (to_sender, sealing) {
        let sealed =
            min_crypto::seal_link(&key, &link_id, dir, min_packet::CONTEXT_PAIR_ACK, 0, ack);
        let pkt = DataPacket::new_for_link(link_id, sealed, min_packet::CONTEXT_PAIR_ACK);
        return (pkt.to_bytes(), PairCounter::AckSentLink);
    }
    let dest = rendezvous.wire_address(sender).unwrap_or(*sender);
    let pkt = DataPacket::new(dest, ack.to_vec(), min_packet::CONTEXT_PAIR_ACK);
    (pkt.to_bytes(), PairCounter::AckSentSingle)
}
