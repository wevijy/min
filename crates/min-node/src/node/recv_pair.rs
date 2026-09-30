// SPDX-License-Identifier: Apache-2.0
//! TASK-170 at B (`plans/pq-pair-envelope.md` §3.2 steps 4–7, §3.3): take the
//! pair an opened envelope carried, and send the ack back.

use super::*;
use crate::events::LxmfOutcome;
use crate::pair_intake::{sender_trust, CarriedPair, IntakeVerdict, PairCounter, TransferSender};

/// Take `pair`, carried by the message `lxmf` (`None`: the message was
/// dropped), which came over `link_id`. The message goes on either way.
#[allow(clippy::too_many_arguments)]
pub(super) async fn take_carried_pair<T: Transport>(
    pair: CarriedPair,
    lxmf: Option<&LxmfOutcome>,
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
    // TODO(TASK-170 5d-2): a message held for its sender's bundle keeps
    // its pair and takes it on release.
    let verified = lxmf.filter(|lxmf| lxmf.verified && !lxmf.needs_bundle);
    let Some((sender, identity)) = verified.and_then(|lxmf| {
        let entry = state.path_table.get(&lxmf.source_hash)?;
        Some((lxmf.source_hash, entry.public_identity.clone()))
    }) else {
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
        IntakeVerdict::Refused(why) => return note(PairCounter::Refused(why)),
        IntakeVerdict::AckThrottled => return note(PairCounter::AckThrottled),
        IntakeVerdict::Ack { ack, evicted } => {
            if let Some(trust) = evicted {
                note(PairCounter::Evicted(trust));
            }
            ack
        }
    };
    let (wire, sent) = pair_ack_packet(&ack, &sender, &identity, link_id, &state.link_registry);
    transport.broadcast(wire).await;
    note(sent);
}

/// §3.3: the ack goes over `link_id` when it is a Link to the sender, else
/// as a single Data packet to the sender's LXMF address.
fn pair_ack_packet(
    ack: &[u8],
    sender: &[u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    link_id: [u8; 16],
    links: &LinkRegistry,
) -> (Vec<u8>, PairCounter) {
    let to_sender = links
        .verified_peer(&link_id)
        .is_some_and(|peer| peer.address == *sender);
    let sealing = links
        .derived_key(&link_id)
        .zip(links.get(&link_id).map(|s| s.role.tx_dir()));
    if let (true, Some((key, dir))) = (to_sender, sealing) {
        let sealed = min_crypto::seal_link(&key, &link_id, dir, 0, ack);
        let pkt = DataPacket::new_for_link(link_id, sealed, min_packet::CONTEXT_PAIR_ACK);
        return (pkt.to_bytes(), PairCounter::AckSentLink);
    }
    let envelope = min_crypto::encrypt(identity, ack);
    let pkt = DataPacket::new(*sender, envelope, min_packet::CONTEXT_PAIR_ACK);
    (pkt.to_bytes(), PairCounter::AckSentSingle)
}
