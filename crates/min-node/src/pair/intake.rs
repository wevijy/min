// SPDX-License-Identifier: Apache-2.0
//! Taking a pair transfer at B (`plans/pq-pair-envelope.md` §3.2 steps 4–7,
//! §3.3): check it, record it, and decide whether an ack goes back.
//!
//! The caller has opened the envelope with a live prekey slot, told the pair
//! body from an ordinary one, and verified the LXMF signature of the message
//! that rode along; the sender here is the identity that signature named.

use std::collections::HashMap;

use min_crypto::pair_envelope::{pair_ack, PAIR_ACK_LEN};
use min_identity::{PublicIdentity, ADDRESS_LEN};
use min_ratchet::pair_registry::{InboundOutcome, InboundPair, PairRegistry, SenderTrust};
use min_ratchet::pair_secret::{
    check_established_at, classify_offline_body, pair_expires_at, OfflineBody, PairSecretError,
    PairTransfer,
};
use min_ratchet::prekey_rotation::{OpenedOfflineEnvelope, PREKEY_EPOCH_LEGACY};
use min_store::Store;
use tracing::warn;

use crate::group::session::GroupRegistry;
use crate::held_inbound::{MAX_HELD_PER_SENDER, MAX_HELD_SENDERS};

/// Minimum spacing of two acks to one peer for a pair already held (§3.3):
/// every companion envelope of a pair A has not seen confirmed asks again.
pub const PAIR_REACK_MIN_MS: u64 = 5_000;

type Address = [u8; ADDRESS_LEN];

/// The sender of a transfer, as this node knows it.
pub(crate) struct TransferSender<'a> {
    /// The identity whose signature the LXMF message carried.
    pub(crate) identity: &'a PublicIdentity,
    pub(crate) dest: Address,
    pub(crate) trust: SenderTrust,
    pub(crate) blocked: bool,
}

/// Why a transfer did not become a pair. The message still goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PairRefusal {
    /// `bind_sig` does not bind the seed to this dest under the sender's key.
    BindRejected,
    TooOld,
    InFuture,
    Blocked,
    /// Another seed holds this pair id.
    Collision,
    /// The sender already has newer pairs.
    Older,
    /// No room the sender's trust may take.
    Full,
}

/// What became of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntakeVerdict {
    /// The pair is held: send `ack`. `evicted` is the trust of the pair
    /// evicted to make room, if one was.
    Ack {
        ack: [u8; PAIR_ACK_LEN],
        evicted: Option<SenderTrust>,
    },
    /// Already held, and acked to this peer under [`PAIR_REACK_MIN_MS`] ago.
    AckThrottled,
    Refused(PairRefusal),
}

/// TASK-236: what B answers for a pair it opened but did not take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AliveVerdict {
    /// Send this receipt that the SPK lives.
    Send([u8; PAIR_ACK_LEN]),
    /// The sender had one under [`PAIR_REACK_MIN_MS`] ago.
    Throttled,
    /// A blocked sender, or epoch 0, which carries no pair.
    Withheld,
}

/// A pair transfer opened at B, waiting for the verdict on the message that
/// rode along.
pub(crate) struct CarriedPair {
    pub(crate) transfer: PairTransfer,
    /// The dest the envelope was opened for: the one `bind_sig` must name.
    pub(crate) my_dest: Address,
    /// `OpenedOfflineEnvelope::accept_until` of the opening slot.
    pub(crate) accept_until: u64,
    /// Opened by the legacy epoch 0 key, which carries no pair (§3.2 step 1).
    pub(crate) legacy: bool,
    /// TASK-236: the SPK that opened it, which the sender recorded the
    /// transfer on.
    pub(crate) spk: [u8; 32],
}

/// Split an opened envelope (§3.2 step 2): the LXMF wire, and the pair it
/// carried. `Err` for a body that is neither an LXMF message nor a pair body
/// around one.
pub(crate) fn split_opened(
    opened: OpenedOfflineEnvelope,
) -> Result<(Vec<u8>, Option<CarriedPair>), PairSecretError> {
    let carried = match classify_offline_body(&opened.dest_hash, &opened.body)? {
        OfflineBody::Plain(_) => None,
        OfflineBody::Pair {
            transfer,
            lxmf_wire,
        } => Some((transfer, lxmf_wire.to_vec())),
    };
    let Some((transfer, lxmf_wire)) = carried else {
        return Ok((opened.body, None));
    };
    let pair = CarriedPair {
        transfer,
        my_dest: opened.dest_hash,
        accept_until: opened.accept_until,
        legacy: opened.epoch == PREKEY_EPOCH_LEGACY,
        spk: opened.x25519_pub,
    };
    Ok((lxmf_wire, Some(pair)))
}

/// A counter of §3.2–§3.3 and §6; each feeds one metric
/// (`EventSink::note_pair`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PairCounter {
    Refused(PairRefusal),
    /// A pair body opened by the legacy epoch 0 key, which carries no pair.
    LegacyEpoch,
    /// The message that carried the pair is not verified, or its sender's
    /// bundle never came and it was dropped from the hold.
    Unverified,
    /// The message that carried the pair waits for its sender's bundle; the
    /// pair waits with it.
    Held,
    /// A held pair of a sender of this trust made room for a new one.
    Evicted(SenderTrust),
    AckSentLink,
    AckSentSingle,
    AckThrottled,
    /// TASK-236 at B: a receipt that the SPK lives, for a pair not taken.
    AliveSent,
    /// TASK-236 at B: a receipt withheld by the per-sender limit.
    AliveThrottled,
    /// TASK-236 at A: a receipt that took transfers off their SPK's misses.
    AliveTaken,
    /// A repeat of the acks of a sender's live pairs over the Link it raised
    /// (§7.3).
    ReackSentLink,
    /// At A: a classic Link raised to carry an envelope (§3.1).
    CarryLinkRaised,
    /// At A: an envelope sent as a Resource on a Link raised to carry it.
    CarrySentDirect,
    /// At A: an envelope sent as a Resource on the storage node's Link, the
    /// direct one having got no proof.
    CarrySentNode,
    /// At A: an envelope a leg lost — a cap, no proof in time and no storage
    /// node to take it, or a proof that did not verify.
    CarryLost,
    /// At A: an envelope that waits for a slot to raise its Link (TASK-256).
    CarryWaiting,
    /// At A: a held Link barred from carrying, an owed envelope on it having
    /// got no proof (TASK-839).
    CarryHeldSilent,
    /// At A: an ack confirmed an outbound pair.
    AckConfirmed,
    /// At A: an ack that names no outbound pair, or a wrong tag.
    AckUnmatched,
    /// At B: a one-packet envelope opened under a live pair (§5).
    EnvelopeOpened,
    /// At B: a packet neither classic nor under a live pair. Until the
    /// classic open goes (step 6) this also counts garbage that only looked
    /// like an envelope.
    EnvelopeUnknownPair,
    /// At B: an envelope whose LXMF source is not its pair's sender.
    EnvelopeSourceMismatch,
}

/// A pair that rode with a message held for its sender's bundle (§3.2
/// step 3), taken when that message is released.
pub(crate) struct HeldPair {
    /// `min_lxmf::transient_id` of the message it rode with.
    wire_id: [u8; 32],
    /// The Link the envelope came over: the ack route at release.
    pub(crate) link_id: [u8; 16],
    pub(crate) pair: CarriedPair,
}

impl HeldPair {
    /// Whether this pair rode with the message `wire`.
    pub(crate) fn rode_with(&self, wire: &[u8]) -> bool {
        self.wire_id == min_lxmf::transient_id(wire)
    }
}

/// The re-ack limiter, and the pairs held with their messages. Memory only:
/// after a restart the held message is released without its pair, and A
/// sends the pair again.
#[derive(Default)]
pub(crate) struct PairIntake {
    last_ack_ms: HashMap<Address, u64>,
    last_alive_ms: HashMap<Address, u64>,
    held: HashMap<Address, Vec<HeldPair>>,
}

impl PairIntake {
    /// Hold `pair`, which rode with the held message `wire` from `sender`.
    /// The caps are those of the held messages, so a pair is refused only
    /// when this map drifted from them; the pair is then lost, and A sends
    /// it again.
    pub(crate) fn hold_pair(
        &mut self,
        sender: Address,
        wire: &[u8],
        link_id: [u8; 16],
        pair: CarriedPair,
    ) -> bool {
        if !self.held.contains_key(&sender) && self.held.len() >= MAX_HELD_SENDERS {
            return false;
        }
        let own = self.held.entry(sender).or_default();
        if own.len() >= MAX_HELD_PER_SENDER {
            return false;
        }
        own.push(HeldPair {
            wire_id: min_lxmf::transient_id(wire),
            link_id,
            pair,
        });
        true
    }

    /// Every pair held for `sender`, taken: its messages are released or
    /// dropped.
    pub(crate) fn take_held(&mut self, sender: &Address) -> Vec<HeldPair> {
        self.held.remove(sender).unwrap_or_default()
    }

    /// Charge the per-peer ack spacing at `now_ms`: `true` when `peer` may be
    /// acked now, and the ack is recorded.
    pub(crate) fn may_reack(&mut self, peer: Address, now_ms: u64) -> bool {
        if self.recently_acked(&peer, now_ms) {
            return false;
        }
        self.record_ack(peer, now_ms);
        true
    }

    fn recently_acked(&self, peer: &Address, now_ms: u64) -> bool {
        self.last_ack_ms
            .get(peer)
            .is_some_and(|at| now_ms.saturating_sub(*at) < PAIR_REACK_MIN_MS)
    }

    fn record_ack(&mut self, peer: Address, now_ms: u64) {
        self.last_ack_ms
            .retain(|_, at| now_ms.saturating_sub(*at) < PAIR_REACK_MIN_MS);
        self.last_ack_ms.insert(peer, now_ms);
    }

    /// TASK-236: B opened `pair` from `sender` on its SPK but takes no pair
    /// now — it cannot check the sender, or refused the pair. Without an
    /// answer A would count the transfer as a miss of a live SPK. The
    /// receipt goes on the ack's path, which sends to the address the
    /// message claims: 24 B to a claimed address, no more than one per
    /// sender per [`PAIR_REACK_MIN_MS`], none to a blocked one.
    pub(crate) fn alive_receipt(
        &mut self,
        pair: &CarriedPair,
        sender: Address,
        blocked: bool,
        now_ms: u64,
    ) -> AliveVerdict {
        if pair.legacy || blocked {
            return AliveVerdict::Withheld;
        }
        let recent = |at: &u64| now_ms.saturating_sub(*at) < PAIR_REACK_MIN_MS;
        if self.last_alive_ms.get(&sender).is_some_and(recent) {
            return AliveVerdict::Throttled;
        }
        self.last_alive_ms.retain(|_, at| recent(at));
        self.last_alive_ms.insert(sender, now_ms);
        AliveVerdict::Send(min_crypto::pair_envelope::pair_alive(
            &pair.transfer.pair_seed,
            &pair.spk,
        ))
    }

    /// Check `transfer` (§3.2 steps 4–6), record it (step 7) and say
    /// whether to ack. `slot_accept_until` bounds the pair's life by the
    /// prekey slot that opened it.
    pub(crate) fn take(
        &mut self,
        registry: &mut PairRegistry,
        transfer: &PairTransfer,
        sender: &TransferSender<'_>,
        my_dest: &Address,
        slot_accept_until: u64,
        now_ms: u64,
    ) -> IntakeVerdict {
        let now = now_ms / 1000;
        if !transfer.verify_binding(sender.identity, my_dest) {
            return IntakeVerdict::Refused(PairRefusal::BindRejected);
        }
        if let Err(e) = check_established_at(transfer.established_at, now) {
            return IntakeVerdict::Refused(match e {
                PairSecretError::InFuture { .. } => PairRefusal::InFuture,
                _ => PairRefusal::TooOld,
            });
        }
        if sender.blocked {
            return IntakeVerdict::Refused(PairRefusal::Blocked);
        }
        let pair = InboundPair {
            sender: sender.dest,
            seed: transfer.pair_seed.clone(),
            established_at: transfer.established_at,
            expires_at: pair_expires_at(transfer.established_at, slot_accept_until),
            trust: sender.trust,
            last_used: now,
        };
        let evicted = match registry.accept_inbound(pair, now) {
            InboundOutcome::Stored => None,
            InboundOutcome::StoredEvicting { trust, .. } => Some(trust),
            InboundOutcome::AlreadyKnown => {
                if self.recently_acked(&sender.dest, now_ms) {
                    return IntakeVerdict::AckThrottled;
                }
                None
            }
            InboundOutcome::Collision => return IntakeVerdict::Refused(PairRefusal::Collision),
            InboundOutcome::Older => return IntakeVerdict::Refused(PairRefusal::Older),
            InboundOutcome::Full => return IntakeVerdict::Refused(PairRefusal::Full),
        };
        self.record_ack(sender.dest, now_ms);
        IntakeVerdict::Ack {
            ack: pair_ack(&transfer.pair_seed),
            evicted,
        }
    }
}

/// Trust of a transfer's sender (§6). A contact is a peer this node has
/// written to: the contact list lives in the app, and the outbox is what the
/// node sees of it. A co-member is a known member of a group held here.
pub(crate) fn sender_trust(store: &Store, groups: &GroupRegistry, sender: &Address) -> SenderTrust {
    let contact = store.outbox_has_any_to(sender).unwrap_or_else(|e| {
        warn!(error = %e, "pair intake: contact unknown, graded lower");
        false
    });
    if contact {
        SenderTrust::Contact
    } else if groups.shares_a_group_with(sender) {
        SenderTrust::CoMember
    } else {
        SenderTrust::Stranger
    }
}

#[cfg(test)]
mod tests;
