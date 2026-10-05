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

use crate::group_session::GroupRegistry;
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
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;
    use min_ratchet::pair_registry::{
        INBOUND_PAIRS_PER_SENDER, INBOUND_PAIR_MAX, INBOUND_PAIR_STRANGER_MAX,
    };
    use min_ratchet::pair_secret::{
        classify_offline_body, encode_pair_body, OfflineBody, PAIR_CLOCK_SKEW_SECS,
        PAIR_LIFETIME_SECS,
    };
    use zeroize::Zeroizing;

    const NOW: u64 = 1_800_000_000;
    const NOW_MS: u64 = NOW * 1000;
    /// Far past every pair's life: `accept_until` does not cut it.
    const OPEN_SLOT: u64 = u64::MAX;

    fn lxmf_dest(who: &PrivateIdentity) -> Address {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    /// A transfer as B classifies it: `signer` binds `seed` to `bound_to`.
    fn transfer(signer: &PrivateIdentity, bound_to: &Address, at: u64, n: u8) -> PairTransfer {
        let mut lxmf = bound_to.to_vec();
        lxmf.extend_from_slice(b"rest of the LXMF wire");
        let body = encode_pair_body(signer, bound_to, at, &seed(n), &lxmf);
        match classify_offline_body(bound_to, &body).unwrap() {
            OfflineBody::Pair { transfer, .. } => transfer,
            OfflineBody::Plain(_) => panic!("a pair body classified as plain"),
        }
    }

    struct Scene {
        a: PrivateIdentity,
        a_pub: PublicIdentity,
        b_dest: Address,
        registry: PairRegistry,
        intake: PairIntake,
    }

    impl Scene {
        fn new() -> Self {
            let a = PrivateIdentity::generate();
            let a_pub = a.public();
            let b_dest = lxmf_dest(&PrivateIdentity::generate());
            Self {
                a,
                a_pub,
                b_dest,
                registry: PairRegistry::default(),
                intake: PairIntake::default(),
            }
        }

        fn take(
            &mut self,
            t: &PairTransfer,
            trust: SenderTrust,
            slot: u64,
            now_ms: u64,
        ) -> IntakeVerdict {
            self.take_as(t, trust, false, slot, now_ms)
        }

        fn take_as(
            &mut self,
            t: &PairTransfer,
            trust: SenderTrust,
            blocked: bool,
            slot: u64,
            now_ms: u64,
        ) -> IntakeVerdict {
            let sender = TransferSender {
                identity: &self.a_pub,
                dest: lxmf_dest(&self.a),
                trust,
                blocked,
            };
            self.intake
                .take(&mut self.registry, t, &sender, &self.b_dest, slot, now_ms)
        }
    }

    fn ack_of(n: u8) -> IntakeVerdict {
        IntakeVerdict::Ack {
            ack: pair_ack(&seed(n)),
            evicted: None,
        }
    }

    #[test]
    fn a_bound_transfer_is_recorded_under_the_slot_bound_and_acked() {
        let mut scene = Scene::new();
        let t = transfer(&scene.a, &scene.b_dest, NOW - 60, 1);
        let slot = NOW + 3600;
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, slot, NOW_MS),
            ack_of(1)
        );
        let held = scene.registry.inbound(&t.pair_id()).expect("recorded");
        assert_eq!(held.sender, lxmf_dest(&scene.a));
        assert_eq!(held.expires_at, slot, "cut to the slot that opened it");
        assert_eq!(held.trust, SenderTrust::Contact);
        assert_eq!(held.last_used, NOW);

        let t = transfer(&scene.a, &scene.b_dest, NOW - 30, 2);
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            ack_of(2)
        );
        assert_eq!(
            scene.registry.inbound(&t.pair_id()).unwrap().expires_at,
            NOW - 30 + PAIR_LIFETIME_SECS,
            "its own lifetime when the slot outlives it"
        );
    }

    #[test]
    fn a_binding_by_another_key_or_to_another_dest_is_rejected() {
        let mut scene = Scene::new();
        let forger = PrivateIdentity::generate();
        let by_forger = transfer(&forger, &scene.b_dest, NOW, 1);
        assert_eq!(
            scene.take(&by_forger, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Refused(PairRefusal::BindRejected)
        );
        // Bound to C, replayed to B: the LXMF part is B's, the binding is not.
        let c_dest = lxmf_dest(&PrivateIdentity::generate());
        let to_c = transfer(&scene.a, &c_dest, NOW, 2);
        assert_eq!(
            scene.take(&to_c, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Refused(PairRefusal::BindRejected)
        );
        assert_eq!(scene.registry.inbound_len(), 0);
    }

    #[test]
    fn a_date_outside_the_window_is_refused() {
        let mut scene = Scene::new();
        let old = transfer(&scene.a, &scene.b_dest, NOW - PAIR_LIFETIME_SECS, 1);
        assert_eq!(
            scene.take(&old, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Refused(PairRefusal::TooOld)
        );
        let ahead = transfer(&scene.a, &scene.b_dest, NOW + PAIR_CLOCK_SKEW_SECS + 1, 2);
        assert_eq!(
            scene.take(&ahead, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Refused(PairRefusal::InFuture)
        );
        let edge = transfer(&scene.a, &scene.b_dest, NOW + PAIR_CLOCK_SKEW_SECS, 3);
        assert_eq!(
            scene.take(&edge, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            ack_of(3),
            "live control: the skew's edge is inside"
        );
        assert_eq!(scene.registry.inbound_len(), 1);
    }

    #[test]
    fn a_blocked_sender_gets_no_pair() {
        let mut scene = Scene::new();
        let t = transfer(&scene.a, &scene.b_dest, NOW, 1);
        let verdict = scene.take_as(&t, SenderTrust::Contact, true, OPEN_SLOT, NOW_MS);
        assert_eq!(verdict, IntakeVerdict::Refused(PairRefusal::Blocked));
        assert_eq!(scene.registry.inbound_len(), 0);
    }

    #[test]
    fn a_repeated_transfer_is_reacked_at_most_once_per_interval_per_peer() {
        let mut scene = Scene::new();
        let other = PrivateIdentity::generate();
        let other_pub = other.public();
        let other_sender = TransferSender {
            identity: &other_pub,
            dest: lxmf_dest(&other),
            trust: SenderTrust::Contact,
            blocked: false,
        };
        let from_other = transfer(&other, &scene.b_dest, NOW, 3);
        let take_other = |scene: &mut Scene, now_ms: u64| {
            scene.intake.take(
                &mut scene.registry,
                &from_other,
                &other_sender,
                &scene.b_dest,
                OPEN_SLOT,
                now_ms,
            )
        };

        let t = transfer(&scene.a, &scene.b_dest, NOW, 1);
        let slot = NOW + 3600;
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, slot, NOW_MS),
            ack_of(1)
        );
        assert_eq!(take_other(&mut scene, NOW_MS), ack_of(3));
        assert_eq!(
            scene.take(
                &t,
                SenderTrust::Contact,
                slot,
                NOW_MS + PAIR_REACK_MIN_MS - 1
            ),
            IntakeVerdict::AckThrottled
        );
        let later = NOW_MS + PAIR_REACK_MIN_MS;
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, OPEN_SLOT, later),
            ack_of(1)
        );
        assert_eq!(
            scene.registry.inbound(&t.pair_id()).unwrap().expires_at,
            slot,
            "a repeat does not extend the pair"
        );
        // A was acked just now; the other peer was not, and is not held back.
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, slot, later + 1),
            IntakeVerdict::AckThrottled
        );
        assert_eq!(take_other(&mut scene, later + 1), ack_of(3));
        // A new pair is acked at once, whatever the limiter says.
        let newer = transfer(&scene.a, &scene.b_dest, NOW + 1, 2);
        assert_eq!(
            scene.take(&newer, SenderTrust::Contact, slot, later + 2),
            ack_of(2)
        );
    }

    fn carried(scene: &Scene, n: u8) -> CarriedPair {
        CarriedPair {
            transfer: transfer(&scene.a, &scene.b_dest, NOW, n),
            my_dest: scene.b_dest,
            accept_until: OPEN_SLOT,
            legacy: false,
            spk: OPENED_SPK,
        }
    }

    const OPENED_SPK: [u8; 32] = [0x51; 32];

    /// TASK-236: a pair B opened but did not take earns its sender a
    /// receipt that the SPK lives — at most once per interval per sender,
    /// never to a blocked sender, never for epoch 0, which carries none.
    #[test]
    fn a_pair_not_taken_earns_a_receipt_once_per_interval() {
        let mut scene = Scene::new();
        let a = lxmf_dest(&scene.a);
        let other = lxmf_dest(&PrivateIdentity::generate());
        let pair = carried(&scene, 1);
        let receipt = min_crypto::pair_envelope::pair_alive(&seed(1), &OPENED_SPK);
        let intake = &mut scene.intake;
        assert_eq!(
            intake.alive_receipt(&pair, a, false, NOW_MS),
            AliveVerdict::Send(receipt)
        );
        assert_eq!(
            intake.alive_receipt(&pair, a, false, NOW_MS + PAIR_REACK_MIN_MS - 1),
            AliveVerdict::Throttled
        );
        assert_eq!(
            intake.alive_receipt(&pair, other, false, NOW_MS + 1),
            AliveVerdict::Send(receipt),
            "the limit is per sender"
        );
        assert_eq!(
            intake.alive_receipt(&pair, a, false, NOW_MS + PAIR_REACK_MIN_MS),
            AliveVerdict::Send(receipt)
        );
        let blocked = lxmf_dest(&PrivateIdentity::generate());
        assert_eq!(
            intake.alive_receipt(&pair, blocked, true, NOW_MS),
            AliveVerdict::Withheld
        );
        let legacy = CarriedPair {
            legacy: true,
            ..carried(&scene, 2)
        };
        assert_eq!(
            scene
                .intake
                .alive_receipt(&legacy, other, false, NOW_MS * 2),
            AliveVerdict::Withheld
        );
        assert_eq!(
            scene.intake.take(
                &mut scene.registry,
                &pair.transfer,
                &TransferSender {
                    identity: &scene.a.public(),
                    dest: a,
                    trust: SenderTrust::Contact,
                    blocked: false,
                },
                &scene.b_dest,
                OPEN_SLOT,
                NOW_MS + PAIR_REACK_MIN_MS + 1,
            ),
            ack_of(1),
            "a receipt does not throttle the ack"
        );
    }

    #[test]
    fn a_held_pair_is_given_back_only_for_the_message_it_rode_with() {
        let mut scene = Scene::new();
        let a = lxmf_dest(&scene.a);
        let link = [7u8; 16];
        assert!(scene
            .intake
            .hold_pair(a, b"wire one", link, carried(&scene, 1)));
        assert!(scene
            .intake
            .take_held(&lxmf_dest(&PrivateIdentity::generate()))
            .is_empty());

        let held = scene.intake.take_held(&a);
        assert_eq!(held.len(), 1);
        assert!(held[0].rode_with(b"wire one"));
        assert!(!held[0].rode_with(b"wire two"));
        assert_eq!(held[0].link_id, link);
        assert_eq!(held[0].pair.transfer.pair_id(), seed_pair_id(1));
        assert!(scene.intake.take_held(&a).is_empty(), "taken once");
    }

    fn seed_pair_id(n: u8) -> [u8; 8] {
        min_crypto::pair_envelope::pair_id(&seed(n))
    }

    #[test]
    fn held_pairs_are_bounded_per_sender_and_in_senders() {
        let mut scene = Scene::new();
        let a = lxmf_dest(&scene.a);
        for n in 0..MAX_HELD_PER_SENDER as u8 {
            assert!(scene.intake.hold_pair(a, &[n], [0; 16], carried(&scene, n)));
        }
        assert!(!scene
            .intake
            .hold_pair(a, b"one more", [0; 16], carried(&scene, 99)));
        for n in 1..MAX_HELD_SENDERS as u32 {
            let mut sender = [0x22u8; ADDRESS_LEN];
            sender[..4].copy_from_slice(&n.to_be_bytes());
            assert!(scene
                .intake
                .hold_pair(sender, b"w", [0; 16], carried(&scene, 1)));
        }
        let newcomer = [0x33u8; ADDRESS_LEN];
        assert!(!scene
            .intake
            .hold_pair(newcomer, b"w", [0; 16], carried(&scene, 1)));
        assert_eq!(scene.intake.take_held(&a).len(), MAX_HELD_PER_SENDER);
        assert!(scene
            .intake
            .hold_pair(newcomer, b"w", [0; 16], carried(&scene, 1)));
    }

    #[test]
    fn a_link_reack_shares_the_per_peer_spacing_with_a_transfer_ack() {
        let mut scene = Scene::new();
        let a = lxmf_dest(&scene.a);
        let other = [0x44u8; ADDRESS_LEN];
        assert!(scene.intake.may_reack(a, NOW_MS));
        assert!(!scene.intake.may_reack(a, NOW_MS + PAIR_REACK_MIN_MS - 1));
        assert!(scene.intake.may_reack(other, NOW_MS + 1));
        let later = NOW_MS + PAIR_REACK_MIN_MS;
        assert!(scene.intake.may_reack(a, later));

        let t = transfer(&scene.a, &scene.b_dest, NOW, 1);
        let after = later + PAIR_REACK_MIN_MS;
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, OPEN_SLOT, after),
            ack_of(1)
        );
        assert!(
            !scene.intake.may_reack(a, after + 1),
            "a transfer ack counts"
        );
    }

    /// Fill the registry directly: no signatures needed for the bystanders.
    #[test]
    fn an_opened_body_splits_into_its_message_and_the_pair_it_carried() {
        let a = PrivateIdentity::generate();
        let b_dest = lxmf_dest(&PrivateIdentity::generate());
        let mut lxmf = b_dest.to_vec();
        lxmf.extend_from_slice(b"rest of the LXMF wire");
        let opened = |epoch, body: Vec<u8>| OpenedOfflineEnvelope {
            epoch,
            dest_hash: b_dest,
            body,
            accept_until: 77,
            x25519_pub: OPENED_SPK,
        };

        let (wire, pair) = split_opened(opened(3, lxmf.clone())).unwrap();
        assert_eq!(wire, lxmf);
        assert!(pair.is_none(), "an ordinary body carries no pair");

        let body = encode_pair_body(&a, &b_dest, NOW, &seed(1), &lxmf);
        let (wire, pair) = split_opened(opened(3, body.clone())).unwrap();
        assert_eq!(wire, lxmf, "the message is the wire after the pair header");
        let pair = pair.unwrap();
        assert_eq!(*pair.transfer.pair_seed, seed(1));
        assert_eq!(pair.transfer.established_at, NOW);
        assert_eq!(pair.my_dest, b_dest);
        assert_eq!(pair.accept_until, 77);
        assert!(!pair.legacy);
        assert_eq!(pair.spk, OPENED_SPK, "the SPK that opened it");

        let (_, pair) = split_opened(opened(PREKEY_EPOCH_LEGACY, body)).unwrap();
        assert!(pair.unwrap().legacy, "epoch 0 is told to the caller");

        assert!(split_opened(opened(3, vec![0xEE; 64])).is_err());
    }

    fn fill(registry: &mut PairRegistry, from: u32, count: u32, trust: SenderTrust) {
        for n in from..from + count {
            let mut sender = [0x33u8; ADDRESS_LEN];
            sender[..4].copy_from_slice(&n.to_be_bytes());
            let mut s = [0xC3u8; 32];
            s[..4].copy_from_slice(&n.to_be_bytes());
            registry.accept_inbound(
                InboundPair {
                    sender,
                    seed: Zeroizing::new(s),
                    established_at: NOW - 2 * 24 * 3600,
                    expires_at: NOW + 24 * 3600,
                    trust,
                    last_used: NOW - 2 * 24 * 3600,
                },
                NOW - 2 * 24 * 3600,
            );
        }
    }

    #[test]
    fn caps_refuse_a_stranger_and_an_older_pair_and_report_an_eviction() {
        let mut scene = Scene::new();
        fill(
            &mut scene.registry,
            0,
            INBOUND_PAIR_STRANGER_MAX as u32,
            SenderTrust::Stranger,
        );
        let t = transfer(&scene.a, &scene.b_dest, NOW, 1);
        assert_eq!(
            scene.take(&t, SenderTrust::Stranger, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Refused(PairRefusal::Full)
        );

        let rest = (INBOUND_PAIR_MAX - INBOUND_PAIR_STRANGER_MAX) as u32;
        fill(&mut scene.registry, 1 << 20, rest, SenderTrust::CoMember);
        assert_eq!(scene.registry.inbound_len(), INBOUND_PAIR_MAX);
        assert_eq!(
            scene.take(&t, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Ack {
                ack: pair_ack(&seed(1)),
                evicted: Some(SenderTrust::CoMember)
            }
        );

        for n in 0..INBOUND_PAIRS_PER_SENDER as u8 {
            let newer = transfer(&scene.a, &scene.b_dest, NOW + 10 + u64::from(n), 10 + n);
            assert!(matches!(
                scene.take(&newer, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
                IntakeVerdict::Ack { .. }
            ));
        }
        let older = transfer(&scene.a, &scene.b_dest, NOW + 5, 20);
        assert_eq!(
            scene.take(&older, SenderTrust::Contact, OPEN_SLOT, NOW_MS),
            IntakeVerdict::Refused(PairRefusal::Older)
        );
    }

    #[test]
    fn trust_is_contact_then_co_member_then_stranger() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_dest = lxmf_dest(&alice);
        let bob_dest = lxmf_dest(&bob);
        let stranger = lxmf_dest(&PrivateIdentity::generate());

        let mut store = Store::open_in_memory().expect("store");
        let mut groups = GroupRegistry::new();
        groups
            .create_group(&alice, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        let kp = GroupRegistry::new()
            .handle_kp_request(&bob, alice_dest, 1_000)
            .expect("kp_req");
        groups
            .handle_kp_response(bob_dest, &kp, &mut store)
            .expect("kp_resp")
            .expect("pending invite");

        assert_eq!(
            sender_trust(&store, &groups, &bob_dest),
            SenderTrust::CoMember
        );
        assert_eq!(
            sender_trust(&store, &groups, &stranger),
            SenderTrust::Stranger
        );
        store
            .outbox_insert(bob_dest, b"packet", 1_000)
            .expect("outbox");
        store
            .outbox_insert(stranger, b"packet", 1_000)
            .expect("outbox");
        assert_eq!(
            sender_trust(&store, &groups, &bob_dest),
            SenderTrust::Contact
        );
        assert_eq!(
            sender_trust(&store, &groups, &stranger),
            SenderTrust::Contact
        );
    }
}
