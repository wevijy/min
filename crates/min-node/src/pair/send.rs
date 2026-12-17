// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §7.1: the one funnel every seal to a peer goes through.
//!
//! A confirmed pair younger than `T` seals a one-packet envelope (§4). Past
//! that age, or with no confirmed pair, the message carries a pair seed in an
//! offline envelope to the peer's prekey (§3.1); the seed of an unconfirmed
//! pair rides every such envelope until the ack. With no prekey fit to carry
//! a pair, the message waits for the bundle (§3.0) — unless a confirmed pair,
//! aged but still usable, can seal it meanwhile.

use min_crypto::pair_envelope::{self, PAIR_SEED_LEN};
use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_ratchet::offline_envelope::{seal_mailbox_envelope, seal_offline_envelope};
use min_ratchet::pair_registry::{OutboundPair, PairRegistry};
use min_ratchet::pair_secret::{
    encode_pair_body, pair_expires_at, prekey_accept_until, prekey_fits_pair,
};
use min_ratchet::pqxdh::MLKEM1024_EK_LEN;
use min_ratchet::prekey_rotation::PREKEY_ROTATION_PERIOD_SECS;
use min_store::known_dest::PeerPrekey;
use rand::Rng;
use tracing::warn;
use zeroize::Zeroizing;

type Address = [u8; ADDRESS_LEN];

/// How a message to a peer was sealed.
pub(crate) enum PeerSeal {
    /// A one-packet envelope under a confirmed pair (§4), and the pair's
    /// seed: the fragments of a message cut to fit go under it too.
    Packet(Vec<u8>, Zeroizing<[u8; PAIR_SEED_LEN]>),
    /// An offline envelope carrying a pair seed with the message (§3.1).
    Envelope(Vec<u8>),
    /// No prekey fit to carry a pair: the message waits for the bundle.
    NeedsBundle,
}

/// The peer a message is sealed to.
pub(crate) struct SealTarget<'a> {
    /// The peer's delivery destination: the address the pair is bound to.
    pub(crate) dest: Address,
    pub(crate) identity: &'a PublicIdentity,
    /// The peer's signed prekey from its bundle, if held.
    pub(crate) prekey: Option<&'a PeerPrekey>,
    /// TASK-798: the pair's mailbox address of today, when the two share a
    /// meeting secret (`Rendezvous::mailbox_to`). A carrying envelope is
    /// filed under it: when its direct Link gets no proof it goes to a
    /// storage node, which must not learn whose it is, and a hidden peer
    /// pulls only its mailboxes. The peer opens it over a direct Link as
    /// well: only its prekey does.
    pub(crate) mailbox: Option<Address>,
}

/// Seal `signed_lxmf` to `target` at `now` (unix seconds), starting an
/// outbound pair in `registry` when the message carries a new seed.
pub(crate) fn seal_for_peer(
    me: &PrivateIdentity,
    target: &SealTarget<'_>,
    registry: &mut PairRegistry,
    signed_lxmf: &[u8],
    now: u64,
) -> PeerSeal {
    let confirmed = registry
        .outbound_confirmed(&target.dest, now)
        .map(|pair| (pair.seed.clone(), pair.established_at));
    // TASK-348: a packet under the pair carries the LXMF without the
    // destination its header names; the receiver puts it back.
    let body = min_lxmf::opportunistic_body(signed_lxmf);
    if let Some((seed, established_at)) = &confirmed {
        if now.saturating_sub(*established_at) < PREKEY_ROTATION_PERIOD_SECS {
            let envelope = pair_envelope::seal(target.identity, seed, body);
            return PeerSeal::Packet(envelope, seed.clone());
        }
    }
    if let Some(envelope) = carry_pair(me, target, registry, signed_lxmf, now) {
        return PeerSeal::Envelope(envelope);
    }
    match confirmed {
        Some((seed, _)) => {
            let envelope = pair_envelope::seal(target.identity, &seed, body);
            PeerSeal::Packet(envelope, seed)
        }
        None => PeerSeal::NeedsBundle,
    }
}

/// Whether a message to `target` seals at `now` without waiting: under a
/// confirmed pair, or with a prekey fit to carry a new one. `false` is
/// [`PeerSeal::NeedsBundle`].
pub(crate) fn sealable(target: &SealTarget<'_>, registry: &PairRegistry, now: u64) -> bool {
    registry.outbound_confirmed(&target.dest, now).is_some() || carrier(target, now).is_some()
}

/// The peer's prekey and its encapsulation key, if fit to carry a pair at
/// `now`: present, long-lived enough, not epoch 0, well-formed.
fn carrier<'a>(
    target: &SealTarget<'a>,
    now: u64,
) -> Option<(&'a PeerPrekey, &'a [u8; MLKEM1024_EK_LEN])> {
    let prekey = target.prekey?;
    if !prekey_fits_pair(prekey.valid_until, now) {
        return None;
    }
    // Epoch 0 sits on the identity X25519 key; a slot's key is its own.
    if prekey.x25519_pub == target.identity.encryption_pub_bytes() {
        return None;
    }
    let mlkem_ek = prekey.mlkem_ek.as_slice().try_into().ok()?;
    Some((prekey, mlkem_ek))
}

/// Seal the message with a pair seed to the peer's prekey: the pending seed
/// if one is unconfirmed, else a new one recorded in `registry`. `None` when
/// no prekey is fit to carry a pair ([`carrier`]).
fn carry_pair(
    me: &PrivateIdentity,
    target: &SealTarget<'_>,
    registry: &mut PairRegistry,
    signed_lxmf: &[u8],
    now: u64,
) -> Option<Vec<u8>> {
    let (prekey, mlkem_ek) = carrier(target, now)?;
    let pending = registry
        .outbound_pending(&target.dest, now)
        .map(|pair| (pair.seed.clone(), pair.established_at));
    let (seed, established_at, is_new) = match pending {
        Some((seed, established_at)) => (seed, established_at, false),
        None => {
            let mut seed = Zeroizing::new([0u8; PAIR_SEED_LEN]);
            rand::rng().fill_bytes(seed.as_mut_slice());
            (seed, now, true)
        }
    };
    let body = encode_pair_body(me, &target.dest, established_at, &seed, signed_lxmf);
    let sealed = match target.mailbox {
        Some(mailbox) => {
            seal_mailbox_envelope(&mailbox, &prekey.x25519_pub, mlkem_ek, &body, false)
        }
        None => seal_offline_envelope(&target.dest, &prekey.x25519_pub, mlkem_ek, &body),
    };
    let envelope = match sealed {
        Ok(envelope) => envelope,
        Err(e) => {
            warn!(
                dest = %hex::encode(target.dest),
                error = %e,
                "TASK-170: carrying envelope not sealed"
            );
            return None;
        }
    };
    if is_new {
        registry.start_outbound(
            target.dest,
            OutboundPair {
                seed,
                established_at,
                expires_at: pair_expires_at(
                    established_at,
                    prekey_accept_until(prekey.valid_until),
                ),
                confirmed: false,
            },
        );
    }
    Some(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_crypto::pair_envelope::{self, pair_ack, PAIR_SEED_LEN};
    use min_ratchet::pair_registry::{OutboundPair, PAIR_EXPIRY_MARGIN_SECS};
    use min_ratchet::pair_secret::{
        classify_offline_body, pair_expires_at, prekey_accept_until, OfflineBody, PairTransfer,
        PAIR_LIFETIME_SECS, PAIR_MIN_LIFE_SECS,
    };
    use min_ratchet::pqxdh::{derive_static_mlkem_from_seed, OfflineDecapKey};
    use min_ratchet::prekey_rotation::{
        LegacyEpochZero, OfflinePrekeyStore, PREKEY_EPOCH_LEGACY, PREKEY_GRACE_SECS,
        PREKEY_ROTATION_PERIOD_SECS,
    };
    use zeroize::Zeroizing;

    const NOW: u64 = 1_800_000_000;
    const DEST: Address = [0xB0; ADDRESS_LEN];
    /// A prekey fresh at `NOW`.
    const VALID_UNTIL: u64 = NOW + PREKEY_ROTATION_PERIOD_SECS;

    struct Scene {
        alice: PrivateIdentity,
        bob: PrivateIdentity,
        bob_pub: PublicIdentity,
        bob_dk: OfflineDecapKey,
        bob_prekeys: OfflinePrekeyStore,
        prekey: PeerPrekey,
        registry: PairRegistry,
    }

    impl Scene {
        fn new() -> Self {
            let alice = PrivateIdentity::from_seeds([0xA1; 32], [0xA2; 32]);
            let bob = PrivateIdentity::from_seeds([0xB1; 32], [0xB2; 32]);
            let (bob_dk, _) = derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
            let bob_prekeys = OfflinePrekeyStore::new(NOW);
            let slot = bob_prekeys.current();
            let prekey = PeerPrekey {
                x25519_pub: slot.x25519_pub,
                mlkem_ek: slot.mlkem_ek.to_vec(),
                valid_until: VALID_UNTIL,
            };
            Scene {
                bob_pub: bob.public(),
                alice,
                bob,
                bob_dk,
                bob_prekeys,
                prekey,
                registry: PairRegistry::default(),
            }
        }

        fn seal(&mut self, prekey: Option<&PeerPrekey>, now: u64) -> PeerSeal {
            let target = SealTarget {
                dest: DEST,
                identity: &self.bob_pub,
                prekey,
                mailbox: None,
            };
            seal_for_peer(&self.alice, &target, &mut self.registry, &lxmf(), now)
        }

        /// [`sealable`] for `prekey`, then the seal it predicts.
        fn sealable_then_seal(&mut self, prekey: Option<&PeerPrekey>, now: u64) -> (bool, bool) {
            let target = SealTarget {
                dest: DEST,
                identity: &self.bob_pub,
                prekey,
                mailbox: None,
            };
            let predicted = sealable(&target, &self.registry, now);
            let sealed = !matches!(self.seal(prekey, now), PeerSeal::NeedsBundle);
            (predicted, sealed)
        }

        fn seal_fit(&mut self, now: u64) -> PeerSeal {
            let prekey = PeerPrekey {
                x25519_pub: self.prekey.x25519_pub,
                mlkem_ek: self.prekey.mlkem_ek.clone(),
                valid_until: self.prekey.valid_until,
            };
            self.seal(Some(&prekey), now)
        }

        /// Open a carrying envelope as Bob: the transfer and the message.
        fn open_carrying(&self, envelope: &[u8]) -> (PairTransfer, Vec<u8>) {
            let legacy = LegacyEpochZero {
                me: &self.bob,
                mlkem_dk: &self.bob_dk,
            };
            let opened = self
                .bob_prekeys
                .open_offline_envelope(legacy, envelope)
                .expect("the envelope opens under Bob's prekey");
            assert_ne!(opened.epoch, PREKEY_EPOCH_LEGACY, "a live slot opened it");
            assert_eq!(opened.dest_hash, DEST);
            match classify_offline_body(&DEST, &opened.body).expect("a known body") {
                OfflineBody::Pair {
                    transfer,
                    lxmf_wire,
                } => {
                    let wire = lxmf_wire.to_vec();
                    (transfer, wire)
                }
                OfflineBody::Plain(_) => panic!("expected a pair body"),
            }
        }

        /// Open a one-packet envelope as Bob, holding `seed`, and put back the
        /// destination its packet names, as the receiver does (TASK-348).
        fn open_packet(&self, packet: &[u8], seed: &[u8; PAIR_SEED_LEN]) -> Vec<u8> {
            let seed = *seed;
            let body = pair_envelope::open(&self.bob, packet, |_| Some(Zeroizing::new(seed)))
                .expect("the packet opens under the pair")
                .plaintext;
            min_lxmf::from_opportunistic(&DEST, &body)
        }

        fn confirm(&mut self, seed: &[u8; PAIR_SEED_LEN]) {
            assert!(self.registry.confirm_ack(&pair_ack(seed)).is_some());
        }
    }

    fn lxmf() -> Vec<u8> {
        let mut wire = DEST.to_vec();
        wire.extend_from_slice(b"source, signature and payload");
        wire
    }

    fn envelope(seal: PeerSeal) -> Vec<u8> {
        match seal {
            PeerSeal::Envelope(envelope) => envelope,
            PeerSeal::Packet(..) => panic!("expected an envelope, got a packet"),
            PeerSeal::NeedsBundle => panic!("expected an envelope, got NeedsBundle"),
        }
    }

    fn packet(seal: PeerSeal) -> Vec<u8> {
        match seal {
            PeerSeal::Packet(packet, _) => packet,
            PeerSeal::Envelope(_) => panic!("expected a packet, got an envelope"),
            PeerSeal::NeedsBundle => panic!("expected a packet, got NeedsBundle"),
        }
    }

    #[test]
    fn a_first_message_carries_a_new_pair_on_a_fit_prekey() {
        let mut scene = Scene::new();
        let sealed = envelope(scene.seal_fit(NOW));
        let (transfer, wire) = scene.open_carrying(&sealed);
        assert_eq!(wire, lxmf());
        assert_eq!(transfer.established_at, NOW);
        assert!(transfer.verify_binding(&scene.alice.public(), &DEST));
        let pending = scene
            .registry
            .outbound_pending(&DEST, NOW)
            .expect("the pair is started, unconfirmed");
        assert_eq!(*pending.seed, *transfer.pair_seed);
        assert_eq!(pending.established_at, NOW);
        assert_eq!(
            pending.expires_at,
            pair_expires_at(NOW, prekey_accept_until(VALID_UNTIL))
        );
    }

    #[test]
    fn a_pair_on_an_older_prekey_expires_with_its_slot() {
        let mut scene = Scene::new();
        scene.prekey.valid_until = VALID_UNTIL - 3 * 24 * 60 * 60;
        let accept_until = prekey_accept_until(scene.prekey.valid_until);
        assert!(
            accept_until < NOW + PAIR_LIFETIME_SECS,
            "the slot cuts the pair"
        );
        envelope(scene.seal_fit(NOW));
        let pending = scene
            .registry
            .outbound_pending(&DEST, NOW)
            .expect("started");
        assert_eq!(pending.expires_at, accept_until);
    }

    #[test]
    fn an_unconfirmed_seed_rides_every_carrying_envelope_until_the_ack() {
        let mut scene = Scene::new();
        let first = envelope(scene.seal_fit(NOW));
        let second = envelope(scene.seal_fit(NOW + 60));
        let (first, _) = scene.open_carrying(&first);
        let (second, _) = scene.open_carrying(&second);
        assert_eq!(*first.pair_seed, *second.pair_seed);
        assert_eq!(first.established_at, second.established_at);
    }

    #[test]
    fn a_confirmed_pair_seals_one_packet() {
        let mut scene = Scene::new();
        let sealed = envelope(scene.seal_fit(NOW));
        let (transfer, _) = scene.open_carrying(&sealed);
        scene.confirm(&transfer.pair_seed);
        let sealed = packet(scene.seal_fit(NOW + 60));
        assert_eq!(scene.open_packet(&sealed, &transfer.pair_seed), lxmf());
        // Without a prekey the confirmed pair seals just the same.
        let sealed = packet(scene.seal(None, NOW + 120));
        assert_eq!(scene.open_packet(&sealed, &transfer.pair_seed), lxmf());
    }

    #[test]
    fn a_pair_aged_past_t_starts_a_new_one_with_the_next_send() {
        let mut scene = Scene::new();
        let sealed = envelope(scene.seal_fit(NOW));
        let (old, _) = scene.open_carrying(&sealed);
        scene.confirm(&old.pair_seed);
        let aged = NOW + PREKEY_ROTATION_PERIOD_SECS;
        packet(scene.seal_fit(aged - 1));
        let sealed = envelope(scene.seal_fit(aged));
        let (new, wire) = scene.open_carrying(&sealed);
        assert_eq!(wire, lxmf());
        assert_ne!(*new.pair_seed, *old.pair_seed);
        assert_eq!(new.established_at, aged);
        // The old pair stays usable until the new one is confirmed.
        assert!(scene.registry.outbound_confirmed(&DEST, aged).is_some());
    }

    #[test]
    fn an_aged_pair_still_seals_when_no_prekey_fits() {
        let mut scene = Scene::new();
        let sealed = envelope(scene.seal_fit(NOW));
        let (old, _) = scene.open_carrying(&sealed);
        scene.confirm(&old.pair_seed);
        let aged = NOW + PREKEY_ROTATION_PERIOD_SECS;
        let sealed = packet(scene.seal(None, aged));
        assert_eq!(scene.open_packet(&sealed, &old.pair_seed), lxmf());
        assert!(scene.registry.outbound_pending(&DEST, aged).is_none());
    }

    #[test]
    fn without_a_fit_prekey_the_message_needs_the_bundle() {
        let mut scene = Scene::new();
        assert!(matches!(scene.seal(None, NOW), PeerSeal::NeedsBundle));
        // Too little life left on the prekey for a new pair.
        let stale = PeerPrekey {
            valid_until: NOW + PAIR_MIN_LIFE_SECS + PAIR_EXPIRY_MARGIN_SECS - PREKEY_GRACE_SECS,
            ..scene.prekey.clone()
        };
        assert!(matches!(
            scene.seal(Some(&stale), NOW),
            PeerSeal::NeedsBundle
        ));
        // A malformed encapsulation key carries nothing.
        let malformed = PeerPrekey {
            mlkem_ek: vec![0; 17],
            ..scene.prekey.clone()
        };
        assert!(matches!(
            scene.seal(Some(&malformed), NOW),
            PeerSeal::NeedsBundle
        ));
        assert!(scene.registry.outbound_pending(&DEST, NOW).is_none());
    }

    /// Epoch 0 is not an addressee (§3.2 step 1: B starts no pair from it). A
    /// prekey on the peer's identity X25519 key is epoch 0, however long it
    /// claims to live: an old record, or a seeded one.
    #[test]
    fn an_epoch_zero_prekey_never_carries_a_pair() {
        let mut scene = Scene::new();
        let (_, ek) = derive_static_mlkem_from_seed(&scene.bob.mlkem_derivation_seed());
        let epoch_zero = PeerPrekey {
            x25519_pub: scene.bob_pub.encryption_pub_bytes(),
            mlkem_ek: ek.to_vec(),
            valid_until: u64::MAX,
        };
        assert!(matches!(
            scene.seal(Some(&epoch_zero), NOW),
            PeerSeal::NeedsBundle
        ));
        assert!(scene.registry.outbound_pending(&DEST, NOW).is_none());
    }

    /// The queue releases a peer's messages on [`sealable`], so it must say
    /// what the funnel will do, case by case.
    #[test]
    fn sealable_predicts_the_funnel() {
        let mut scene = Scene::new();
        let (_, ek) = derive_static_mlkem_from_seed(&scene.bob.mlkem_derivation_seed());
        let unfit = [
            None,
            Some(PeerPrekey {
                valid_until: NOW + PAIR_MIN_LIFE_SECS + PAIR_EXPIRY_MARGIN_SECS - PREKEY_GRACE_SECS,
                ..scene.prekey.clone()
            }),
            Some(PeerPrekey {
                mlkem_ek: vec![0; 17],
                ..scene.prekey.clone()
            }),
            Some(PeerPrekey {
                x25519_pub: scene.bob_pub.encryption_pub_bytes(),
                mlkem_ek: ek.to_vec(),
                valid_until: u64::MAX,
            }),
        ];
        for (case, prekey) in unfit.iter().enumerate() {
            assert_eq!(
                scene.sealable_then_seal(prekey.as_ref(), NOW),
                (false, false),
                "case {case}"
            );
        }
        let fit = scene.prekey.clone();
        assert_eq!(scene.sealable_then_seal(Some(&fit), NOW), (true, true));
        let sealed = envelope(scene.seal_fit(NOW));
        let (pair, _) = scene.open_carrying(&sealed);
        scene.confirm(&pair.pair_seed);
        let aged = NOW + PREKEY_ROTATION_PERIOD_SECS;
        assert_eq!(
            scene.sealable_then_seal(None, aged),
            (true, true),
            "an aged pair"
        );
    }

    #[test]
    fn a_pending_pair_is_not_restarted_by_a_later_send() {
        let mut scene = Scene::new();
        scene.registry.start_outbound(
            DEST,
            OutboundPair {
                seed: Zeroizing::new([0x5A; PAIR_SEED_LEN]),
                established_at: NOW - 60,
                expires_at: NOW + 3600,
                confirmed: false,
            },
        );
        let sealed = envelope(scene.seal_fit(NOW));
        let (transfer, _) = scene.open_carrying(&sealed);
        assert_eq!(*transfer.pair_seed, [0x5A; PAIR_SEED_LEN]);
        assert_eq!(transfer.established_at, NOW - 60);
        // Once it expires, the next send starts a new pair.
        let sealed = envelope(scene.seal_fit(NOW + 3600));
        let (fresh, _) = scene.open_carrying(&sealed);
        assert_ne!(*fresh.pair_seed, [0x5A; PAIR_SEED_LEN]);
    }
}
