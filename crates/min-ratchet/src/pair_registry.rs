// SPDX-License-Identifier: Apache-2.0
//! Pair secrets held by this node, both directions
//! (`plans/pq-pair-envelope.md` §6, TASK-170 stage 1).
//!
//! Inbound pairs are the seeds peers transferred to us; outbound pairs are
//! the seeds we transferred to peers. The registry lives in memory and is
//! persisted as opaque bytes by `min_store` in a sealed sidecar, like the
//! prekey slots: a database backup must not carry secrets whose forward
//! secrecy is promised.
//!
//! Inbound caps: two pairs per sender (the newest by `established_at`),
//! [`INBOUND_PAIR_MAX`] in total, of which strangers hold at most
//! [`INBOUND_PAIR_STRANGER_MAX`]. A stranger over its share is refused; a
//! known sender over the total evicts the least recently used known pair,
//! whose sender recovers by a resend (§7.3).

use std::collections::HashMap;

use min_crypto::pair_envelope::{
    pair_ack_matches, pair_id, pair_seeds_equal, PAIR_ID_LEN, PAIR_SEED_LEN,
};
use min_identity::ADDRESS_LEN;
use thiserror::Error;
use zeroize::Zeroizing;

/// Inbound pairs kept in total.
pub const INBOUND_PAIR_MAX: usize = 4096;
/// Inbound pairs strangers may hold: a quarter of the total, as in TASK-201.
pub const INBOUND_PAIR_STRANGER_MAX: usize = INBOUND_PAIR_MAX / 4;
/// Inbound pairs kept per sender.
pub const INBOUND_PAIRS_PER_SENDER: usize = 2;
/// An outbound pair is used only while this far from its expiry.
pub const PAIR_EXPIRY_MARGIN_SECS: u64 = 24 * 60 * 60;
/// Serialised registry format.
pub const PAIR_REGISTRY_FORMAT_VER: u8 = 1;

type PairId = [u8; PAIR_ID_LEN];
type Address = [u8; ADDRESS_LEN];
type Seed = Zeroizing<[u8; PAIR_SEED_LEN]>;

/// A seed a peer transferred to us.
pub struct InboundPair {
    pub sender: Address,
    pub seed: Seed,
    pub established_at: u64,
    pub expires_at: u64,
    /// The sender was neither a contact nor a co-member when it arrived.
    pub stranger: bool,
    pub last_used: u64,
}

/// A seed we transferred to a peer.
pub struct OutboundPair {
    pub seed: Seed,
    pub established_at: u64,
    pub expires_at: u64,
    /// The peer acknowledged it (§3.3).
    pub confirmed: bool,
}

/// What [`PairRegistry::accept_inbound`] did with a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundOutcome {
    /// Stored as a new pair.
    Stored,
    /// Stored after evicting the least recently used known pair.
    StoredEvicting { evicted: PairId },
    /// The same seed is already stored: nothing changed, ack again.
    AlreadyKnown,
    /// Another seed already has this pair id: refused, no ack.
    Collision,
    /// The sender already has newer pairs: refused, no ack.
    Older,
    /// A stranger over its share, or the total full of strangers: refused.
    Full,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PairRegistryError {
    #[error("pair registry: unsupported format {got} (expected {PAIR_REGISTRY_FORMAT_VER})")]
    UnsupportedVersion { got: u8 },
    #[error("pair registry: malformed at byte {at}")]
    Malformed { at: usize },
}

/// Both directions of this node's pairs.
#[derive(Default)]
pub struct PairRegistry {
    inbound: HashMap<PairId, InboundPair>,
    outbound: HashMap<Address, Vec<OutboundPair>>,
}

const INBOUND_ENTRY_LEN: usize = ADDRESS_LEN + PAIR_SEED_LEN + 8 + 8 + 8 + 1;
const OUTBOUND_ENTRY_LEN: usize = ADDRESS_LEN + PAIR_SEED_LEN + 8 + 8 + 1;
const FLAG_SET: u8 = 1;

impl PairRegistry {
    /// Store a verified transfer (§3.2 step 7) under the caps above.
    pub fn accept_inbound(&mut self, pair: InboundPair) -> InboundOutcome {
        let id = pair_id(&pair.seed);
        if let Some(held) = self.inbound.get(&id) {
            return if pair_seeds_equal(&held.seed, &pair.seed) {
                InboundOutcome::AlreadyKnown
            } else {
                InboundOutcome::Collision
            };
        }

        let mut own: Vec<(u64, PairId)> = self
            .inbound
            .iter()
            .filter(|(_, held)| held.sender == pair.sender)
            .map(|(held_id, held)| (held.established_at, *held_id))
            .collect();
        let replaced = if own.len() >= INBOUND_PAIRS_PER_SENDER {
            own.sort_unstable();
            let (oldest_at, oldest) = own[0];
            if pair.established_at <= oldest_at {
                return InboundOutcome::Older;
            }
            Some(oldest)
        } else {
            None
        };

        let replaced_stranger = replaced.is_some_and(|r| self.inbound[&r].stranger);
        let strangers = self.inbound.values().filter(|held| held.stranger).count()
            - usize::from(replaced_stranger);
        if pair.stranger && strangers >= INBOUND_PAIR_STRANGER_MAX {
            return InboundOutcome::Full;
        }
        let total = self.inbound.len() - usize::from(replaced.is_some());
        let evicted = if total >= INBOUND_PAIR_MAX {
            if pair.stranger {
                return InboundOutcome::Full;
            }
            let lru = self
                .inbound
                .iter()
                .filter(|(held_id, held)| !held.stranger && Some(**held_id) != replaced)
                .min_by_key(|(held_id, held)| (held.last_used, **held_id))
                .map(|(held_id, _)| *held_id);
            match lru {
                Some(lru) => Some(lru),
                None => return InboundOutcome::Full,
            }
        } else {
            None
        };

        for gone in replaced.iter().chain(evicted.iter()) {
            self.inbound.remove(gone);
        }
        self.inbound.insert(id, pair);
        match evicted {
            Some(evicted) => InboundOutcome::StoredEvicting { evicted },
            None => InboundOutcome::Stored,
        }
    }

    /// Seed of an inbound pair, marking it used at `now`.
    pub fn inbound_seed(&mut self, id: &PairId, now: u64) -> Option<Seed> {
        let held = self.inbound.get_mut(id)?;
        held.last_used = held.last_used.max(now);
        Some(held.seed.clone())
    }

    /// Inbound pair by id, without marking it used.
    pub fn inbound(&self, id: &PairId) -> Option<&InboundPair> {
        self.inbound.get(id)
    }

    pub fn inbound_len(&self) -> usize {
        self.inbound.len()
    }

    /// Record a seed just transferred to `peer`, unconfirmed. An earlier
    /// unconfirmed seed is dropped: nothing was sealed under it, and an ack
    /// for it arriving later matches nothing.
    pub fn start_outbound(&mut self, peer: Address, pair: OutboundPair) {
        let pairs = self.outbound.entry(peer).or_default();
        pairs.retain(|held| held.confirmed);
        pairs.push(OutboundPair {
            confirmed: false,
            ..pair
        });
    }

    /// Confirm the outbound pair `ack` names; older pairs of the peer are
    /// erased. `false` when no pair of the peer matches.
    pub fn confirm_outbound(&mut self, peer: &Address, ack: &[u8]) -> bool {
        let Some(pairs) = self.outbound.get_mut(peer) else {
            return false;
        };
        let Some(at) = pairs
            .iter()
            .position(|held| pair_ack_matches(ack, &held.seed))
        else {
            return false;
        };
        pairs[at].confirmed = true;
        let confirmed_at = pairs[at].established_at;
        let mut index = 0;
        pairs.retain(|held| {
            let keep = index == at || held.established_at > confirmed_at;
            index += 1;
            keep
        });
        true
    }

    /// The newest confirmed pair to `peer` still usable at `now`.
    pub fn outbound_confirmed(&self, peer: &Address, now: u64) -> Option<&OutboundPair> {
        self.outbound
            .get(peer)?
            .iter()
            .filter(|held| {
                held.confirmed && now < held.expires_at.saturating_sub(PAIR_EXPIRY_MARGIN_SECS)
            })
            .max_by_key(|held| held.established_at)
    }

    /// The newest unconfirmed pair to `peer` not yet expired: its seed rides
    /// every transfer until the ack.
    pub fn outbound_pending(&self, peer: &Address, now: u64) -> Option<&OutboundPair> {
        self.outbound
            .get(peer)?
            .iter()
            .filter(|held| !held.confirmed && now < held.expires_at)
            .max_by_key(|held| held.established_at)
    }

    /// Erase every outbound pair to `peer` (a dead pair, §7.3).
    pub fn drop_outbound(&mut self, peer: &Address) {
        self.outbound.remove(peer);
    }

    /// Erase pairs expired at `now`, both directions.
    pub fn prune(&mut self, now: u64) {
        self.inbound.retain(|_, held| now < held.expires_at);
        self.outbound.retain(|_, pairs| {
            pairs.retain(|held| now < held.expires_at);
            !pairs.is_empty()
        });
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let n_out: usize = self.outbound.values().map(Vec::len).sum();
        // Sized up front: a reallocation would leave seed copies behind.
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + 4 + self.inbound.len() * INBOUND_ENTRY_LEN + 4 + n_out * OUTBOUND_ENTRY_LEN,
        ));
        out.push(PAIR_REGISTRY_FORMAT_VER);
        out.extend_from_slice(&count_bytes(self.inbound.len()));
        for held in self.inbound.values() {
            out.extend_from_slice(&held.sender);
            out.extend_from_slice(held.seed.as_slice());
            out.extend_from_slice(&held.established_at.to_be_bytes());
            out.extend_from_slice(&held.expires_at.to_be_bytes());
            out.extend_from_slice(&held.last_used.to_be_bytes());
            out.push(if held.stranger { FLAG_SET } else { 0 });
        }
        out.extend_from_slice(&count_bytes(n_out));
        for (peer, pairs) in &self.outbound {
            for held in pairs {
                out.extend_from_slice(peer);
                out.extend_from_slice(held.seed.as_slice());
                out.extend_from_slice(&held.established_at.to_be_bytes());
                out.extend_from_slice(&held.expires_at.to_be_bytes());
                out.push(if held.confirmed { FLAG_SET } else { 0 });
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairRegistryError> {
        let mut reader = Reader { bytes, at: 0 };
        let ver = reader.byte()?;
        if ver != PAIR_REGISTRY_FORMAT_VER {
            return Err(PairRegistryError::UnsupportedVersion { got: ver });
        }
        let mut registry = Self::default();

        let n_in = reader.count(INBOUND_ENTRY_LEN)?;
        for _ in 0..n_in {
            let at = reader.at;
            let pair = InboundPair {
                sender: reader.array()?,
                seed: Zeroizing::new(reader.array()?),
                established_at: reader.u64()?,
                expires_at: reader.u64()?,
                last_used: reader.u64()?,
                stranger: reader.flag()?,
            };
            if registry.inbound.insert(pair_id(&pair.seed), pair).is_some() {
                return Err(PairRegistryError::Malformed { at });
            }
        }

        let n_out = reader.count(OUTBOUND_ENTRY_LEN)?;
        for _ in 0..n_out {
            let peer: Address = reader.array()?;
            let pair = OutboundPair {
                seed: Zeroizing::new(reader.array()?),
                established_at: reader.u64()?,
                expires_at: reader.u64()?,
                confirmed: reader.flag()?,
            };
            registry.outbound.entry(peer).or_default().push(pair);
        }

        if reader.at != bytes.len() {
            return Err(PairRegistryError::Malformed { at: reader.at });
        }
        Ok(registry)
    }
}

/// Entry counts are u32 on disk; the caps keep them far below that.
fn count_bytes(count: usize) -> [u8; 4] {
    u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes()
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, len: usize) -> Result<&[u8], PairRegistryError> {
        let malformed = PairRegistryError::Malformed { at: self.at };
        let end = self.at.checked_add(len).ok_or(malformed.clone())?;
        let taken = self.bytes.get(self.at..end).ok_or(malformed)?;
        self.at = end;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PairRegistryError> {
        let at = self.at;
        self.take(N)?
            .try_into()
            .map_err(|_| PairRegistryError::Malformed { at })
    }

    fn byte(&mut self) -> Result<u8, PairRegistryError> {
        Ok(self.array::<1>()?[0])
    }

    fn u64(&mut self) -> Result<u64, PairRegistryError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn flag(&mut self) -> Result<bool, PairRegistryError> {
        let at = self.at;
        match self.byte()? {
            0 => Ok(false),
            FLAG_SET => Ok(true),
            _ => Err(PairRegistryError::Malformed { at }),
        }
    }

    /// A count of `entry_len`-byte entries, refused before any allocation
    /// when the remaining bytes cannot hold them.
    fn count(&mut self, entry_len: usize) -> Result<usize, PairRegistryError> {
        let at = self.at;
        let count = u32::from_be_bytes(self.array()?) as usize;
        let remaining = self.bytes.len() - self.at;
        match count.checked_mul(entry_len) {
            Some(need) if need <= remaining => Ok(count),
            _ => Err(PairRegistryError::Malformed { at }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_crypto::pair_envelope::pair_ack;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    fn seed(n: u32) -> Seed {
        let mut s = [0u8; PAIR_SEED_LEN];
        s[..4].copy_from_slice(&n.to_be_bytes());
        s[4] = 0xA5;
        Zeroizing::new(s)
    }

    fn addr(n: u32) -> Address {
        let mut a = [0x11u8; ADDRESS_LEN];
        a[..4].copy_from_slice(&n.to_be_bytes());
        a
    }

    fn inbound(sender: u32, n: u32, established_at: u64, stranger: bool) -> InboundPair {
        InboundPair {
            sender: addr(sender),
            seed: seed(n),
            established_at,
            expires_at: established_at + 21 * DAY,
            stranger,
            last_used: established_at,
        }
    }

    fn outbound(n: u32, established_at: u64) -> OutboundPair {
        OutboundPair {
            seed: seed(n),
            established_at,
            expires_at: established_at + 21 * DAY,
            confirmed: false,
        }
    }

    #[test]
    fn inbound_is_stored_found_by_id_and_touched() {
        let mut reg = PairRegistry::default();
        assert_eq!(
            reg.accept_inbound(inbound(1, 1, NOW, false)),
            InboundOutcome::Stored
        );
        let id = pair_id(&seed(1));
        assert_eq!(*reg.inbound_seed(&id, NOW + 50).unwrap(), *seed(1));
        assert_eq!(reg.inbound(&id).unwrap().last_used, NOW + 50);
        assert!(reg.inbound_seed(&pair_id(&seed(2)), NOW).is_none());
    }

    #[test]
    fn a_repeated_transfer_changes_nothing_and_a_collision_is_refused() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, false));
        let mut again = inbound(1, 1, NOW + 100, false);
        again.expires_at = NOW + 99 * DAY;
        assert_eq!(reg.accept_inbound(again), InboundOutcome::AlreadyKnown);
        let id = pair_id(&seed(1));
        assert_eq!(
            reg.inbound(&id).unwrap().expires_at,
            NOW + 21 * DAY,
            "not extended"
        );
        assert_eq!(reg.inbound(&id).unwrap().established_at, NOW);

        // Same id, other seed: a 64-bit id collision cannot be found by
        // search here, so plant another seed under the id directly.
        reg.inbound.insert(id, inbound(3, 3, NOW, false));
        assert_eq!(
            reg.accept_inbound(inbound(1, 1, NOW, false)),
            InboundOutcome::Collision
        );
        assert_eq!(
            *reg.inbound(&id).unwrap().seed,
            *seed(3),
            "planted seed kept"
        );
    }

    #[test]
    fn a_sender_keeps_its_two_newest_pairs() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, false));
        reg.accept_inbound(inbound(1, 2, NOW + 10, false));
        assert_eq!(
            reg.accept_inbound(inbound(1, 3, NOW - 5, false)),
            InboundOutcome::Older
        );
        assert_eq!(
            reg.accept_inbound(inbound(1, 4, NOW + 20, false)),
            InboundOutcome::Stored
        );
        assert_eq!(reg.inbound_len(), 2);
        assert!(reg.inbound(&pair_id(&seed(1))).is_none(), "oldest replaced");
        assert!(reg.inbound(&pair_id(&seed(2))).is_some());
        assert!(reg.inbound(&pair_id(&seed(4))).is_some());
    }

    #[test]
    fn strangers_are_refused_over_their_share_and_never_evict() {
        let mut reg = PairRegistry::default();
        // Sender 0 holds two pairs, senders 1.. one each: the share is full.
        assert_eq!(
            reg.accept_inbound(inbound(0, 90_000, NOW, true)),
            InboundOutcome::Stored
        );
        for n in 0..INBOUND_PAIR_STRANGER_MAX as u32 - 1 {
            assert_eq!(
                reg.accept_inbound(inbound(n, n, NOW + 1, true)),
                InboundOutcome::Stored
            );
        }
        let next = INBOUND_PAIR_STRANGER_MAX as u32;
        assert_eq!(
            reg.accept_inbound(inbound(next, next, NOW, true)),
            InboundOutcome::Full
        );
        // A stranger's second pair grows the share as well.
        assert_eq!(
            reg.accept_inbound(inbound(1, 90_001, NOW + 2, true)),
            InboundOutcome::Full
        );
        // A known sender still gets in.
        assert_eq!(
            reg.accept_inbound(inbound(next + 1, next + 1, NOW, false)),
            InboundOutcome::Stored
        );
        // A stranger replacing its own oldest pair does not grow the share.
        assert_eq!(
            reg.accept_inbound(inbound(0, 90_002, NOW + 2, true)),
            InboundOutcome::Stored
        );
        assert!(
            reg.inbound(&pair_id(&seed(90_000))).is_none(),
            "oldest replaced"
        );
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_STRANGER_MAX + 1);
    }

    #[test]
    fn a_known_sender_over_the_total_evicts_the_least_recently_used_known_pair() {
        let mut reg = PairRegistry::default();
        let strangers = INBOUND_PAIR_STRANGER_MAX as u32;
        for n in 0..strangers {
            reg.accept_inbound(inbound(n, n, NOW, true));
        }
        for n in strangers..INBOUND_PAIR_MAX as u32 {
            reg.accept_inbound(inbound(n, n, NOW, false));
        }
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
        // Every known pair used later than the one of sender `strangers + 7`.
        for n in strangers..INBOUND_PAIR_MAX as u32 {
            if n != strangers + 7 {
                reg.inbound_seed(&pair_id(&seed(n)), NOW + 100);
            }
        }
        let full = INBOUND_PAIR_MAX as u32;
        assert_eq!(
            reg.accept_inbound(inbound(full, full, NOW, false)),
            InboundOutcome::StoredEvicting {
                evicted: pair_id(&seed(strangers + 7))
            }
        );
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
        // A stranger does not evict even with the total full.
        assert_eq!(
            reg.accept_inbound(inbound(full + 1, full + 1, NOW, true)),
            InboundOutcome::Full
        );
    }

    #[test]
    fn outbound_pending_then_confirmed_by_its_ack_erases_older_pairs() {
        let mut reg = PairRegistry::default();
        let peer = addr(9);
        reg.start_outbound(peer, outbound(1, NOW));
        reg.confirm_outbound(&peer, &pair_ack(&seed(1)));
        reg.start_outbound(peer, outbound(2, NOW + 10));
        assert_eq!(
            *reg.outbound_confirmed(&peer, NOW + 20).unwrap().seed,
            *seed(1)
        );
        assert_eq!(
            *reg.outbound_pending(&peer, NOW + 20).unwrap().seed,
            *seed(2)
        );

        assert!(
            !reg.confirm_outbound(&peer, &pair_ack(&seed(3))),
            "foreign ack"
        );
        assert!(
            !reg.confirm_outbound(&addr(8), &pair_ack(&seed(2))),
            "other peer"
        );
        assert!(reg.confirm_outbound(&peer, &pair_ack(&seed(2))));
        assert_eq!(
            *reg.outbound_confirmed(&peer, NOW + 20).unwrap().seed,
            *seed(2)
        );
        assert!(reg.outbound_pending(&peer, NOW + 20).is_none());
        assert_eq!(reg.outbound[&peer].len(), 1, "older seed erased");
    }

    #[test]
    fn outbound_is_not_used_within_the_expiry_margin() {
        let mut reg = PairRegistry::default();
        let peer = addr(9);
        reg.start_outbound(peer, outbound(1, NOW));
        reg.confirm_outbound(&peer, &pair_ack(&seed(1)));
        let expires = NOW + 21 * DAY;
        assert!(reg
            .outbound_confirmed(&peer, expires - PAIR_EXPIRY_MARGIN_SECS - 1)
            .is_some());
        assert!(reg
            .outbound_confirmed(&peer, expires - PAIR_EXPIRY_MARGIN_SECS)
            .is_none());
        reg.drop_outbound(&peer);
        assert!(reg.outbound_confirmed(&peer, NOW).is_none());
    }

    #[test]
    fn prune_erases_expired_pairs_in_both_directions() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, false));
        let mut short = inbound(2, 2, NOW, false);
        short.expires_at = NOW + 5;
        reg.accept_inbound(short);
        let peer = addr(9);
        let mut gone = outbound(3, NOW);
        gone.expires_at = NOW + 5;
        reg.start_outbound(peer, gone);
        reg.start_outbound(addr(10), outbound(4, NOW));

        reg.prune(NOW + 5);
        assert_eq!(reg.inbound_len(), 1);
        assert!(reg.inbound(&pair_id(&seed(1))).is_some());
        assert!(
            !reg.outbound.contains_key(&peer),
            "empty peer entry removed"
        );
        assert!(reg.outbound.contains_key(&addr(10)));
    }

    #[test]
    fn roundtrip_keeps_every_field() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, true));
        reg.accept_inbound(inbound(2, 2, NOW + 3, false));
        reg.inbound_seed(&pair_id(&seed(2)), NOW + 77);
        reg.start_outbound(addr(9), outbound(3, NOW));
        reg.confirm_outbound(&addr(9), &pair_ack(&seed(3)));
        reg.start_outbound(addr(9), outbound(4, NOW + 1));

        let back = PairRegistry::from_bytes(&reg.to_bytes()).unwrap();
        assert_eq!(back.inbound_len(), 2);
        for (id, pair) in &reg.inbound {
            let got = back.inbound(id).unwrap();
            assert!(pair_seeds_equal(&got.seed, &pair.seed));
            assert_eq!(
                (
                    got.sender,
                    got.established_at,
                    got.expires_at,
                    got.stranger,
                    got.last_used
                ),
                (
                    pair.sender,
                    pair.established_at,
                    pair.expires_at,
                    pair.stranger,
                    pair.last_used
                )
            );
        }
        let pairs = &back.outbound[&addr(9)];
        assert_eq!(pairs.len(), 2);
        assert_eq!(
            pairs
                .iter()
                .map(|p| (p.confirmed, p.established_at, p.expires_at, *p.seed))
                .collect::<Vec<_>>(),
            reg.outbound[&addr(9)]
                .iter()
                .map(|p| (p.confirmed, p.established_at, p.expires_at, *p.seed))
                .collect::<Vec<_>>()
        );
        assert!(PairRegistry::from_bytes(&PairRegistry::default().to_bytes()).is_ok());
    }

    #[test]
    fn malformed_bytes_are_refused() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, false));
        reg.start_outbound(addr(9), outbound(3, NOW));
        let good = reg.to_bytes();
        assert_eq!(
            PairRegistry::from_bytes(&[]).err(),
            Some(PairRegistryError::Malformed { at: 0 })
        );
        let mut v2 = good.to_vec();
        v2[0] = 2;
        assert_eq!(
            PairRegistry::from_bytes(&v2).err(),
            Some(PairRegistryError::UnsupportedVersion { got: 2 })
        );
        for cut in 1..good.len() {
            assert!(
                PairRegistry::from_bytes(&good[..cut]).is_err(),
                "cut at {cut}"
            );
        }
        let mut long = good.to_vec();
        long.push(0);
        assert!(PairRegistry::from_bytes(&long).is_err(), "trailing byte");
        // A count that promises more entries than the bytes hold.
        let mut huge = vec![PAIR_REGISTRY_FORMAT_VER];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(PairRegistry::from_bytes(&huge).is_err());
    }
}
