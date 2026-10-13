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
//! [`INBOUND_PAIR_STRANGER_MAX`]. Over the total a sender evicts by its
//! [`SenderTrust`]: a stranger never, a co-member only the least recently
//! used co-member pair idle for [`PAIR_EVICT_IDLE_SECS`] and at most
//! [`PAIR_EVICT_PER_WINDOW`] times per window, a contact a co-member pair first and a contact pair only when no
//! co-member pair is left. An evicted sender recovers by a resend (§7.3).

use std::collections::HashMap;

use min_crypto::pair_envelope::{
    pair_ack, pair_ack_matches, pair_alive_matches, pair_id, pair_seeds_equal, PAIR_ACK_LEN,
    PAIR_ID_LEN, PAIR_SEED_LEN,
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
/// Evictions co-members may cause per [`PAIR_EVICT_WINDOW_SECS`]: joining a
/// large group must not let its members sweep the registry in a minute.
pub const PAIR_EVICT_PER_WINDOW: usize = 64;
/// Length of the co-member eviction window, in seconds.
pub const PAIR_EVICT_WINDOW_SECS: u64 = 10 * 60;
/// A co-member evicts only a pair unused this long: a sybil inside the
/// window's budget still cannot sweep active pairs.
pub const PAIR_EVICT_IDLE_SECS: u64 = 24 * 60 * 60;
/// A use moving `last_used` further than this from its written value marks
/// the registry dirty: a restart must not make an active pair look idle,
/// and a write per use would cost a sealed sidecar per message.
pub const PAIR_LAST_USED_WRITE_SECS: u64 = PAIR_EVICT_IDLE_SECS / 4;
/// Serialised registry format.
pub const PAIR_REGISTRY_FORMAT_VER: u8 = 2;

type PairId = [u8; PAIR_ID_LEN];
type Address = [u8; ADDRESS_LEN];
type Seed = Zeroizing<[u8; PAIR_SEED_LEN]>;

/// How much this node trusts the sender of an inbound pair (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderTrust {
    /// Neither a contact nor a member of a shared group.
    Stranger,
    /// A member of a group this node is in.
    CoMember,
    /// A contact of this node.
    Contact,
}

impl SenderTrust {
    fn to_byte(self) -> u8 {
        match self {
            Self::Stranger => 0,
            Self::CoMember => 1,
            Self::Contact => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Stranger),
            1 => Some(Self::CoMember),
            2 => Some(Self::Contact),
            _ => None,
        }
    }
}

/// A seed a peer transferred to us.
pub struct InboundPair {
    /// Address of the peer that transferred the seed.
    pub sender: Address,
    /// The pair seed itself; its pair id is derived from it.
    pub seed: Seed,
    /// When the sender established the pair, Unix seconds, as its transfer
    /// states; the newest per sender wins.
    pub established_at: u64,
    /// When the pair stops being usable, Unix seconds.
    pub expires_at: u64,
    /// The sender's trust, deciding its share and what it may evict.
    pub trust: SenderTrust,
    /// Last time the pair was stored or used, Unix seconds; least recently
    /// used goes first on eviction.
    pub last_used: u64,
}

/// A seed we transferred to a peer.
pub struct OutboundPair {
    /// The pair seed transferred to the peer.
    pub seed: Seed,
    /// When this node established the pair, Unix seconds.
    pub established_at: u64,
    /// When the pair stops being usable, Unix seconds.
    pub expires_at: u64,
    /// The peer acknowledged it (§3.3).
    pub confirmed: bool,
}

/// What [`PairRegistry::accept_inbound`] did with a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundOutcome {
    /// Stored as a new pair.
    Stored,
    /// Stored after evicting the least recently used pair the sender's
    /// trust may evict.
    StoredEvicting {
        /// Pair id of the evicted pair.
        evicted: PairId,
        /// Trust of the evicted pair's sender.
        trust: SenderTrust,
    },
    /// The same seed is already stored: nothing changed, ack again.
    AlreadyKnown,
    /// Another seed already has this pair id: refused, no ack.
    Collision,
    /// The sender already has newer pairs: refused, no ack.
    Older,
    /// A stranger over its share, or the total full with nothing this
    /// sender may evict, or the co-member eviction budget spent: refused.
    Full,
}

/// Why [`PairRegistry::from_bytes`] refused the serialised registry.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PairRegistryError {
    /// The format byte is not [`PAIR_REGISTRY_FORMAT_VER`].
    #[error("pair registry: unsupported format {got} (expected {PAIR_REGISTRY_FORMAT_VER})")]
    UnsupportedVersion {
        /// The format byte read.
        got: u8,
    },
    /// The bytes are truncated, carry trailing bytes, a bad flag or trust
    /// byte, a count the rest cannot hold, or a duplicate inbound pair.
    #[error("pair registry: malformed at byte {at}")]
    Malformed {
        /// Offset of the entry or field that failed.
        at: usize,
    },
}

/// Both directions of this node's pairs.
#[derive(Default)]
pub struct PairRegistry {
    inbound: HashMap<PairId, InboundPair>,
    outbound: HashMap<Address, Vec<OutboundPair>>,
    /// Kept in memory only: a restart grants a fresh budget.
    co_member_evictions: EvictionWindow,
    /// `last_used` of each inbound pair as last read or marked for write.
    last_used_written: HashMap<PairId, u64>,
    dirty: bool,
}

/// Evictions counted in the current window.
#[derive(Default)]
struct EvictionWindow {
    start: u64,
    count: usize,
}

impl EvictionWindow {
    /// Count one eviction at `now`; `false` when the window's budget is
    /// spent. A clock stepping back opens a new window.
    fn charge(&mut self, now: u64) -> bool {
        if now < self.start || now >= self.start.saturating_add(PAIR_EVICT_WINDOW_SECS) {
            self.start = now;
            self.count = 0;
        }
        if self.count >= PAIR_EVICT_PER_WINDOW {
            return false;
        }
        self.count += 1;
        true
    }
}

const INBOUND_ENTRY_LEN: usize = ADDRESS_LEN + PAIR_SEED_LEN + 8 + 8 + 8 + 1;
const OUTBOUND_ENTRY_LEN: usize = ADDRESS_LEN + PAIR_SEED_LEN + 8 + 8 + 1;
const FLAG_SET: u8 = 1;

impl PairRegistry {
    /// Store a verified transfer (§3.2 step 7) at `now` under the caps
    /// above.
    pub fn accept_inbound(&mut self, pair: InboundPair, now: u64) -> InboundOutcome {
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

        let is_stranger = |held: &InboundPair| held.trust == SenderTrust::Stranger;
        let replaced_stranger = replaced.is_some_and(|r| is_stranger(&self.inbound[&r]));
        let strangers = self
            .inbound
            .values()
            .filter(|held| is_stranger(held))
            .count()
            - usize::from(replaced_stranger);
        if is_stranger(&pair) && strangers >= INBOUND_PAIR_STRANGER_MAX {
            return InboundOutcome::Full;
        }
        let total = self.inbound.len() - usize::from(replaced.is_some());
        let evicted = if total >= INBOUND_PAIR_MAX {
            match self.eviction_victim(pair.trust, replaced, now) {
                Some(victim) => Some(victim),
                None => return InboundOutcome::Full,
            }
        } else {
            None
        };

        let evicted = evicted.map(|victim| (victim, self.inbound[&victim].trust));
        for gone in replaced
            .iter()
            .chain(evicted.iter().map(|(victim, _)| victim))
        {
            self.inbound.remove(gone);
            self.last_used_written.remove(gone);
        }
        self.last_used_written.insert(id, pair.last_used);
        self.inbound.insert(id, pair);
        self.dirty = true;
        match evicted {
            Some((evicted, trust)) => InboundOutcome::StoredEvicting { evicted, trust },
            None => InboundOutcome::Stored,
        }
    }

    /// The pair a sender of `trust` may evict, `spared` aside; a co-member
    /// eviction is charged to the window.
    fn eviction_victim(
        &mut self,
        trust: SenderTrust,
        spared: Option<PairId>,
        now: u64,
    ) -> Option<PairId> {
        let tiers: &[SenderTrust] = match trust {
            SenderTrust::Stranger => return None,
            SenderTrust::CoMember => &[SenderTrust::CoMember],
            SenderTrust::Contact => &[SenderTrust::CoMember, SenderTrust::Contact],
        };
        let evictable = |held: &InboundPair| {
            trust != SenderTrust::CoMember
                || now.saturating_sub(held.last_used) >= PAIR_EVICT_IDLE_SECS
        };
        let victim = tiers.iter().find_map(|tier| {
            self.inbound
                .iter()
                .filter(|(held_id, held)| {
                    held.trust == *tier && Some(**held_id) != spared && evictable(held)
                })
                .min_by_key(|(held_id, held)| (held.last_used, **held_id))
                .map(|(held_id, _)| *held_id)
        })?;
        if trust == SenderTrust::CoMember && !self.co_member_evictions.charge(now) {
            return None;
        }
        Some(victim)
    }

    /// Set the trust of every inbound pair of `sender`: it became a contact,
    /// joined or left a shared group. Shares are enforced on arrival only.
    pub fn reclassify(&mut self, sender: &Address, trust: SenderTrust) {
        for held in self.inbound.values_mut() {
            if held.sender == *sender && held.trust != trust {
                held.trust = trust;
                self.dirty = true;
            }
        }
    }

    /// Trust of `sender` as its newest inbound pair records it; `None`
    /// without an inbound pair.
    pub fn sender_trust(&self, sender: &Address) -> Option<SenderTrust> {
        self.inbound
            .values()
            .filter(|held| held.sender == *sender)
            .max_by_key(|held| held.established_at)
            .map(|held| held.trust)
    }

    /// The acks of every inbound pair of `sender` still live at `now`, for a
    /// repeat over a Link the sender raised (§7.3). An ack is not a use.
    pub fn inbound_acks_of(&self, sender: &Address, now: u64) -> Vec<[u8; PAIR_ACK_LEN]> {
        self.inbound
            .values()
            .filter(|held| held.sender == *sender && held.expires_at > now)
            .map(|held| pair_ack(&held.seed))
            .collect()
    }

    /// Seed of an inbound pair, marking it used at `now`; the registry turns
    /// dirty once `last_used` moves past [`PAIR_LAST_USED_WRITE_SECS`] from
    /// its written value.
    pub fn inbound_seed(&mut self, id: &PairId, now: u64) -> Option<Seed> {
        let held = self.inbound.get_mut(id)?;
        held.last_used = held.last_used.max(now);
        let written = self.last_used_written.entry(*id).or_insert(0);
        if held.last_used.saturating_sub(*written) > PAIR_LAST_USED_WRITE_SECS {
            *written = held.last_used;
            self.dirty = true;
        }
        Some(held.seed.clone())
    }

    /// Whether a change since the last call needs the registry written; the
    /// caller that gets `true` writes [`Self::to_bytes`].
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// Whether a change waits to be written, without taking the mark.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Merge `newer`, the pairs a node booted with a locked store kept in
    /// memory, into the pairs read from disk at unlock. Inbound transfers go
    /// through the caps of [`Self::accept_inbound`]; outbound pairs keep the
    /// rules of [`Self::start_outbound`] and [`Self::confirm_outbound`].
    pub fn absorb(&mut self, newer: PairRegistry, now: u64) {
        let PairRegistry {
            inbound, outbound, ..
        } = newer;
        for pair in inbound.into_values() {
            self.accept_inbound(pair, now);
        }
        for (peer, mut pairs) in outbound {
            pairs.sort_by_key(|held| held.established_at);
            for pair in pairs {
                let held = self.outbound.entry(peer).or_default();
                if pair.confirmed {
                    held.retain(|older| older.established_at > pair.established_at);
                } else {
                    held.retain(|older| older.confirmed);
                }
                held.push(pair);
            }
            self.dirty = true;
        }
    }

    /// Hand the mark back after a failed write: the shadow of written
    /// `last_used` values already moved, so the next write must carry them.
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Inbound pair by id, without marking it used.
    pub fn inbound(&self, id: &PairId) -> Option<&InboundPair> {
        self.inbound.get(id)
    }

    /// Number of inbound pairs held.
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
        self.dirty = true;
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
        self.dirty = true;
        true
    }

    /// Confirm the outbound pair `ack` names, whoever relayed it (§3.3): the
    /// ack proves the seed, not the path. The peer it confirmed, or `None`.
    pub fn confirm_ack(&mut self, ack: &[u8]) -> Option<Address> {
        if ack.len() != PAIR_ACK_LEN {
            return None;
        }
        let peer = self.outbound.iter().find_map(|(peer, pairs)| {
            pairs
                .iter()
                .any(|held| {
                    pair_id(&held.seed)[..] == ack[..PAIR_ID_LEN]
                        && pair_ack_matches(ack, &held.seed)
                })
                .then_some(*peer)
        })?;
        self.confirm_outbound(&peer, ack).then_some(peer)
    }

    /// TASK-236: the peer and the SPK a receipt from B names — B opened a
    /// transfer under an outbound pair on that SPK but took no pair. The
    /// SPK is one of `spks_of(peer)`, the ones the transfers went on.
    /// Confirms nothing.
    pub fn alive_spk(
        &self,
        receipt: &[u8],
        spks_of: impl Fn(&Address) -> Vec<[u8; 32]>,
    ) -> Option<(Address, [u8; 32])> {
        if receipt.len() != PAIR_ACK_LEN {
            return None;
        }
        self.outbound.iter().find_map(|(peer, pairs)| {
            let held = pairs
                .iter()
                .find(|held| pair_id(&held.seed)[..] == receipt[..PAIR_ID_LEN])?;
            let spk = spks_of(peer)
                .into_iter()
                .find(|spk| pair_alive_matches(receipt, &held.seed, spk))?;
            Some((*peer, spk))
        })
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
        if self.outbound.remove(peer).is_some() {
            self.dirty = true;
        }
    }

    /// Erase pairs expired at `now`, both directions.
    pub fn prune(&mut self, now: u64) {
        let before = (self.inbound.len(), self.outbound_len());
        self.inbound.retain(|_, held| now < held.expires_at);
        let inbound = &self.inbound;
        self.last_used_written
            .retain(|id, _| inbound.contains_key(id));
        self.outbound.retain(|_, pairs| {
            pairs.retain(|held| now < held.expires_at);
            !pairs.is_empty()
        });
        if (self.inbound.len(), self.outbound_len()) != before {
            self.dirty = true;
        }
    }

    fn outbound_len(&self) -> usize {
        self.outbound.values().map(Vec::len).sum()
    }

    /// Serialise both directions in format [`PAIR_REGISTRY_FORMAT_VER`];
    /// the buffer zeroes on drop, since it carries the seeds.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let n_out = self.outbound_len();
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
            out.push(held.trust.to_byte());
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

    /// Read a registry written by [`Self::to_bytes`]; the eviction budget
    /// starts fresh and the registry is not dirty.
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
                trust: reader.trust()?,
            };
            let id = pair_id(&pair.seed);
            registry.last_used_written.insert(id, pair.last_used);
            if registry.inbound.insert(id, pair).is_some() {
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

    fn trust(&mut self) -> Result<SenderTrust, PairRegistryError> {
        let at = self.at;
        SenderTrust::from_byte(self.byte()?).ok_or(PairRegistryError::Malformed { at })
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
mod tests;
