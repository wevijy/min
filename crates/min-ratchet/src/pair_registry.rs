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
mod tests {
    use super::*;
    use min_crypto::pair_envelope::{pair_alive, PAIR_ACK_LEN};

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;
    /// Past [`PAIR_EVICT_IDLE_SECS`] for every pair filled at `NOW`.
    const LATER: u64 = NOW + 2 * DAY;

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

    const STRANGER: SenderTrust = SenderTrust::Stranger;
    const CO: SenderTrust = SenderTrust::CoMember;
    const CONTACT: SenderTrust = SenderTrust::Contact;

    fn inbound(sender: u32, n: u32, established_at: u64, trust: SenderTrust) -> InboundPair {
        InboundPair {
            sender: addr(sender),
            seed: seed(n),
            established_at,
            expires_at: established_at + 21 * DAY,
            trust,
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
    fn an_ack_from_any_sender_confirms_the_pair_it_names() {
        let mut reg = PairRegistry::default();
        reg.start_outbound(addr(1), outbound(1, NOW));
        reg.start_outbound(addr(2), outbound(2, NOW));
        reg.take_dirty();
        assert_eq!(reg.confirm_ack(&pair_ack(&seed(2))), Some(addr(2)));
        assert!(reg.take_dirty());
        assert!(reg.outbound_confirmed(&addr(2), NOW).is_some());
        assert!(reg.outbound_confirmed(&addr(1), NOW).is_none());
        // A forged tag under a known pair id, a short ack, an unknown pair.
        let mut forged = pair_ack(&seed(1));
        forged[PAIR_ACK_LEN - 1] ^= 1;
        assert_eq!(reg.confirm_ack(&forged), None);
        assert_eq!(
            reg.confirm_ack(&pair_ack(&seed(1))[..PAIR_ACK_LEN - 1]),
            None
        );
        assert_eq!(reg.confirm_ack(&pair_ack(&seed(3))), None);
        assert!(reg.outbound_confirmed(&addr(1), NOW).is_none());
        assert!(!reg.take_dirty());
    }

    /// TASK-236: a receipt names the peer and the SPK it opened on, among
    /// the candidates the caller gives; it confirms nothing.
    #[test]
    fn a_receipt_names_its_peer_and_spk_and_confirms_nothing() {
        const SPK: [u8; 32] = [0x51; 32];
        const OTHER_SPK: [u8; 32] = [0x52; 32];
        let mut reg = PairRegistry::default();
        reg.start_outbound(addr(1), outbound(1, NOW));
        reg.start_outbound(addr(2), outbound(2, NOW));
        reg.take_dirty();
        let spks = |peer: &Address| {
            if *peer == addr(2) {
                vec![OTHER_SPK, SPK]
            } else {
                Vec::new()
            }
        };
        let receipt = pair_alive(&seed(2), &SPK);
        assert_eq!(reg.alive_spk(&receipt, spks), Some((addr(2), SPK)));
        assert!(reg.outbound_confirmed(&addr(2), NOW).is_none());
        assert!(!reg.take_dirty());
        assert_eq!(
            reg.alive_spk(&pair_alive(&seed(2), &[0x53; 32]), spks),
            None
        );
        assert_eq!(reg.alive_spk(&pair_alive(&seed(1), &SPK), spks), None);
        assert_eq!(reg.alive_spk(&pair_ack(&seed(2)), spks), None);
        assert_eq!(reg.alive_spk(&receipt[..PAIR_ACK_LEN - 1], spks), None);
    }

    #[test]
    fn inbound_is_stored_found_by_id_and_touched() {
        let mut reg = PairRegistry::default();
        assert_eq!(
            reg.accept_inbound(inbound(1, 1, NOW, CO), NOW),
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
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        let mut again = inbound(1, 1, NOW + 100, CO);
        again.expires_at = NOW + 99 * DAY;
        assert_eq!(reg.accept_inbound(again, NOW), InboundOutcome::AlreadyKnown);
        let id = pair_id(&seed(1));
        assert_eq!(
            reg.inbound(&id).unwrap().expires_at,
            NOW + 21 * DAY,
            "not extended"
        );
        assert_eq!(reg.inbound(&id).unwrap().established_at, NOW);

        // Same id, other seed: a 64-bit id collision cannot be found by
        // search here, so plant another seed under the id directly.
        reg.inbound.insert(id, inbound(3, 3, NOW, CO));
        assert_eq!(
            reg.accept_inbound(inbound(1, 1, NOW, CO), NOW),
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
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        reg.accept_inbound(inbound(1, 2, NOW + 10, CO), NOW);
        assert_eq!(
            reg.accept_inbound(inbound(1, 3, NOW - 5, CO), NOW),
            InboundOutcome::Older
        );
        assert_eq!(
            reg.accept_inbound(inbound(1, 4, NOW + 20, CO), NOW),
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
            reg.accept_inbound(inbound(0, 90_000, NOW, STRANGER), NOW),
            InboundOutcome::Stored
        );
        for n in 0..INBOUND_PAIR_STRANGER_MAX as u32 - 1 {
            assert_eq!(
                reg.accept_inbound(inbound(n, n, NOW + 1, STRANGER), NOW),
                InboundOutcome::Stored
            );
        }
        let next = INBOUND_PAIR_STRANGER_MAX as u32;
        assert_eq!(
            reg.accept_inbound(inbound(next, next, NOW, STRANGER), NOW),
            InboundOutcome::Full
        );
        // A stranger's second pair grows the share as well.
        assert_eq!(
            reg.accept_inbound(inbound(1, 90_001, NOW + 2, STRANGER), NOW),
            InboundOutcome::Full
        );
        // A known sender still gets in.
        assert_eq!(
            reg.accept_inbound(inbound(next + 1, next + 1, NOW, CO), NOW),
            InboundOutcome::Stored
        );
        // A stranger replacing its own oldest pair does not grow the share.
        assert_eq!(
            reg.accept_inbound(inbound(0, 90_002, NOW + 2, STRANGER), NOW),
            InboundOutcome::Stored
        );
        assert!(
            reg.inbound(&pair_id(&seed(90_000))).is_none(),
            "oldest replaced"
        );
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_STRANGER_MAX + 1);
    }

    /// Fill the registry to the total: the stranger share, then `contacts`
    /// contacts, then co-members; sender `n` holds seed `n`.
    fn fill(reg: &mut PairRegistry, contacts: u32) {
        let strangers = INBOUND_PAIR_STRANGER_MAX as u32;
        for n in 0..INBOUND_PAIR_MAX as u32 {
            let trust = if n < strangers {
                STRANGER
            } else if n < strangers + contacts {
                CONTACT
            } else {
                CO
            };
            assert_eq!(
                reg.accept_inbound(inbound(n, n, NOW, trust), NOW),
                InboundOutcome::Stored
            );
        }
    }

    fn count(reg: &PairRegistry, trust: SenderTrust) -> usize {
        reg.inbound
            .values()
            .filter(|held| held.trust == trust)
            .count()
    }

    /// Mark every co-member pair used after the contacts' pairs, so a
    /// trust-blind LRU would pick a contact.
    fn touch_co_members(reg: &mut PairRegistry) {
        for held in reg.inbound.values_mut() {
            if held.trust == CO {
                held.last_used = NOW + 100;
            }
        }
    }

    #[test]
    fn a_co_member_never_evicts_a_contact_even_the_least_recently_used() {
        let mut reg = PairRegistry::default();
        fill(&mut reg, 100);
        touch_co_members(&mut reg);
        let full = INBOUND_PAIR_MAX as u32;
        assert!(matches!(
            reg.accept_inbound(inbound(full, full, NOW, CO), LATER),
            InboundOutcome::StoredEvicting { .. }
        ));
        assert_eq!(count(&reg, CONTACT), 100);
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
    }

    #[test]
    fn a_co_member_is_refused_when_only_contacts_could_be_evicted() {
        let mut reg = PairRegistry::default();
        fill(
            &mut reg,
            (INBOUND_PAIR_MAX - INBOUND_PAIR_STRANGER_MAX) as u32,
        );
        let full = INBOUND_PAIR_MAX as u32;
        assert_eq!(
            reg.accept_inbound(inbound(full, full, NOW, CO), NOW),
            InboundOutcome::Full
        );
        // A contact evicts a contact when no co-member pair is left.
        assert!(matches!(
            reg.accept_inbound(inbound(full + 1, full + 1, NOW, CONTACT), NOW),
            InboundOutcome::StoredEvicting {
                trust: SenderTrust::Contact,
                ..
            }
        ));
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
    }

    #[test]
    fn a_contact_evicts_a_co_member_before_a_contact() {
        let mut reg = PairRegistry::default();
        fill(&mut reg, 100);
        touch_co_members(&mut reg);
        let co_members = count(&reg, CO);
        let full = INBOUND_PAIR_MAX as u32;
        assert!(matches!(
            reg.accept_inbound(inbound(full, full, NOW, CONTACT), NOW),
            InboundOutcome::StoredEvicting {
                trust: SenderTrust::CoMember,
                ..
            }
        ));
        assert_eq!(count(&reg, CONTACT), 101);
        assert_eq!(count(&reg, CO), co_members - 1);
    }

    #[test]
    fn co_member_evictions_are_capped_per_window_and_contact_ones_are_not() {
        let mut reg = PairRegistry::default();
        fill(&mut reg, 0);
        let first = INBOUND_PAIR_MAX as u32;
        for n in first..first + PAIR_EVICT_PER_WINDOW as u32 {
            assert!(matches!(
                reg.accept_inbound(inbound(n, n, NOW, CO), LATER + 1),
                InboundOutcome::StoredEvicting { .. }
            ));
        }
        let next = first + PAIR_EVICT_PER_WINDOW as u32;
        assert_eq!(
            reg.accept_inbound(inbound(next, next, NOW, CO), LATER + 2),
            InboundOutcome::Full,
            "budget spent"
        );
        assert!(matches!(
            reg.accept_inbound(inbound(next + 1, next + 1, NOW, CONTACT), LATER + 2),
            InboundOutcome::StoredEvicting { .. }
        ));
        assert!(matches!(
            reg.accept_inbound(
                inbound(next + 2, next + 2, NOW, CO),
                LATER + 1 + PAIR_EVICT_WINDOW_SECS
            ),
            InboundOutcome::StoredEvicting { .. }
        ));
    }

    #[test]
    fn a_co_member_evicts_only_a_pair_idle_past_the_threshold_and_a_contact_any() {
        let mut reg = PairRegistry::default();
        fill(&mut reg, 0);
        let full = INBOUND_PAIR_MAX as u32;
        let active = NOW + PAIR_EVICT_IDLE_SECS - 1;
        assert_eq!(
            reg.accept_inbound(inbound(full, full, active, CO), active),
            InboundOutcome::Full,
            "every co-member pair is active"
        );
        assert!(matches!(
            reg.accept_inbound(inbound(full + 1, full + 1, active, CONTACT), active),
            InboundOutcome::StoredEvicting { .. }
        ));
        let idle = NOW + PAIR_EVICT_IDLE_SECS;
        assert!(matches!(
            reg.accept_inbound(inbound(full + 2, full + 2, idle, CO), idle),
            InboundOutcome::StoredEvicting { .. }
        ));
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
    }

    #[test]
    fn reclassify_sets_the_trust_of_every_pair_of_the_sender() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, STRANGER), NOW);
        reg.accept_inbound(inbound(1, 2, NOW + 1, STRANGER), NOW);
        reg.accept_inbound(inbound(2, 3, NOW, STRANGER), NOW);
        reg.reclassify(&addr(1), CONTACT);
        assert_eq!(reg.inbound(&pair_id(&seed(1))).unwrap().trust, CONTACT);
        assert_eq!(reg.inbound(&pair_id(&seed(2))).unwrap().trust, CONTACT);
        assert_eq!(reg.inbound(&pair_id(&seed(3))).unwrap().trust, STRANGER);
    }

    #[test]
    fn the_acks_of_a_sender_are_those_of_its_live_pairs_only() {
        let mut reg = PairRegistry::default();
        assert!(reg.inbound_acks_of(&addr(1), NOW).is_empty());
        reg.accept_inbound(inbound(1, 1, NOW - 22 * DAY, CONTACT), NOW);
        reg.accept_inbound(inbound(1, 2, NOW, CONTACT), NOW);
        reg.accept_inbound(inbound(2, 3, NOW, CONTACT), NOW);
        assert_eq!(
            reg.inbound_acks_of(&addr(1), NOW),
            vec![pair_ack(&seed(2))],
            "an expired pair and another sender's pair are not acked"
        );
        reg.accept_inbound(inbound(1, 4, NOW + 1, CONTACT), NOW);
        let mut acks = reg.inbound_acks_of(&addr(1), NOW);
        acks.sort();
        let mut want = vec![pair_ack(&seed(2)), pair_ack(&seed(4))];
        want.sort();
        assert_eq!(acks, want);
    }

    #[test]
    fn a_sender_is_as_trusted_as_its_newest_pair() {
        let mut reg = PairRegistry::default();
        assert_eq!(reg.sender_trust(&addr(1)), None);
        reg.accept_inbound(inbound(1, 1, NOW, STRANGER), NOW);
        assert_eq!(reg.sender_trust(&addr(1)), Some(STRANGER));
        reg.accept_inbound(inbound(1, 2, NOW + 1, CONTACT), NOW);
        reg.accept_inbound(inbound(2, 3, NOW + 2, CO), NOW);
        assert_eq!(reg.sender_trust(&addr(1)), Some(CONTACT));
        assert_eq!(reg.sender_trust(&addr(2)), Some(CO));
    }

    #[test]
    fn a_co_member_over_the_total_evicts_the_least_recently_used_co_member_pair() {
        let mut reg = PairRegistry::default();
        let strangers = INBOUND_PAIR_STRANGER_MAX as u32;
        for n in 0..strangers {
            reg.accept_inbound(inbound(n, n, NOW, STRANGER), NOW);
        }
        for n in strangers..INBOUND_PAIR_MAX as u32 {
            reg.accept_inbound(inbound(n, n, NOW, CO), NOW);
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
            reg.accept_inbound(inbound(full, full, NOW, CO), LATER),
            InboundOutcome::StoredEvicting {
                evicted: pair_id(&seed(strangers + 7)),
                trust: SenderTrust::CoMember,
            }
        );
        assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
        // A stranger does not evict even with the total full.
        assert_eq!(
            reg.accept_inbound(inbound(full + 1, full + 1, NOW, STRANGER), NOW),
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
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        let mut short = inbound(2, 2, NOW, CO);
        short.expires_at = NOW + 5;
        reg.accept_inbound(short, NOW);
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
    fn use_marks_the_registry_dirty_only_past_the_write_threshold() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        assert!(reg.take_dirty(), "the transfer itself is written");
        let id = pair_id(&seed(1));
        let step = PAIR_LAST_USED_WRITE_SECS;
        reg.inbound_seed(&id, NOW + step);
        assert!(
            !reg.take_dirty(),
            "a use within the threshold stays in memory"
        );
        reg.inbound_seed(&id, NOW + step + 1);
        assert!(reg.take_dirty());
        assert!(!reg.take_dirty(), "taken");
        reg.inbound_seed(&id, NOW + 2 * step);
        assert!(
            !reg.take_dirty(),
            "measured from the value marked for write"
        );

        let mut back = PairRegistry::from_bytes(&reg.to_bytes()).unwrap();
        back.inbound_seed(&id, NOW + 2 * step + 1);
        assert!(!back.take_dirty(), "measured from the value read back");
    }

    /// §6: every change the sidecar must carry marks the registry dirty; a
    /// call that changes nothing does not.
    #[test]
    fn every_change_marks_the_registry_dirty() {
        let mut reg = PairRegistry::default();
        let peer = addr(9);

        assert!(matches!(
            reg.accept_inbound(inbound(1, 1, NOW, CO), NOW),
            InboundOutcome::Stored
        ));
        assert!(reg.take_dirty(), "stored");
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        assert!(!reg.take_dirty(), "a replay changes nothing");

        reg.reclassify(&addr(1), CONTACT);
        assert!(reg.take_dirty(), "reclassified");
        reg.reclassify(&addr(1), CONTACT);
        assert!(!reg.take_dirty(), "same trust");

        reg.start_outbound(peer, outbound(2, NOW));
        assert!(reg.take_dirty(), "outbound started");
        assert!(reg.confirm_outbound(&peer, &pair_ack(&seed(2))));
        assert!(reg.take_dirty(), "outbound confirmed");
        assert!(!reg.confirm_outbound(&peer, &pair_ack(&seed(3))));
        assert!(!reg.take_dirty(), "no pair matched");

        reg.prune(NOW);
        assert!(!reg.take_dirty(), "nothing expired");
        reg.prune(NOW + 21 * DAY);
        assert!(reg.take_dirty(), "both directions expired");

        reg.start_outbound(peer, outbound(4, NOW));
        reg.take_dirty();
        reg.drop_outbound(&peer);
        assert!(reg.take_dirty(), "outbound dropped");
        reg.drop_outbound(&peer);
        assert!(!reg.take_dirty(), "nothing to drop");

        reg.mark_dirty();
        assert!(reg.take_dirty(), "a failed write hands the mark back");
    }

    /// A node booted locked keeps pairs in memory; at unlock they join the
    /// pairs read from disk under the same rules, and nothing is lost.
    #[test]
    fn absorbing_memory_pairs_keeps_the_pairs_on_disk() {
        let peer = addr(9);
        let mut disk = PairRegistry::default();
        disk.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        disk.start_outbound(peer, outbound(2, NOW));
        assert!(disk.confirm_outbound(&peer, &pair_ack(&seed(2))));
        disk.take_dirty();

        let mut memory = PairRegistry::default();
        memory.accept_inbound(inbound(3, 3, NOW + 10, CONTACT), NOW + 10);
        memory.accept_inbound(inbound(1, 1, NOW, CO), NOW + 10);
        memory.start_outbound(peer, outbound(4, NOW + 10));

        disk.absorb(memory, NOW + 10);
        assert_eq!(disk.inbound_len(), 2);
        assert!(disk.inbound(&pair_id(&seed(3))).is_some());
        assert_eq!(
            disk.outbound_confirmed(&peer, NOW + 10)
                .map(|p| p.seed.clone()),
            Some(seed(2))
        );
        assert_eq!(
            disk.outbound_pending(&peer, NOW + 10)
                .map(|p| p.seed.clone()),
            Some(seed(4))
        );
        assert!(disk.is_dirty());
    }

    #[test]
    fn a_restart_after_a_day_of_activity_leaves_the_pair_active() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        let id = pair_id(&seed(1));
        let mut on_disk = reg.to_bytes();
        let hour = 60 * 60;
        let last_use = NOW + 25 * hour;
        for t in (NOW + hour..=last_use).step_by(hour as usize) {
            reg.inbound_seed(&id, t);
            if reg.take_dirty() {
                on_disk = reg.to_bytes();
            }
        }

        let back = PairRegistry::from_bytes(&on_disk).unwrap();
        let restored = back.inbound(&id).unwrap().last_used;
        assert!(
            last_use - restored <= PAIR_LAST_USED_WRITE_SECS,
            "restored last_used {restored} lags the last use {last_use}"
        );
        assert!(last_use + hour - restored < PAIR_EVICT_IDLE_SECS);
    }

    #[test]
    fn roundtrip_keeps_every_field() {
        let mut reg = PairRegistry::default();
        reg.accept_inbound(inbound(1, 1, NOW, STRANGER), NOW);
        reg.accept_inbound(inbound(2, 2, NOW + 3, CO), NOW);
        reg.accept_inbound(inbound(5, 5, NOW + 4, CONTACT), NOW);
        reg.inbound_seed(&pair_id(&seed(2)), NOW + 77);
        reg.start_outbound(addr(9), outbound(3, NOW));
        reg.confirm_outbound(&addr(9), &pair_ack(&seed(3)));
        reg.start_outbound(addr(9), outbound(4, NOW + 1));

        let back = PairRegistry::from_bytes(&reg.to_bytes()).unwrap();
        assert_eq!(back.inbound_len(), 3);
        for (id, pair) in &reg.inbound {
            let got = back.inbound(id).unwrap();
            assert!(pair_seeds_equal(&got.seed, &pair.seed));
            assert_eq!(
                (
                    got.sender,
                    got.established_at,
                    got.expires_at,
                    got.trust,
                    got.last_used
                ),
                (
                    pair.sender,
                    pair.established_at,
                    pair.expires_at,
                    pair.trust,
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
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
        reg.start_outbound(addr(9), outbound(3, NOW));
        let good = reg.to_bytes();
        assert_eq!(
            PairRegistry::from_bytes(&[]).err(),
            Some(PairRegistryError::Malformed { at: 0 })
        );
        let mut v1 = good.to_vec();
        v1[0] = 1;
        assert_eq!(
            PairRegistry::from_bytes(&v1).err(),
            Some(PairRegistryError::UnsupportedVersion { got: 1 })
        );
        // The trust byte closes the single inbound entry.
        let trust_at = 1 + 4 + INBOUND_ENTRY_LEN - 1;
        let mut bad_trust = good.to_vec();
        bad_trust[trust_at] = 3;
        assert_eq!(
            PairRegistry::from_bytes(&bad_trust).err(),
            Some(PairRegistryError::Malformed { at: trust_at })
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
