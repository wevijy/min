// SPDX-License-Identifier: Apache-2.0
//! Peer table: in-memory state of peers heard via [`DiscoveryEvent::PeerAlive`].
//!
//! Pure logic: no sockets, no I/O, no tokio. This lets it be unit-tested
//! fully with manual `Instant` injection.
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:peer_jobs` (around line 540).
//!
//! Two rules of peer_jobs:
//! 1. **timeout** — a peer whose `last_heard` is more than `PEERING_TIMEOUT (22s)` ago is removed.
//! 2. **reverse_announce** — a unicast peering_hash to each live peer every
//!    `REVERSE_PEERING_INTERVAL (5.2s)`. This is insurance against asymmetric reachability:
//!    multicast TX may have reached us from the peer but not vice versa (typical for Wi-Fi).
//!
//! Semantics of first-seen reverse: when a peer appears, `last_reverse_sent = Some(now)`,
//! i.e. we **pretend** we have just sent one — the first real reverse goes out 5.2s after
//! first_seen. Mirrors the reference RNS (`peer.last_reverse = time.time()`).

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use super::discovery::DiscoveryEvent;

/// State of one peer. Minimal set: only what the two rules need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerState {
    /// The peer's link-local address.
    pub addr: Ipv6Addr,
    /// IPv6 scope_id (= ifindex for link-local). Stored so that we send
    /// unicast reverses to the correct interface.
    pub scope_id: u32,
    /// When a valid peering hash from this peer was last accepted; drives
    /// the timeout.
    pub last_heard: Instant,
    /// When a reverse announce to this peer was last sent (set to first-seen
    /// on admission); `None` before that.
    pub last_reverse_sent: Option<Instant>,
}

/// `TASK-204`: what the table keeps about a peer beyond [`PeerState`].
#[derive(Debug)]
struct Entry {
    state: PeerState,
    /// A data frame from this peer passed the data plane's gates. Only an
    /// unconfirmed entry can be displaced by a newcomer.
    confirmed: bool,
    /// Admission order. The displaced entry is the OLDEST unconfirmed one, not
    /// the least recently heard: a spoofer refreshes its sources faster than
    /// any real peer announces, so recency would always pick the real one.
    admitted: u64,
}

/// Event of the peer table going outward (for CLI logging / observability).
#[derive(Clone, Debug)]
pub enum PeerEvent {
    /// A peer was heard for the first time and admitted to the table.
    Connected(PeerState),
    /// A peer was removed (timed out or displaced); carries its last state, so
    /// whoever tells of it names the same address and scope as `Connected` did.
    Disconnected(PeerState),
}

/// `IFACE-AUTO-LIMITS` item 4: what happened to the carrier during this tick.
///
/// Three outcomes, not two; the third is the one the whole thing is for.
/// `NeverHeard` means "we did not hear our own multicast even ONCE since
/// the start", and this is the only machine evidence of exactly the same
/// symptom `FT-net-1-discovery`: two devices do not see each other over Wi-Fi.
/// Today it is invisible — the echo arrives (`IPV6_MULTICAST_LOOP=1`,
/// `discovery.rs:104`), but the consumer was discarding it.
///
/// Telling `NeverHeard` apart from `Lost` is mandatory: the first is cured by a router or
/// a firewall, the second by a network change or an interface waking up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierEvent {
    /// No echo at all since start — multicast is probably being cut by
    /// hardware or a firewall. Emitted ONCE, not on every tick.
    NeverHeard,
    /// The echo was there, but disappeared for longer than `mcast_echo_timeout`.
    Lost,
    /// The echo came back after `Lost`.
    Recovered,
}

/// Result of one peer_jobs tick.
#[derive(Default, Debug)]
pub struct TickOutcome {
    /// Peers removed by timeout — the caller must emit [`PeerEvent::Disconnected`].
    pub disconnected: Vec<PeerState>,
    /// Peers ready for a unicast reverse — the caller must send peering_hash to
    /// `[addr%scope_id]:DEFAULT_DISCOVERY_PORT`, then call [`PeerTable::mark_reverse_sent`].
    pub reverse_targets: Vec<(Ipv6Addr, u32)>,
    /// `IFACE-AUTO-LIMITS` item 4: a carrier state change, if there was one.
    ///
    /// One entry per interface whose carrier changed this tick, as
    /// `(position in DiscoveryHandle::adopted, event)` —
    /// `IFACE-AUTO-MULTI-REMAINDER` (4): each interface keeps its own echo
    /// clock, so a loss is reported where it happened.
    pub carrier: Vec<(usize, CarrierEvent)>,
}

/// `IFACE-AUTO-LIMITS` item 4: the carrier detector of ONE interface — when its
/// own multicast was last heard back, and what has been reported about it.
///
/// `IFACE-AUTO-MULTI-REMAINDER` (4): split out of [`PeerTable`] unchanged, so
/// that each adopted interface gets its own.
#[derive(Debug)]
struct CarrierDetector {
    /// `IFACE-AUTO-LIMITS` item 4: when we last heard OUR OWN multicast.
    last_self_echo: Option<Instant>,
    /// Separate from `last_self_echo`, because "never" and "stopped" are
    /// different diagnoses with different cures.
    carrier_lost: bool,
    /// `IFACE-AUTO-CARRY-FOUR` item 1: silence noticed, but not yet reported.
    ///
    /// The verdict `Lost` is not issued on one tick but on two in a row. The reason is
    /// a change of our own link-local address: until the refresh task notices it,
    /// our own datagrams arrive from the NEW source, and the self-echo filter in
    /// `discovery::recv_loop` checks the source against the OLD value of the
    /// `watch`, so the echo stops being recognised — and the silence then looks exactly like
    /// multicast cut by a firewall. Arithmetic with the working constants:
    /// silence is recorded via `MCAST_ECHO_TIMEOUT − ANNOUNCE_INTERVAL`
    /// = 4.9 s after the change, and the echo is recognised again only after
    /// `PEER_JOB_INTERVAL + probe latency + ANNOUNCE_INTERVAL` = 5.6 s, with
    /// latency taken as zero. The false-verdict window is 0.7 s, and
    /// a tick falls into it by phase.
    ///
    /// The confirming tick shifts the report forward by `PEER_JOB_INTERVAL`: 8.9
    /// against 5.6: a margin of 3.3 s instead of a deficit. The ratio of the constants
    /// is guarded by
    /// `the_confirming_tick_is_what_makes_the_constants_add_up`.
    ///
    /// The price: a real carrier loss is named one tick later. This is
    /// a log line, and 4 s of delay costs nothing.
    loss_suspected: bool,
    /// `NeverHeard` is emitted once; otherwise it would fill the log every 4 s.
    never_heard_reported: bool,
    /// `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: the silence window
    /// has passed, but the verdict is not yet issued.
    ///
    /// `loss_suspected` cures the same disease for `Lost`, but does NOT cure `NeverHeard`:
    /// that branch comes earlier and is taken on `last_self_echo == None`, where
    /// the loss suspicion does not look. Meanwhile a false `NeverHeard`
    /// also happens for the same reason — if our own link-local changes in
    /// the first `ANNOUNCE_INTERVAL` after start, BEFORE the very first echo, the filter
    /// in `discovery::recv_loop` checks the source against the old value of the
    /// `watch`, and the echo is not recognised even once, though multicast does flow.
    ///
    /// Arithmetic with the working constants: the report fell on
    /// `MCAST_ECHO_TIMEOUT` = 6.5 s after start, while the echo is recognised again only
    /// after `PEER_JOB_INTERVAL + ANNOUNCE_INTERVAL` = 5.6 s after the change,
    /// i.e. up to 7.2 s when the change lands at the end of the first announce window.
    /// The confirming
    /// tick shifts the report forward by `PEER_JOB_INTERVAL`: 10.5 against 7.2.
    /// The ratio is guarded by
    /// `the_confirming_tick_covers_an_early_address_change_too`.
    ///
    /// The price: a real "multicast is cut" is named one tick later.
    never_heard_suspected: bool,
    /// The moment of the first tick. The module has no clock on purpose (the whole point is a
    /// deterministic test with `Instant` injection), so "when we started
    /// listening" is learned from the caller, not from `Instant::now()`.
    first_tick_at: Option<Instant>,
    mcast_echo_timeout: Duration,
}

impl CarrierDetector {
    fn new() -> Self {
        Self {
            last_self_echo: None,
            carrier_lost: false,
            loss_suspected: false,
            never_heard_reported: false,
            never_heard_suspected: false,
            first_tick_at: None,
            mcast_echo_timeout: super::group::MCAST_ECHO_TIMEOUT,
        }
    }

    /// TASK-857: no verdict stands against this interface's carrier.
    fn listens(&self) -> bool {
        !self.carrier_lost && !(self.never_heard_reported && self.last_self_echo.is_none())
    }

    /// `IFACE-AUTO-LIMITS` item 4, mirrors `AutoInterface.py:443-462`.
    ///
    /// The order of branches matters: "never heard" is checked FIRST, otherwise
    /// a node whose multicast is cut by a firewall would report "Carrier
    /// lost" — that is, it would send the person to fix the wrong thing.
    fn tick(&mut self, now: Instant) -> Option<CarrierEvent> {
        let started = *self.first_tick_at.get_or_insert(now);
        let Some(last) = self.last_self_echo else {
            // No echo at all. Wait one window before blaming the network:
            // at start our own echo has not physically had time to come back.
            if self.never_heard_reported || now.duration_since(started) <= self.mcast_echo_timeout {
                return None;
            }
            // `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: the first tick
            // past the window only suspects, just like `loss_suspected` for
            // `Lost`. An echo arriving before the next tick diverts to the branch above,
            // and no verdict is issued at all.
            if !self.never_heard_suspected {
                self.never_heard_suspected = true;
                return None;
            }
            self.never_heard_reported = true;
            return Some(CarrierEvent::NeverHeard);
        };

        let silent = now.duration_since(last) > self.mcast_echo_timeout;
        match (silent, self.carrier_lost) {
            // `IFACE-AUTO-CARRY-FOUR` item 1: the first silent tick only
            // suspects. An echo arriving before the next one clears the suspicion,
            // and that is exactly how a change of our own address looks (see
            // `loss_suspected`).
            (true, false) if !self.loss_suspected => {
                self.loss_suspected = true;
                None
            }
            (true, false) => {
                self.loss_suspected = false;
                self.carrier_lost = true;
                Some(CarrierEvent::Lost)
            }
            // `loss_suspected` is known to be `false` here: the only path to
            // `carrier_lost = true` is the branch above, and it clears the suspicion in
            // the same step. The pair (suspected AND lost) is unreachable.
            (false, true) => {
                debug_assert!(
                    !self.loss_suspected,
                    "invariant carrier_lost ⇒ !loss_suspected broken: the report of \
                     loss left the suspicion alive"
                );
                self.carrier_lost = false;
                Some(CarrierEvent::Recovered)
            }
            // State unchanged — stay silent. An event on every tick would fill
            // the log and make a rare real transition invisible.
            _ => {
                self.loss_suspected = false;
                None
            }
        }
    }
}

/// Pure-state peer registry. It owns no sockets and has no background tasks;
/// network actions are done by the caller, based on [`TickOutcome`].
pub struct PeerTable {
    peers: HashMap<Ipv6Addr, Entry>,
    timeout: Duration,
    reverse_interval: Duration,
    /// `IFACE-AUTO-MULTI-REMAINDER` (4): one carrier detector per adopted
    /// interface, indexed like `DiscoveryHandle::adopted`. A single shared
    /// detector was fed by every interface's echo, so a live interface kept a
    /// dead one looking healthy (scene 5 of `tests/netns_two_ifaces.rs`: no
    /// carrier loss logged while an interface was down).
    carriers: Vec<CarrierDetector>,
    /// `AUTOIFACE-PEER-TABLE-UNCAPPED`: the cap on the number of peers.
    max_peers: usize,
    /// How many times a new peer was NOT added because of the cap. A refusal without a counter
    /// is indistinguishable from "nobody came" — the project rule about silent
    /// drops; here the counter is the whole instrument.
    rejected: u64,
    /// `TASK-204`: quota of unconfirmed entries per scope.
    max_unconfirmed_per_scope: usize,
    /// `TASK-204`: unconfirmed entries displaced by newcomers. Like
    /// `rejected`, the counter is the instrument: displacement under a flood
    /// is otherwise indistinguishable from ordinary peer churn.
    evicted: u64,
    /// Displaced peers not yet taken by [`Self::take_evicted`]; the caller
    /// owes each one a [`PeerEvent::Disconnected`].
    evicted_pending: Vec<PeerState>,
    next_admission: u64,
}

impl PeerTable {
    /// Empty table that drops peers silent for `timeout` and owes each live
    /// peer a reverse announce every `reverse_interval`; watches one interface.
    pub fn new(timeout: Duration, reverse_interval: Duration) -> Self {
        Self {
            peers: HashMap::new(),
            timeout,
            reverse_interval,
            carriers: vec![CarrierDetector::new()],
            max_peers: super::group::MAX_PEERS,
            rejected: 0,
            max_unconfirmed_per_scope: super::group::MAX_UNCONFIRMED_PER_SCOPE,
            evicted: 0,
            evicted_pending: Vec::new(),
            next_admission: 0,
        }
    }

    /// Default timings from the reference RNS.
    pub fn with_default_timings() -> Self {
        Self::new(
            super::group::PEERING_TIMEOUT,
            super::group::REVERSE_PEERING_INTERVAL,
        )
    }

    /// Default timings, and a carrier detector for each of `interfaces`
    /// adopted interfaces (`IFACE-AUTO-MULTI-REMAINDER` (4)). [`Self::new`]
    /// and [`Self::with_default_timings`] watch one interface.
    pub fn for_interfaces(interfaces: usize) -> Self {
        let mut table = Self::with_default_timings();
        table.carriers = (0..interfaces).map(|_| CarrierDetector::new()).collect();
        table
    }

    /// Apply a multicast event. Returns [`PeerEvent::Connected`] only on
    /// first-seen, otherwise `None` (re-announce/refresh is a silent update of `last_heard`).
    pub fn apply_event(&mut self, event: DiscoveryEvent) -> Option<PeerEvent> {
        let DiscoveryEvent::PeerAlive { addr, scope_id, at } = event else {
            // `IFACE-AUTO-LIMITS` item 4: `SelfEcho` is no longer discarded.
            // The event existed before too, but the consumer ignored it,
            // so "multicast is cut" was indistinguishable from "no neighbours" —
            // a zero without a discriminator read as an answer.
            //
            // The mark is set from the CALLER'S CLOCK (`self_echo_at`), not
            // `Instant::now()` here: the module deliberately has no clock, so that
            // a test can replay a day-long window in milliseconds.
            //
            // `IFACE-AUTO-MULTI-REMAINDER` (4): the echo lands on its own
            // interface's clock only. A position this table has no detector for
            // cannot come from discovery, which sizes both from one adopted list.
            if let DiscoveryEvent::SelfEcho { interface, at } = event {
                if let Some(carrier) = self.carriers.get_mut(interface) {
                    carrier.last_self_echo = Some(at);
                }
            }
            return None;
        };
        match self.peers.get_mut(&addr) {
            Some(entry) if entry.state.scope_id == scope_id => {
                entry.state.last_heard = at;
                None
            }
            // `IFACE-AUTO-MULTI-REMAINDER` (1): the same address on ANOTHER of
            // our interfaces (two NICs on one segment) is no evidence that the
            // entry's interface still reaches the peer. Refreshing on it kept
            // a peer alive through a dead interface for good: sends went to
            // the dead scope and the data gate dropped the live one (measured:
            // 0 of 33 frames through either way in 32 s, no `Disconnected`,
            // `tests/netns_two_ifaces.rs` scene 5). Now the entry expires on
            // its own schedule (26 s in that scene) and the next announce
            // re-finds the peer where it is heard. The reference
            // refreshes by address alone (`AutoInterface.py:586-590`) and
            // keeps sending through the first interface (`:641`) — the same
            // dead end on its send side.
            Some(_) => None,
            None => {
                if !self.make_room(scope_id) {
                    self.rejected += 1;
                    return None;
                }
                let state = PeerState {
                    addr,
                    scope_id,
                    last_heard: at,
                    // pretend "a reverse was just sent" → the first reverse after
                    // reverse_interval, not immediately at first_seen.
                    last_reverse_sent: Some(at),
                };
                self.next_admission += 1;
                self.peers.insert(
                    addr,
                    Entry {
                        state: state.clone(),
                        confirmed: false,
                        admitted: self.next_admission,
                    },
                );
                Some(PeerEvent::Connected(state))
            }
        }
    }

    /// Free a slot for a newcomer on `scope_id`; `false` — refuse it.
    ///
    /// `AUTOIFACE-PEER-TABLE-UNCAPPED` refused every newcomer above the cap,
    /// so a spoofed flood locked real peers out (`TASK-204`). Now a full
    /// quota or a full table displaces the OLDEST unconfirmed entry of the
    /// newcomer's own scope. Recency is still not the criterion — a spoofer
    /// is fresher than any real neighbour — and the displacement never reaches
    /// a confirmed peer or another interface: a flood on one segment churns
    /// only its own unconfirmed quota. Refusal remains when that scope has no
    /// unconfirmed entry to give up.
    fn make_room(&mut self, scope_id: u32) -> bool {
        let mut unconfirmed_here = 0usize;
        let mut oldest: Option<(u64, Ipv6Addr)> = None;
        for (addr, entry) in &self.peers {
            if entry.confirmed || entry.state.scope_id != scope_id {
                continue;
            }
            unconfirmed_here += 1;
            if oldest.is_none_or(|(admitted, _)| entry.admitted < admitted) {
                oldest = Some((entry.admitted, *addr));
            }
        }
        if self.peers.len() < self.max_peers && unconfirmed_here < self.max_unconfirmed_per_scope {
            return true;
        }
        let Some((_, victim)) = oldest else {
            return false;
        };
        let displaced = self.peers.remove(&victim);
        self.evicted += 1;
        self.evicted_pending.extend(displaced.map(|e| e.state));
        true
    }

    /// `TASK-204`: a data frame from `(addr, scope_id)` passed the data plane's
    /// gates. The entry leaves the unconfirmed quota and can no longer be
    /// displaced by a newcomer; it still expires on silence like any other.
    ///
    /// Returns `true` only on the transition. An address the table does not
    /// hold, or holds on another interface, confirms nothing.
    pub fn confirm(&mut self, addr: Ipv6Addr, scope_id: u32) -> bool {
        match self.peers.get_mut(&addr) {
            Some(entry) if entry.state.scope_id == scope_id && !entry.confirmed => {
                entry.confirmed = true;
                true
            }
            _ => false,
        }
    }

    /// `TASK-204`: peers displaced since the last call. Each is owed a
    /// [`PeerEvent::Disconnected`], or the data plane keeps sending to it.
    pub fn take_evicted(&mut self) -> Vec<PeerState> {
        std::mem::take(&mut self.evicted_pending)
    }

    /// One peer_jobs tick. Removes expired peers; collects reverse candidates.
    pub fn tick(&mut self, now: Instant) -> TickOutcome {
        let mut outcome = TickOutcome::default();
        let timeout = self.timeout;
        let reverse_interval = self.reverse_interval;

        self.peers.retain(|_, entry| {
            let state = &entry.state;
            if now.duration_since(state.last_heard) > timeout {
                outcome.disconnected.push(state.clone());
                return false;
            }
            let should_reverse = state
                .last_reverse_sent
                .is_none_or(|t| now.duration_since(t) > reverse_interval);
            if should_reverse {
                outcome.reverse_targets.push((state.addr, state.scope_id));
            }
            true
        });

        outcome.carrier = self
            .carriers
            .iter_mut()
            .enumerate()
            .filter_map(|(interface, carrier)| carrier.tick(now).map(|event| (interface, event)))
            .collect();
        outcome
    }

    /// TASK-857: whether the AutoInterface listens on at least one adopted
    /// interface — hears its own multicast back, as far as the last tick
    /// knows. Down after a reported [`CarrierEvent::Lost`] until
    /// [`CarrierEvent::Recovered`], and after [`CarrierEvent::NeverHeard`]
    /// until the first echo. Up before any verdict: a fresh interface is
    /// not called deaf before its window has passed.
    pub fn carrier_up(&self) -> bool {
        self.carriers.iter().any(CarrierDetector::listens)
    }

    /// Mark that a reverse to `addr` was sent at instant `at`.
    /// Call after the real `socket.send_to(&hash, ...)`.
    pub fn mark_reverse_sent(&mut self, addr: Ipv6Addr, at: Instant) {
        if let Some(entry) = self.peers.get_mut(&addr) {
            entry.state.last_reverse_sent = Some(at);
        }
    }

    /// The current peers, in no particular order.
    pub fn peers(&self) -> impl Iterator<Item = &PeerState> {
        self.peers.values().map(|entry| &entry.state)
    }

    /// Number of peers in the table.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// `AUTOIFACE-PEER-TABLE-UNCAPPED`: how many new peers were rejected
    /// by the cap over the table's lifetime. Grows monotonically.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// `TASK-204`: how many unconfirmed entries newcomers displaced over the
    /// table's life. Monotonic.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Whether the table has no peers.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[cfg(test)]
mod tests;
