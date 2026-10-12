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
    /// A peer was removed (timed out or displaced); carries its address.
    Disconnected(Ipv6Addr),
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
    pub disconnected: Vec<Ipv6Addr>,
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
    /// Displaced addresses not yet taken by [`Self::take_evicted`]; the caller
    /// owes each one a [`PeerEvent::Disconnected`].
    evicted_pending: Vec<Ipv6Addr>,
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
        self.peers.remove(&victim);
        self.evicted += 1;
        self.evicted_pending.push(victim);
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

    /// `TASK-204`: addresses displaced since the last call. Each is owed a
    /// [`PeerEvent::Disconnected`], or the data plane keeps sending to it.
    pub fn take_evicted(&mut self) -> Vec<Ipv6Addr> {
        std::mem::take(&mut self.evicted_pending)
    }

    /// One peer_jobs tick. Removes expired peers; collects reverse candidates.
    pub fn tick(&mut self, now: Instant) -> TickOutcome {
        let mut outcome = TickOutcome::default();
        let timeout = self.timeout;
        let reverse_interval = self.reverse_interval;

        self.peers.retain(|addr, entry| {
            let state = &entry.state;
            if now.duration_since(state.last_heard) > timeout {
                outcome.disconnected.push(*addr);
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
mod tests {
    use super::super::group::{ANNOUNCE_INTERVAL, MCAST_ECHO_TIMEOUT, PEER_JOB_INTERVAL};
    use super::*;

    fn alive(addr: &str, scope_id: u32, at: Instant) -> DiscoveryEvent {
        DiscoveryEvent::PeerAlive {
            addr: addr.parse().unwrap(),
            scope_id,
            at,
        }
    }

    impl TickOutcome {
        /// The carrier change of a table watching ONE interface: none, or one
        /// on interface 0. Anything else fails here instead of being read past.
        fn sole_carrier(&self) -> Option<CarrierEvent> {
            match self.carrier.as_slice() {
                [] => None,
                [(0, event)] => Some(*event),
                other => panic!("a one-interface table reported {other:?}"),
            }
        }
    }

    /// `IFACE-AUTO-MULTI-REMAINDER` (4): each adopted interface has its own
    /// echo clock. Two interfaces; after one shared echo only interface 1 keeps
    /// echoing. Interface 0 must be reported lost, and only it: with one shared
    /// clock the live echo hid the dead interface (scene 5 of
    /// `tests/netns_two_ifaces.rs` measured `carrier_lost_warnings=0` with an
    /// interface down).
    ///
    /// Execution proof: the arm requires the `Lost` itself, so a detector that
    /// never ticks cannot pass it; the absence of interface 1 is read off the
    /// same collected list.
    #[test]
    fn a_live_interface_echo_does_not_hide_a_dead_one() {
        let mut table = PeerTable::for_interfaces(2);
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let mut reported = Vec::new();
        for tick in 0..=4u32 {
            let now = t0 + PEER_JOB_INTERVAL * tick;
            table.apply_event(DiscoveryEvent::SelfEcho {
                interface: 1,
                at: now,
            });
            reported.extend(table.tick(now).carrier);
        }

        assert_eq!(
            reported,
            vec![(0, CarrierEvent::Lost)],
            "the silent interface is lost, the echoing one is not"
        );
    }

    #[test]
    fn first_seen_emits_connected() {
        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let event = table.apply_event(alive("fe80::1", 2, now));
        assert!(matches!(event, Some(PeerEvent::Connected(_))));
        assert_eq!(table.len(), 1);
    }

    /// `IFACE-AUTO-MULTI-REMAINDER` (1): an entry lives by its OWN interface.
    /// The same address heard on another of our interfaces (two NICs on one
    /// segment) says nothing about whether the entry's interface still
    /// reaches the peer, so it must not keep the entry alive — or a dead
    /// interface holds the peer forever (`tests/netns_two_ifaces.rs`, scene 5).
    ///
    /// Control arm on the same timeline: the entry's own interface does keep
    /// it, so "expired" below is about the scope, not about the timeout.
    #[test]
    fn only_the_entrys_own_interface_keeps_it_alive() {
        let timeout = super::super::group::PEERING_TIMEOUT;
        let start = Instant::now();
        let later = start + timeout / 2;
        let past_timeout = start + timeout + Duration::from_secs(1);

        let mut elsewhere = PeerTable::with_default_timings();
        elsewhere.apply_event(alive("fe80::1", 2, start));
        assert!(
            elsewhere.apply_event(alive("fe80::1", 3, later)).is_none(),
            "the address on another interface is not a new peer while the entry lives"
        );
        let outcome = elsewhere.tick(past_timeout);
        assert_eq!(
            outcome.disconnected,
            vec!["fe80::1".parse::<Ipv6Addr>().unwrap()],
            "heard only on interface 3, the entry of interface 2 expires"
        );
        match elsewhere.apply_event(alive("fe80::1", 3, past_timeout)) {
            Some(PeerEvent::Connected(state)) => assert_eq!(
                state.scope_id, 3,
                "after expiry the peer is found again on the interface that hears it"
            ),
            other => panic!("expected Connected on scope 3, got {other:?}"),
        }

        let mut own = PeerTable::with_default_timings();
        own.apply_event(alive("fe80::1", 2, start));
        own.apply_event(alive("fe80::1", 2, later));
        assert!(
            own.tick(past_timeout).disconnected.is_empty(),
            "control: refreshed on its own interface, the entry is alive"
        );
    }

    /// `AUTOIFACE-PEER-TABLE-UNCAPPED`: however many sources the sender names,
    /// the table does not grow above the cap, and reverses do not go out to
    /// addresses beyond it.
    ///
    /// Execution proof: both quantities are counts of what was EXAMINED, not
    /// "did not crash". `offered` counts the events submitted, `Connected` the
    /// peers added; their difference must match `rejected()`, otherwise
    /// an event was dropped somewhere else and the conclusion cannot be read.
    ///
    /// `TASK-204`: a newcomer now displaces the oldest UNCONFIRMED entry of
    /// its scope, so a refusal needs a table with nothing to give up — every
    /// entry confirmed by traffic. Each peer below is confirmed on admission.
    #[test]
    fn the_peer_table_refuses_new_peers_above_the_cap() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let extra = 50usize;

        let mut offered = 0usize;
        let mut connected = 0usize;
        for i in 0..(MAX_PEERS + extra) {
            let addr = format!("fe80::{:x}", i + 1);
            offered += 1;
            if matches!(
                table.apply_event(alive(&addr, 2, now)),
                Some(PeerEvent::Connected(_))
            ) {
                connected += 1;
                assert!(table.confirm(addr.parse().unwrap(), 2));
            }
        }
        assert_eq!(table.evicted(), 0, "a confirmed peer is never displaced");

        assert_eq!(offered, MAX_PEERS + extra, "all scene sources were offered");
        assert_eq!(
            connected, MAX_PEERS,
            "exactly as many were admitted as the ceiling allows"
        );
        assert_eq!(
            table.len(),
            MAX_PEERS,
            "the table does not grow above the ceiling"
        );
        assert_eq!(
            table.rejected(),
            extra as u64,
            "refusals counted: {offered} offered, {connected} admitted"
        );

        // The second half of the harm is reflection: the target of the reverse announce is named by
        // the attacker. There can be no more targets per tick than the cap.
        let outcome = table.tick(now + super::super::group::REVERSE_PEERING_INTERVAL * 2);
        assert!(
            outcome.reverse_targets.len() <= MAX_PEERS,
            "reverse targets {} with ceiling {MAX_PEERS}",
            outcome.reverse_targets.len()
        );
    }

    /// `TASK-204` (AUTOIFACE-PEER-TABLE-SPOOF): a LAN neighbour names
    /// `MAX_PEERS` spoofed link-local sources — the peering hash proves only
    /// knowledge of the public default group id — and a real peer that
    /// arrives afterwards must still be admitted.
    ///
    /// Execution proof: the newcomer's own `Connected` is required, and the
    /// table is read back for its address; the flood is counted as offered.
    #[test]
    fn a_spoofed_flood_does_not_lock_a_real_newcomer_out() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let mut offered = 0usize;
        for i in 0..MAX_PEERS {
            table.apply_event(alive(&format!("fe80::1:{:x}", i + 1), 2, now));
            offered += 1;
        }
        assert_eq!(offered, MAX_PEERS, "the whole flood was offered");

        let real: Ipv6Addr = "fe80::beef".parse().unwrap();
        let event = table.apply_event(alive("fe80::beef", 2, now));
        assert!(
            matches!(&event, Some(PeerEvent::Connected(state)) if state.addr == real),
            "after {offered} spoofed sources the real newcomer got {event:?}, not Connected"
        );
        assert!(
            table.peers().any(|peer| peer.addr == real),
            "the real newcomer is in the table"
        );
        assert!(table.len() <= MAX_PEERS, "the cap still holds");
    }

    /// Control on the same scene: below the cap there are no refusals at all —
    /// so the discriminator is the cap, and not something else in the bench.
    /// Peers are confirmed on admission, as in the arm above.
    #[test]
    fn below_the_cap_every_peer_is_accepted() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        for i in 0..MAX_PEERS {
            let addr = format!("fe80::{:x}", i + 1);
            table.apply_event(alive(&addr, 2, now));
            table.confirm(addr.parse().unwrap(), 2);
        }
        assert_eq!(table.len(), MAX_PEERS);
        assert_eq!(
            table.rejected(),
            0,
            "there must be no refusals up to the ceiling"
        );
        assert_eq!(table.evicted(), 0, "nor any displacement");
    }

    /// Offer `count` spoofed sources `fe80::<tag>:<n>` on `scope_id`; return
    /// how many were admitted. The count is what the arms read, so a flood
    /// that silently never ran cannot pass for one that was absorbed.
    fn flood(table: &mut PeerTable, tag: u16, scope_id: u32, count: usize, at: Instant) -> usize {
        (0..count)
            .filter(|n| {
                let addr = format!("fe80::{tag:x}:{:x}", n + 1);
                matches!(
                    table.apply_event(alive(&addr, scope_id, at)),
                    Some(PeerEvent::Connected(_))
                )
            })
            .count()
    }

    /// `TASK-204`, the second half of the fix: a peer whose traffic was
    /// accepted survives a flood that goes on after it. The control on the
    /// same scene is the unconfirmed peer next to it, which the flood does
    /// displace — so survival is about confirmation, not about the flood
    /// being too small to reach it.
    #[test]
    fn a_peer_confirmed_by_traffic_survives_a_continued_flood() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let real: Ipv6Addr = "fe80::beef".parse().unwrap();
        let idle: Ipv6Addr = "fe80::cafe".parse().unwrap();
        table.apply_event(alive("fe80::beef", 2, now));
        table.apply_event(alive("fe80::cafe", 2, now));
        assert!(table.confirm(real, 2), "the transition to confirmed ran");
        assert!(!table.confirm(real, 2), "and only once");

        let flooded = flood(&mut table, 1, 2, 4 * MAX_PEERS, now);
        assert_eq!(
            flooded,
            4 * MAX_PEERS,
            "every spoofed source got a slot in turn"
        );

        assert!(
            table.peers().any(|peer| peer.addr == real),
            "the confirmed peer was displaced by {flooded} spoofed sources"
        );
        assert!(
            !table.peers().any(|peer| peer.addr == idle),
            "control: the unconfirmed peer next to it is displaced"
        );
        let evicted = table.take_evicted();
        assert_eq!(
            evicted.len() as u64,
            table.evicted(),
            "every displacement is reported"
        );
        assert!(
            evicted.contains(&idle),
            "the displaced control is among them"
        );
        assert!(!evicted.contains(&real));
        assert!(table.len() <= MAX_PEERS);
    }

    /// `TASK-204`, the cap per scope: a flood on one interface churns only
    /// that interface's unconfirmed quota. An unconfirmed peer of another
    /// interface is neither displaced nor kept out.
    #[test]
    fn a_flood_on_one_interface_does_not_reach_another() {
        use super::super::group::{MAX_PEERS, MAX_UNCONFIRMED_PER_SCOPE};

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let other: Ipv6Addr = "fe80::3:1".parse().unwrap();
        table.apply_event(alive("fe80::3:1", 3, now));

        let flooded = flood(&mut table, 1, 2, 4 * MAX_PEERS, now);
        assert_eq!(flooded, 4 * MAX_PEERS);
        let on_flooded_scope = table.peers().filter(|peer| peer.scope_id == 2).count();
        assert_eq!(
            on_flooded_scope, MAX_UNCONFIRMED_PER_SCOPE,
            "the flood holds exactly its own scope's quota"
        );

        assert!(
            table.peers().any(|peer| peer.addr == other),
            "the other interface's peer was displaced"
        );
        match table.apply_event(alive("fe80::3:2", 3, now)) {
            Some(PeerEvent::Connected(state)) => assert_eq!(state.scope_id, 3),
            other => panic!("a newcomer on the quiet interface got {other:?}"),
        }
        assert_eq!(table.rejected(), 0);
    }

    /// `TASK-204`: confirmation is bound to the entry's own interface, like
    /// the data gate. The same address on another scope, or one the table
    /// does not hold, confirms nothing.
    #[test]
    fn confirmation_needs_the_entrys_own_interface() {
        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let addr: Ipv6Addr = "fe80::1".parse().unwrap();
        table.apply_event(alive("fe80::1", 2, now));

        assert!(
            !table.confirm(addr, 3),
            "another interface confirms nothing"
        );
        assert!(
            !table.confirm("fe80::2".parse().unwrap(), 2),
            "nor an unknown address"
        );
        assert!(table.confirm(addr, 2), "control: its own interface does");
    }

    #[test]
    fn refresh_returns_none_but_updates_last_heard() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);

        let _ = table.apply_event(alive("fe80::1", 2, t0));
        let second = table.apply_event(alive("fe80::1", 2, t1));
        assert!(second.is_none());

        let state = table.peers().next().unwrap();
        assert_eq!(state.last_heard, t1);
    }

    /// Our own echo does not add a peer — this is still true and remains
    /// verified. What changed is something else: the test used to be called
    /// `self_echo_is_ignored` and pinned exactly the defect that
    /// `IFACE-AUTO-LIMITS` item 4 removes: the event was DISCARDED entirely. Now it
    /// does not add a peer, but is recorded as a sign of a live carrier.
    #[test]
    fn self_echo_does_not_create_a_peer_but_is_not_discarded() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();

        let event = table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });
        assert!(event.is_none(), "our own echo is not a neighbour");
        assert!(table.is_empty());

        // And here is what was missing before: the echo was heard, so the carrier is alive, and
        // after the silence window this becomes `Lost`, not `NeverHeard`.
        let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(t_silent).sole_carrier(),
            None,
            "the first tick suspects"
        );
        let out = table.tick(t_silent + PEER_JOB_INTERVAL);
        assert_eq!(out.sole_carrier(), Some(CarrierEvent::Lost));
    }

    /// The outcome item 4 exists for: multicast does not flow at all.
    /// It is the only machine evidence of the symptom
    /// `FT-net-1-discovery`, and it must differ from `Lost`.
    #[test]
    fn no_echo_since_start_reports_multicast_blocked_once() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();

        // First window — silent: our own echo has not physically had time to return.
        assert_eq!(table.tick(t0).sole_carrier(), None);
        assert_eq!(table.tick(t0 + Duration::from_secs(1)).sole_carrier(), None);

        // The window has passed, no echo at all — but the first such tick only
        // suspects (`IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`).
        let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(suspected).sole_carrier(),
            None,
            "the first tick past the window only suspects"
        );
        assert_eq!(
            table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::NeverHeard)
        );
        // ONCE only — otherwise it fills the log every 4 s and a real
        // rare transition becomes invisible.
        assert_eq!(
            table.tick(t0 + Duration::from_secs(60)).sole_carrier(),
            None
        );
    }

    /// `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: our own
    /// link-local changed in the first announce window, BEFORE the very first echo.
    ///
    /// At this time the echo physically flows but is not recognised: the self-echo filter in
    /// `discovery::recv_loop` checks the source against the old value of `watch`.
    /// After `PEER_JOB_INTERVAL` the address probe catches up, the echo starts
    /// being recognised — and `NeverHeard` must not be emitted even once.
    ///
    /// Execution proof: the arm asserts that the transition into
    /// suspicion was PASSED (the first tick past the window returned `None` with
    /// `last_self_echo == None`), not that "nothing crashed". Without this
    /// a green outcome is indistinguishable from "the branch was never reached".
    #[test]
    fn an_early_address_change_is_not_reported_as_never_heard() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        // The first tick sets the window's reference point (`first_tick_at`); without it
        // the count would start from the tick below and the suspicion branch would not run
        // at all — exactly what the control arm caught.
        assert_eq!(table.tick(t0).sole_carrier(), None);

        // The window has passed, the echo was not recognised even once — suspicion.
        let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(suspected).sole_carrier(),
            None,
            "the transition to suspicion happened: the window passed, no echo"
        );

        // The address probe caught up, the echo was recognised — BEFORE the confirming tick.
        let echo = suspected + Duration::from_millis(100);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: echo,
        });

        // The confirming tick arrives, but there is no verdict and there cannot be one.
        assert_eq!(
            table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
            None,
            "false NeverHeard: the echo came back, yet the diagnosis was issued anyway"
        );
        // From here on it is an ordinary live carrier, not "never heard".
        assert_eq!(
            table.tick(echo + Duration::from_secs(1)).sole_carrier(),
            None
        );
    }

    /// Control on the same scene: without the echo returning, the verdict IS issued.
    /// Without this arm, the green previous one would mean "`NeverHeard` was killed", and
    /// not "`NeverHeard` is no longer false".
    #[test]
    fn without_a_returning_echo_the_verdict_still_comes() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        assert_eq!(table.tick(t0).sole_carrier(), None);
        let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(table.tick(suspected).sole_carrier(), None);
        assert_eq!(
            table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::NeverHeard),
            "the discriminator is the returned echo, not a disabled verdict"
        );
    }

    /// Tripwire on the CONSTANTS for the start window — a pair to
    /// `the_confirming_tick_is_what_makes_the_constants_add_up`, which has
    /// its own arithmetic (that one about `Lost`, this one about `NeverHeard`).
    ///
    /// The numbers are literals on purpose: binding by constant names would follow
    /// their retuning and would not turn red from it.
    ///
    /// What to fix if it turns red: recompute the inequality and, if the margin
    /// went negative, add a second confirming tick — do not edit the number.
    #[test]
    fn the_confirming_tick_covers_an_early_address_change_too() {
        assert_eq!(MCAST_ECHO_TIMEOUT, Duration::from_millis(6500));
        assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(1600));
        assert_eq!(PEER_JOB_INTERVAL, Duration::from_secs(4));

        // The SAME ASSUMPTION as in the pair about `Lost`: the address probe latency
        // is taken as zero. A probe lagging longer than the margin returns a false
        // `NeverHeard` — the same defect, only rarer.
        let probe_latency_assumed = Duration::ZERO;

        // Worst case: the address changed at the very end of the first announce window.
        let change_at = ANNOUNCE_INTERVAL;
        // When the echo starts being recognised again after the change.
        let recovered = change_at + PEER_JOB_INTERVAL + probe_latency_assumed + ANNOUNCE_INTERVAL;
        // When the silence is noticed (from start, not from the change — no echo
        // at all, the count runs from the first tick).
        let noticed = MCAST_ECHO_TIMEOUT;
        let confirm_delay = PEER_JOB_INTERVAL;

        assert!(
            noticed < recovered,
            "without confirmation the report falls at {noticed:?}, and the echo              returns at {recovered:?} — exactly the defect that              confirmation exists for"
        );
        assert!(
            noticed + confirm_delay >= recovered,
            "confirmation no longer covers an early address change: we notice              at {noticed:?}, we report after {confirm_delay:?}, and the echo              returns only at {recovered:?}"
        );

        let slack = (noticed + confirm_delay) - recovered;
        assert_eq!(
            slack,
            Duration::from_millis(3300),
            "the margin changed — recompute the probe latency assumption"
        );
    }

    #[test]
    fn carrier_is_lost_then_recovered() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(t_silent).sole_carrier(),
            None,
            "the first silent tick only suspects"
        );
        let t_lost = t_silent + PEER_JOB_INTERVAL;
        assert_eq!(table.tick(t_lost).sole_carrier(), Some(CarrierEvent::Lost));
        // State unchanged — there must be no second event.
        assert_eq!(
            table.tick(t_lost + Duration::from_secs(4)).sole_carrier(),
            None,
            "the event must be on a TRANSITION, not on every tick"
        );

        let t_back = t_lost + Duration::from_secs(10);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t_back,
        });
        assert_eq!(
            table.tick(t_back).sole_carrier(),
            Some(CarrierEvent::Recovered)
        );
    }

    /// Control arm. Without it, a detector that always stays silent, and a detector
    /// that always shouts, give the same green result.
    #[test]
    fn regular_echo_never_reports_a_carrier_problem() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        // Echo every 4 s (the `PEER_JOB_INTERVAL` period) for one minute.
        for i in 0..15u64 {
            let t = t0 + Duration::from_secs(i * 4);
            table.apply_event(DiscoveryEvent::SelfEcho {
                interface: 0,
                at: t,
            });
            assert_eq!(
                table.tick(t).sole_carrier(),
                None,
                "carrier alive at tick {i}, nothing to complain about"
            );
        }
    }

    /// `IFACE-AUTO-CARRY-FOUR` item 1, that very scene. Our own
    /// link-local address changed — our echo stopped being recognised, then started again.
    /// The numbers are taken at the worst phase, not picked at random:
    ///
    /// * echo at 0, address change at 1.6 (the echo aged by `ANNOUNCE_INTERVAL`)
    /// * tick at 6.6 — the silence already exceeds `MCAST_ECHO_TIMEOUT`, and this is a FALSE
    ///   the carrier is intact, we simply have a different address
    /// * the echo is recognised again at 7.2 = 1.6 + `PEER_JOB_INTERVAL` +
    ///   `ANNOUNCE_INTERVAL` (the refresh task noticed, the announce went out with the new
    ///   token)
    /// * the confirming tick at 10.6 sees an echo aged 3.4 s, so there is nothing to report
    ///   (no false alarm)
    ///
    /// Remove the confirmation — the tick at 6.6 would report `Lost`, and the person would go
    /// looking for a firewall that is not there.
    #[test]
    fn an_address_change_does_not_read_as_a_lost_carrier() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let suspect_at = t0 + Duration::from_millis(6600);
        assert!(
            suspect_at.duration_since(t0) > MCAST_ECHO_TIMEOUT,
            "the scene must REACH the seam: without this the test is green by oversight"
        );
        assert_eq!(
            table.tick(suspect_at).sole_carrier(),
            None,
            "silence noticed, but the address may have changed — the report is premature"
        );

        // The refresh task noticed the change, the announce went out with the new token, the echo
        // is recognised again.
        let echo_back = t0 + Duration::from_millis(7200);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: echo_back,
        });

        assert_eq!(
            table.tick(suspect_at + PEER_JOB_INTERVAL).sole_carrier(),
            None,
            "the echo returned before confirmation — the carrier was not lost"
        );
    }

    /// Control arm for the previous one: the same scene, but the echo does NOT return.
    /// Without it, a "confirmation" that never reports would be
    /// indistinguishable from a correct one.
    #[test]
    fn a_carrier_that_stays_silent_is_still_reported_one_tick_later() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let suspect_at = t0 + Duration::from_millis(6600);
        assert_eq!(table.tick(suspect_at).sole_carrier(), None);
        assert_eq!(
            table.tick(suspect_at + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost),
            "the echo never returned — this is a real loss, and it must be named"
        );
    }

    /// Suspicion must not accumulate. Otherwise, after the very first loss
    /// and recovery, the next one would be reported from ONE tick — that is, exactly the
    /// defect we are fixing, only every other time.
    #[test]
    fn the_suspicion_does_not_survive_a_recovery() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let first = t0 + Duration::from_millis(6600);
        assert_eq!(table.tick(first).sole_carrier(), None);
        assert_eq!(
            table.tick(first + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost)
        );

        let back = first + Duration::from_secs(20);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: back,
        });
        assert_eq!(
            table.tick(back).sole_carrier(),
            Some(CarrierEvent::Recovered)
        );

        // The second loss must again cost two ticks.
        let second = back + MCAST_ECHO_TIMEOUT + Duration::from_millis(100);
        assert_eq!(
            table.tick(second).sole_carrier(),
            None,
            "the suspicion survived recovery — reported a second time from the same tick"
        );
        assert_eq!(
            table.tick(second + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost)
        );
    }

    /// The second half of the same pair; its absence was caught by a counter-factual: the arm
    /// "suspicion is not cleared by a returning echo" passed acceptance as green.
    /// The path through `Lost → Recovered` was covered; the path "suspected, the echo
    /// came back" was not, yet the state after it is exactly the same: suspicion
    /// left alive. The next silence is then reported from ONE tick,
    /// that is, the defect being fixed returns every other time.
    #[test]
    fn the_suspicion_does_not_survive_a_returning_echo() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        // Address change: suspicion arose and was cleared by the returning echo.
        assert_eq!(
            table.tick(t0 + Duration::from_millis(6600)).sole_carrier(),
            None
        );
        let echo_back = t0 + Duration::from_millis(7200);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: echo_back,
        });
        assert_eq!(
            table.tick(t0 + Duration::from_millis(10600)).sole_carrier(),
            None
        );

        // Now the carrier is genuinely lost — and this again costs two ticks.
        let silent = echo_back + MCAST_ECHO_TIMEOUT + Duration::from_millis(100);
        assert_eq!(
            table.tick(silent).sole_carrier(),
            None,
            "the suspicion survived the clearing — the next silence was reported from one tick"
        );
        assert_eq!(
            table.tick(silent + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost)
        );
    }

    /// Tripwire on the CONSTANTS, not on the mechanism.
    ///
    /// The scene above checks the behaviour with today's numbers. But the confirmation
    /// saves not "always" but as long as the ratio holds, and it holds with
    /// a margin of 3.3 s that is not recorded anywhere else. The numbers here are literals
    /// ON PURPOSE: binding by constant names would follow their retuning and
    /// would not turn red from it — this is the same class as "the guard watches the wrong
    /// pair".
    ///
    /// What to fix if it turns red: recompute the inequality and, if the margin went
    /// negative, add a second confirming tick — do not edit the number here.
    #[test]
    fn the_confirming_tick_is_what_makes_the_constants_add_up() {
        assert_eq!(MCAST_ECHO_TIMEOUT, Duration::from_millis(6500));
        assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(1600));
        assert_eq!(PEER_JOB_INTERVAL, Duration::from_secs(4));

        // Address probe latency. It is a term NOT for elegance: the ticker in
        // `spawn_address_refresh` is `MissedTickBehavior::Delay`, and the probe itself
        // is a netlink round-trip via `spawn_blocking`, so the boundary
        // for detecting a new address = the interval PLUS this. The value is taken as
        // zero, and this is an ASSUMPTION, not a measurement: netlink on a live machine
        // answers within fractions of a millisecond, but under load the blocking thread pool
        // may delay the call for a long time. The margin below is the difference with this term,
        // not a constant; a probe lagging longer than the margin returns a false `Lost`
        // — the same defect, only rarer and not reproducible.
        let probe_latency_assumed = Duration::ZERO;

        // When the silence will be noticed after the address change.
        let noticed = MCAST_ECHO_TIMEOUT - ANNOUNCE_INTERVAL;
        // When the echo starts being recognised again: address probe + announce with the new token.
        let recovered = PEER_JOB_INTERVAL + probe_latency_assumed + ANNOUNCE_INTERVAL;
        // One confirming peer_jobs tick.
        let confirm_delay = PEER_JOB_INTERVAL;

        assert!(
            noticed + confirm_delay >= recovered,
            "confirmation no longer covers the address-change window: we notice in \
             {noticed:?}, we report after {confirm_delay:?}, and the echo returns \
             only at {recovered:?}"
        );
        assert!(
            noticed < recovered,
            "without confirmation the report falls at {noticed:?}, and the echo returns \
             at {recovered:?} — exactly the defect that confirmation exists for"
        );

        // The margin is named as a number, not a word: the next reader must see
        // exactly how much there is and what it is shared with.
        let slack = (noticed + confirm_delay) - recovered;
        assert_eq!(
            slack,
            Duration::from_millis(3300),
            "the margin changed — recompute the probe latency assumption"
        );
    }

    #[test]
    fn tick_drops_expired_peers() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // Before the timeout — the peer is alive.
        let outcome = table.tick(t0 + Duration::from_secs(10));
        assert!(outcome.disconnected.is_empty());
        assert_eq!(table.len(), 1);

        // After 23s — the peer has expired.
        let outcome = table.tick(t0 + Duration::from_secs(23));
        assert_eq!(outcome.disconnected.len(), 1);
        assert_eq!(
            outcome.disconnected[0],
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
        assert!(table.is_empty());
    }

    #[test]
    fn tick_does_not_reverse_immediately_after_first_seen() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // Right after first-seen the reverse must not go out (fictitious last_reverse_sent=t0).
        let outcome = table.tick(t0);
        assert!(
            outcome.reverse_targets.is_empty(),
            "{:?}",
            outcome.reverse_targets
        );

        // After 3 seconds — still too early.
        let outcome = table.tick(t0 + Duration::from_secs(3));
        assert!(outcome.reverse_targets.is_empty());

        // After 6 seconds — time to reverse.
        let outcome = table.tick(t0 + Duration::from_secs(6));
        assert_eq!(outcome.reverse_targets.len(), 1);
        assert_eq!(
            outcome.reverse_targets[0].0,
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(outcome.reverse_targets[0].1, 2);
    }

    #[test]
    fn mark_reverse_sent_postpones_next_reverse() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // t0+6s → reverse ready.
        let t_reverse = t0 + Duration::from_secs(6);
        let outcome = table.tick(t_reverse);
        assert_eq!(outcome.reverse_targets.len(), 1);

        // Caller "sent" → mark it.
        table.mark_reverse_sent("fe80::1".parse().unwrap(), t_reverse);

        // After 3 more seconds — too early for the next one.
        let outcome = table.tick(t_reverse + Duration::from_secs(3));
        assert!(outcome.reverse_targets.is_empty());

        // After 6 more seconds — time again.
        let outcome = table.tick(t_reverse + Duration::from_secs(6));
        assert_eq!(outcome.reverse_targets.len(), 1);
    }

    #[test]
    fn expired_peer_is_not_in_reverse_targets() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // t0+30s: both expired and formally ready for a reverse — must land only in disconnected.
        let outcome = table.tick(t0 + Duration::from_secs(30));
        assert_eq!(outcome.disconnected.len(), 1);
        assert!(outcome.reverse_targets.is_empty());
    }

    #[test]
    fn two_peers_tracked_independently() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));
        let _ = table.apply_event(alive("fe80::2", 2, t0 + Duration::from_secs(1)));
        assert_eq!(table.len(), 2);

        // The first went silent, the second keeps being heard.
        let t1 = t0 + Duration::from_secs(10);
        let _ = table.apply_event(alive("fe80::2", 2, t1));

        let outcome = table.tick(t0 + Duration::from_secs(25));
        assert_eq!(
            outcome.disconnected,
            vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(table.len(), 1);
    }
}
