// SPDX-License-Identifier: Apache-2.0
//! TASK-395: our card to a neighbour the moment it appears.
//!
//! A node announces itself in the first 2 s after start and then every
//! 240 s ± 10 %, and a transport sends only to the peers it already knows. A
//! neighbour found after that first announce — an AutoInterface beacon every
//! 1.6 s, a BLE connection that takes longer, a peer that toggled its
//! transport — waited for the next tick: `nearby_first_contact_sim` measured
//! 213–254 s to first contact, 5 seeds of 5, Wi-Fi and BLE alike.
//!
//! Two triggers, one unicast card each:
//! - `PeerConnected(addr)`: the transport found a new neighbour;
//! - a neighbour's own card marked as a path response (`0x0B`, no
//!   `transport_id`) that no path request asked for: it found us, maybe
//!   after a restart our transport never noticed (an AutoInterface peer
//!   lives 22 s past its last beacon). A target broadcasts its answer to a
//!   request, so a node that asked or relayed the question remembers it
//!   for RNS's 15 s path-request timeout and does not answer the answer.
//!
//! At start neither trigger sends: our first broadcast, due within the start
//! window, reaches every neighbour already connected. A crowd switched on
//! together would otherwise send N−1 cards per node at once, which
//! `capacity_gate` measured as 7.3 % of announce receptions colliding on BLE
//! against its 2 % ceiling. The neighbours met before that broadcast are kept
//! instead, and at [`START_HELLO_AFTER`] those whose own card we still have
//! not heard get ours as a hello: a node restarted next to one that was not
//! hears it then, not 240 s later. A crowd that heard itself sends nothing.
//!
//! What keeps it from storming a dense mesh or BLE:
//! - the card goes to that one neighbour (`try_send_to`), never a broadcast;
//! - it is marked as a path response, which relays do not forward
//!   (`relay::relay_announce`, RNS `Transport.py:1872`): a meeting costs one
//!   card per side on one edge, not a flood;
//! - one card per neighbour per [`NEIGHBOUR_ANNOUNCE_WINDOW`], which also stops
//!   the two triggers from answering each other;
//! - the shared `announce_limiter` caps it with every other card.
//!
//! python-rns has no such step: `AutoInterface.add_peer` spawns the peer
//! interface and announces nothing, so a Reticulum app that wants to be found
//! at once announces on its own schedule.

use super::*;
use std::time::Instant;

/// How long a neighbour that got our card is not sent another one by these
/// triggers. Bounds a flapping link to one card per neighbour per window and
/// ends the exchange after one card each way: the neighbour's answer to our
/// card lands inside the window. Short next to the 240 s tick, so a peer that
/// restarts a few seconds later still gets an answer.
pub(super) const NEIGHBOUR_ANNOUNCE_WINDOW: Duration = Duration::from_secs(10);

/// When the start check runs, counted from the loop's start: one start
/// window for every first broadcast of a crowd switched on together, one
/// more for those cards to land. A restarted node hears a neighbour that did
/// not restart within this plus one round trip.
pub(super) const START_HELLO_AFTER: Duration = Duration::from_secs(4);

/// How long a path request we sent or heard makes a path response for its
/// destination an answer rather than a hello: RNS `PATH_REQUEST_TIMEOUT`.
/// A later answer counts as a hello and costs one card back.
const ASKED_PATH_MEMORY: Duration =
    Duration::from_secs(crate::config::DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS);

/// How many asked destinations are kept. A flood of requests for random
/// destinations stops growing the map here; an answer it then forgets costs
/// one card back.
const ASKED_PATHS_MAX: usize = 256;

/// The node's start phase, when each neighbour last got our card, and the
/// path requests that make a path response an answer.
pub(super) struct NeighbourAnnounces {
    sent_at: HashMap<TransportAddr, Instant>,
    /// Destinations a path request was sent or heard for lately. A target
    /// answers a request by broadcast, so its answer reaches neighbours that
    /// did not ask; one that did ask, or relayed the question, must not take
    /// the answer for a hello and send its card back.
    asked: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    /// Whether our first broadcast went: it reached every neighbour then
    /// connected, and one found later is owed a card of its own.
    broadcast_went: bool,
    /// Neighbours met before that broadcast whose own card we have not
    /// heard; `None` once the start check ran.
    unheard: Option<HashSet<TransportAddr>>,
}

impl Default for NeighbourAnnounces {
    fn default() -> Self {
        Self {
            sent_at: HashMap::new(),
            asked: HashMap::new(),
            broadcast_went: false,
            unheard: Some(HashSet::new()),
        }
    }
}

impl NeighbourAnnounces {
    /// A path request for `dest` was sent or heard at `now`.
    pub(super) fn note_path_request(&mut self, dest: [u8; ADDRESS_LEN], now: tokio::time::Instant) {
        self.asked
            .retain(|_, at| now.saturating_duration_since(*at) < ASKED_PATH_MEMORY);
        if self.asked.len() < ASKED_PATHS_MAX || self.asked.contains_key(&dest) {
            self.asked.insert(dest, now);
        }
    }

    /// Whether a path response for `dest` at `now` answers a request.
    fn was_asked(&self, dest: &[u8; ADDRESS_LEN], now: tokio::time::Instant) -> bool {
        self.asked
            .get(dest)
            .is_some_and(|at| now.saturating_duration_since(*at) < ASKED_PATH_MEMORY)
    }

    /// Whether `announce` is a neighbour's own card sent as a hello: a path
    /// response (`0x0B`) without `transport_id` that no request asked for.
    pub(super) fn is_hello(
        &self,
        announce: &min_packet::AnnouncePacket,
        now: tokio::time::Instant,
    ) -> bool {
        announce.is_path_response
            && announce.transport_id.is_none()
            && !self.was_asked(&announce.destination_hash, now)
    }

    /// Our self-announce was broadcast to every neighbour connected now.
    pub(super) fn note_broadcast(&mut self) {
        self.broadcast_went = true;
    }

    /// The transport found `addr`; whether it gets our card now. Before our
    /// first broadcast it does not: the broadcast will reach it.
    pub(super) fn on_connected(&mut self, addr: TransportAddr) -> bool {
        match (&mut self.unheard, self.broadcast_went) {
            (Some(unheard), false) => {
                unheard.insert(addr);
                false
            }
            _ => true,
        }
    }

    /// `addr` sent its own card (no `transport_id`); whether a hello among
    /// such cards gets one back. Before our first broadcast it does not.
    pub(super) fn on_neighbour_card(&mut self, addr: TransportAddr) -> bool {
        if let Some(unheard) = &mut self.unheard {
            unheard.remove(&addr);
        }
        self.broadcast_went
    }

    /// Whether the start check is still to run.
    pub(super) fn start_check_due(&self) -> bool {
        self.unheard.is_some()
    }

    /// End the start phase: the neighbours met before our first broadcast
    /// whose card we never heard, each owed a hello. Sorted, so a seeded
    /// simulation sends them in one order.
    pub(super) fn take_unheard(&mut self) -> Vec<TransportAddr> {
        self.broadcast_went = true;
        let mut owed: Vec<_> = self
            .unheard
            .take()
            .unwrap_or_default()
            .into_iter()
            .collect();
        owed.sort_by_key(|addr| format!("{addr:?}"));
        owed
    }

    /// Whether `addr` may get our card at `now`; a `true` books the send.
    /// Entries past the window are dropped, so the map holds only the
    /// neighbours met within it.
    pub(super) fn claim(&mut self, addr: TransportAddr, now: Instant) -> bool {
        let fresh = |at: &Instant| now.saturating_duration_since(*at) < NEIGHBOUR_ANNOUNCE_WINDOW;
        self.sent_at.retain(|_, at| fresh(at));
        if self.sent_at.contains_key(&addr) {
            return false;
        }
        self.sent_at.insert(addr, now);
        true
    }
}

/// Who we are, for the card: the parts of [`LoopEnv`] it needs, which
/// `on_announce` holds unbundled.
pub(super) struct Me<'a> {
    pub(super) clock: Clock,
    pub(super) me: &'a PrivateIdentity,
    pub(super) my_lxmf_dest: &'a Destination,
    pub(super) events_tx: &'a Option<EventSink>,
}

impl<'a> Me<'a> {
    pub(super) fn of(env: &LoopEnv<'a>) -> Self {
        Self {
            clock: env.clock,
            me: env.me,
            my_lxmf_dest: env.my_lxmf_dest,
            events_tx: env.events_tx,
        }
    }
}

/// Send our card to the neighbour at `addr`, once per window.
pub(super) async fn announce_to_neighbour<T: Transport>(
    addr: TransportAddr,
    who: Me<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Me {
        clock,
        me,
        my_lxmf_dest,
        events_tx,
    } = who;
    let now = clock.now();
    if !state.announce.neighbour_announces.claim(addr, now) {
        return;
    }
    let raw = crate::handlers::announce_wire_observed(
        &build_path_response_announce(me, &state.announce.announce_app_data, my_lxmf_dest, clock),
        "neighbour",
    );
    let bytes = raw.len() as u64;
    if !state.announce.announce_limiter.can_send(now, bytes) {
        if let Some(sink) = events_tx {
            sink.note_announce_tx_capped();
        }
        tracing::debug!(?addr, "TASK-395: neighbour card eaten by the rate cap");
        return;
    }
    match transport.try_send_to(addr, raw).await {
        Ok(()) => {
            state.announce.announce_limiter.record_sent(now, bytes);
            tracing::debug!(?addr, "TASK-395: card sent to a new neighbour");
        }
        Err(e) => tracing::debug!(?addr, error = %e, "TASK-395: neighbour card send failed"),
    }
}

/// The start check: a hello to each neighbour met before our first broadcast
/// whose own card never came.
pub(super) async fn start_hellos<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let owed = state.announce.neighbour_announces.take_unheard();
    if !owed.is_empty() {
        tracing::debug!(
            count = owed.len(),
            "TASK-395: start hellos to unheard neighbours"
        );
    }
    for addr in owed {
        announce_to_neighbour(addr, Me::of(env), transport, state).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(last: u16) -> TransportAddr {
        TransportAddr::Udp {
            addr: std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
            scope_id: 3,
        }
    }

    #[test]
    fn one_card_per_neighbour_per_window() {
        let mut sent = NeighbourAnnounces::default();
        let t0 = Instant::now();
        assert!(sent.claim(udp(1), t0), "a new neighbour gets a card");
        assert!(sent.claim(udp(2), t0), "the window is per neighbour");
        let inside = t0 + NEIGHBOUR_ANNOUNCE_WINDOW - Duration::from_millis(1);
        assert!(
            !sent.claim(udp(1), inside),
            "no second card inside the window"
        );
        let past = t0 + NEIGHBOUR_ANNOUNCE_WINDOW;
        assert!(sent.claim(udp(1), past), "the window ends");
    }

    #[test]
    fn the_map_keeps_only_neighbours_within_the_window() {
        let mut sent = NeighbourAnnounces::default();
        let t0 = Instant::now();
        for last in 0..100 {
            assert!(sent.claim(udp(last), t0));
        }
        assert!(sent.claim(udp(500), t0 + NEIGHBOUR_ANNOUNCE_WINDOW));
        assert_eq!(sent.sent_at.len(), 1, "the 100 expired entries went");
    }

    #[test]
    fn before_the_first_broadcast_no_trigger_sends() {
        let mut start = NeighbourAnnounces::default();
        assert!(!start.on_connected(udp(1)), "the broadcast will reach it");
        assert!(!start.on_neighbour_card(udp(2)), "no answer before it");
        start.note_broadcast();
        assert!(
            start.on_connected(udp(3)),
            "met after the broadcast: card now"
        );
        assert!(
            start.on_neighbour_card(udp(4)),
            "a hello now gets an answer"
        );
    }

    #[test]
    fn the_start_check_owes_a_hello_only_to_the_unheard() {
        let mut start = NeighbourAnnounces::default();
        start.on_connected(udp(1));
        start.on_connected(udp(2));
        start.note_broadcast();
        start.on_connected(udp(3));
        start.on_neighbour_card(udp(1));
        assert!(start.start_check_due());
        assert_eq!(
            start.take_unheard(),
            vec![udp(2)],
            "1 was heard, 3 got its card"
        );
        assert!(!start.start_check_due(), "the check runs once");
        assert!(start.on_connected(udp(5)), "after it every meeting sends");
    }

    #[test]
    fn a_path_request_makes_the_answer_no_hello_for_its_timeout() {
        let mut asked = NeighbourAnnounces::default();
        let t0 = tokio::time::Instant::now();
        assert!(!asked.was_asked(&[1; ADDRESS_LEN], t0), "nothing asked yet");
        asked.note_path_request([1; ADDRESS_LEN], t0);
        assert!(asked.was_asked(
            &[1; ADDRESS_LEN],
            t0 + ASKED_PATH_MEMORY - Duration::from_millis(1)
        ));
        assert!(!asked.was_asked(&[2; ADDRESS_LEN], t0), "per destination");
        assert!(
            !asked.was_asked(&[1; ADDRESS_LEN], t0 + ASKED_PATH_MEMORY),
            "it is forgotten"
        );
    }

    #[test]
    fn a_request_flood_stops_growing_the_memory() {
        let mut asked = NeighbourAnnounces::default();
        let t0 = tokio::time::Instant::now();
        for i in 0..(ASKED_PATHS_MAX as u32 + 10) {
            let mut dest = [0; ADDRESS_LEN];
            dest[..4].copy_from_slice(&i.to_be_bytes());
            asked.note_path_request(dest, t0);
        }
        assert_eq!(asked.asked.len(), ASKED_PATHS_MAX);
        asked.note_path_request([0xff; ADDRESS_LEN], t0 + ASKED_PATH_MEMORY);
        assert_eq!(asked.asked.len(), 1, "the expired entries went");
    }
}
