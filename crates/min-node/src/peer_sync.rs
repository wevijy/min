// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-DRIVER` (design `PROP-PEER-SYNC`): side A of
//! the sync between propagation nodes — the rules, without a transport.
//!
//! **The page is offered first** (`PROP-OFFER-WIRE`): A sends the page's
//! transient ids as an `/offer` request and the peer answers with a mask of
//! those it wants (`crate::propagation::offer`), so only those are pushed. A body goes over the
//! same upload arm a client uses, and a duplicate the mask missed is still
//! caught by the peer's own queue and seen table. A round offers once; a peer
//! that does not serve `/offer` is written off by
//! [`PEER_SYNC_OFFER_DEADLINE_MS`].
//!
//! What a round is: a page of this node's queue, taken after the peer's cursor
//! ([`min_store::Store::propagation_page_after`]), pushed **one body at a
//! time** — the verdict packet names a Link, not an envelope
//! (`PROP_VERDICT_LEN = 2`, [`crate::propagation`]), so two bodies in flight
//! would make the second verdict unreadable. A row is cleared when the peer
//! has dealt with it one way or another, and the cursor moves along the
//! cleared prefix; a peer that says `Throttled` ends the round with the row
//! uncleared.
//!
//! The Link is held while the bodies go (review of 2026-09-19): the handshake
//! with its post-quantum upgrade is expensive, so a round pays for one.
//!
//! Sans-io: no transport, no clock, no store. Time arrives as `now_ms` on the
//! same axis the rest of the node uses (`min_store::now_ms()`). The node half
//! is `node/peer_sync.rs`.

use std::collections::{HashMap, HashSet, VecDeque};

use min_identity::ADDRESS_LEN;

use crate::propagation::sync::TRANSIENT_ID_LEN;

/// How often side A looks at its peers, before the shift below.
///
/// **Measured, not chosen by eye** (decision F3 of §6.0 asks for a
/// measurement). Scene `crates/min-sim/scenarios/prop_peer_sync.toml`, main
/// arm, one offline envelope crossing S→A→B→R, 10 seeds per candidate, each
/// candidate its own build. Pre-registration and logs:
/// `target/gate-logs/prereg-tick.txt`. Delivery was 1.000 in all 40 runs and
/// `prop_ingest_stored` was 2 in all of them, so the arms differ in latency
/// and in nothing else:
///
/// | base | `e2e.p50_ms`, median [min..max] | rounds paid |
/// |---|---|---|
/// | 5 s | 44 007 [44 007..44 007] | 1 |
/// | 15 s | 57 008 [49 007..61 008] | 1 |
/// | 24 s | 71 008 [59 007..86 007] | 1 |
/// | 60 s | 121 007 [86 007..210 007] | 1–2 |
///
/// **The latency rule alone picks 5 s**, and it is not taken. Below about a
/// ten seconds the Link A→B follows the upload S→A so closely that the driver
/// becomes variant F3(a) — "push on receipt" — under the name of F3(c); the
/// user rejected (a) precisely because an observer then ties the sender to the
/// peer by time (risk R2). That is a decision, not a preference, and no
/// latency number overrides it. The 5 s arm shows this from the other side
/// too: its spread is exactly zero, because at that cadence the peer hop has
/// disappeared under the rest of the path and the tick is no longer what the
/// envelope waits for.
///
/// Of what is left, 15 s and 24 s lie inside each other's spread (14 s apart,
/// the 24 s arm spanning 27 s), so the pre-registered tie-break takes the
/// reference's own cadence — 24 s, `LXMRouter.py:31` × `:857` — which needs no
/// defence of its own. 60 s is out on both counts: the worst latency and the
/// only arm that paid a second round.
///
/// What the sweep could **not** price: the wake-up itself. Every tick reads a
/// cursor and a page per peer even when there is nothing to send, and on a
/// phone that is battery the simulator has no units for (risk R10). It argues
/// the same way as R2 — towards the longer interval — so it does not change
/// the choice; the number that would settle it is a measurement on a device.
pub const PEER_SYNC_TICK_BASE_MS: u64 = 24_000;

/// How far the tick may slide either way, as a fraction of
/// [`PEER_SYNC_TICK_BASE_MS`] (decision F3(c): the tick carries a random
/// shift, drawn from the node's own generator and not seeded).
///
/// The shift is what an observer pays for: a fixed tick makes the Link A→B
/// land at a predictable distance from the upload S→A, and the pair reads off
/// the wire (risk R2). It does not close R2 — the Links to one address from
/// one point still form a pattern — it only widens the window.
pub const PEER_SYNC_TICK_JITTER_PERCENT: u64 = 40;

/// The widest a tick may be shifted, in milliseconds.
pub const PEER_SYNC_TICK_JITTER_MS: u64 =
    PEER_SYNC_TICK_BASE_MS * PEER_SYNC_TICK_JITTER_PERCENT / 100;

/// Rows taken per round. Parity with the page of `/get`
/// (`propagation::sync::MAX_SYNC_IDS`): the next page follows on the next tick
/// (`STRATEGY_PERSISTENT`, `LXMPeer.py:33-35`), so this bounds one round and
/// not the queue.
pub const PEER_SYNC_PAGE_ROWS: usize = 16;

/// How long a round waits after a peer answered `Throttled`.
///
/// Parity with the reference's `PN_STAMP_THROTTLE` (`LXMRouter.py:60`, the
/// peer's reaction at `LXMPeer.py:417-421`): the peer said "too often", and
/// the answer to that is time, not a retry.
pub const PEER_SYNC_THROTTLE_PAUSE_MS: u64 = 180_000;

/// How long a body may be in flight before the round is written off.
///
/// Without it one lost verdict stalls the peer **for good**: the round would
/// stay in flight, and every later tick would step over that peer. The
/// deadline is generous — a verdict follows the body's own Resource over a
/// Link that is already up — because it is a write-off, not a schedule.
pub const PEER_SYNC_BODY_DEADLINE_MS: u64 = 60_000;

/// How long a round may wait for a session before it is written off, for the
/// same reason as [`PEER_SYNC_BODY_DEADLINE_MS`]: the upgrade has deadlines of
/// its own, but a refusal that never arrives must not hold the peer.
pub const PEER_SYNC_SESSION_DEADLINE_MS: u64 = 60_000;

/// How long a round waits for the answer to its `/offer`
/// (`PROP-OFFER-WIRE`), before the round is written off and the peer is
/// counted unreachable.
///
/// It has to exist, and it has to be the thing that fires against an old
/// node: a node that does not serve `/offer` drops the unknown path in
/// silence (`node/recv_data.rs`, risk R8), so there is no refusal to read —
/// only this deadline. Generous for the same reason as
/// [`PEER_SYNC_BODY_DEADLINE_MS`]: a REQUEST and its RESPONSE cross a Link
/// that is already up, so anything near the deadline is a peer that is not
/// answering rather than one that is slow.
pub const PEER_SYNC_OFFER_DEADLINE_MS: u64 = 30_000;

/// How many envelope origins side B remembers (decision F4(b): in memory, no
/// trace on disk, at the price of one extra round after a restart).
///
/// A bound rather than a growing map: forgetting an origin costs one body
/// offered back to the peer it came from, which its own queue answers
/// `Duplicate`. Losing the bound would cost memory with no ceiling.
pub const PEER_ORIGIN_MEMORY: usize = 1024;

/// One interval of the peer tick, shifted by `roll_ms`.
///
/// `roll_ms` is drawn over `0..=2×`[`PEER_SYNC_TICK_JITTER_MS`] by the caller
/// (the node's generator, F3(c)), so the interval lands in
/// `base ± jitter` with the base in the middle. A draw outside that span is
/// clamped rather than trusted: the shift is a privacy device, and a caller's
/// arithmetic slip must not turn it into a long silence.
pub fn tick_interval_ms(roll_ms: u64) -> u64 {
    let span = 2 * PEER_SYNC_TICK_JITTER_MS;
    PEER_SYNC_TICK_BASE_MS - PEER_SYNC_TICK_JITTER_MS + roll_ms.min(span)
}

/// A page with the echoes of this very peer taken off its front (F4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrimmedPage {
    /// The highest `ingest_seq` the cursor may move to straight away: these
    /// rows came from this peer, so it needs none of them.
    pub cleared_through: Option<i64>,
    /// What is left to offer. Empty means the whole page was this peer's own
    /// echo, and the round is not worth a Link.
    pub rows: Vec<(i64, [u8; TRANSIENT_ID_LEN])>,
}

/// Take this peer's own echoes off the front of a page.
///
/// Only the front: the cursor is a high-water mark, so a row can be cleared
/// only while everything before it is cleared too. An echo further in stays in
/// the page and is skipped when the round reaches it
/// ([`PeerRounds::next_body`]).
///
/// Why before the session and not during the round: a page that is nothing
/// but echoes would otherwise pay a Link and a post-quantum handshake to send
/// nothing at all — which is exactly what a pair of peers does with every
/// envelope one of them forwarded to the other.
pub fn trim_echoes(
    page: Vec<(i64, [u8; TRANSIENT_ID_LEN])>,
    is_own_echo: impl Fn(&[u8; TRANSIENT_ID_LEN]) -> bool,
) -> TrimmedPage {
    let mut cleared_through = None;
    let mut rows = page.into_iter().peekable();
    while let Some((seq, tid)) = rows.peek() {
        if !is_own_echo(tid) {
            break;
        }
        cleared_through = Some(*seq);
        rows.next();
    }
    TrimmedPage {
        cleared_through,
        rows: rows.collect(),
    }
}

/// What side A has counted about its peers. One name per decision the driver
/// makes, so a zero says which decision was not reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSyncCounter {
    /// A round began: there is mail for a due peer, and a session was asked
    /// for. Once per round, not once per tick.
    Started,
    /// The peer has mail waiting and no card of its own has ever given this
    /// node its key. **Decision F1(b):** no path request is sent — the route
    /// to a peer comes from its card or not at all — so this counter is the
    /// only place an operator sees a peer it cannot reach.
    NoPath,
    /// The session ended without carrying anything: refused by the upgrade,
    /// or written off by a deadline.
    LinkFailed,
    /// A body was handed to the session.
    BodySent,
    /// The peer answered `Accepted` (it stored the envelope, or already had
    /// it — for the sender the two are one outcome).
    BodyAccepted,
    /// The peer answered a terminal refusal: it will not take this envelope
    /// however often it is offered. **Decision F2(a):** the peer checks a
    /// body at its own price, like any client, so mail paid at A's price can
    /// be refused here. The row is cleared anyway, or the cursor would stand
    /// on it for ever (`LXMPeer.py:370-373`).
    BodyRefused,
    /// The peer answered `Throttled`: the round stops and waits
    /// [`PEER_SYNC_THROTTLE_PAUSE_MS`]. Separate from
    /// [`Self::BodyRefused`] because the row is **not** cleared — "too often"
    /// is about this moment, not about this envelope.
    Throttled,
}

/// Where one peer's round stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoundState {
    /// A session was asked for and the page waits for it.
    AwaitingSession { since_ms: u64 },
    /// `PROP-OFFER-WIRE`: the page was offered and the mask is the next
    /// thing to happen. No body moves until it arrives — that is the whole
    /// point of the phase.
    AwaitingOffer { since_ms: u64 },
    /// This body is out; its verdict is the next thing to happen.
    InFlight {
        seq: i64,
        tid: [u8; TRANSIENT_ID_LEN],
        sent_at_ms: u64,
    },
}

/// One peer's round: the page it is working through, and where it stands.
#[derive(Debug)]
struct PeerRound {
    page: VecDeque<(i64, [u8; TRANSIENT_ID_LEN])>,
    state: RoundState,
    /// `PROP-OFFER-WIRE`: the rows the peer answered "I have it" about.
    /// Empty until a mask comes back, so a round that never offered pushes
    /// everything — which is what the round did before the phase existed.
    declined: HashSet<[u8; TRANSIENT_ID_LEN]>,
    /// Was this round's page offered already? A round offers **once**: the
    /// mask is about the page, and the page does not change under it.
    offered: bool,
}

/// What the driver is to do next for a peer, once it has a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextBody {
    /// Push this row's envelope.
    Send {
        seq: i64,
        tid: [u8; TRANSIENT_ID_LEN],
    },
    /// This row needs no pushing — it came from this very peer (F4), or it
    /// left the queue between the page and the send. The cursor moves past
    /// it, and the caller asks again.
    Skip { seq: i64 },
    /// The page is done; the round is over.
    Done,
}

/// How a verdict moves the round on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictStep {
    /// The row is dealt with: move the cursor through `seq`, then ask for the
    /// next body.
    Clear { seq: i64 },
    /// The peer is throttling: the round ends here, and `seq` stays uncleared
    /// so it is offered again after the pause.
    Pause,
    /// There was nothing in flight on that Link — a verdict belonging to
    /// something else.
    Unexpected,
}

/// Side A's rounds, keyed by the peer's `lxmf.propagation` address.
#[derive(Debug, Default)]
pub struct PeerRounds {
    rounds: HashMap<[u8; ADDRESS_LEN], PeerRound>,
}

impl PeerRounds {
    /// Is a round already running for this peer? A tick steps over a peer
    /// whose round is in flight: the round, not the tick, drives the bodies.
    pub fn has_round(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.rounds.contains_key(peer)
    }

    /// Begin a round over `page`, waiting for a session.
    pub fn begin(
        &mut self,
        peer: [u8; ADDRESS_LEN],
        page: Vec<(i64, [u8; TRANSIENT_ID_LEN])>,
        now_ms: u64,
    ) {
        self.rounds.insert(
            peer,
            PeerRound {
                page: page.into_iter().collect(),
                state: RoundState::AwaitingSession { since_ms: now_ms },
                declined: HashSet::new(),
                offered: false,
            },
        );
    }

    /// End the round, whatever it was doing.
    pub fn end(&mut self, peer: &[u8; ADDRESS_LEN]) {
        self.rounds.remove(peer);
    }

    /// Is this round waiting for a session (rather than for a verdict)?
    pub fn awaits_session(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        matches!(
            self.rounds.get(peer).map(|r| r.state),
            Some(RoundState::AwaitingSession { .. })
        )
    }

    /// A round that has outstayed its deadline — the session that never came,
    /// or the verdict that never came. `None` while it is inside both.
    pub fn overdue(&self, peer: &[u8; ADDRESS_LEN], now_ms: u64) -> bool {
        match self.rounds.get(peer).map(|r| r.state) {
            Some(RoundState::AwaitingSession { since_ms }) => {
                now_ms.saturating_sub(since_ms) > PEER_SYNC_SESSION_DEADLINE_MS
            }
            Some(RoundState::AwaitingOffer { since_ms }) => {
                now_ms.saturating_sub(since_ms) > PEER_SYNC_OFFER_DEADLINE_MS
            }
            Some(RoundState::InFlight { sent_at_ms, .. }) => {
                now_ms.saturating_sub(sent_at_ms) > PEER_SYNC_BODY_DEADLINE_MS
            }
            None => false,
        }
    }

    /// `PROP-OFFER-WIRE`: is this round waiting for the answer to its offer?
    ///
    /// A tick that finds a round here does nothing at all — not even ask the
    /// boundary again. The answer arrives on the Link, not on the tick.
    pub fn awaits_offer(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        matches!(
            self.rounds.get(peer).map(|r| r.state),
            Some(RoundState::AwaitingOffer { .. })
        )
    }

    /// `PROP-OFFER-WIRE`: has this round already put its page on the wire?
    ///
    /// A round offers once. Asking twice would be answered against the same
    /// page and would pay a second packet to learn the same thing, and after
    /// a verdict the round is back in `AwaitingSession` — which is the state
    /// a fresh round is in too, so the state alone cannot tell them apart.
    pub fn has_offered(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.rounds.get(peer).is_some_and(|r| r.offered)
    }

    /// `PROP-OFFER-WIRE`: the ids of the page still to go, in the order the
    /// mask will answer them.
    ///
    /// Empty when there is no round. The order is the page's own and nothing
    /// pops from it between the offer and its answer, so position `i` here
    /// and bit `i` of the mask are the same row.
    pub fn offer_ids(&self, peer: &[u8; ADDRESS_LEN]) -> Vec<[u8; TRANSIENT_ID_LEN]> {
        self.rounds
            .get(peer)
            .map(|r| r.page.iter().map(|(_, tid)| *tid).collect())
            .unwrap_or_default()
    }

    /// The page of `peer` is on the wire as an offer.
    pub fn note_offer_sent(&mut self, peer: &[u8; ADDRESS_LEN], now_ms: u64) {
        if let Some(round) = self.rounds.get_mut(peer) {
            round.offered = true;
            round.state = RoundState::AwaitingOffer { since_ms: now_ms };
        }
    }

    /// The peer answered the offer: `wanted[i]` is about the `i`-th id of
    /// [`Self::offer_ids`].
    ///
    /// Everything not wanted is declined and will be skipped by
    /// [`Self::next_body`] — the cursor still moves through it, because a row
    /// the peer already holds is dealt with as surely as one it accepts.
    /// Returns how many rows are left to send, so the caller can count the
    /// round that bought nothing without asking a second question.
    pub fn apply_offer(&mut self, peer: &[u8; ADDRESS_LEN], wanted: &[bool], now_ms: u64) -> usize {
        let Some(round) = self.rounds.get_mut(peer) else {
            return 0;
        };
        round.declined = round
            .page
            .iter()
            .enumerate()
            .filter(|(i, _)| !wanted.get(*i).copied().unwrap_or(false))
            .map(|(_, (_, tid))| *tid)
            .collect();
        // Back to waiting for a session, with the clock restarted: the
        // caller pushes the first wanted body at once, and a round whose
        // send finds no session is written off on its own schedule rather
        // than against the moment the offer went out.
        round.state = RoundState::AwaitingSession { since_ms: now_ms };
        round.page.len() - round.declined.len()
    }

    /// The next row of the round, given what the caller knows about it:
    /// `is_own_echo` answers "did this envelope come from this peer" (F4), and
    /// `has_body` answers "is the row still in the queue".
    ///
    /// The two questions are the caller's because the answers live in the
    /// node's memory and in its store, and this module has neither.
    pub fn next_body(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        is_own_echo: impl Fn(&[u8; TRANSIENT_ID_LEN]) -> bool,
    ) -> NextBody {
        let Some(round) = self.rounds.get_mut(peer) else {
            return NextBody::Done;
        };
        let Some((seq, tid)) = round.page.pop_front() else {
            return NextBody::Done;
        };
        // Two reasons a row needs no body, and they are one outcome: the
        // peer gave it to us (F4), or the peer just said it has it
        // (`PROP-OFFER-WIRE`). Either way the cursor moves and nothing is
        // transferred.
        if is_own_echo(&tid) || round.declined.contains(&tid) {
            return NextBody::Skip { seq };
        }
        NextBody::Send { seq, tid }
    }

    /// The body of `seq` is on its way to `peer`.
    pub fn note_sent(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        seq: i64,
        tid: [u8; TRANSIENT_ID_LEN],
        now_ms: u64,
    ) {
        if let Some(round) = self.rounds.get_mut(peer) {
            round.state = RoundState::InFlight {
                seq,
                tid,
                sent_at_ms: now_ms,
            };
        }
    }

    /// The peer answered about the body in flight.
    ///
    /// `terminal` is the caller's reading of the verdict: `true` for anything
    /// that will not change on a retry (accepted, or refused by name), `false`
    /// for `Throttled`. The row of a terminal outcome is cleared — including a
    /// refusal, or the cursor would stand on an envelope this peer never takes
    /// (`LXMPeer.py:370-373`).
    pub fn note_verdict(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        terminal: bool,
        now_ms: u64,
    ) -> VerdictStep {
        let Some(round) = self.rounds.get_mut(peer) else {
            return VerdictStep::Unexpected;
        };
        let RoundState::InFlight { seq, .. } = round.state else {
            return VerdictStep::Unexpected;
        };
        if !terminal {
            self.rounds.remove(peer);
            return VerdictStep::Pause;
        }
        // Back to waiting: the caller sends the next body at once, and the
        // deadline starts now so that a round whose next send finds no
        // session is written off on its own schedule rather than instantly.
        round.state = RoundState::AwaitingSession { since_ms: now_ms };
        VerdictStep::Clear { seq }
    }
}

/// Which peer an envelope came from, remembered in memory only (F4(b)).
///
/// Decision F4 of §6.0 chose memory over a column in the queue: a column would
/// leave "this envelope came from peer X" on the disk of a node that is seized,
/// and the whole point of the layer is that the queue is opaque. The price is
/// one extra body per peer after a restart, which the peer answers
/// `Duplicate`.
#[derive(Debug, Default)]
pub struct PeerOrigins {
    of: HashMap<[u8; TRANSIENT_ID_LEN], [u8; ADDRESS_LEN]>,
    /// Insert order, for the bound: the oldest memory goes first.
    order: VecDeque<[u8; TRANSIENT_ID_LEN]>,
}

impl PeerOrigins {
    /// This envelope arrived over a session with `peer`.
    ///
    /// The first origin stays: an envelope that later arrives from a second
    /// peer is already a duplicate there, so the second sender learns nothing
    /// from being forgotten here.
    pub fn note(&mut self, tid: [u8; TRANSIENT_ID_LEN], peer: [u8; ADDRESS_LEN]) {
        if self.of.contains_key(&tid) {
            return;
        }
        if self.order.len() >= PEER_ORIGIN_MEMORY {
            if let Some(oldest) = self.order.pop_front() {
                self.of.remove(&oldest);
            }
        }
        self.of.insert(tid, peer);
        self.order.push_back(tid);
    }

    /// Did this envelope come from this peer?
    pub fn is_from(&self, tid: &[u8; TRANSIENT_ID_LEN], peer: &[u8; ADDRESS_LEN]) -> bool {
        self.of.get(tid) == Some(peer)
    }

    /// The row has left this node's queue for good; the memory of where it
    /// came from goes with it (F4: "in memory, until the cursor passes").
    pub fn forget(&mut self, tid: &[u8; TRANSIENT_ID_LEN]) {
        if self.of.remove(tid).is_some() {
            self.order.retain(|t| t != tid);
        }
    }

    /// How many origins are remembered — the execution proof of an arm that
    /// reads a zero out of [`Self::is_from`].
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.of.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.of.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; ADDRESS_LEN] = [0x0B; ADDRESS_LEN];
    const OTHER: [u8; ADDRESS_LEN] = [0x0C; ADDRESS_LEN];

    fn tid(byte: u8) -> [u8; TRANSIENT_ID_LEN] {
        [byte; TRANSIENT_ID_LEN]
    }

    /// The shift is bounded on both sides and centred on the base: a draw of
    /// zero is the earliest tick, the widest draw the latest, and neither
    /// leaves `base ± jitter`.
    #[test]
    fn the_tick_slides_within_its_named_span() {
        let span = 2 * PEER_SYNC_TICK_JITTER_MS;
        assert_eq!(
            tick_interval_ms(0),
            PEER_SYNC_TICK_BASE_MS - PEER_SYNC_TICK_JITTER_MS
        );
        assert_eq!(
            tick_interval_ms(span),
            PEER_SYNC_TICK_BASE_MS + PEER_SYNC_TICK_JITTER_MS
        );
        assert_eq!(
            tick_interval_ms(PEER_SYNC_TICK_JITTER_MS),
            PEER_SYNC_TICK_BASE_MS
        );
        assert_eq!(
            tick_interval_ms(u64::MAX),
            PEER_SYNC_TICK_BASE_MS + PEER_SYNC_TICK_JITTER_MS,
            "a draw outside the span is clamped, never a long silence"
        );
        const {
            assert!(
                PEER_SYNC_TICK_JITTER_MS > 0,
                "a jitter of zero would be decision F3(б), not F3(в)"
            )
        };
    }

    /// One body at a time, and the verdict of each one moves the cursor before
    /// the next goes out. The execution proof is the sequence of steps, not
    /// the absence of a panic.
    #[test]
    fn a_round_pushes_one_body_at_a_time_and_clears_each_row() {
        let mut rounds = PeerRounds::default();
        rounds.begin(PEER, vec![(5, tid(1)), (6, tid(2))], 1_000);
        assert!(rounds.has_round(&PEER));
        assert!(rounds.awaits_session(&PEER));

        let first = rounds.next_body(&PEER, |_| false);
        assert_eq!(
            first,
            NextBody::Send {
                seq: 5,
                tid: tid(1)
            }
        );
        rounds.note_sent(&PEER, 5, tid(1), 1_100);
        assert!(
            !rounds.awaits_session(&PEER),
            "a body is out, not a session"
        );
        assert_eq!(
            rounds.next_body(&PEER, |_| false),
            NextBody::Send {
                seq: 6,
                tid: tid(2)
            },
            "the page keeps its order"
        );

        assert_eq!(
            rounds.note_verdict(&PEER, true, 1_150),
            VerdictStep::Clear { seq: 5 }
        );
        rounds.note_sent(&PEER, 6, tid(2), 1_200);
        assert_eq!(
            rounds.note_verdict(&PEER, true, 1_250),
            VerdictStep::Clear { seq: 6 }
        );
        assert_eq!(
            rounds.next_body(&PEER, |_| false),
            NextBody::Done,
            "the page is exhausted"
        );
    }

    /// `Throttled` is not a refusal of the envelope: the round stops and the
    /// row stays uncleared, so the next round offers it again.
    #[test]
    fn a_throttled_peer_ends_the_round_with_the_row_uncleared() {
        let mut rounds = PeerRounds::default();
        rounds.begin(PEER, vec![(5, tid(1)), (6, tid(2))], 1_000);
        let _ = rounds.next_body(&PEER, |_| false);
        rounds.note_sent(&PEER, 5, tid(1), 1_100);

        assert_eq!(rounds.note_verdict(&PEER, false, 1_150), VerdictStep::Pause);
        assert!(
            !rounds.has_round(&PEER),
            "the round is over; the cursor never heard about row 5"
        );
    }

    /// A verdict on a peer with nothing in flight belongs to something else
    /// and must not clear a row.
    #[test]
    fn a_verdict_without_a_body_in_flight_clears_nothing() {
        let mut rounds = PeerRounds::default();
        assert_eq!(
            rounds.note_verdict(&PEER, true, 1_000),
            VerdictStep::Unexpected
        );
        rounds.begin(PEER, vec![(5, tid(1))], 1_000);
        assert_eq!(
            rounds.note_verdict(&PEER, true, 1_000),
            VerdictStep::Unexpected,
            "awaiting a session is not awaiting a verdict"
        );
    }

    /// Both deadlines are real: a session that never comes and a verdict that
    /// never comes each end the round, and neither fires early.
    #[test]
    fn a_round_is_written_off_by_each_of_its_two_deadlines() {
        let mut rounds = PeerRounds::default();
        rounds.begin(PEER, vec![(5, tid(1))], 1_000);
        assert!(!rounds.overdue(&PEER, 1_000 + PEER_SYNC_SESSION_DEADLINE_MS));
        assert!(rounds.overdue(&PEER, 1_001 + PEER_SYNC_SESSION_DEADLINE_MS));

        let _ = rounds.next_body(&PEER, |_| false);
        rounds.note_sent(&PEER, 5, tid(1), 2_000);
        assert!(!rounds.overdue(&PEER, 2_000 + PEER_SYNC_BODY_DEADLINE_MS));
        assert!(rounds.overdue(&PEER, 2_001 + PEER_SYNC_BODY_DEADLINE_MS));
        assert!(
            !rounds.overdue(&OTHER, u64::MAX),
            "a peer with no round is never overdue"
        );
    }

    /// F4: a body that came from this peer is skipped rather than offered
    /// back, and its row is still cleared — otherwise the cursor would stand
    /// on it for ever.
    #[test]
    fn a_body_that_came_from_this_peer_is_skipped_not_offered_back() {
        let mut origins = PeerOrigins::default();
        origins.note(tid(1), PEER);
        assert_eq!(origins.len(), 1, "execution proof: the origin was noted");
        assert!(origins.is_from(&tid(1), &PEER));
        assert!(
            !origins.is_from(&tid(1), &OTHER),
            "control: another peer is not the origin of this body"
        );

        let mut rounds = PeerRounds::default();
        rounds.begin(PEER, vec![(5, tid(1)), (6, tid(2))], 1_000);
        assert_eq!(
            rounds.next_body(&PEER, |t| origins.is_from(t, &PEER)),
            NextBody::Skip { seq: 5 }
        );
        assert_eq!(
            rounds.next_body(&PEER, |t| origins.is_from(t, &PEER)),
            NextBody::Send {
                seq: 6,
                tid: tid(2)
            },
            "the round goes on with the body that did not come from this peer"
        );
    }

    /// A page that is nothing but this peer's own echoes costs no Link: the
    /// cursor moves over it and the round never starts. The arm names both
    /// halves — what was cleared, and that nothing is left.
    #[test]
    fn a_page_of_this_peers_own_echoes_clears_without_a_round() {
        let mut origins = PeerOrigins::default();
        origins.note(tid(1), PEER);
        origins.note(tid(2), PEER);
        let trimmed = trim_echoes(vec![(5, tid(1)), (6, tid(2))], |t| {
            origins.is_from(t, &PEER)
        });
        assert_eq!(
            trimmed,
            TrimmedPage {
                cleared_through: Some(6),
                rows: Vec::new()
            }
        );
    }

    /// Only the FRONT is trimmed: the cursor is a high-water mark, so an echo
    /// behind a body that still has to go stays in the page.
    #[test]
    fn an_echo_behind_a_live_row_stays_in_the_page() {
        let mut origins = PeerOrigins::default();
        origins.note(tid(1), PEER);
        origins.note(tid(3), PEER);
        let trimmed = trim_echoes(vec![(5, tid(1)), (6, tid(2)), (7, tid(3))], |t| {
            origins.is_from(t, &PEER)
        });
        assert_eq!(
            trimmed,
            TrimmedPage {
                cleared_through: Some(5),
                rows: vec![(6, tid(2)), (7, tid(3))]
            },
            "row 7 is an echo too, but clearing it now would jump over row 6"
        );
    }

    /// Control: with nothing remembered, the page comes back whole — so the
    /// two arms above are about the origins and not about `trim_echoes`.
    #[test]
    fn a_page_with_no_remembered_origin_is_untouched() {
        let origins = PeerOrigins::default();
        assert!(origins.is_empty());
        let page = vec![(5, tid(1)), (6, tid(2))];
        let trimmed = trim_echoes(page.clone(), |t| origins.is_from(t, &PEER));
        assert_eq!(
            trimmed,
            TrimmedPage {
                cleared_through: None,
                rows: page
            }
        );
    }

    /// The memory of origins is bounded, and the bound throws away the oldest
    /// — not the newest, which is the one a round is about to consult.
    #[test]
    fn the_origin_memory_is_bounded_and_forgets_the_oldest_first() {
        let mut origins = PeerOrigins::default();
        for i in 0..PEER_ORIGIN_MEMORY {
            let mut t = [0u8; TRANSIENT_ID_LEN];
            t[..8].copy_from_slice(&(i as u64).to_be_bytes());
            origins.note(t, PEER);
        }
        assert_eq!(origins.len(), PEER_ORIGIN_MEMORY);
        let oldest = {
            let mut t = [0u8; TRANSIENT_ID_LEN];
            t[..8].copy_from_slice(&0u64.to_be_bytes());
            t
        };
        assert!(origins.is_from(&oldest, &PEER));

        origins.note(tid(0xEE), OTHER);
        assert_eq!(origins.len(), PEER_ORIGIN_MEMORY, "the bound holds");
        assert!(
            !origins.is_from(&oldest, &PEER),
            "the oldest memory went, and the cost is one duplicate body"
        );
        assert!(origins.is_from(&tid(0xEE), &OTHER), "the newest stayed");
    }

    /// A row that leaves this node's queue takes its origin with it: the
    /// memory is per row, not per peer.
    #[test]
    fn forgetting_a_row_forgets_where_it_came_from() {
        let mut origins = PeerOrigins::default();
        origins.note(tid(1), PEER);
        origins.note(tid(2), PEER);
        origins.forget(&tid(1));
        assert!(!origins.is_from(&tid(1), &PEER));
        assert!(
            origins.is_from(&tid(2), &PEER),
            "control: the other row is untouched, so the miss above is the \
             forget and not the map"
        );
        assert_eq!(origins.len(), 1);
    }
}
