// SPDX-License-Identifier: Apache-2.0
//! TASK-593: which direct neighbours are this node's contacts, learnt on
//! one connection and told to nobody else (`plans/unlinkable-addresses.md`
//! §3.4, variant (a)).
//!
//! A node no longer announces its permanent address (TASK-592), so a contact
//! next to it is not recognised by its card. Instead, the two ends of a
//! direct Wi-Fi or Bluetooth connection each draw a random number and send
//! it ([`KIND_HELLO`]). Learning the other's number, each answers with a set
//! of [`SLOTS`] short tags ([`KIND_TAGS`], in [`PARTS`] packets): one
//! [`nearby_tag`] per pair it holds a secret of, the rest random. The
//! receiver derives, for each of its pairs, the tag that pair's other side
//! would have sent; a match is that contact, next to it now.
//!
//! What a stranger learns: two random numbers and a set of random-looking
//! tags of a fixed size, new on each connection — neither who the node is,
//! nor how many contacts it has, nor that this is the node it met
//! yesterday. A contact learns that the other is next to it; a deleted or
//! blocked one does not, because its secret is gone from this node.
//!
//! What it costs: per connection and side, one hello of 17 bytes and the set,
//! [`PARTS`] packets of [`PART_LEN`] bytes. Only Wi-Fi (AutoInterface) and
//! Bluetooth neighbours take part: a TCP peer is a server, not a person in
//! the room. The packets go to that one neighbour and no further
//! ([`crate::relay::ends_here`]).
//!
//! TASK-854: the sets hold the secrets of the moment they were made. When
//! the pairs change on a live connection — a new contact, a pair moved from
//! its card's secret to its own, a delete or a block — the node draws a new
//! number for each neighbour it told the old sets to and the exchange runs
//! again ([`tick`]): once per neighbour for a burst of changes that settles
//! within [`SETTLE`]. A contact the new exchange no longer shows loses its
//! mark ([`NodeEvent::ContactNotNearby`]). The cost per neighbour and side is
//! that of a connection: a hello and one set, about 1.2 KB.
//!
//! TASK-871: a node that has checked a neighbour's whole set answers with one
//! more packet ([`KIND_CLOCK`]): its clock, sealed for the contact it found
//! there, or random bytes of the same length when it found none. A contact
//! whose clock is wrong is thereafter sought by that clock; a stranger sees a
//! packet that every neighbour sends.
//!
//! TASK-395: Wi-Fi loses packets, and each of these goes once. A node that
//! has not checked a Wi-Fi neighbour's whole set draws a new number and says
//! hello again ([`Exchange::ask_again_due`]), a few times. The number is new
//! so that the set it brings is new as well: two sets for one number would
//! show by their overlap which tags are real.

use super::*;
use min_crypto::aead::{self, AEAD_MIN_WIRE_LEN};
use min_crypto::rendezvous::{nearby_clock_key, nearby_tag, NEARBY_NONCE_LEN, NEARBY_TAG_LEN};
use min_crypto::suite::CryptoSuite;
use std::collections::{HashSet, VecDeque};
use std::time::Instant;

/// A random number to the neighbour: `kind || nonce`.
pub(crate) const KIND_HELLO: u8 = 0x01;
/// A part of the tag set: `kind || part || listener nonce || speaker nonce
/// || tags`.
pub(crate) const KIND_TAGS: u8 = 0x02;

/// TASK-871: the clock of the side whose number is the second one: `kind ||
/// listener nonce || speaker nonce || sealed Unix seconds`.
pub(crate) const KIND_CLOCK: u8 = 0x04;

/// Length of the sealed clock.
const CLOCK_SEALED_LEN: usize = AEAD_MIN_WIRE_LEN + 8;
/// Bytes of a clock packet before the sealed clock.
const CLOCK_HEADER: usize = 1 + 2 * NEARBY_NONCE_LEN;
/// Length of a clock packet.
pub(crate) const CLOCK_LEN: usize = CLOCK_HEADER + CLOCK_SEALED_LEN;

/// Length of a hello.
pub(crate) const HELLO_LEN: usize = 1 + NEARBY_NONCE_LEN;
/// Tags in one part.
pub(crate) const TAGS_PER_PART: usize = 86;
/// Parts of one set.
pub(crate) const PARTS: u8 = 3;
/// Tags in one set, real and random together: the ceiling of contacts told
/// on one connection (TASK-589 named 256 as the working value; 258 fills
/// three parts). A working value, see TASK-614.
pub(crate) const SLOTS: usize = TAGS_PER_PART * PARTS as usize;
/// Bytes of a part before its tags.
const PART_HEADER: usize = 1 + 1 + 2 * NEARBY_NONCE_LEN;
/// Length of one part.
pub(crate) const PART_LEN: usize = PART_HEADER + TAGS_PER_PART * NEARBY_TAG_LEN;

/// The address field of a nearby packet. It names nobody: the context
/// ([`min_packet::CONTEXT_NEARBY`]) makes the packet nearby, and a relay
/// stops it by that.
pub(crate) const NEARBY_DEST: [u8; ADDRESS_LEN] = [0x15; ADDRESS_LEN];

/// Neighbours an exchange is kept for; past it the oldest is dropped. A
/// phone has a handful of direct neighbours; the bound only stops a peer
/// that fakes many addresses from growing the map.
const EXCHANGES_MAX: usize = 64;
/// Tag sets sent a minute, all neighbours together.
const SETS_PER_MINUTE: usize = 30;
/// Parts and clocks checked a minute, all neighbours together: each costs
/// one derivation per secret this node holds.
const CHECKS_PER_MINUTE: usize = (PARTS as usize + 1) * SETS_PER_MINUTE;
/// The window both budgets count in.
const BUDGET_WINDOW: Duration = Duration::from_secs(60);
/// TASK-854: how long the pairs must stay unchanged before the exchanges
/// told under the old ones run again: a contact's arrival changes them more
/// than once within a second or two (the card's secret, then the pair's
/// own), and each neighbour should pay one exchange for the lot.
pub(crate) const SETTLE: Duration = Duration::from_secs(2);

/// TASK-395: how long a Wi-Fi neighbour has to show its whole set before the
/// exchange runs again. A set takes milliseconds over Wi-Fi.
const REASK_AFTER: Duration = Duration::from_secs(2);
/// TASK-395: how many times the exchange runs again on one connection. A
/// neighbour that never answers costs that many hellos.
const REASKS_MAX: u32 = 8;

/// TASK-854: a digest of the secrets the tags are made of, told and
/// listened for; it changes when the pairs do.
type Basis = [u8; 32];

/// The tags a node's contacts would send, and whose each is.
type Expected = HashMap<[u8; NEARBY_TAG_LEN], [u8; ADDRESS_LEN]>;

/// One neighbour's exchange.
struct Exchange {
    /// The number this node drew for this connection.
    own: [u8; NEARBY_NONCE_LEN],
    /// The neighbour's number this node's set went out for.
    told: Option<[u8; NEARBY_NONCE_LEN]>,
    /// The tags this node's contacts would send under the neighbour's
    /// number, and whose each is; built on the first part.
    expected: Option<([u8; NEARBY_NONCE_LEN], Expected)>,
    /// The contacts already reported next to this neighbour.
    found: HashSet<[u8; ADDRESS_LEN]>,
    /// TASK-854: the pairs this node's set went out under.
    told_on: Option<Basis>,
    /// TASK-854: the pairs [`Self::expected`] was built from.
    expected_on: Option<Basis>,
    /// TASK-854: the neighbour's set for this node's number, as far as it
    /// has been checked.
    round: Option<Round>,
    /// TASK-871: the neighbour's number this node's clock went out for.
    clock_told: Option<[u8; NEARBY_NONCE_LEN]>,
    /// TASK-395: when this node last said hello, and how many times it did
    /// so because the neighbour's set had not come whole.
    asked: (tokio::time::Instant, u32),
    /// TASK-657: the neighbour's visible-window beacons.
    heard: super::visible::Heard,
}

/// TASK-854: the parts of one set of the neighbour's checked so far, and
/// the contacts they showed.
struct Round {
    /// The neighbour's number the set came with.
    theirs: [u8; NEARBY_NONCE_LEN],
    /// The parts checked, a bit each.
    parts: u8,
    /// The contacts the checked parts showed.
    hits: HashSet<[u8; ADDRESS_LEN]>,
}

/// Every part of a set checked.
const ALL_PARTS: u8 = (1 << PARTS) - 1;

/// A number for one exchange with a neighbour.
fn fresh_nonce() -> [u8; NEARBY_NONCE_LEN] {
    rand::random()
}

impl Exchange {
    fn new() -> Self {
        Self {
            own: fresh_nonce(),
            told: None,
            expected: None,
            found: HashSet::new(),
            told_on: None,
            expected_on: None,
            round: None,
            clock_told: None,
            asked: (tokio::time::Instant::now(), 0),
            heard: Default::default(),
        }
    }

    /// TASK-854: whether what was told or listened for on this exchange was
    /// made of other pairs than `now`.
    fn stale(&self, now: &Basis) -> bool {
        [self.told_on, self.expected_on]
            .iter()
            .flatten()
            .any(|held| held != now)
    }

    /// TASK-395: whether the neighbour's set is still not whole and it is
    /// time to say hello again.
    fn ask_again_due(&self, now: tokio::time::Instant) -> bool {
        let (at, times) = self.asked;
        let whole = self.round.as_ref().is_some_and(|r| r.parts == ALL_PARTS);
        !whole && times < REASKS_MAX && now.duration_since(at) >= REASK_AFTER
    }

    /// TASK-854: a new number for the exchange to run again under; the
    /// marks stay until the new set shows who is still next to it.
    fn renew(&mut self) {
        self.own = fresh_nonce();
        self.told = None;
        self.expected = None;
        self.told_on = None;
        self.expected_on = None;
        self.round = None;
        self.clock_told = None;
        self.asked = (tokio::time::Instant::now(), 0);
    }
}

/// The exchanges of this node with its direct neighbours.
#[derive(Default)]
pub(crate) struct Nearby {
    peers: HashMap<TransportAddr, Exchange>,
    order: VecDeque<TransportAddr>,
    sent: VecDeque<Instant>,
    checked: VecDeque<Instant>,
    /// TASK-854: the pairs as the last [`tick`] saw them, and since when.
    seen: Option<(Basis, tokio::time::Instant)>,
    /// TASK-860: the contacts asked for to raise their first session.
    pub(super) first_sessions: super::first_session::FirstSessions,
}

impl Nearby {
    fn exchange(&mut self, addr: TransportAddr, fresh: bool) -> (&mut Exchange, bool) {
        let new = fresh || !self.peers.contains_key(&addr);
        if new {
            self.order.retain(|held| *held != addr);
            self.order.push_back(addr);
            self.peers.insert(addr, Exchange::new());
            while self.order.len() > EXCHANGES_MAX {
                if let Some(old) = self.order.pop_front() {
                    self.peers.remove(&old);
                }
            }
        }
        (self.peers.get_mut(&addr).expect("just held"), new)
    }

    /// TASK-657: the direct Wi-Fi and Bluetooth neighbours an exchange is
    /// held with, oldest first.
    pub(super) fn neighbours(&self) -> Vec<TransportAddr> {
        self.order.iter().copied().collect()
    }

    /// TASK-856: a direct Wi-Fi neighbour that showed the contact `peer`
    /// next to this node: the address of a faster connection to it than
    /// Bluetooth.
    pub(super) fn wifi_addr_of(&self, peer: &[u8; ADDRESS_LEN]) -> Option<TransportAddr> {
        self.order.iter().copied().find(|addr| {
            matches!(addr, TransportAddr::Udp { .. })
                && self
                    .peers
                    .get(addr)
                    .is_some_and(|exchange| exchange.found.contains(peer))
        })
    }

    /// TASK-914: whether the contact `peer` is shown next to this node over
    /// another address than `on`.
    pub(super) fn shows_beside(&self, peer: &[u8; ADDRESS_LEN], on: &TransportAddr) -> bool {
        self.peers
            .iter()
            .any(|(addr, exchange)| addr != on && exchange.found.contains(peer))
    }

    /// TASK-914: whether some direct neighbour showed the contact `peer`
    /// next to this node.
    pub(super) fn shows(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.peers
            .values()
            .any(|exchange| exchange.found.contains(peer))
    }

    /// TASK-657: the beacons heard from the neighbour at `addr` on this
    /// connection.
    pub(super) fn heard(&mut self, addr: TransportAddr) -> &mut super::visible::Heard {
        &mut self.exchange(addr, false).0.heard
    }

    fn forget(&mut self, addr: &TransportAddr) {
        self.peers.remove(addr);
        self.order.retain(|held| held != addr);
    }
}

/// Whether a spend fits `budget` now; counts it when it does.
fn spend(budget: &mut VecDeque<Instant>, per_window: usize, now: Instant) -> bool {
    while budget
        .front()
        .is_some_and(|at| now.duration_since(*at) >= BUDGET_WINDOW)
    {
        budget.pop_front();
    }
    if budget.len() >= per_window {
        return false;
    }
    budget.push_back(now);
    true
}

/// TASK-854: the digest of the pairs the tags are made of now: the secrets
/// told ([`Rendezvous::nearby_speaking`]) and those listened for, with
/// their contact ([`Rendezvous::nearby_listening`]), in a fixed order.
///
/// [`Rendezvous::nearby_speaking`]: crate::rendezvous::Rendezvous::nearby_speaking
/// [`Rendezvous::nearby_listening`]: crate::rendezvous::Rendezvous::nearby_listening
fn basis(rendezvous: &crate::rendezvous::Rendezvous) -> Basis {
    let mut speaking: Vec<&[u8; 32]> = rendezvous
        .nearby_speaking()
        .into_iter()
        .map(|secret| &**secret)
        .collect();
    speaking.sort_unstable();
    let mut listening: Vec<([u8; ADDRESS_LEN], &[u8; 32])> = rendezvous
        .nearby_listening()
        .into_iter()
        .map(|(peer, secret)| (peer, &**secret))
        .collect();
    listening.sort_unstable();
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(
        8 + speaking.len() * 32 + listening.len() * (ADDRESS_LEN + 32),
    ));
    bytes.extend_from_slice(&(speaking.len() as u32).to_be_bytes());
    for secret in speaking {
        bytes.extend_from_slice(secret);
    }
    bytes.extend_from_slice(&(listening.len() as u32).to_be_bytes());
    for (peer, secret) in listening {
        bytes.extend_from_slice(&peer);
        bytes.extend_from_slice(secret);
    }
    min_identity::full_hash(&bytes)
}

/// Whether a neighbour at `addr` takes part: Wi-Fi and Bluetooth, not TCP.
pub(super) fn takes(addr: &TransportAddr) -> bool {
    !matches!(addr, TransportAddr::Tcp(_))
}

pub(super) async fn send<T: Transport>(addr: TransportAddr, payload: Vec<u8>, transport: &T) {
    let raw = DataPacket::new(NEARBY_DEST, payload, min_packet::CONTEXT_NEARBY).to_bytes();
    if let Err(e) = transport.try_send_to(addr, raw).await {
        tracing::debug!(?addr, error = %e, "TASK-593: nearby packet not sent");
    }
}

async fn send_hello<T: Transport>(addr: TransportAddr, own: [u8; NEARBY_NONCE_LEN], transport: &T) {
    let mut hello = Vec::with_capacity(HELLO_LEN);
    hello.push(KIND_HELLO);
    hello.extend_from_slice(&own);
    send(addr, hello, transport).await;
}

/// The set this node sends a neighbour whose number is `theirs`: a tag per
/// pair it holds, random tags up to [`SLOTS`], in random order.
pub(crate) fn tag_set(
    rendezvous: &crate::rendezvous::Rendezvous,
    theirs: &[u8; NEARBY_NONCE_LEN],
    own: &[u8; NEARBY_NONCE_LEN],
) -> Vec<[u8; NEARBY_TAG_LEN]> {
    let mut tags: Vec<(u64, [u8; NEARBY_TAG_LEN])> = rendezvous
        .nearby_speaking()
        .into_iter()
        .map(|secret| nearby_tag(secret, theirs, own))
        .collect::<HashSet<_>>()
        .into_iter()
        .take(SLOTS)
        .map(|tag| (rand::random(), tag))
        .collect();
    while tags.len() < SLOTS {
        tags.push((rand::random(), rand::random()));
    }
    tags.sort_unstable_by_key(|(key, _)| *key);
    tags.into_iter().map(|(_, tag)| tag).collect()
}

/// The parts of a set, ready to send.
pub(crate) fn parts(
    set: &[[u8; NEARBY_TAG_LEN]],
    theirs: &[u8; NEARBY_NONCE_LEN],
    own: &[u8; NEARBY_NONCE_LEN],
) -> Vec<Vec<u8>> {
    set.chunks(TAGS_PER_PART)
        .enumerate()
        .map(|(i, tags)| {
            let mut part = Vec::with_capacity(PART_LEN);
            part.push(KIND_TAGS);
            part.push(i as u8);
            part.extend_from_slice(theirs);
            part.extend_from_slice(own);
            for tag in tags {
                part.extend_from_slice(tag);
            }
            part
        })
        .collect()
}

/// The tags each contact would send under `theirs`, a contact per tag.
/// A tag two contacts would both send — a public card's secret shared by
/// its holders, not replaced yet — names neither: it is left out.
pub(crate) fn expected(
    rendezvous: &crate::rendezvous::Rendezvous,
    own: &[u8; NEARBY_NONCE_LEN],
    theirs: &[u8; NEARBY_NONCE_LEN],
) -> Expected {
    let mut by_tag: HashMap<[u8; NEARBY_TAG_LEN], Option<[u8; ADDRESS_LEN]>> = HashMap::new();
    for (peer, secret) in rendezvous.nearby_listening() {
        let tag = nearby_tag(secret, own, theirs);
        by_tag
            .entry(tag)
            .and_modify(|held| {
                if *held != Some(peer) {
                    *held = None;
                }
            })
            .or_insert(Some(peer));
    }
    by_tag
        .into_iter()
        .filter_map(|(tag, peer)| Some((tag, peer?)))
        .collect()
}

/// TASK-871: the packet that tells this node's clock, `unix_secs`, to the
/// contact that shares `secret`; without one, random bytes that look alike.
pub(crate) fn clock_packet(
    secret: Option<&min_crypto::rendezvous::RendezvousSecret>,
    theirs: &[u8; NEARBY_NONCE_LEN],
    own: &[u8; NEARBY_NONCE_LEN],
    unix_secs: u64,
) -> Vec<u8> {
    let key = match secret {
        Some(secret) => nearby_clock_key(secret, theirs, own),
        None => zeroize::Zeroizing::new(rand::random()),
    };
    let mut packet = Vec::with_capacity(CLOCK_LEN);
    packet.push(KIND_CLOCK);
    packet.extend_from_slice(theirs);
    packet.extend_from_slice(own);
    let sealed = aead::seal(
        CryptoSuite::XChaChaPqHybrid,
        &key,
        &[KIND_CLOCK],
        &unix_secs.to_be_bytes(),
    );
    packet.extend_from_slice(&sealed);
    packet
}

/// TASK-871: whose clock `sealed` tells and what it shows; `None` when it is
/// no contact's.
pub(crate) fn open_clock(
    rendezvous: &crate::rendezvous::Rendezvous,
    own: &[u8; NEARBY_NONCE_LEN],
    theirs: &[u8; NEARBY_NONCE_LEN],
    sealed: &[u8],
) -> Option<([u8; ADDRESS_LEN], u64)> {
    rendezvous
        .nearby_listening()
        .into_iter()
        .find_map(|(peer, secret)| {
            let key = nearby_clock_key(secret, own, theirs);
            let plain = aead::open(&key, &[KIND_CLOCK], sealed).ok()?;
            Some((peer, u64::from_be_bytes(plain.try_into().ok()?)))
        })
}

/// TASK-871: once the neighbour's whole set is checked, this node's clock to
/// it, once per number of the neighbour's.
async fn tell_clock<T: Transport>(
    addr: TransportAddr,
    clock: Clock,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some(exchange) = state.nearby.peers.get_mut(&addr) else {
        return;
    };
    let Some(round) = exchange.round.as_ref().filter(|r| r.parts == ALL_PARTS) else {
        return;
    };
    if exchange.clock_told == Some(round.theirs) {
        return;
    }
    exchange.clock_told = Some(round.theirs);
    let secret = round
        .hits
        .iter()
        .min()
        .and_then(|peer| state.rendezvous.nearby_secret_of(peer));
    let packet = clock_packet(secret, &round.theirs, &exchange.own, clock.unix_secs());
    send(addr, packet, transport).await;
}

/// A neighbour connected: a fresh number to it.
pub(super) async fn on_connected<T: Transport>(
    addr: TransportAddr,
    transport: &T,
    state: &mut NodeLoopState,
) {
    if !takes(&addr) {
        return;
    }
    let (exchange, _) = state.nearby.exchange(addr, true);
    let own = exchange.own;
    send_hello(addr, own, transport).await;
}

/// A neighbour went: its exchange with it.
pub(super) fn on_disconnected(addr: &TransportAddr, state: &mut NodeLoopState) {
    state.nearby.forget(addr);
    // TASK-856: back later, it may take a pull again.
    state.file_pulls.forget_moves_to(addr);
}

/// TASK-854: on a tick, the exchanges told or checked under pairs that have
/// changed since run again, once the change has settled for [`SETTLE`]: a
/// new number to each such neighbour, and the sets follow it as on a new
/// connection.
pub(super) async fn tick<T: Transport>(transport: &T, state: &mut NodeLoopState) {
    if state.nearby.peers.is_empty() {
        return;
    }
    ask_again_on_wifi(transport, state).await;
    let now = basis(&state.rendezvous);
    let at = tokio::time::Instant::now();
    match state.nearby.seen {
        Some((seen, since)) if seen == now => {
            if at.duration_since(since) < SETTLE {
                return;
            }
        }
        _ => {
            state.nearby.seen = Some((now, at));
            return;
        }
    }
    let stale: Vec<TransportAddr> = state
        .nearby
        .order
        .iter()
        .copied()
        .filter(|addr| {
            state
                .nearby
                .peers
                .get(addr)
                .is_some_and(|exchange| exchange.stale(&now))
        })
        .collect();
    for addr in stale {
        let Some(exchange) = state.nearby.peers.get_mut(&addr) else {
            continue;
        };
        exchange.renew();
        let own = exchange.own;
        tracing::debug!(?addr, "TASK-854: the pairs changed, nearby exchange again");
        send_hello(addr, own, transport).await;
    }
}

/// TASK-395: the exchange once more with each Wi-Fi neighbour whose set has
/// not come whole. Bluetooth keeps its packets, and its air is narrow.
async fn ask_again_on_wifi<T: Transport>(transport: &T, state: &mut NodeLoopState) {
    let at = tokio::time::Instant::now();
    for addr in state.nearby.neighbours() {
        let Some(exchange) = state.nearby.peers.get_mut(&addr) else {
            continue;
        };
        if !matches!(addr, TransportAddr::Udp { .. }) || !exchange.ask_again_due(at) {
            continue;
        }
        let times = exchange.asked.1 + 1;
        exchange.renew();
        exchange.asked.1 = times;
        let own = exchange.own;
        tracing::debug!(?addr, times, "TASK-395: no whole set yet, hello again");
        send_hello(addr, own, transport).await;
    }
}

/// TASK-871: this node's clock was set: the exchange with every neighbour
/// runs again, so that the contacts among them hear the new one.
pub(super) async fn on_own_clock_set<T: Transport>(transport: &T, state: &mut NodeLoopState) {
    for addr in state.nearby.neighbours() {
        if let Some(exchange) = state.nearby.peers.get_mut(&addr) {
            exchange.renew();
            let own = exchange.own;
            send_hello(addr, own, transport).await;
        }
    }
}

/// Send this node's set to `addr` for its number `theirs`, once per number
/// and within the budget.
async fn tell<T: Transport>(
    addr: TransportAddr,
    theirs: [u8; NEARBY_NONCE_LEN],
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some(exchange) = state.nearby.peers.get(&addr) else {
        return;
    };
    if exchange.told == Some(theirs) {
        return;
    }
    let own = exchange.own;
    if !spend(&mut state.nearby.sent, SETS_PER_MINUTE, Instant::now()) {
        tracing::debug!(?addr, "TASK-593: nearby set budget spent");
        return;
    }
    let on = basis(&state.rendezvous);
    if let Some(exchange) = state.nearby.peers.get_mut(&addr) {
        exchange.told = Some(theirs);
        exchange.told_on = Some(on);
    }
    let set = tag_set(&state.rendezvous, &theirs, &own);
    for part in parts(&set, &theirs, &own) {
        send(addr, part, transport).await;
    }
}

/// A nearby packet from the neighbour at `from`.
pub(super) async fn on_packet<T: Transport>(
    from: TransportAddr,
    payload: &[u8],
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if !takes(&from) {
        return;
    }
    match payload.first() {
        Some(&KIND_HELLO) if payload.len() == HELLO_LEN => {
            let theirs: [u8; NEARBY_NONCE_LEN] = payload[1..].try_into().expect("length checked");
            let (exchange, new) = state.nearby.exchange(from, false);
            let own = exchange.own;
            // The neighbour spoke first, or this node restarted: it has
            // not heard this node's number yet.
            if new {
                send_hello(from, own, transport).await;
            }
            tell(from, theirs, transport, state).await;
        }
        Some(&KIND_TAGS) if payload.len() == PART_LEN && payload[1] < PARTS => {
            let mine: [u8; NEARBY_NONCE_LEN] = payload[2..2 + NEARBY_NONCE_LEN]
                .try_into()
                .expect("length checked");
            let theirs: [u8; NEARBY_NONCE_LEN] = payload[2 + NEARBY_NONCE_LEN..PART_HEADER]
                .try_into()
                .expect("length checked");
            let Some(exchange) = state.nearby.peers.get(&from) else {
                return;
            };
            // A set for a number this node no longer holds for the neighbour.
            if exchange.own != mine {
                return;
            }
            // Its hello may have been lost; the set carries its number.
            tell(from, theirs, transport, state).await;
            let came = check(
                from,
                theirs,
                payload[1],
                &payload[PART_HEADER..],
                events_tx,
                state,
            );
            for peer in came {
                raise_again(peer, me, transport, events_tx, state).await;
                ask_again(peer, from, transport, state).await;
            }
            tell_clock(from, clock, transport, state).await;
        }
        // TASK-871: the neighbour's clock, if it is a contact's.
        Some(&KIND_CLOCK) if payload.len() == CLOCK_LEN => {
            let mine: [u8; NEARBY_NONCE_LEN] = payload[1..1 + NEARBY_NONCE_LEN]
                .try_into()
                .expect("length checked");
            let theirs: [u8; NEARBY_NONCE_LEN] = payload[1 + NEARBY_NONCE_LEN..CLOCK_HEADER]
                .try_into()
                .expect("length checked");
            let held = state.nearby.peers.get(&from).map(|exchange| exchange.own);
            if held != Some(mine)
                || !spend(&mut state.nearby.checked, CHECKS_PER_MINUTE, Instant::now())
            {
                return;
            }
            let told = open_clock(&state.rendezvous, &mine, &theirs, &payload[CLOCK_HEADER..]);
            if let Some((peer, unix_secs)) = told {
                super::peer_clock::heard(peer, unix_secs, events_tx, state);
            }
        }
        // TASK-657: a neighbour's visible window.
        Some(&super::visible::KIND_BEACON) => {
            super::visible::on_beacon(from, payload, events_tx, state)
        }
        _ => tracing::debug!(?from, "TASK-593: malformed nearby packet dropped"),
    }
}

/// How long after a request for a contact its coming next to this node asks
/// again: two rungs of the queue's ladder, so a request the queue's next
/// attempt would only repeat much later is not forgotten in between.
const SOUGHT_MEMORY: Duration = Duration::from_secs(60);

/// TASK-894: `peer` is next to this node on the connection `from`, and a
/// path request for it, a Link's or a packet's, is still unanswered. It went
/// out before this connection was known to lead to it, maybe into one
/// already dead, and the queue pulls itself up for new neighbours only once
/// per [`super::delivery::NEIGHBOUR_REDRIVE_MIN_GAP`]. So the contact itself
/// is asked, on this connection alone: one small packet per meeting, and
/// only while somebody waits. A packet's counts because a Link sought within
/// its time sends none of its own (39 s on the phones, 2026-12-27).
async fn ask_again<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    from: TransportAddr,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some(addr) = state.rendezvous.sought(&peer, SOUGHT_MEMORY) else {
        return;
    };
    state
        .announce
        .neighbour_announces
        .note_path_request(addr, tokio::time::Instant::now());
    let request = PathRequest::new(addr, random_tag()).to_bytes();
    match transport.try_send_to(from, request).await {
        Ok(()) => tracing::info!(?from, "TASK-894: the contact sought is nearby, asked again"),
        Err(e) => tracing::debug!(?from, error = %e, "TASK-894: path request not sent"),
    }
}

/// TASK-894: `peer` is next to this node on a new connection, while its
/// session still runs on a Link whose own connection is gone, and something
/// sent on it is unanswered. That is what a Min restarted right after the
/// send looks like from here. The session is raised on a new Link now, and
/// the unanswered rows go again when it is up ([`relinked_from`]), rather
/// than at their deadline (37 s in `nearby_live_connection_sim`). Nothing to
/// say costs no air, as in TASK-643; a row that did arrive is a copy the
/// peer drops by `msg_hash`.
///
/// [`relinked_from`]: super::state::DeliveryState::relinked_from
async fn raise_again<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(link_id) = state
        .ratchet_registry
        .established_link_id(&peer)
        .filter(|link_id| state.link_registry.lost_its_neighbour(link_id))
    else {
        return;
    };
    match state.store.outbox_has_unacked(peer) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(error = %e, "TASK-894: unanswered rows not read");
            return;
        }
    }
    tracing::info!(
        peer = %hex::encode(peer),
        link_id = %hex::encode(link_id),
        "TASK-894: back on a new connection, no answer on the old one, session raised again"
    );
    super::delivery::drop_unanswered_on(&mut state.resources.resource_links, &link_id);
    super::ratchet_link::note_ratchet_link_closed(&mut state.ratchet_registry, &link_id, events_tx);
    state.delivery.relinked_from.insert(peer, link_id);
    super::command::request_secure_session(peer, me, transport, events_tx, state).await;
}

/// Match a part's tags against this node's contacts; report each new one,
/// and return them.
/// TASK-854: once every part of the set is checked, a contact marked on
/// this connection that the set no longer shows loses its mark.
fn check(
    from: TransportAddr,
    theirs: [u8; NEARBY_NONCE_LEN],
    part: u8,
    tags: &[u8],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> Vec<[u8; ADDRESS_LEN]> {
    let mut came = Vec::new();
    if !spend(&mut state.nearby.checked, CHECKS_PER_MINUTE, Instant::now()) {
        tracing::debug!(?from, "TASK-593: nearby check budget spent");
        return came;
    }
    let Some(exchange) = state.nearby.peers.get_mut(&from) else {
        return came;
    };
    if exchange.expected.as_ref().map(|(n, _)| *n) != Some(theirs) {
        let map = expected(&state.rendezvous, &exchange.own, &theirs);
        exchange.expected = Some((theirs, map));
        exchange.expected_on = Some(basis(&state.rendezvous));
    }
    let Some((_, map)) = &exchange.expected else {
        return came;
    };
    let hits: Vec<[u8; ADDRESS_LEN]> = tags
        .chunks_exact(NEARBY_TAG_LEN)
        .filter_map(|tag| map.get(tag).copied())
        .collect();
    if exchange.round.as_ref().map(|round| round.theirs) != Some(theirs) {
        exchange.round = Some(Round {
            theirs,
            parts: 0,
            hits: HashSet::new(),
        });
    }
    let round = exchange.round.as_mut().expect("just set");
    round.parts |= 1 << part;
    round.hits.extend(hits.iter().copied());
    for peer in hits {
        if exchange.found.insert(peer) {
            tracing::info!(?from, "TASK-593: a contact is next to this node");
            emit(events_tx, NodeEvent::ContactNearby { peer, addr: from });
            came.push(peer);
        }
    }
    if round.parts != ALL_PARTS {
        return came;
    }
    let mut gone: Vec<[u8; ADDRESS_LEN]> = exchange
        .found
        .iter()
        .filter(|peer| !round.hits.contains(*peer))
        .copied()
        .collect();
    gone.sort_unstable();
    for peer in gone {
        exchange.found.remove(&peer);
        tracing::info!(
            ?from,
            "TASK-854: a contact is no longer shown next to this node"
        );
        emit(events_tx, NodeEvent::ContactNotNearby { peer, addr: from });
    }
    came
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_fits_a_single_packet_and_the_floor_is_the_hello() {
        const { assert!(PART_LEN <= min_packet::mtu::MDU) };
        assert_eq!(min_packet::mtu::NEARBY_MIN_LEN, HELLO_LEN);
    }

    fn rendezvous_with(pairs: &[([u8; ADDRESS_LEN], u8)]) -> crate::rendezvous::Rendezvous {
        let mut r = crate::rendezvous::Rendezvous::new([0xAA; ADDRESS_LEN], Clock::real());
        for (peer, fill) in pairs {
            r.set(*peer, zeroize::Zeroizing::new([*fill; 32]));
        }
        r
    }

    /// AC#2 (TASK-593): the set is the same size whatever the number of
    /// contacts, a contact finds itself in it, and one without the secret —
    /// even one who knows the person and recorded the set — finds nobody:
    /// the tags of the next connection share nothing with these.
    #[test]
    fn nearby_tags_unlinkable_without_secret() {
        let bob = [0xB0; ADDRESS_LEN];
        let alice = rendezvous_with(&[(bob, 7)]);
        let lonely = rendezvous_with(&[]);
        let (a_nonce, b_nonce) = ([1u8; NEARBY_NONCE_LEN], [2u8; NEARBY_NONCE_LEN]);

        let set = tag_set(&alice, &b_nonce, &a_nonce);
        assert_eq!(set.len(), SLOTS);
        assert_eq!(tag_set(&lonely, &b_nonce, &a_nonce).len(), SLOTS);
        let sizes: Vec<usize> = parts(&set, &b_nonce, &a_nonce)
            .iter()
            .map(Vec::len)
            .collect();
        assert_eq!(sizes, vec![PART_LEN; PARTS as usize]);

        // Bob holds the pair's secret under Alice's address.
        let mut bob_side = crate::rendezvous::Rendezvous::new(bob, Clock::real());
        bob_side.set([0xAA; ADDRESS_LEN], zeroize::Zeroizing::new([7u8; 32]));
        let found = expected(&bob_side, &b_nonce, &a_nonce);
        assert_eq!(set.iter().filter(|t| found.contains_key(*t)).count(), 1);

        // A stranger with other secrets matches nothing.
        let stranger = rendezvous_with(&[([0xC0; ADDRESS_LEN], 9)]);
        let theirs = expected(&stranger, &b_nonce, &a_nonce);
        assert_eq!(set.iter().filter(|t| theirs.contains_key(*t)).count(), 0);

        // Two connections of the same pair share no tag.
        let next = tag_set(&alice, &[3u8; NEARBY_NONCE_LEN], &[4u8; NEARBY_NONCE_LEN]);
        let first: HashSet<_> = set.iter().collect();
        assert!(next.iter().all(|t| !first.contains(t)), "a tag repeated");
    }

    /// A pair still on its card's secret is neither told nor listened for
    /// nearby: anyone who saw the card — every holder of a public link —
    /// holds that secret too and would recognise this node, or pass for the
    /// contact. The control is the same pair on a secret only it knows.
    #[test]
    fn a_card_secret_is_neither_told_nor_trusted_nearby() {
        let bob = [0xB0; ADDRESS_LEN];
        let card = zeroize::Zeroizing::new([7u8; 32]);
        let (a_nonce, v_nonce) = ([1u8; NEARBY_NONCE_LEN], [2u8; NEARBY_NONCE_LEN]);
        // Someone who saw Alice's card holds its secret as a pair with her.
        let mut viewer = crate::rendezvous::Rendezvous::new([0xC0; ADDRESS_LEN], Clock::real());
        viewer.set([0xAA; ADDRESS_LEN], card.clone());
        let recognised = |alice: &crate::rendezvous::Rendezvous| {
            let theirs = expected(&viewer, &v_nonce, &a_nonce);
            tag_set(alice, &v_nonce, &a_nonce)
                .iter()
                .filter(|t| theirs.contains_key(*t))
                .count()
        };

        let mut on_card = crate::rendezvous::Rendezvous::new([0xAA; ADDRESS_LEN], Clock::real());
        on_card.set_from_card(bob, card.clone());
        assert_eq!(recognised(&on_card), 0, "a card's secret was told");
        assert!(
            on_card.nearby_listening().is_empty(),
            "a card's secret listened for"
        );

        let own = rendezvous_with(&[(bob, 7)]);
        assert_eq!(
            recognised(&own),
            1,
            "control: the pair's own secret is told"
        );
        assert_eq!(own.nearby_listening().len(), 1, "control: and listened for");
    }

    /// TASK-871: a clock opens for the contact it is told to, on this
    /// connection only, and looks the same to a stranger as the one sent
    /// when nobody was recognised.
    #[test]
    fn a_clock_opens_for_the_contact_on_this_connection_only() {
        let (alice, bob) = ([0xAA; ADDRESS_LEN], [0xB0; ADDRESS_LEN]);
        let alice_side = rendezvous_with(&[(bob, 7)]);
        let mut bob_side = crate::rendezvous::Rendezvous::new(bob, Clock::real());
        bob_side.set(alice, zeroize::Zeroizing::new([7u8; 32]));
        let (a_nonce, b_nonce) = ([1u8; NEARBY_NONCE_LEN], [2u8; NEARBY_NONCE_LEN]);
        let secret = alice_side.nearby_secret_of(&bob);

        let told = clock_packet(secret, &b_nonce, &a_nonce, 1_000);
        let nobody = clock_packet(None, &b_nonce, &a_nonce, 1_000);
        assert_eq!((told.len(), nobody.len()), (CLOCK_LEN, CLOCK_LEN));
        assert_eq!(
            told[..=CLOCK_HEADER],
            nobody[..=CLOCK_HEADER],
            "nothing but the sealed bytes differs"
        );

        let open =
            |who, own, packet: &[u8]| open_clock(who, own, &a_nonce, &packet[CLOCK_HEADER..]);
        assert_eq!(open(&bob_side, &b_nonce, &told), Some((alice, 1_000)));
        assert_eq!(open(&bob_side, &b_nonce, &nobody), None);
        assert_eq!(open(&bob_side, &[3u8; NEARBY_NONCE_LEN], &told), None);
        let stranger = rendezvous_with(&[(alice, 9)]);
        assert_eq!(open(&stranger, &b_nonce, &told), None);
    }

    /// A tag shared by two contacts — a public card's secret not replaced
    /// yet — names neither.
    #[test]
    fn a_shared_secret_names_no_contact() {
        let alice = rendezvous_with(&[([0xB0; ADDRESS_LEN], 7), ([0xC0; ADDRESS_LEN], 7)]);
        let map = expected(&alice, &[1u8; NEARBY_NONCE_LEN], &[2u8; NEARBY_NONCE_LEN]);
        assert!(map.is_empty(), "{map:?}");
    }
}
