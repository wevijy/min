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

use super::*;
use min_crypto::rendezvous::{nearby_tag, NEARBY_NONCE_LEN, NEARBY_TAG_LEN};
use std::collections::{HashSet, VecDeque};
use std::time::Instant;

/// A random number to the neighbour: `kind || nonce`.
pub(crate) const KIND_HELLO: u8 = 0x01;
/// A part of the tag set: `kind || part || listener nonce || speaker nonce
/// || tags`.
pub(crate) const KIND_TAGS: u8 = 0x02;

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
/// Parts checked a minute, all neighbours together: each costs one
/// derivation per secret this node holds.
const CHECKS_PER_MINUTE: usize = 3 * SETS_PER_MINUTE;
/// The window both budgets count in.
const BUDGET_WINDOW: Duration = Duration::from_secs(60);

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
    /// TASK-657: the neighbour's visible-window beacons.
    heard: super::visible::Heard,
}

impl Exchange {
    fn new() -> Self {
        Self {
            own: rand::random(),
            told: None,
            expected: None,
            found: HashSet::new(),
            heard: Default::default(),
        }
    }
}

/// The exchanges of this node with its direct neighbours.
#[derive(Default)]
pub(crate) struct Nearby {
    peers: HashMap<TransportAddr, Exchange>,
    order: VecDeque<TransportAddr>,
    sent: VecDeque<Instant>,
    checked: VecDeque<Instant>,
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
    if let Some(exchange) = state.nearby.peers.get_mut(&addr) {
        exchange.told = Some(theirs);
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
            check(from, theirs, &payload[PART_HEADER..], events_tx, state);
        }
        // TASK-657: a neighbour's visible window.
        Some(&super::visible::KIND_BEACON) => {
            super::visible::on_beacon(from, payload, events_tx, state)
        }
        _ => tracing::debug!(?from, "TASK-593: malformed nearby packet dropped"),
    }
}

/// Match a part's tags against this node's contacts; report each new one.
fn check(
    from: TransportAddr,
    theirs: [u8; NEARBY_NONCE_LEN],
    tags: &[u8],
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if !spend(&mut state.nearby.checked, CHECKS_PER_MINUTE, Instant::now()) {
        tracing::debug!(?from, "TASK-593: nearby check budget spent");
        return;
    }
    let Some(exchange) = state.nearby.peers.get_mut(&from) else {
        return;
    };
    if exchange.expected.as_ref().map(|(n, _)| *n) != Some(theirs) {
        let map = expected(&state.rendezvous, &exchange.own, &theirs);
        exchange.expected = Some((theirs, map));
    }
    let Some((_, map)) = &exchange.expected else {
        return;
    };
    let hits: Vec<[u8; ADDRESS_LEN]> = tags
        .chunks_exact(NEARBY_TAG_LEN)
        .filter_map(|tag| map.get(tag).copied())
        .collect();
    for peer in hits {
        if exchange.found.insert(peer) {
            tracing::info!(?from, "TASK-593: a contact is next to this node");
            emit(events_tx, NodeEvent::ContactNearby { peer, addr: from });
        }
    }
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

    /// A tag shared by two contacts — a public card's secret not replaced
    /// yet — names neither.
    #[test]
    fn a_shared_secret_names_no_contact() {
        let alice = rendezvous_with(&[([0xB0; ADDRESS_LEN], 7), ([0xC0; ADDRESS_LEN], 7)]);
        let map = expected(&alice, &[1u8; NEARBY_NONCE_LEN], &[2u8; NEARBY_NONCE_LEN]);
        assert!(map.is_empty(), "{map:?}");
    }
}
