// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::print_stdout)]
//! TASK-395, security review: a neighbour card answers a hello (a path
//! response with no `transport_id` that nobody asked for). Without a budget
//! of its own that answer is a reflector: a peer that sprays hellos from
//! many transport addresses makes the node send one card per address, up to
//! the node-wide verify budget (512 per window), and the cards draw on the
//! announce limiter that the node's own announces and path answers need.
//!
//! The scene: a real `node_loop` past its start phase, a hostile peer that
//! floods hellos, then a legitimate neighbour and a path request for our
//! address. The bound is a literal on purpose: a name would move with the
//! constant and never turn red.

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::handlers::build_path_response_announce;
use min_node::{node_loop, EventSink, NodeContext, NodeEvent};
use min_packet::{AnnouncePacket, PathRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Most hello answers the node may send per minute, whatever the flood.
const HELLO_ANSWERS_BOUND: usize = 8;
/// How many addresses (and identities) the hostile peer uses.
const FLOOD: u16 = 200;

#[derive(Default)]
struct Sent {
    unicast: Vec<(TransportAddr, usize)>,
    broadcasts: usize,
}

struct RecordingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    sent: Arc<Mutex<Sent>>,
}

impl Transport for RecordingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.sent.lock().unwrap().broadcasts += 1;
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        1
    }
    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        // TASK-593: the "is a contact next to me" exchange goes to each
        // radio neighbour too; it is not a card, and only cards are counted.
        if !min_packet::DataPacket::from_bytes(&bytes)
            .is_ok_and(|p| p.context == min_packet::CONTEXT_NEARBY)
        {
            self.sent.lock().unwrap().unicast.push((addr, bytes.len()));
        }
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

fn udp(last: u16) -> TransportAddr {
    TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x7000, last),
        scope_id: 1,
    }
}

fn hello_from(id: &PrivateIdentity) -> IncomingPacket {
    IncomingPacket::Announce(card_of(id))
}

fn card_of(id: &PrivateIdentity) -> AnnouncePacket {
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    build_path_response_announce(id, b"", &dest, Default::default())
}

struct Scene {
    tx: mpsc::Sender<TransportEvent>,
    events: mpsc::Receiver<NodeEvent>,
    sent: Arc<Mutex<Sent>>,
    our_dest: [u8; min_identity::ADDRESS_LEN],
    cancel: CancellationToken,
    barriers: u16,
}

impl Scene {
    /// A node past its start phase: its first broadcast and start check ran.
    async fn start() -> Self {
        Self::start_at(min_node::config::DEFAULT_ANNOUNCE_CAPACITY_BPS).await
    }

    /// The same on a link of `capacity_bps`, which sizes the announce budget.
    async fn start_at(capacity_bps: u64) -> Self {
        Self::start_with(
            capacity_bps,
            min_node::config::DEFAULT_ANNOUNCE_RATE_CAP_PERCENT,
        )
        .await
    }

    /// The same with an announce cap of `cap_percent`; `0` is a node silent
    /// on purpose.
    async fn start_with(capacity_bps: u64, cap_percent: f32) -> Self {
        Self::start_as(capacity_bps, cap_percent, true).await
    }

    /// The same, `personal` saying whether the node puts its address on
    /// the air unasked (a service) or not (a person, the default).
    async fn start_as(capacity_bps: u64, cap_percent: f32, personal: bool) -> Self {
        let me = PrivateIdentity::generate();
        let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let our_dest = my_lxmf_dest.hash;
        let mut config = Config::default();
        // TASK-626, class "permanent address": the scene asks for our permanent
        // address and counts the neighbour cards the node answers with.
        config.announce.personal = personal;
        config.announce.answers_permanent = personal;
        config.announce.self_interval_secs = 3600;
        config.announce.capacity_bps = capacity_bps;
        config.announce.rate_cap_percent = cap_percent;
        let cancel = CancellationToken::new();
        let (events_tx, events) = mpsc::channel::<NodeEvent>(4096);
        let (tx, rx) = mpsc::channel::<TransportEvent>(64);
        let sent = Arc::new(Mutex::new(Sent::default()));
        let ctx = NodeContext {
            clock: Default::default(),
            identity_name: "hello-flood".to_string(),
            me,
            my_lxmf_dest,
            my_propagation_dest: None,
            store: Store::open_in_memory().expect("in-memory store"),
            seconds: 0,
            config,
            events_tx: Some(EventSink::test(events_tx)),
            shutdown: Some(cancel.clone()),
            commands: None,
        };
        let transport = RecordingTransport {
            rx,
            sent: Arc::clone(&sent),
        };
        tokio::spawn(async move { node_loop(transport, ctx).await });
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut scene = Self {
            tx,
            events,
            sent,
            our_dest,
            cancel,
            barriers: 0,
        };
        scene.barrier().await;
        scene.sent.lock().unwrap().unicast.clear();
        scene
    }

    async fn feed(&self, from: TransportAddr, packet: IncomingPacket) {
        self.tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop is alive");
    }

    /// Everything fed so far was handled: the loop takes one event at a
    /// time, and a disconnect is answered by an event of its own.
    async fn barrier(&mut self) {
        self.barriers += 1;
        let marker = udp(0xff00 + self.barriers);
        self.tx
            .send(TransportEvent::PeerDisconnected(marker))
            .await
            .expect("node_loop is alive");
        let reached = tokio::time::timeout(Duration::from_secs(600), async {
            while let Some(ev) = self.events.recv().await {
                if matches!(ev, NodeEvent::PeerDisconnected { addr } if addr == marker) {
                    return true;
                }
            }
            false
        })
        .await;
        assert!(matches!(reached, Ok(true)), "the barrier was not reached");
    }

    fn cards_to(&self, pick: impl Fn(&TransportAddr) -> bool) -> (usize, usize) {
        let sent = self.sent.lock().unwrap();
        let cards: Vec<_> = sent.unicast.iter().filter(|(a, _)| pick(a)).collect();
        (cards.len(), cards.iter().map(|(_, b)| b).sum())
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn is_flood(addr: &TransportAddr) -> bool {
    matches!(addr, TransportAddr::Udp { addr, .. } if addr.segments()[6] == 0x7000
        && addr.segments()[7] < FLOOD)
}

/// Many identities, one address each: the node answers at most the bound.
#[tokio::test(start_paused = true)]
async fn a_hello_flood_from_many_addresses_gets_a_bounded_answer() {
    let mut scene = Scene::start().await;
    for i in 0..FLOOD {
        scene
            .feed(udp(i), hello_from(&PrivateIdentity::generate()))
            .await;
    }
    scene.barrier().await;
    let (cards, bytes) = scene.cards_to(is_flood);
    println!("{FLOOD} hellos from {FLOOD} addresses: {cards} cards, {bytes} B");
    assert!(
        cards <= HELLO_ANSWERS_BOUND,
        "{cards} cards ({bytes} B) answered {FLOOD} hellos; bound {HELLO_ANSWERS_BOUND}"
    );
    assert!(cards > 0, "execution proof: no hello was answered at all");
}

/// One card copied from many addresses: one answer, not one per address.
#[tokio::test(start_paused = true)]
async fn one_hello_copied_from_many_addresses_gets_one_answer() {
    let mut scene = Scene::start().await;
    let card = card_of(&PrivateIdentity::generate());
    for i in 0..FLOOD {
        scene
            .feed(udp(i), IncomingPacket::Announce(card.clone()))
            .await;
    }
    scene.barrier().await;
    let (cards, bytes) = scene.cards_to(is_flood);
    println!("1 hello from {FLOOD} addresses: {cards} cards, {bytes} B");
    assert_eq!(cards, 1, "{cards} cards for one hello");
}

/// After a flood, a real neighbour still gets its card and a path request
/// for our address still gets its answer. The link is 100 kbps, so the
/// announce budget is 15 KB per minute: about 77 cards would drain it.
#[tokio::test(start_paused = true)]
async fn after_a_flood_a_new_neighbour_and_a_path_request_are_still_served() {
    let mut scene = Scene::start_at(100_000).await;
    for i in 0..FLOOD {
        scene
            .feed(udp(i), hello_from(&PrivateIdentity::generate()))
            .await;
    }
    scene.barrier().await;
    let neighbour = udp(0x8000);
    scene
        .tx
        .send(TransportEvent::PeerConnected(neighbour))
        .await
        .unwrap();
    let broadcasts_before = scene.sent.lock().unwrap().broadcasts;
    scene
        .feed(
            udp(0x8001),
            IncomingPacket::PathRequest(PathRequest {
                target_hash: scene.our_dest,
                tag: [0x52; 16],
                hops: 1,
            }),
        )
        .await;
    scene.barrier().await;
    let (cards, _) = scene.cards_to(|a| *a == neighbour);
    assert_eq!(cards, 1, "the new neighbour got no card after the flood");
    let broadcasts = scene.sent.lock().unwrap().broadcasts - broadcasts_before;
    assert_eq!(
        broadcasts, 1,
        "the path request for our address went unanswered"
    );
}

/// TASK-413: a node silent on purpose (`announce.rate_cap_percent = 0`,
/// `Config::validate_numeric`) sends its card by neither neighbour trigger.
///
/// The neighbour budget is its own so that a flood cannot drain
/// `announce_limiter`, not so that a card goes out where the limiter allows
/// none. Before the fix a silent node past its start phase answered a hello
/// and greeted a new neighbour; in `propagation_pull_e2e` that card reached
/// the propagation node, which pushed the queue over 16–18 Links of its own,
/// whenever the client handled the node's start hello after its own start
/// check (20 of 30 runs under load, 0 of 30 without).
///
/// The control arm is the same scene at the default cap: the same two
/// events give two cards there, so a zero here is the gate and not a scene
/// that never reached the trigger.
#[tokio::test(start_paused = true)]
async fn a_silent_node_sends_no_neighbour_card() {
    async fn cards_for_hello_and_new_neighbour(cap_percent: f32) -> usize {
        let mut scene =
            Scene::start_with(min_node::config::DEFAULT_ANNOUNCE_CAPACITY_BPS, cap_percent).await;
        scene
            .feed(udp(1), hello_from(&PrivateIdentity::generate()))
            .await;
        scene
            .tx
            .send(TransportEvent::PeerConnected(udp(0x8000)))
            .await
            .unwrap();
        scene.barrier().await;
        scene.cards_to(|a| *a == udp(1) || *a == udp(0x8000)).0
    }
    let control =
        cards_for_hello_and_new_neighbour(min_node::config::DEFAULT_ANNOUNCE_RATE_CAP_PERCENT)
            .await;
    assert_eq!(
        control, 2,
        "execution proof: at the default cap a hello and a new neighbour each get a card"
    );
    let silent = cards_for_hello_and_new_neighbour(0.0).await;
    assert_eq!(silent, 0, "a silent node sent {silent} neighbour cards");
}

/// TASK-495: a person's phone hands no card to a neighbour it meets over
/// BLE, and answers none to a neighbour's hello: a sensor nearby must not
/// tie the phone's rotating BLE address to its permanent address and name.
/// The user chose (2026-12-07) that contacts are exchanged by QR, NFC or
/// link only. The gate is `announce.personal`, off for a person by default
/// (UNLINK-1, TASK-592); the control is the same two events on a service
/// node, which answers both.
#[tokio::test(start_paused = true)]
async fn a_person_hands_no_card_to_a_new_ble_neighbour() {
    async fn cards(personal: bool) -> usize {
        let mut scene = Scene::start_as(
            min_node::config::DEFAULT_ANNOUNCE_CAPACITY_BPS,
            min_node::config::DEFAULT_ANNOUNCE_RATE_CAP_PERCENT,
            personal,
        )
        .await;
        let met = TransportAddr::Ble([0xB1; ADDRESS_LEN]);
        let greeted = TransportAddr::Ble([0xB2; ADDRESS_LEN]);
        scene
            .feed(greeted, hello_from(&PrivateIdentity::generate()))
            .await;
        scene
            .tx
            .send(TransportEvent::PeerConnected(met))
            .await
            .unwrap();
        scene.barrier().await;
        scene.cards_to(|a| *a == met || *a == greeted).0
    }
    assert!(
        !min_node::config::Config::default().announce.personal,
        "a person's node is the default"
    );
    assert_eq!(
        cards(true).await,
        2,
        "execution proof: a service node answers the hello and greets the new neighbour"
    );
    let person = cards(false).await;
    assert_eq!(
        person, 0,
        "a person's phone handed out {person} cards over BLE"
    );
}
