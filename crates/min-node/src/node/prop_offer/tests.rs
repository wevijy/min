// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::config::PropagationConfig;
use crate::link::state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
use crate::propagation::offer::OFFER_MASK_BITS;
use min_identity::{Destination, PrivateIdentity};
use min_ratchet::link_upgrade::VerifiedPeer;
use min_transport::{TransportAddr, TransportEvent};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroize::Zeroizing;

const LINK: [u8; min_packet::LINK_ID_LEN] = [0x4F; min_packet::LINK_ID_LEN];
const REQUEST_ID: [u8; min_packet::request::TRUNCATED_HASH_LEN] =
    [0x51; min_packet::request::TRUNCATED_HASH_LEN];
/// The Link key of the scene. The test decrypts what the node sent with
/// the same key, so the assertion is over the bytes that left the node.
const DK: [u8; 64] = [0x2B; 64];

/// Captures every frame the node broadcast, so an arm can assert on what
/// went on the wire — including that nothing did.
struct CaptureTransport {
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for CaptureTransport {
    async fn broadcast(&self, b: Vec<u8>) -> usize {
        self.frames.lock().unwrap().push(b);
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        1
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

fn tid(byte: u8) -> [u8; TRANSIENT_ID_LEN] {
    [byte; TRANSIENT_ID_LEN]
}

fn session() -> LinkSession {
    let now = Instant::now();
    LinkSession {
        established_hops: None,
        link_id: LINK,
        derived_key: Zeroizing::new(DK),
        role: LinkRole::Responder,
        target_kind: LinkTargetKind::Propagation,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

/// An identity and the `lxmf.propagation` address it proves.
fn proved() -> (PrivateIdentity, [u8; ADDRESS_LEN]) {
    let me = PrivateIdentity::generate();
    let address = Destination::single_input(&me.public(), "lxmf", &["propagation"])
        .expect("a propagation destination")
        .hash;
    (me, address)
}

/// A registry whose Link is a **classical** one: the asker named itself
/// with `LINKIDENTIFY` and nothing more. This is the admitted client of
/// risk R3 — it is exactly what a client doing `/get` looks like.
fn identified_registry(who: &PrivateIdentity) -> LinkRegistry {
    let mut links = LinkRegistry::new();
    let mut s = session();
    s.verified_identity = Some(who.public_bytes());
    let _ = links.insert(s);
    links
}

/// A registry whose Link carries an upgrade that proved `identity`.
fn upgraded_registry(identity: &PrivateIdentity, address: [u8; ADDRESS_LEN]) -> LinkRegistry {
    let mut links = LinkRegistry::new();
    let mut s = session();
    s.verified_identity = Some(identity.public_bytes());
    let _ = links.insert(s);
    links.set_upgrading(&LINK, crate::link::state::UpgradeStage::AwaitDone);
    assert!(
        links.upgrade(
            &LINK,
            &[9u8; 64],
            VerifiedPeer {
                address,
                identity: identity.public(),
            }
        ),
        "scene precondition: the Link is upgraded"
    );
    links
}

fn request(ids: Vec<[u8; TRANSIENT_ID_LEN]>) -> min_packet::request::Request {
    min_packet::request::Request {
        time_s: 1.0,
        path_hash: offer_path_hash(),
        data: Some(OfferRequest::new(ids).encode()),
    }
}

/// Read the offer payload back out of the one frame the node sent.
///
/// The frame is a real Link packet, so this opens it with the session's
/// **current** key: the assertion is over what a peer on the wire would
/// receive, not over a struct the node happened to build. The key is
/// asked of the registry rather than assumed, because an upgraded Link
/// answers under the key the upgrade installed and not under [`DK`].
fn answered(frames: &[Vec<u8>], dk: &[u8; 64]) -> Vec<u8> {
    assert_eq!(frames.len(), 1, "exactly one frame answers one offer");
    let pkt = min_packet::DataPacket::from_bytes(&frames[0]).expect("a data packet");
    let (_flags, plain) = min_crypto::open_link(
        dk,
        &LINK,
        LinkRole::Responder.tx_dir(),
        pkt.context,
        &pkt.encrypted_token,
    )
    .expect("the session's own key opens it");
    let resp = min_packet::request::Response::unpack(&plain).expect("a RESPONSE");
    assert_eq!(resp.request_id, REQUEST_ID, "answering OUR request");
    resp.response.expect("a response body")
}

struct Scene {
    links: LinkRegistry,
    peers: PeerTable,
    store: min_store::Store,
    throttle: PropagationThrottle,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    transport: CaptureTransport,
    /// A real sink, so each arm can be asked WHICH counter moved rather
    /// than only what came back on the wire. The receiver is held for the
    /// lifetime of the scene so the band stays open.
    events: Option<EventSink>,
    metrics: Arc<crate::node::Metrics>,
    _events_rx: tokio::sync::mpsc::Receiver<NodeEvent>,
}

impl Scene {
    fn new(links: LinkRegistry, peers: PeerTable) -> Self {
        let frames = Arc::new(Mutex::new(Vec::new()));
        let metrics = Arc::new(crate::node::Metrics::default());
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        Self {
            links,
            peers,
            store: min_store::Store::open_in_memory().expect("in-memory store"),
            throttle: PropagationThrottle::from_config(&PropagationConfig::default()),
            transport: CaptureTransport {
                frames: Arc::clone(&frames),
            },
            frames,
            events: Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
            metrics,
            _events_rx: rx,
        }
    }

    async fn ask(&mut self, ids: Vec<[u8; TRANSIENT_ID_LEN]>) -> Vec<u8> {
        self.frames.lock().unwrap().clear();
        serve_offer_request(
            LINK,
            REQUEST_ID,
            &request(ids),
            &self.transport,
            &self.links,
            &self.peers,
            &mut self.store,
            &mut self.throttle,
            1.0,
            &self.events,
        )
        .await;
        let frames = self.frames.lock().unwrap().clone();
        answered(&frames, &self.dk())
    }

    /// The key the session is answering under right now.
    fn dk(&self) -> [u8; 64] {
        *self.links.derived_key(&LINK).expect("a live session")
    }

    fn snapshot(&self) -> crate::node::MetricsSnapshot {
        self.metrics.snapshot()
    }
}

/// **The guard of risk R3.** An admitted client — one that did
/// `LINKIDENTIFY`, which is everything `/get` asks of it — gets a status
/// and no mask at all. Not an empty mask: an empty mask is an answer, and
/// "this envelope is not here" is exactly what the oracle would be.
///
/// Counterfactual: serve the mask to whoever asks (drop `authorize_offer`
/// from `serve_offer_request`) and this arm goes red on the length, which
/// is why it asserts the length and not just the status byte.
#[tokio::test]
async fn an_admitted_client_gets_no_mask() {
    let (client, _) = proved();
    let (_, peer_address) = proved();
    // The node HAS an envelope the client is asking about, so a leaking
    // implementation would have something to leak.
    let mut scene = Scene::new(
        identified_registry(&client),
        PeerTable::from_config(&[peer_address], None),
    );
    assert!(
        scene
            .store
            .propagation_store(&tid(1), &[0x33; ADDRESS_LEN], &[0u8; 64], 1_000, None)
            .expect("store"),
        "scene precondition: the node holds the envelope being asked about"
    );

    let body = scene.ask(vec![tid(1), tid(2)]).await;
    assert_eq!(
        body.len(),
        2,
        "an admitted client must get version+status and NOTHING else, got {body:02x?}"
    );
    assert_eq!(body[1], 0xF1, "NoAccess");
    let decoded = OfferResponse::decode(&body).expect("decodes");
    assert_eq!(decoded.status, SyncStatus::NoAccess);
    let m = scene.snapshot();
    assert_eq!(
        (m.prop_peer_offers_denied, m.prop_peer_offers_served),
        (1, 0),
        "the gate fired and nothing was served: that is risk R3 in a number"
    );
}

/// A Link on which nobody named themselves at all is a third answer, and
/// it has no mask either.
#[tokio::test]
async fn an_anonymous_asker_gets_no_mask() {
    let (_, peer_address) = proved();
    let mut links = LinkRegistry::new();
    let _ = links.insert(session());
    let mut scene = Scene::new(links, PeerTable::from_config(&[peer_address], None));
    let body = scene.ask(vec![tid(1)]).await;
    assert_eq!(body.len(), 2, "no mask: {body:02x?}");
    assert_eq!(body[1], 0xF0, "NoIdentity");
}

/// A node that proved its keys but is **not on this operator's list** is
/// refused too. The proof is not the gate; the list is.
#[tokio::test]
async fn a_proved_but_unlisted_node_gets_no_mask() {
    let (stranger, stranger_address) = proved();
    let (_, listed) = proved();
    assert_ne!(stranger_address, listed);
    let mut scene = Scene::new(
        upgraded_registry(&stranger, stranger_address),
        PeerTable::from_config(&[listed], None),
    );
    let body = scene.ask(vec![tid(1)]).await;
    assert_eq!(body.len(), 2, "no mask: {body:02x?}");
    assert_eq!(body[1], 0xF1, "NoAccess");
}

/// The control arm, and the mask is exact on three ids: one in the queue,
/// one in the seen table, one this node has never heard of.
///
/// Without this arm the three above would pass on a node that refuses
/// everybody, which is a gate that guards nothing.
#[tokio::test]
async fn a_listed_peer_gets_a_mask_exact_on_three_ids() {
    let (peer, peer_address) = proved();
    let mut scene = Scene::new(
        upgraded_registry(&peer, peer_address),
        PeerTable::from_config(&[peer_address], None),
    );
    // (1) in the queue.
    assert!(scene
        .store
        .propagation_store(&tid(1), &[0x33; ADDRESS_LEN], &[0u8; 64], 1_000, None)
        .expect("store"));
    // (2) in the seen table: stored, then deleted, which is what
    // delete-on-proof does.
    assert!(scene
        .store
        .propagation_store(&tid(2), &[0x33; ADDRESS_LEN], &[0u8; 64], 1_000, None)
        .expect("store"));
    assert!(scene
        .store
        .propagation_delete(&tid(2), 2_000)
        .expect("delete"));
    assert!(
        scene
            .store
            .propagation_seen_contains(&tid(2))
            .expect("seen"),
        "scene precondition: delete-on-proof wrote the seen row"
    );
    // (3) unknown: never stored.

    let body = scene.ask(vec![tid(1), tid(2), tid(3)]).await;
    assert_eq!(body.len(), 4, "version+status+mask: {body:02x?}");
    let decoded = OfferResponse::decode(&body).expect("decodes");
    assert_eq!(decoded.status, SyncStatus::Ok);
    assert_eq!(
        decoded.wanted(3).expect("in range"),
        vec![false, false, true],
        "in the queue -> 0, in seen -> 0, unknown -> 1"
    );
    let m = scene.snapshot();
    assert_eq!(
        (m.prop_peer_offers_served, m.prop_peer_offers_denied),
        (1, 0),
        "a peer is served, not denied"
    );
}

/// A peer whose payload does not parse is refused with `InvalidData` and
/// no mask, rather than with a mask over an empty list.
#[tokio::test]
async fn a_peer_with_an_unreadable_payload_gets_no_mask() {
    let (peer, peer_address) = proved();
    let mut scene = Scene::new(
        upgraded_registry(&peer, peer_address),
        PeerTable::from_config(&[peer_address], None),
    );
    scene.frames.lock().unwrap().clear();
    let bad = min_packet::request::Request {
        time_s: 1.0,
        path_hash: offer_path_hash(),
        data: Some(vec![0x01, 0x00]),
    };
    serve_offer_request(
        LINK,
        REQUEST_ID,
        &bad,
        &scene.transport,
        &scene.links,
        &scene.peers,
        &mut scene.store,
        &mut scene.throttle,
        1.0,
        &scene.events,
    )
    .await;
    let frames = scene.frames.lock().unwrap().clone();
    let body = answered(&frames, &scene.dk());
    assert_eq!(body.len(), 2, "no mask: {body:02x?}");
    assert_eq!(body[1], 0xF4, "InvalidData");
    assert_eq!(
        scene.snapshot().prop_peer_offers_denied,
        1,
        "an unreadable payload is a refusal, and it is counted as one"
    );
}

/// **Reading (o) of the pre-registration**, and a measurement rather than
/// the plan's arithmetic: a REQUEST carrying a full page of 16 ids,
/// assembled into the Link packet it actually rides in, fits
/// `ORIGINATOR_WIRE_MAX`.
///
/// The plan estimated ~350 B against a ceiling of 475 and left it
/// `UNCONFIRMED`. Measured here: **351 B**, so the estimate held and the
/// page has 124 B of room it does not use. The exact number is pinned
/// below rather than only bounded — the length of a full offer is a
/// property of the format, and a change to it is a change on the wire
/// that should be read deliberately, not noticed later.
#[test]
fn an_offer_with_a_full_page_fits_the_wire() {
    /// The measured length of a full offer, packet and all. Not an estimate:
    /// measured by this same test on 2026-09-21; the discriminator is the test itself.
    const OFFER_FULL_PAGE_WIRE_LEN: usize = 351;

    let ids: Vec<[u8; TRANSIENT_ID_LEN]> = (0..MAX_OFFER_IDS as u8).map(tid).collect();
    assert_eq!(ids.len(), MAX_OFFER_IDS);
    let (pkt, _) = crate::link::state::build_request_packet(
        LINK,
        &DK,
        LinkRole::Initiator.tx_dir(),
        1.0,
        offer_path_hash(),
        Some(OfferRequest::new(ids).encode()),
    );
    let wire = pkt.to_bytes().len();
    assert_eq!(
        wire, OFFER_FULL_PAGE_WIRE_LEN,
        "the wire length of a full offer changed: that is a wire change"
    );
    assert!(
        wire <= min_packet::mtu::ORIGINATOR_WIRE_MAX,
        "a full offer is {wire} B, over the {} B a packet may be",
        min_packet::mtu::ORIGINATOR_WIRE_MAX
    );
    // The ceiling is not the interesting half: a page that grew past what
    // the mask can answer would be a silent bug, so the width is asserted
    // where the size is.
    const { assert!(MAX_OFFER_IDS <= OFFER_MASK_BITS) };
    assert!(
        min_packet::mtu::ensure_relayable(&pkt.to_bytes()).is_ok(),
        "an offer must survive a relay hop as well as leave the node"
    );
}
