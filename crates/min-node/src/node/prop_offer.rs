// SPDX-License-Identifier: Apache-2.0
//! `PROP-OFFER-WIRE` (design `PROP-PEER-SYNC`): the node half of
//! `/offer` — the parts that need a store, a clock and a transport. The
//! format and the gate's decision are [`crate::prop_offer`].
//!
//! Three entry points, one per side of the exchange:
//!
//! - [`serve_offer_request`] — side B answers a peer's offer with a mask, and
//!   answers everybody else with a status and no mask (risk R3);
//! - [`send_offer`] — side A puts its page on the wire once it has a session;
//! - [`on_peer_offer_response`] — side A reads the mask, marks the rows the
//!   peer already holds, and hands the round back to the body phase.
//!
//! **What the mask means, on the side that builds it.** A bit is set exactly
//! when the id is in neither the queue nor the seen table. Both halves are
//! needed: the queue says "I am holding it", and seen says "I held it and it
//! has since been delivered or expired" — an envelope that only the queue
//! knew about would be asked for again on every round for the whole of
//! `SEEN_TTL` after it was delivered, which is the echo the seen table was
//! added to stop.

use super::*;
use crate::link_state::LinkRegistry;
use crate::peer_sync::PeerSyncCounter;
use crate::prop_offer::{
    authorize_offer, offer_path_hash, want_mask, OfferAuth, OfferCounter, OfferRequest,
    OfferResponse, MAX_OFFER_IDS,
};
use crate::prop_peer::PeerTable;
use crate::propagation::PropagationThrottle;
use crate::propagation_sync::{SyncStatus, TRANSIENT_ID_LEN};

fn count(events_tx: &Option<EventSink>, counter: OfferCounter) {
    if let Some(sink) = events_tx.as_ref() {
        sink.note_peer_offer(counter);
    }
}

/// Side B: answer an incoming `/offer`.
///
/// The arguments are the pieces of the loop's state this needs and no more,
/// so the arm can be driven in a unit test without a whole `NodeLoopState`.
/// That is not tidiness: the guard of risk R3 has to read the **bytes** that
/// go back to an admitted client, and a test that cannot build the scene
/// cannot read them.
///
/// The throttle is fed by refusals, exactly as `/get`'s arm feeds it: an
/// identity that keeps asking and keeps being refused is the shape a probe
/// has, and `PROP-NO-ADMISSION-NO-THROTTLE` already owns the lever. A refusal
/// of `Throttled` does **not** feed it back — that is a verdict already
/// passed, not a new attempt.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_offer_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    req: &min_packet::request::Request,
    transport: &T,
    links: &LinkRegistry,
    peers: &PeerTable,
    // `&Store` is not `Send`, yet this arm `.await`s on the broadcast, so the reference
    // lives across the await point, which forces `&mut` (the same reason as for
    // `serve_sync_request` and `begin_propagation_sync`).
    store: &mut min_store::Store,
    throttle: &mut PropagationThrottle,
    now: f64,
    events_tx: &Option<EventSink>,
) {
    let (Some(dk), Some(session)) = (links.derived_key(&link_id), links.get(&link_id)) else {
        return;
    };
    let dir = session.role.tx_dir();
    let vi = links.verified_identity(&link_id);

    let respond = |resp: OfferResponse| {
        crate::link_state::build_response_packet(link_id, &dk, dir, request_id, Some(resp.encode()))
    };
    let deny = |status: SyncStatus| respond(OfferResponse::error(status));

    if throttle.is_throttled(vi, now) {
        count(events_tx, OfferCounter::Denied);
        transport
            .broadcast(deny(SyncStatus::Throttled).to_bytes())
            .await;
        return;
    }

    // The gate first, the payload second. An offer from somebody who is not a
    // peer is refused whether or not its payload parses, because parsing it
    // would be the node beginning to work for an asker it has no business
    // working for; and a refusal that depended on the payload would tell the
    // asker which of the two walls it hit.
    let peer = crate::peer_channel::peer_of(&link_id, links, peers);
    let peer = match authorize_offer(vi.is_some(), peer) {
        OfferAuth::Peer(address) => address,
        OfferAuth::Refused(status) => {
            warn!(
                link_id = %hex::encode(link_id),
                ?status,
                "PROP-OFFER-WIRE: /offer refused — the asker is not a peer of this node"
            );
            throttle.record_reject(vi, now);
            count(events_tx, OfferCounter::Denied);
            transport.broadcast(deny(status).to_bytes()).await;
            return;
        }
    };

    let payload = req.data.clone().unwrap_or_default();
    let parsed = match OfferRequest::decode(&payload) {
        Ok(p) => p,
        Err(e) => {
            warn!(
                link_id = %hex::encode(link_id), error = %e,
                "PROP-OFFER-WIRE: /offer payload not decoded"
            );
            throttle.record_reject(vi, now);
            count(events_tx, OfferCounter::Denied);
            transport
                .broadcast(deny(SyncStatus::InvalidData).to_bytes())
                .await;
            return;
        }
    };

    let mask = want_mask(&parsed.ids, |id| is_new_here(store, id));
    debug!(
        peer = %hex::encode(peer),
        offered = parsed.ids.len(),
        mask = format!("{mask:#06x}"),
        "PROP-OFFER-WIRE: /offer answered"
    );
    count(events_tx, OfferCounter::Served);
    transport
        .broadcast(respond(OfferResponse::ok(mask)).to_bytes())
        .await;
}

/// Is this envelope new to this node: absent from the queue **and** from the
/// seen table?
///
/// A store that cannot answer is read as "not new". That direction is the
/// safe one: a false "I have it" costs one envelope that does not travel and
/// will be offered again on the next round, while a false "send it" costs the
/// transfer and tells the asker something about this node's storage it did
/// not earn.
fn is_new_here(store: &min_store::Store, id: &[u8; TRANSIENT_ID_LEN]) -> bool {
    let in_queue = store.propagation_contains(id).unwrap_or_else(|e| {
        warn!(error = %e, "PROP-OFFER-WIRE: queue unreadable — answering \"I have it\"");
        true
    });
    if in_queue {
        return false;
    }
    let seen = store.propagation_seen_contains(id).unwrap_or_else(|e| {
        warn!(error = %e, "PROP-OFFER-WIRE: seen table unreadable — answering \"I have it\"");
        true
    });
    !seen
}

/// Side A: put this round's page on the wire as an offer.
///
/// Returns `false` when nothing went out, which the caller reads as "this
/// round is over" — there is no half-offered round.
pub(super) async fn send_offer<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    link_id: [u8; min_packet::LINK_ID_LEN],
    now_ms: u64,
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let ids = state.propagation.peer_rounds.offer_ids(&peer);
    if ids.is_empty() {
        return false;
    }
    let Some(dk) = state.link_registry.derived_key(&link_id) else {
        return false;
    };
    let Some(dir) = state.link_registry.get(&link_id).map(|s| s.role.tx_dir()) else {
        return false;
    };
    let offered = ids.len().min(MAX_OFFER_IDS);
    let (pkt, _request_id) = crate::link_state::build_request_packet(
        link_id,
        &dk,
        dir,
        clock.unix_secs_f64(),
        offer_path_hash(),
        Some(OfferRequest::new(ids).encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    state.propagation.peer_rounds.note_offer_sent(&peer, now_ms);
    count(events_tx, OfferCounter::Sent);
    count(events_tx, OfferCounter::Offered(offered as u16));
    debug!(
        peer = %hex::encode(peer),
        offered,
        "PROP-OFFER-WIRE: page offered to the peer"
    );
    true
}

/// Side A: the peer answered the offer.
///
/// Anything other than a readable `Ok` ends the round without pushing a
/// single body. That is deliberate and it is the conservative direction: the
/// phase exists to stop bodies travelling to nodes that already hold them, so
/// an answer this node cannot read is not a licence to fall back to sending
/// everything — the next tick will offer the same page again.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_peer_offer_response<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    resp: &min_packet::request::Response,
    clock: Clock,
    my_lxmf_dest: &Destination,
    my_propagation_dest: &Option<Destination>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64().max(0) as u64;
    if !state.propagation.peer_rounds.awaits_offer(&peer) {
        debug!(
            peer = %hex::encode(peer),
            "PROP-OFFER-WIRE: a response with no offer of ours outstanding"
        );
        return;
    }
    let offered = state.propagation.peer_rounds.offer_ids(&peer).len();
    let decoded = resp
        .response
        .as_deref()
        .ok_or_else(|| "empty response".to_string())
        .and_then(|bytes| OfferResponse::decode(bytes).map_err(|e| e.to_string()))
        .and_then(|answer| {
            if answer.status != SyncStatus::Ok {
                return Err(format!("peer refused: {:?}", answer.status));
            }
            answer.wanted(offered).map_err(|e| e.to_string())
        });
    let wanted = match decoded {
        Ok(w) => w,
        Err(reason) => {
            info!(
                peer = %hex::encode(peer),
                reason,
                "PROP-OFFER-WIRE: the offer was not answered with a mask — round ends"
            );
            count(events_tx, OfferCounter::Refused);
            end_round_unreachable(peer, now_ms, events_tx, state);
            return;
        }
    };

    let wanted_count = wanted.iter().filter(|w| **w).count();
    count(events_tx, OfferCounter::Wanted(wanted_count as u16));
    let left = state
        .propagation
        .peer_rounds
        .apply_offer(&peer, &wanted, now_ms);
    if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
        // An answered offer is proof the peer is there, and a proof that cost
        // one packet rather than a body.
        entry.record_reachable(now_ms);
    }
    if left == 0 {
        // The round paid a Link, an upgrade and a packet to be told the peer
        // needs nothing. This is the price of the phase in its own right —
        // the number §3.5 of the plan left UNCONFIRMED — and it is counted
        // rather than argued about.
        count(events_tx, OfferCounter::Empty);
    }
    debug!(
        peer = %hex::encode(peer),
        offered,
        wanted = wanted_count,
        "PROP-OFFER-WIRE: mask applied"
    );
    // Even an empty mask goes through the body phase: `next_body` walks the
    // declined rows as skips, and that is what moves the cursor past them.
    super::peer_sync::push_next_body(
        peer,
        now_ms,
        clock,
        my_lxmf_dest,
        my_propagation_dest,
        transport,
        events_tx,
        state,
    )
    .await;
}

/// The offer went unanswered for the whole of its deadline (risk R8: a node
/// that does not speak `/offer` drops the path in silence, so there is no
/// refusal to read).
pub(super) fn note_offer_timeout(
    peer: [u8; ADDRESS_LEN],
    now_ms: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    count(events_tx, OfferCounter::Timeout);
    end_round_unreachable(peer, now_ms, events_tx, state);
}

fn end_round_unreachable(
    peer: [u8; ADDRESS_LEN],
    now_ms: u64,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.propagation.peer_rounds.end(&peer);
    if let Some(entry) = state.propagation.peer_table.get_mut(&peer) {
        entry.record_unreachable(now_ms);
    }
    if let Some(sink) = events_tx.as_ref() {
        sink.note_peer_sync(PeerSyncCounter::LinkFailed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PropagationConfig;
    use crate::link_state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
    use crate::prop_offer::OFFER_MASK_BITS;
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
        links.set_upgrading(&LINK, crate::link_state::UpgradeStage::AwaitDone);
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
        let (pkt, _) = crate::link_state::build_request_packet(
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
}
