// SPDX-License-Identifier: Apache-2.0
//! SIM-FIND-9: a returning peer's announce immediately resends the in-flight LR
//! (instead of waiting for the `RATCHET_LINK_TTL` fallback, ≈ 9.3s). Harness — mirror of
//! `node_loop_stress.rs` (`MemoryTransport` + `spawn_node`), but the broadcasts are
//! recorded byte by byte for the asserts.
//!
//! ANNOUNCE-A5 split the case in two, and this is not cosmetic: the first thing on the air
//! is now the LR of the **bundle pull**, not the handshake — for a peer known
//! only from a slim card, whose identity is unverified, and until then there is no secure session.
//! Therefore there are two tests, by the state of knowledge about the peer:
//!
//! - [`announce_resends_inflight_bundle_pull_lr`] — the peer is core-only (the world after
//!   the slim): the pull LR must be resent, otherwise the first contact stays silent for the whole
//!   window of `PQ_BUNDLE_PULL_TTL` (30 s).
//! - [`announce_resends_inflight_ratchet_lr`] — the peer's bundle is already pulled: the path
//!   is the same one that closed SIM-FIND-9, and it must keep working.
//!
//! One test for both cases would silently check only the first: after A5 a node without
//! seeding knows the peer core-only, and the ratchet LR is never reached.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_packet::{AnnouncePacket, LinkRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct RecordingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for RecordingTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

/// Store with a record about the peer in the required form. `PqBound` stores the full (hybrid)
/// identity — exactly what after A5 appears only from the PQ bundle.
fn seeded_store(
    knowledge: PeerKnowledge,
    peer: &PrivateIdentity,
    dest_hash: [u8; min_identity::ADDRESS_LEN],
) -> Store {
    let store = Store::open_in_memory().expect("in-memory store");
    if knowledge == PeerKnowledge::PqBound {
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: min_store::now_ms(),
                prekey: None,
            })
            .expect("seeding the bound record");
    }
    store
}

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

/// LR broadcasts (on a successful parse by `LinkRequest::from_bytes`).
fn lr_broadcasts(all: &[Vec<u8>]) -> Vec<Vec<u8>> {
    all.iter()
        .filter(|b| LinkRequest::from_bytes(b).is_ok())
        .cloned()
        .collect()
}

/// How long one step of the scene waits for its event. Far below the
/// fallback re-send of an in-flight LR (≈ 9.3 s for the handshake, 30 s for
/// the bundle pull): the scene measures the announce path, not the TTL one.
/// TASK-430: the steps used to sleep a fixed 100/200/300 ms instead, and
/// under load the node did not emit the LR within 200 ms.
const STEP_DEADLINE: Duration = Duration::from_secs(5);

/// The next event that `matches`, skipping the others; panics past
/// [`STEP_DEADLINE`] naming `what` it waited for.
async fn next_event(
    events: &mut mpsc::Receiver<NodeEvent>,
    what: &str,
    matches: impl Fn(&NodeEvent) -> bool,
) -> NodeEvent {
    let wait = async {
        loop {
            match events.recv().await {
                Some(event) if matches(&event) => return event,
                Some(_) => continue,
                None => panic!("node stopped before {what}"),
            }
        }
    };
    tokio::time::timeout(STEP_DEADLINE, wait)
        .await
        .unwrap_or_else(|_| panic!("no {what} within {STEP_DEADLINE:?}"))
}

/// The node's `AnnounceReceived` for `peer`: emitted after the announce
/// handler has done everything else, the LR re-send included.
async fn announce_handled(
    events: &mut mpsc::Receiver<NodeEvent>,
    peer: [u8; min_identity::ADDRESS_LEN],
    what: &str,
) {
    next_event(events, what, |event| {
        matches!(event, NodeEvent::AnnounceReceived { destination_hash, .. } if *destination_hash == peer)
    })
    .await;
}

/// LR broadcasts once there are at least `at_least` of them; panics past
/// [`STEP_DEADLINE`] with the count it saw.
async fn lrs_reaching(broadcasts: &Mutex<Vec<Vec<u8>>>, at_least: usize) -> Vec<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + STEP_DEADLINE;
    loop {
        let lrs = lr_broadcasts(&broadcasts.lock().unwrap());
        if lrs.len() >= at_least {
            return lrs;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} LR(s) within {STEP_DEADLINE:?}, expected at least {at_least}",
            lrs.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// What the node knows about the peer before sending — this decides WHICH LR goes out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerKnowledge {
    /// Only core keys (the world after the slim announce) ⇒ the bundle pull comes first.
    CoreOnly,
    /// The PQ bundle is already pulled ⇒ the handshake straight away.
    PqBound,
}

/// ANNOUNCE-A5: the peer is known only from a slim card — the first thing to go out is the LR
/// of the bundle pull, and the announce of a returning peer must resend exactly that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_resends_inflight_bundle_pull_lr() {
    resends_inflight_lr_on_announce(PeerKnowledge::CoreOnly).await;
}

/// SIM-FIND-9 in its original form: the peer's identity is verified, and the in-flight LR is
/// a handshake. Seeding the bound record is the very condition of the task here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_resends_inflight_ratchet_lr() {
    resends_inflight_lr_on_announce(PeerKnowledge::PqBound).await;
}

async fn resends_inflight_lr_on_announce(knowledge: PeerKnowledge) {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

    let peer = PrivateIdentity::generate();
    let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(256);
    let (commands_tx, commands_rx) = mpsc::channel::<NodeCommand>(64);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(64);

    let broadcasts = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport {
        rx: transport_rx,
        broadcasts: broadcasts.clone(),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "sim-find-9".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: seeded_store(knowledge, &peer, peer_dest.hash),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(commands_rx),
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    // 1. Announce of the peer → path table entry (otherwise secure-send goes to MISS).
    let announce1 = AnnouncePacket::build(&peer, &peer_dest, [0x01; 10], b"");
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::Announce(announce1)),
        })
        .await
        .unwrap();
    // `transport_tx` and `commands_tx` arrive in different arms of `select!`
    // and nothing orders them: the command goes only once the announce is
    // handled (it used to be a fixed 100 ms sleep, `TEST-SLEEP-W2`).
    announce_handled(&mut events_rx, peer_dest.hash, "first announce handled").await;

    // 2. 1-1 send (P1b: SendLxmf without a channel routed through secure-MLS with
    //    auto-establish) → LR broadcast #1 (LP not answered = "LR lost").
    commands_tx
        .send(NodeCommand::SendLxmf {
            send_id: "sf9-1".into(),
            recipient_hash: peer_dest.hash,
            title: Vec::new(),
            content: b"hello".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();
    // Evidence that the send ran: its `Queued` receipt, which secure-send
    // emits right before it starts the establishment. Then the LR itself is
    // awaited (TASK-430: a fixed 200 ms sleep missed it under load). A
    // second LR from the same send would also show in the count after the
    // re-announce below, which is taken once the node has moved past it.
    next_event(&mut events_rx, "Queued receipt of the send", |event| {
        matches!(
            event,
            NodeEvent::SendReceipt { send_id, status: SendStatus::Queued } if send_id == "sf9-1"
        )
    })
    .await;
    let lrs_before = lrs_reaching(&broadcasts, 1).await;
    assert_eq!(
        lrs_before.len(),
        1,
        "secure-send must produce exactly one LR"
    );

    // 3. Pause > LR_ANNOUNCE_RESEND_MIN_GAP (600ms), then a repeated announce
    //    of the peer ("came back online") → immediate resend of the same LR.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let announce2 = AnnouncePacket::build(&peer, &peer_dest, [0x02; 10], b"");
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::Announce(announce2)),
        })
        .await
        .unwrap();
    // The count is taken once announce2 is handled: its `AnnounceReceived`
    // comes after the re-send (it used to be a fixed 300 ms sleep).
    announce_handled(&mut events_rx, peer_dest.hash, "second announce handled").await;

    let lrs_after = lr_broadcasts(&broadcasts.lock().unwrap());
    assert_eq!(
        lrs_after.len(),
        2,
        "the peer's announce must re-send an in-flight LR long before the wait TTL \
         (10 s for the handshake, 30 s for the bundle pull)"
    );
    assert_eq!(
        lrs_after[0], lrs_after[1],
        "the re-send must be byte-identical (same link_id: the responder is idempotent)"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;
}
