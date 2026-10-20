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
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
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
    let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(256);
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
    // `TEST-SLEEP-W2` (measurement 2026-08-10): without it 3 of 3 — the only
    // inventory site that the measurement did NOT catch. Kept on purpose: its
    // removal speeds nothing up (100 ms) and introduces a race between two
    // INDEPENDENT channels (`transport_tx` and `commands_tx` arrive in
    // different arms of `select!`, and the order between them is not set by anything), and three
    // runs do not catch such a race.
    tokio::time::sleep(Duration::from_millis(100)).await;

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
    // `TEST-SLEEP-W2` (measurement 2026-08-10): without it 0 of 3 — the assert "exactly
    // one LR" counts before secure-send manages to emit it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let lrs_before = lr_broadcasts(&broadcasts.lock().unwrap());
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
    // `TEST-SLEEP-W2` (measurement 2026-08-10): without it 0 of 3 — waits for the
    // processing of announce2 before the LR count below.
    tokio::time::sleep(Duration::from_millis(300)).await;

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
