// SPDX-License-Identifier: Apache-2.0
//! `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET` — acceptance of the bucket of replies to
//! `PathRequest`.
//!
//! ## What it was
//!
//! Every `PathRequest` that named our delivery address produced a **freshly assembled
//! and freshly signed** card and a `transport.broadcast`. A `PathRequest` has no per-source
//! limiter by construction (`SEC-10`), dedup through `relay.tag_cache` was rejected
//! deliberately, and `tag` is 16 random bytes, so repeating a request costs nothing.
//! The only gate was the **shared** `announce_limiter`, from whose window the node's own
//! card tick also drinks: the induced replies burned the window, and the node silently
//! stopped announcing itself.
//!
//! ## The discriminator
//!
//! One lever — how many `PathRequest`s arrived; everything else is the same in the two arms.
//! We count the `broadcast` calls of the mock transport, because the reply goes out
//! precisely through them, and subtract the control arm (on its air only the node's
//! own cards go out). Delta = the number of replies, and its ceiling is the bucket.
//!
//! The ceiling is hard-coded as the **literal 10**, not through `PER_ORIGINATOR_ANNOUNCE_CAPACITY`:
//! a binding by name would follow the value of the constant, and would not turn
//! red when the cap changes.
//!
//! **Zero replies is not counted as acceptance.** Green with a delta of 0 would mean that
//! the arm did not reach the arm at all, so the lower bound sits in an `assert`, not in a
//! comment.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_packet::PathRequest;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How many requests the attacking arm throws. Surely more than the bucket and surely
/// more than fits into the band declared below.
const FLOOD: usize = 120;

/// The ceiling of replies per window — a literal tripwire (see the module doc block).
const ANSWER_CAP: usize = 10;

/// The band is narrow enough that a couple of dozen cards fit into 2% of it:
/// without the bucket the replies burn the window and the node's own card stops going out.
/// 26 000 bit/s × 2% × 60 s / 8 ≈ 3 900 bytes.
const NARROW_BAND_BPS: u64 = 26_000;
/// Both arms draw their own cards' times from one seed — the start window
/// (TASK-369) included — so the subtraction leaves only the answers. Drawn
/// from the OS, the control sent 1 to 3 cards in its 2.5 s and the delta
/// crossed the cap in 7 of 20 runs.
const ANNOUNCE_JITTER_SEED: u64 = 0x369;

// ------------------------------------------------------------ mock transport

struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    broadcasts: Arc<AtomicUsize>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.broadcasts.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- scene

struct Arm {
    /// How many times the node called `broadcast`.
    broadcasts: usize,
    /// How many of its own cards were cut by the shared bandwidth cap.
    announce_tx_capped: u64,
}

/// Run the node, feeding it `requests` `PathRequest`s to ITS OWN
/// delivery address, and return both counters.
async fn arm(requests: usize) -> Arm {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let target_hash = my_lxmf_dest.hash;
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    // TASK-626, class "permanent address": the subject is the budget of answers
    // to path requests for our permanent address.
    config.announce.personal = true;
    config.announce.answers_permanent = true;
    // The card tick — once per second: without it 'the node stopped announcing itself'
    // cannot be observed, the own-card cap simply has nothing to attach to.
    config.announce.self_interval_secs = 1;
    config.announce.capacity_bps = NARROW_BAND_BPS;
    config.announce.jitter_seed = Some(ANNOUNCE_JITTER_SEED);

    let metrics = Arc::new(Metrics::default());
    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let broadcasts = Arc::new(AtomicUsize::new(0));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "path-answer-budget".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join = tokio::spawn({
        let broadcasts = Arc::clone(&broadcasts);
        async move {
            node_loop(
                CountingTransport {
                    rx: transport_rx,
                    broadcasts,
                },
                ctx,
            )
            .await
        }
    });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    for n in 0..requests {
        // The `tag` of each request is ITS OWN: it is random by specification, therefore
        // no dedup on it helps, and the arm reproduces this.
        let mut tag = [0u8; min_packet::path::TAG_LEN];
        tag[..8].copy_from_slice(&(n as u64).to_be_bytes());
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(IncomingPacket::PathRequest(PathRequest::new(
                    target_hash,
                    tag,
                ))),
            })
            .await
            .expect("node_loop is alive");
    }

    // Marker barrier: `node_loop` handles events strictly one by one, so
    // the arrival of `PeerConnected` means that all requests have been processed. Without a
    // barrier the counters cannot be read — zero would be 'there was no time to look'.
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop is alive");
    let barrier = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(ev) = events_rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        matches!(barrier, Ok(true)),
        "the barrier marker did not arrive ({barrier:?}): the node did NOT finish processing {requests} requests"
    );

    // Let the card tick run several times AFTER the flood: the subject of the line is
    // exactly that after the induced replies the node stops announcing itself.
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    Arm {
        broadcasts: broadcasts.load(Ordering::Relaxed),
        announce_tx_capped: metrics.snapshot().announce_tx_capped,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_path_requests_neither_answers_unboundedly_nor_starves_our_own_announce() {
    let quiet = arm(0).await;
    let flooded = arm(FLOOD).await;

    let answers = flooded.broadcasts.saturating_sub(quiet.broadcasts);
    println!(
        "broadcasts: quiet={} flooded={} → answers={answers}; \
         announce_tx_capped: quiet={} flooded={}",
        quiet.broadcasts, flooded.broadcasts, quiet.announce_tx_capped, flooded.announce_tx_capped
    );

    assert!(
        answers >= 1,
        "no answers at all — the arm never reached the PathRequest arm, its zero cannot be read"
    );
    assert!(
        answers <= ANSWER_CAP,
        "{FLOOD} requests bought {answers} cards: the answer bucket did not fire"
    );
    assert_eq!(
        quiet.announce_tx_capped, 0,
        "the control arm must fit into the lane — otherwise the scene measures not the flood \
         but a too-narrow channel"
    );
    assert_eq!(
        flooded.announce_tx_capped, 0,
        "the induced answers burned the window of the shared limiter, and the node stopped announcing itself"
    );
}
