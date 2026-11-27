// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §6: a pair change still inside its write debounce reaches the
//! sidecar when the node stops.
//!
//! The registry is written at most once per debounce (2 s), on the loop's
//! own timer. A node stopped inside that window — a CLI `send` that ends
//! right after its proof, an app `stop()` — used to return without the write,
//! and the pair it had just taken or used was gone after the restart.
//!
//! The scene: Bob holds an inbound pair from Alice that was never used, a
//! letter under it opens, and Bob is stopped at once. The open moves the
//! pair's `last_used`, which marks the registry dirty; the sidecar on disk
//! must differ from the one seeded.
//!
//! Honest-boundary: loopback TCP, and the letter is put on the wire by the
//! test itself, without Alice's node.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::{node_loop, EventSink, Metrics, NodeContext};
use min_store::Store;
use min_transport::{
    connect_persistent, serve, try_parse_packet, Iface, MultiTransport, Transport, TransportAddr,
    TransportEvent,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// The node's write debounce (`pair::store::PAIR_FLUSH_DEBOUNCE`, crate
/// private). The stop must come inside it, or the timer writes and the
/// scene proves nothing.
const WRITE_DEBOUNCE: Duration = Duration::from_secs(2);

/// How the node is stopped: both ways out of the loop owe the write.
#[derive(Clone, Copy)]
enum Stop {
    /// `shutdown` cancelled, as an app `stop()` and the CLI `send` do.
    Cancel,
    /// The `seconds` window runs out, as `min run --seconds` does.
    Window,
    /// The transport ends: its `recv` yields `None` (TASK-254).
    TransportClosed,
}

/// A wire whose far end the test holds: dropping the sender closes it, as a
/// transport that ends does.
struct ChannelTransport {
    inbox: mpsc::Receiver<Vec<u8>>,
}

impl Transport for ChannelTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        loop {
            let raw = self.inbox.recv().await?;
            if let Some(packet) = try_parse_packet(&raw) {
                return Some(TransportEvent::Packet {
                    from: TransportAddr::Udp {
                        addr: Ipv6Addr::LOCALHOST,
                        scope_id: 0,
                    },
                    packet: Box::new(packet),
                });
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pair_used_just_before_a_cancel_reaches_the_sidecar() {
    stop_right_after_a_pair_use("pair-flush-cancel", Stop::Cancel).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pair_used_just_before_the_window_ends_reaches_the_sidecar() {
    stop_right_after_a_pair_use("pair-flush-window", Stop::Window).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pair_used_just_before_the_transport_closes_reaches_the_sidecar() {
    stop_right_after_a_pair_use("pair-flush-closed", Stop::TransportClosed).await;
}

async fn stop_right_after_a_pair_use(tag: &str, stop: Stop) {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = common::lxmf_delivery(&alice.public());
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    let raw = min_lxmf::build_with_fields(
        &alice,
        bob_lxmf.hash,
        1_700_000_000.0,
        b"just before the stop",
        None,
        None,
    );
    let letter = common::seal_under_scene_pair(&bob.public(), &alice_dest, &raw).to_bytes();

    let db = tmp_db(tag);
    let seeded = common::scene_inbound_pairs(&bob, &[alice_dest]).to_bytes();
    let store = Store::open(&db, None).unwrap();
    store.pair_secrets_save(&seeded).unwrap();

    let metrics = Arc::new(Metrics::default());
    let (events_tx, _events_rx) = mpsc::channel(256);
    let cancel = CancellationToken::new();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store,
        seconds: match stop {
            Stop::Cancel | Stop::TransportClosed => 0,
            // A use at any moment of the window arms its write past the
            // window's end, and the slack for a loaded host is widest.
            Stop::Window => WRITE_DEBOUNCE.as_secs(),
        },
        // TASK-626, class "permanent address": the test puts a letter for the node's own delivery
        // address on the wire.
        config: common::met_by_announce(),
        events_tx: Some(EventSink::test(events_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    // The wire in: loopback TCP, or a channel the test closes.
    let mut wire_tx = None;
    let node = match stop {
        Stop::TransportClosed => {
            let (tx, inbox) = mpsc::channel(16);
            tx.send(letter).await.unwrap();
            wire_tx = Some(tx);
            tokio::spawn(node_loop(ChannelTransport { inbox }, ctx))
        }
        Stop::Cancel | Stop::Window => {
            let server = serve("127.0.0.1:0", None).await.unwrap();
            let addr = server.local_addr.to_string();
            let node = tokio::spawn(node_loop(
                MultiTransport::new(vec![Iface::Server(server)]),
                ctx,
            ));
            let injector = MultiTransport::new(vec![Iface::Client(
                connect_persistent(&addr, None).await.unwrap(),
            )]);
            injector.broadcast(letter).await;
            node
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while metrics.snapshot().pair_envelope_opened == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the letter opens under the held pair");
    let opened = tokio::time::Instant::now();
    match stop {
        Stop::Cancel => cancel.cancel(),
        Stop::TransportClosed => drop(wire_tx.take()),
        Stop::Window => {}
    }
    node.await.unwrap().unwrap();
    assert!(
        opened.elapsed() < WRITE_DEBOUNCE,
        "the stop came after the debounced write: the scene does not test the stop"
    );

    let on_disk = Store::open(&db, None)
        .unwrap()
        .pair_secrets_load()
        .unwrap()
        .expect("the sidecar");
    assert_ne!(
        on_disk.as_slice(),
        seeded.as_slice(),
        "the pair's use before the stop is lost"
    );
}
