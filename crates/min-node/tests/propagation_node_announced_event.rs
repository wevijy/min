// SPDX-License-Identifier: Apache-2.0
//! `PROP-ACK-MVP`: an announce carrying a `pn_announce` visiting card must emit
//! `NodeEvent::PropagationNodeAnnounced` RIGHT NEXT TO the existing
//! `AnnounceReceived` (not instead of it); a plain announce (no PN tag) must
//! emit `AnnounceReceived` alone.
//!
//! ## Different from what
//!
//! Two counters on one arm, both instrument-read, not "did not crash":
//! `AnnounceReceived` for `watched` is the record-side proof the announce was
//! accepted at all (control that the scene executed); `PropagationNodeAnnounced`
//! for the same `watched` is the proof of the new decode-and-emit path. The
//! negative arm needs `AnnounceReceived == 1` too — otherwise a `0` on
//! `PropagationNodeAnnounced` could mean "announce never arrived", not "was
//! correctly not recognised as a PN visiting card".

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::{node_loop, pn_announce, EventSink, NodeContext, NodeEvent};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// No-op transport: this test only cares about emitted `NodeEvent`s, not the
/// air (`TransportMode::Off` is `Config::default()`, so `relay_packet` is
/// never called on this path anyway).
struct NoopTransport {
    rx: mpsc::Receiver<TransportEvent>,
}

impl Transport for NoopTransport {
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
        self.rx.recv().await
    }
}

/// A signed card arriving with one hop, carrying the given `app_data` verbatim
/// (copy of `self_announce_is_not_recorded_or_relayed.rs::card`, parameterised
/// on `app_data` since that is exactly what this test varies).
fn card(owner: &PrivateIdentity, dest: &Destination, app_data: &[u8]) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = 0x22;
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut c = AnnouncePacket::build(owner, dest, random_hash, app_data);
    c.hops = 1;
    c
}

struct Arm {
    announce_received: usize,
    pn_announced: Vec<(bool, u32, String)>,
}

async fn arm(app_data: Vec<u8>) -> Arm {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let stranger = PrivateIdentity::generate();
    let stranger_dest =
        Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let watched: [u8; ADDRESS_LEN] = stranger_dest.hash;
    let incoming = card(&stranger, &stranger_dest, &app_data);

    let mut config = Config::default();
    // Our own periodic card stays silent so it does not skew the count of
    // events for `watched` (same trick as in
    // `self_announce_is_not_recorded_or_relayed.rs`).
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "pn-announce-test".to_string(),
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

    let join =
        tokio::spawn(async move { node_loop(NoopTransport { rx: transport_rx }, ctx).await });

    let neighbour = TransportAddr::Udp {
        addr: "fe80::3".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };
    transport_tx
        .send(TransportEvent::Packet {
            from: neighbour,
            packet: Box::new(IncomingPacket::Announce(incoming)),
        })
        .await
        .expect("node_loop is alive");
    // Marker barrier: events are handled one at a time, so `PeerConnected`
    // means the announce has already been processed (same trick as in
    // `self_announce_is_not_recorded_or_relayed.rs`).
    transport_tx
        .send(TransportEvent::PeerConnected(neighbour))
        .await
        .expect("node_loop is alive");

    let mut announce_received = 0usize;
    let mut pn_announced = Vec::new();
    let hit = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = events_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == watched => {
                    announce_received += 1;
                }
                NodeEvent::PropagationNodeAnnounced {
                    destination_hash,
                    enabled,
                    stamp_cost,
                    name,
                } if destination_hash == watched => {
                    pn_announced.push((enabled, stamp_cost, name));
                }
                NodeEvent::PeerConnected { .. } => return true,
                _ => {}
            }
        }
        false
    })
    .await;
    assert!(
        matches!(hit, Ok(true)),
        "the barrier marker did not arrive: {hit:?}"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    Arm {
        announce_received,
        pn_announced,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pn_visiting_card_emits_propagation_node_announced_alongside_announce_received() {
    let app_data = pn_announce::encode(true, 1_700_000_000, 12, 0, "min-relay-1");
    let result = arm(app_data).await;
    assert_eq!(
        result.announce_received, 1,
        "the PN card must also be recorded as an ordinary AnnounceReceived"
    );
    assert_eq!(
        result.pn_announced.len(),
        1,
        "the PN card must yield exactly one PropagationNodeAnnounced"
    );
    let (enabled, stamp_cost, name) = &result.pn_announced[0];
    assert!(*enabled, "enabled=true in the card must arrive as is");
    assert_eq!(*stamp_cost, 12, "stamp_cost must arrive as is");
    assert_eq!(name, "min-relay-1", "name must arrive as is");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_announce_does_not_emit_propagation_node_announced() {
    let result = arm(b"just a stranger's plain app_data".to_vec()).await;
    assert_eq!(
        result.announce_received, 1,
        "control: an ordinary announce must be recorded — otherwise the 0 below proves nothing"
    );
    assert_eq!(
        result.pn_announced.len(),
        0,
        "app_data that does not decode as pn_announce must not emit PropagationNodeAnnounced"
    );
}
