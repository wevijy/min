// SPDX-License-Identifier: Apache-2.0
//! `SELF-ANNOUNCE-RECORDED-AND-RELAYED` — acceptance: an announce about OUR OWN address does not
//! land in either the path table or on the air.
//!
//! ## What was
//!
//! There was no "address is not ours" gate in either of the two consumers: the announce about
//! our own delivery address was written into its own table (the record
//! of `handle_incoming_announce`) and relayed (`relay_packet`). RNS has two independent gates for
//! this — `Transport.py:1695-1700` (relay) and `:1736-1738`
//! (record). The cost: an occupied table slot, a line on disk with a FOREIGN `next_hop`
//! (a path "to ourselves via a neighbour"), and extra airtime.
//!
//! ## Discriminator
//!
//! Two numbers per arm, both read by instruments of different natures:
//!
//! - `AnnounceReceived` with this address in the event stream — a trace of the **record**
//!   (the event is emitted only after `handle_incoming_announce`);
//! - a frame on the air that parses as an `AnnouncePacket` with this address — a trace of
//!   the **relaying**.
//!
//! One and the same scene is run twice; the lever is one — WHOSE address is in the announce.
//! The control arm (an announce from a stranger) must give 1 and 1: without it, both zeros
//! for its own announce would read as "the scene did not execute".

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, NodeContext, NodeEvent};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct RecordingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for RecordingTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

/// A signed announce that arrived at us from one hop (`hops = 1`) — that is,
/// not our own emission, but a copy that came back via a neighbour.
fn card(owner: &PrivateIdentity, dest: &Destination) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = 0x11;
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut c = AnnouncePacket::build(owner, dest, random_hash, b"");
    c.hops = 1;
    c
}

/// Whose announce arrives at the node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Whose {
    Ours,
    AStranger,
}

struct Arm {
    /// Records into the path table for this address (from the node's events).
    recorded: usize,
    /// Frames with this address that went out on the air.
    relayed: usize,
}

async fn arm(whose: Whose) -> Arm {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let stranger = PrivateIdentity::generate();
    let stranger_dest =
        Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();

    // Build the announce BEFORE passing `me` into the context — the identity goes there
    // by value.
    let (incoming, watched): (AnnouncePacket, [u8; ADDRESS_LEN]) = match whose {
        Whose::Ours => (card(&me, &my_lxmf_dest), my_lxmf_dest.hash),
        Whose::AStranger => (card(&stranger, &stranger_dest), stranger_dest.hash),
    };

    let mut config = Config::default();
    // Our own periodic announce stays silent: it carries the same address as
    // the `Ours` arm, and would mix into the airtime counter.
    config.announce.self_interval_secs = 3600;
    // The default is `Off`, and with it `relay_packet` is not called at all: both arms would
    // give zero relays for one reason, while the subject of the entry is
    // the relay. We enable it explicitly.
    config.transport.mode = TransportMode::On;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "self-announce".to_string(),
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

    let join = tokio::spawn({
        let sent = Arc::clone(&sent);
        async move {
            node_loop(
                RecordingTransport {
                    rx: transport_rx,
                    sent,
                },
                ctx,
            )
            .await
        }
    });

    let neighbour = TransportAddr::Udp {
        addr: "fe80::2".parse::<Ipv6Addr>().unwrap(),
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
    // means the announce has already been processed. Without it both zeros would read
    // as "did not get to look yet".
    transport_tx
        .send(TransportEvent::PeerConnected(neighbour))
        .await
        .expect("node_loop is alive");

    let mut recorded = 0usize;
    let hit = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = events_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == watched => recorded += 1,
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

    let frames = sent.lock().expect("mutex").clone();
    // `transport_id.is_some()` separates a RELAY from our own emission:
    // `prepare_relayed_announce` stamps our transport id there, while our own
    // announce goes out as HEADER_1 without it. Without this discriminator the node's
    // startup announce would count as a relay in the `Ours` arm — and that is what happened on
    // the first pass (relayed=1 with the relay turned off entirely).
    let relayed = frames
        .iter()
        .filter(|b| {
            AnnouncePacket::from_bytes(b)
                .map(|a| a.destination_hash == watched && a.transport_id.is_some())
                .unwrap_or(false)
        })
        .count();
    Arm { recorded, relayed }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_about_our_own_address_is_neither_recorded_nor_relayed() {
    let stranger = arm(Whose::AStranger).await;
    let ours = arm(Whose::Ours).await;
    println!(
        "recorded: stranger={} ours={}; relayed: stranger={} ours={}",
        stranger.recorded, ours.recorded, stranger.relayed, ours.relayed
    );

    assert_eq!(
        stranger.recorded, 1,
        "the control arm did not record the foreign card — the scene does not run the announce arm, \
         so the zeros of the neighboring arm must not be read"
    );
    assert_eq!(
        stranger.relayed, 1,
        "the control arm did not relay the foreign card — the relay gate fires for another reason, \
         so the arm measures the wrong subject"
    );
    assert_eq!(
        ours.recorded, 0,
        "the card about our own address occupies a table slot"
    );
    assert_eq!(
        ours.relayed, 0,
        "the card about our own address went out on the air again"
    );
}
