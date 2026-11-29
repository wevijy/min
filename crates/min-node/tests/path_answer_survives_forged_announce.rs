// SPDX-License-Identifier: Apache-2.0
//! `PATH-ANSWER-CANCELLED-BY-UNVERIFIED-ANNOUNCE` — acceptance: a deferred answer
//! to a foreign `PathRequest` is cancelled only by an announce that passed `verify()`.
//!
//! ## What was
//!
//! `pending_path_answers.remove(&announce.destination_hash)` stood **before**
//! `handle_incoming_announce`, inside which `announce.verify()` lives.
//! The comment at the spot justified this by saying that "even if the announce turns out to be
//! broken, the fact that "an answer to this address is already flying on the air"
//! holds". For a forgery
//! the premise is false: no other node will accept such an announce as an answer, while our
//! genuine answer is already removed. The attacker hears the same broadcast
//! `PathRequest` that created the entry, and within `PATH_REQUEST_GRACE` = 400 ms
//! answers with garbage.
//!
//! ## Discriminator
//!
//! Not all sent frames are counted (`broadcast` or, since TASK-609, `send_to`),
//! but **frames that ARE the answer**:
//! the payload is parsed with `AnnouncePacket::from_bytes`, and it counts the one whose
//! `destination_hash == victim address` **and** `is_path_response == true`
//! (exactly the flag set by `path_answer_from_table`). A relay of a foreign announce
//! is not counted by this counter by construction — it has no flag.
//!
//! Three arms, one lever — what arrives inside the grace:
//!
//! | arm | inside grace | answers expected |
//! |---|---|---|
//! | `quiet` | nothing | 1 — otherwise the arm never reaches the branch at all |
//! | `forged` | the victim's announce with a corrupted signature | 1 — a forgery has no
//!   right to cancel the answer |
//! | `genuine` | a fresh genuine announce of the victim | 0 — cancellation by a valid
//!   announce must work |
//! | `own` | the victim's own card, not relayed | 1 — it reaches one hop only (TASK-376) |
//!
//! The forged and genuine cards come relayed (HEADER_2): only such a
//! copy cancels, as in RNS (`Transport.py:1700-1722`).
//!
//! The `genuine` arm here is load-bearing, not "for completeness": without it the fix
//! "never cancel" would pass the first two arms.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, NodeContext, NodeEvent};
use min_packet::{AnnouncePacket, PathRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// What arrives at the victim in the grace window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InGrace {
    Nothing,
    ForgedCard,
    GenuineCard,
    OwnCard,
}

/// `card` as another relay passes it on: header type 2, its `transport_id`.
fn relayed(mut card: AnnouncePacket) -> AnnouncePacket {
    card.relayed = true;
    card.hops = 2;
    card
}

// ------------------------------------------------------------ mock transport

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
    // TASK-609: the answer goes to the asker alone, by `send_to`; the frame
    // is counted wherever it leaves.
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.sent.lock().expect("mutex").push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- scene

/// A fresh signed announce of the victim, arriving at us from one hop.
/// `random_hash` = 5 random bytes || 5 bytes of UNIX seconds (RNS format), and
/// the random half is different in each call — otherwise the acceptance rule
/// (`Record::accepts`) would reject the second announce as a duplicate, and the `genuine` arm
/// would measure dedup instead of cancellation.
fn victim_card(victim: &PrivateIdentity, dest: &Destination, nonce: u8) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = nonce;
    random_hash[1] = nonce.wrapping_mul(31);
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut card = AnnouncePacket::build(victim, dest, random_hash, b"");
    // It came to us from a neighbour: the node does not relay its own address and does not
    // build a path to itself from a foreign announce.
    card.hops = 1;
    card
}

/// Marker barrier: `node_loop` handles events strictly one at a time, so
/// the arrival of `PeerConnected` means that everything sent before it has been handled. Without a
/// barrier any zero would read as "did not get to look yet".
async fn barrier(
    tx: &mpsc::Sender<TransportEvent>,
    rx: &mut mpsc::Receiver<NodeEvent>,
    from: TransportAddr,
) {
    tx.send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop is alive");
    let hit = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        matches!(hit, Ok(true)),
        "the barrier marker did not arrive: {hit:?}"
    );
}

/// Run the node and return how many answers to `PathRequest` about the victim it
/// put on the air.
async fn answers_for_victim(in_grace: InGrace) -> usize {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let victim = PrivateIdentity::generate();
    let victim_dest = Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();
    let victim_hash = victim_dest.hash;

    let mut config = Config::default();
    // Its own announce stays silent: it is not an `is_path_response` and does not get into
    // the counter,
    // but the extra airtime only hinders reading the scene's log.
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "path-answer-forgery".to_string(),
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
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };
    // TASK-625: the asker is another neighbour. The one the card came from is
    // our next hop to the victim and is not answered from our table.
    let asker = TransportAddr::Udp {
        addr: "fe80::2".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    // 1. The node learns the path to the victim — otherwise it has nothing to answer with,
    //    and all three arms
    //    would give zero for the same reason.
    transport_tx
        .send(TransportEvent::Packet {
            from: neighbour,
            packet: Box::new(IncomingPacket::Announce(victim_card(
                &victim,
                &victim_dest,
                1,
            ))),
        })
        .await
        .expect("node_loop is alive");
    barrier(&transport_tx, &mut events_rx, neighbour).await;

    // 2. A foreign `PathRequest` about the victim — creates a deferred answer for the grace.
    transport_tx
        .send(TransportEvent::Packet {
            from: asker,
            packet: Box::new(IncomingPacket::PathRequest(PathRequest::new(
                victim_hash,
                [0xA5u8; min_packet::path::TAG_LEN],
            ))),
        })
        .await
        .expect("node_loop is alive");

    // 3. The only lever of the scene.
    match in_grace {
        InGrace::Nothing => {}
        InGrace::ForgedCard => {
            let mut forged = relayed(victim_card(&victim, &victim_dest, 2));
            forged.signature[0] ^= 0xFF;
            transport_tx
                .send(TransportEvent::Packet {
                    from: neighbour,
                    packet: Box::new(IncomingPacket::Announce(forged)),
                })
                .await
                .expect("node_loop is alive");
        }
        InGrace::GenuineCard => {
            transport_tx
                .send(TransportEvent::Packet {
                    from: neighbour,
                    packet: Box::new(IncomingPacket::Announce(relayed(victim_card(
                        &victim,
                        &victim_dest,
                        3,
                    )))),
                })
                .await
                .expect("node_loop is alive");
        }
        InGrace::OwnCard => {
            transport_tx
                .send(TransportEvent::Packet {
                    from: neighbour,
                    packet: Box::new(IncomingPacket::Announce(victim_card(
                        &victim,
                        &victim_dest,
                        4,
                    ))),
                })
                .await
                .expect("node_loop is alive");
        }
    }
    barrier(&transport_tx, &mut events_rx, neighbour).await;

    // 4. Outlive the grace (400 ms) and the pickup tick (500 ms), with a margin.
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    let frames = sent.lock().expect("mutex").clone();
    frames
        .iter()
        .filter(|b| {
            AnnouncePacket::from_bytes(b)
                .map(|a| a.destination_hash == victim_hash && a.is_path_response)
                .unwrap_or(false)
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_card_does_not_cancel_the_deferred_path_answer() {
    let quiet = answers_for_victim(InGrace::Nothing).await;
    let forged = answers_for_victim(InGrace::ForgedCard).await;
    let genuine = answers_for_victim(InGrace::GenuineCard).await;
    let own = answers_for_victim(InGrace::OwnCard).await;
    println!("path answers: quiet={quiet} forged={forged} genuine={genuine} own={own}");

    assert_eq!(
        quiet, 1,
        "the control arm did not release the answer — the scene does not run the F15 arm, \
         the other two numbers cannot be read"
    );
    assert_eq!(
        forged, 1,
        "a card with a bad signature cancelled our deferred answer"
    );
    assert_eq!(
        genuine, 0,
        "a genuine card must cancel the answer — otherwise the cure degenerated into \
         'never cancel'"
    );
    assert_eq!(
        own, 1,
        "the victim's own card cancelled our answer, yet it reaches one hop only"
    );
}
