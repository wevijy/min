// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` — **acceptance of the fix** on a live
//! scene: group meta no longer goes out as one frame beyond the MTU, but is cut into
//! fragments `min:group_meta_frag`, and this is recorded as a number, not inferred from
//! the presence of the slicing code.
//!
//! ## What the arm was before the fix
//!
//! The same thing, but with the opposite expectation: it pinned the defect (exactly
//! one oversized SINGLE frame, 4016 B on this scene against the synthetic 2031 —
//! real `openmls` credentials carry PQ material). Measurement 2026-09-02 after the
//! send half: oversized frames **0**, the Welcome slicing — 19 parts of
//! 208 B each, Bob in the group with the same `group_id`.
//!
//! ## The discriminator
//!
//! Not "arrived / did not arrive": our transports carry a frame of any length (TCP — HDLC,
//! BLE — its own fragmentation), so the group came together even before the fix.
//! What is counted are **frames that parse as `Data` to a SINGLE destination and that
//! exceed** [`mtu::ORIGINATOR_WIRE_MAX`] — exactly the class that does not get through a
//! link with an honest MTU of 500. Frames to a `link_id` (Resource parts,
//! LP) do not count by construction: the Resource itself cuts them.
//!
//! ## Why zero is not enough, and what stands beside it
//!
//! Zero oversized frames would also come from a scene that never sent the meta.
//! Therefore the arm holds **two execution references**; both are
//! mandatory:
//!
//! 1. **Bob ended up in the group with the same `group_id`** — the meta arrived and was
//!    decoded, i.e. the reassembly on the receiving side was executed;
//! 2. **the path the meta went out by is executed**, not "nothing crashed" — without
//!    this, zero oversized frames would also read as "the meta was never sent". Before
//!    TASK-170 this was slicing into `total >= 2` parts with ALL indices;
//!    now it is the direct shoulder of the pair (section below), and the slicing, if it happened,
//!    must be whole.
//!
//! ## TASK-170 step 5f-4: the meta rides the pair's direct leg
//!
//! Alice holds Bob's prekey after the bundle pull, so her first message to
//! him carries a pair: one offline envelope, sent as a Resource on a classic
//! Link raised to Bob. Nothing is cut any more. The second proof of execution
//! is that leg, read from the counters: the Link raised, the envelope sent
//! on it, and Bob's ack confirming the pair at Alice. A cut that does happen
//! must still be whole. Measured 2026-10-01: raised=1 direct=1 lost=0,
//! Bob's single-packet ack=1, confirmed=1, cuts=0, oversize frames 0.
//!
//! The cuts=0 of that measurement was a false zero: the fragments go under
//! the pair since step 5f-3, and the decoder here still opened the classic
//! envelope, so it opened nothing. Since step 6d it opens under Bob's pairs
//! read from his sidecar after the stop, and counts what it opened. Measured
//! 2026-10-04, 5 runs of 5: 11 single frames opened, all of them one cut of
//! 11 parts, whole; the direct leg and the ack as before.
//!
//! ## What the measurement showed beyond the size itself
//!
//! The counters of the same arm: `pq_bundle_pull_started=1`, `pull_bound=2`,
//! `opportunistic_released=1` — that is, the meta is held until the peer binding and released
//! by the `drive_blocked_sends` tick, not on the arm of the assembled
//! bundle. Hence the place of the slicing: it sits in `send_opportunistic`, through
//! which the release of the held meta also passes, not at the 26 construction sites of the meta.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_packet::mtu;
use min_ratchet::pair_registry::PairRegistry;
use min_store::Store;
use min_transport::{try_parse_packet, IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// A wire between two nodes with a tap: a frame goes to the neighbor and at the same time
/// lands in `sent`. It does not cut the length — just as TCP/BLE do today, so the oversized
/// frame gets through, and the arm measures the SIZE, not the loss.
struct TapTransport {
    inbox: mpsc::Receiver<Vec<u8>>,
    outbox: mpsc::Sender<Vec<u8>>,
    peer: TransportAddr,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    announced_peer: bool,
}

impl TapTransport {
    async fn emit(&self, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes.clone());
        match self.outbox.send(bytes).await {
            Ok(()) => 1,
            Err(_) => 0,
        }
    }
}

impl Transport for TapTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.emit(bytes).await
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.emit(bytes).await
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.emit(bytes).await;
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        if !self.announced_peer {
            self.announced_peer = true;
            return Some(TransportEvent::PeerConnected(self.peer));
        }
        loop {
            let raw = self.inbox.recv().await?;
            if let Some(packet) = try_parse_packet(&raw) {
                return Some(TransportEvent::Packet {
                    from: self.peer,
                    packet: Box::new(packet),
                });
            }
        }
    }
}

fn addr(last: u8) -> TransportAddr {
    TransportAddr::Udp {
        addr: format!("fe80::{last}").parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    }
}

fn fast_announce_config() -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

/// `blob_id -> (total, the indices seen)`.
type Cuts = std::collections::HashMap<[u8; 8], (u16, std::collections::HashSet<u16>)>;

/// Slicings found in Alice's frames: `blob_id -> (total, set of present indices)`.
/// The frames are opened with Bob's key under his pairs (`pairs`, his sidecar after the stop) —
/// so the arm asserts that it saw exactly the fragments, not "there became more frames".
/// The second value is how many SINGLE frames were opened at all: without it, zero slicings
/// would also read as
/// "the decoder sees nothing".
fn group_meta_fragments(
    frames: &[Vec<u8>],
    recipient: &PrivateIdentity,
    pairs: &mut PairRegistry,
) -> (Cuts, usize) {
    let mut out = Cuts::new();
    let mut opened = 0;
    for f in frames {
        let Some(IncomingPacket::Data(d)) = try_parse_packet(f) else {
            continue;
        };
        if d.target.as_link().is_some() {
            continue;
        }
        let Ok(env) = min_crypto::pair_envelope::open(recipient, &d.encrypted_token, |id| {
            pairs.inbound_seed(id, 0)
        }) else {
            continue;
        };
        opened += 1;
        let plain = env.plaintext;
        let Ok(msg) = min_lxmf::parse(&plain) else {
            continue;
        };
        let Some(frag) = msg.group_meta_frag else {
            continue;
        };
        let e = out
            .entry(frag.blob_id)
            .or_insert((frag.total, Default::default()));
        e.1.insert(frag.index);
    }
    (out, opened)
}

/// Oversized frames to a SINGLE destination — exactly the class that on a link with
/// MTU 500 does not get through. Frames to a `link_id` (Resource parts, LP) are not included here
/// by construction: the Resource itself cuts them.
fn oversize_single_frames(frames: &[Vec<u8>]) -> Vec<usize> {
    frames
        .iter()
        .filter(|f| f.len() > mtu::ORIGINATOR_WIRE_MAX)
        .filter(|f| match try_parse_packet(f) {
            Some(IncomingPacket::Data(d)) => d.target.as_link().is_none(),
            _ => false,
        })
        .map(|f| f.len())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_meta_leaves_no_oversize_single_packet() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    // A second handle to the same key: `bob` itself goes into the node's context, and
    // there is no other way to decrypt Alice's frames.
    let bob_priv = PrivateIdentity::from_private_bytes(&bob.private_bytes());
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    let (a_to_b_tx, a_to_b_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (b_to_a_tx, b_to_a_rx) = mpsc::channel::<Vec<u8>>(4096);
    let alice_sent = Arc::new(Mutex::new(Vec::new()));
    let bob_sent = Arc::new(Mutex::new(Vec::new()));

    let a_metrics = Arc::new(min_node::Metrics::default());
    let b_metrics = Arc::new(min_node::Metrics::default());

    // --- node-B (Bob) ---
    let db_b = tmp_db("meta-res-b");
    let cancel_b = CancellationToken::new();
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(db_b.clone(), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let transport_b = TapTransport {
        inbox: a_to_b_rx,
        outbox: b_to_a_tx,
        peer: addr(1),
        sent: Arc::clone(&bob_sent),
        announced_peer: false,
    };
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (Alice) ---
    let cancel_a = CancellationToken::new();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("meta-res-a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx).with_metrics(Arc::clone(&a_metrics))),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = TapTransport {
        inbox: b_to_a_rx,
        outbox: a_to_b_tx,
        peer: addr(2),
        sent: Arc::clone(&alice_sent),
        announced_peer: false,
    };
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // 1. Mutual discovery — the precondition for sending the meta.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("Alice's events closed before Bob's card"),
            }
        }
    })
    .await
    .expect("Alice must learn the path to Bob");

    // 2. Alice creates a group with Bob — this is where the oversized burst is born.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "meta over resource".to_string(),
            initial_members: vec![bob_dest_hash],
        })
        .await
        .unwrap();
    let alice_group_id = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("Alice's events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("Alice did not emit GroupCreated");

    // 3. Control: Bob must end up in the same group. Without it zero
    //    oversized frames would mean "the meta never got to be sent".
    let bob_group_id = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("Bob's events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("Bob did not join the group — the scene did not run the meta send");
    assert_eq!(alice_group_id, bob_group_id, "group_id must match");

    let _ = alice_dest_hash;
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;

    let frames_a = alice_sent.lock().expect("mutex").clone();
    let frames_b = bob_sent.lock().expect("mutex").clone();
    let oversize_a = oversize_single_frames(&frames_a);
    let snap_a = a_metrics.snapshot();
    let snap_b = b_metrics.snapshot();
    println!(
        "frames at Alice={} at Bob={}; oversize SINGLE at Alice={:?}; \
         budget={}",
        frames_a.len(),
        frames_b.len(),
        oversize_a,
        mtu::ORIGINATOR_WIRE_MAX,
    );
    // The path the meta went out by: held until the peer binding and released
    // by the tick. The numbers are not asserted here — they explain WHY the oversized frame
    // arose, and without them a single frame would read as a coincidence.
    println!(
        "path: pull_started={} pull_bound={} released={} deferred={} \
         rx_at_Bob={}",
        snap_a.pq_bundle_pull_started,
        snap_a.pq_bundle_pull_bound,
        snap_a.opportunistic_released,
        snap_a.opportunistic_release_deferred,
        snap_b.rx,
    );

    println!(
        "pair: raised={} direct={} lost={} ack_single_at_Bob={} ack_link_at_Bob={} \
         confirmed={}",
        snap_a.pair_carry_link_raised,
        snap_a.pair_carry_sent_direct,
        snap_a.pair_carry_lost,
        snap_b.pair_ack_sent_single,
        snap_b.pair_ack_sent_link,
        snap_a.pair_ack_confirmed,
    );
    assert!(
        oversize_a.is_empty(),
        "oversize SINGLE frames must not remain; got {oversize_a:?} \
         with a budget of {}",
        mtu::ORIGINATOR_WIRE_MAX,
    );

    // Execution reference: the slicing path WAS traversed, not "did not crash".
    // Bob's pairs, as his node wrote them on the stop.
    let sidecar = Store::open(db_b, None)
        .unwrap()
        .pair_secrets_load()
        .unwrap()
        .expect("Bob's node wrote his pairs on the stop");
    let mut bob_pairs = PairRegistry::from_bytes(&sidecar).unwrap();
    let (frags, opened) = group_meta_fragments(&frames_a, &bob_priv, &mut bob_pairs);
    println!(
        "opened SINGLE={opened} slices={} members={:?}",
        frags.len(),
        frags
            .iter()
            .map(|(id, (total, seen))| (hex::encode(id), *total, seen.len()))
            .collect::<Vec<_>>(),
    );
    assert!(
        snap_a.pair_carry_sent_direct >= 1 && snap_a.pair_ack_confirmed >= 1,
        "the meta rode the direct leg and Bob confirmed the pair",
    );
    assert_eq!(snap_a.pair_carry_lost, 0);
    assert!(
        opened >= 1,
        "the decoder opened no frame of Alice's: zero cuts would mean «not seen»",
    );
    for (blob_id, (total, seen)) in &frags {
        assert_eq!(
            seen.len(),
            *total as usize,
            "the split {} is incomplete: {} parts out of {total}",
            hex::encode(blob_id),
            seen.len(),
        );
    }
}
