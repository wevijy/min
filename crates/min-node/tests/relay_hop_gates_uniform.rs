// SPDX-License-Identifier: Apache-2.0
//! `RELAY-HOP-GATES-OBSERVED-THREE-WAYS` — acceptance of the uniqueness of the method.
//!
//! The `hops >= MAX_HOPS` gate sits in `relay.rs` six times
//! (`:505/604/618/721/783/918`), one per relayed type, and was observed
//! in three different ways: an enum variant with `trace!` (announce,
//! link_request, link_proof), a counter (data) and **nothing** (path_request,
//! proof). One decision, made six times in different ways.
//!
//! **The acceptance discriminator is "all six are identical", not "it got better".**
//! Therefore each arm checks TWO things: its own counter moved by exactly
//! one AND the other five did not move. The second is not decoration: without it an
//! arm that accidentally hit a neighbouring type would be green just like an exact one.
//!
//! **A green arm that did not execute its transition does not count as acceptance.** A delta of 0
//! with a green test reads as "the arm did not reach the gate", not as "the gate did not
//! fire" — so the zeros stand in the `assert`, not in a comment.
//!
//! The ceiling is hammered in as a **literal `128`**, not via `relay::MAX_HOPS`: binding by
//! name would ride along with the constant's value and would not turn red on a threshold change.
//! The literal is a tripwire: if the ceiling is raised, the arms stop reaching the gates,
//! and all six deltas become zeros.
//!
//! Two arms require a staged scene, and this is a property of the production code, not of the test:
//! `LinkProof` has its hop gate FOURTH (return path → responder's key →
//! signature → hops), `Proof` needs a return-path record. Both scenes are set up with
//! real packets through the same `node_loop`.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::link::{signalling_bytes, RNS_MTU, SIGNALLING_MODE};
use min_packet::{
    AnnouncePacket, DataPacket, LinkProof, LinkRequest, PathRequest, ProofKind, ProofPacket,
};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Hop ceiling as a literal — see the module doc block (tripwire, not a constant).
const OVER_HOP_LIMIT: u8 = 128;

/// Six counters of one gate, in declaration order.
type Gates = [u64; 6];

const NAMES: [&str; 6] = [
    "announce",
    "data",
    "path_request",
    "link_request",
    "link_proof",
    "proof",
];

fn gates_of(s: &MetricsSnapshot) -> Gates {
    [
        s.relay_hop_limit_announce,
        s.relay_hop_limit_data,
        s.relay_hop_limit_path_request,
        s.relay_hop_limit_link_request,
        s.relay_hop_limit_link_proof,
        s.relay_hop_limit_proof,
    ]
}

/// Expectation: the gate `idx` has delta 1, the others 0.
fn only(idx: usize) -> Gates {
    let mut g = [0u64; 6];
    g[idx] = 1;
    g
}

fn show(g: &Gates) -> String {
    NAMES
        .iter()
        .zip(g.iter())
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------ mock transport

#[derive(Default, Debug)]
struct Calls {
    broadcast: AtomicUsize,
    broadcast_except: AtomicUsize,
    send_to: AtomicUsize,
}

struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    calls: Arc<Calls>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast_except.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        self.calls.send_to.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- scene

/// Run `packets` through a real `node_loop` with the relay enabled and
/// return the delta of the six counters.
///
/// **Panics** if the marker barrier was not reached: `node_loop` processes events
/// strictly one at a time, so the arrival of `PeerConnected` after the last packet
/// means all packets have been processed. Without the barrier, zeros must not be read.
async fn hop_gate_delta(mode: TransportMode, packets: Vec<IncomingPacket>) -> Gates {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = mode;
    config.announce.self_interval_secs = 3600;

    let metrics = Arc::new(Metrics::default());
    let before = gates_of(&metrics.snapshot());

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "hop-gates".to_string(),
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

    let join = tokio::spawn(async move {
        node_loop(
            CountingTransport {
                rx: transport_rx,
                calls,
            },
            ctx,
        )
        .await
    });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    let fed = packets.len();
    for packet in packets {
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop is alive");
    }
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop is alive");

    let barrier = tokio::time::timeout(Duration::from_secs(60), async {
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
        "the barrier marker did not arrive ({barrier:?}): the node did NOT finish processing {fed} packets"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let after = gates_of(&metrics.snapshot());
    let mut delta = [0u64; 6];
    for i in 0..6 {
        delta[i] = after[i] - before[i];
    }
    delta
}

/// Common check: the gate is named, the delta is named, the neighbours are named.
async fn assert_only_gate(idx: usize, packets: Vec<IncomingPacket>) {
    let d = hop_gate_delta(TransportMode::On, packets).await;
    println!("{:>13}: {}", NAMES[idx], show(&d));
    assert_eq!(
        d,
        only(idx),
        "gate `{}` must move by exactly 1, neighbors by 0; got {}",
        NAMES[idx],
        show(&d)
    );
}

// ------------------------------------------------------------- builders

fn announce_of(id: &PrivateIdentity, dest: &Destination, hops: u8) -> AnnouncePacket {
    // Zero high stamp byte: an emission stamp in the past (TASK-205).
    let mut a = AnnouncePacket::build(id, dest, [3, 3, 3, 3, 3, 0, 3, 3, 3, 3], b"hop-gates");
    a.hops = hops;
    a
}

fn link_request_to(dest_hash: [u8; min_identity::ADDRESS_LEN], hops: u8) -> LinkRequest {
    LinkRequest {
        destination_hash: dest_hash,
        hops,
        initiator_x25519_pub: [0x11; 32],
        initiator_ed25519_pub: [0x22; 32],
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        restore_marker: None,
        initiator_mlkem_ek: None,
    }
}

/// A real LP: the signature is built with the same transcript as the production
/// responder (`handlers.rs`), otherwise `relay_link_proof` would reject it at the
/// THIRD check and the arm would never reach the hop gate.
fn signed_link_proof(responder: &PrivateIdentity, link_id: [u8; 16], hops: u8) -> LinkProof {
    let responder_x25519_pub = [0x66u8; 32];
    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let responder_ed25519 = responder.public().sign_pub_bytes();
    let signed = min_packet::signed_data_for_proof(
        &link_id,
        &responder_x25519_pub,
        &responder_ed25519,
        Some(&signalling),
    );
    LinkProof {
        link_id,
        hops,
        signature: responder.sign(&signed),
        responder_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    }
}

// --------------------------------------------------------------------- arms

/// Negative control: with no input none of the six moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_fed_moves_no_hop_gate() {
    let d = hop_gate_delta(TransportMode::On, Vec::new()).await;
    println!("   nothing_fed: {}", show(&d));
    assert_eq!(
        d, [0; 6],
        "a node without input moved the counter — it counts background"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_hop_gate_is_counted() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    assert_only_gate(
        0,
        vec![IncomingPacket::Announce(announce_of(
            &id,
            &dest,
            OVER_HOP_LIMIT,
        ))],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_hop_gate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut d = DataPacket::new(dest.hash, vec![0x5A; 160], 0);
    d.hops = OVER_HOP_LIMIT;
    assert_only_gate(1, vec![IncomingPacket::Data(d)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_request_hop_gate_is_counted() {
    // The gate stands SECOND: the tag-cache comes first, so the tag must be fresh.
    let pr = PathRequest {
        target_hash: [0x31; min_identity::ADDRESS_LEN],
        tag: [0x32; 16],
        transport_id: None,
        hops: OVER_HOP_LIMIT,
    };
    assert_only_gate(2, vec![IncomingPacket::PathRequest(pr)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_request_hop_gate_is_counted() {
    let lr = link_request_to([0x41; min_identity::ADDRESS_LEN], OVER_HOP_LIMIT);
    assert_only_gate(3, vec![IncomingPacket::LinkRequest(lr)]).await;
}

/// A scene of three packets, and all three are required: without the card there is no
/// responder key, without the LR pass there is no return path. Both predecessors
/// travel with a SMALL hop count — otherwise they would hit their own gates and
/// shift the neighbouring counters, which the arm will catch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_proof_hop_gate_is_counted() {
    let responder = PrivateIdentity::generate();
    let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
    let lr = link_request_to(dest.hash, 1);
    let link_id = min_packet::compute_link_id(&lr);
    let lp = signed_link_proof(&responder, link_id, OVER_HOP_LIMIT);

    assert_only_gate(
        4,
        vec![
            IncomingPacket::Announce(announce_of(&responder, &dest, 1)),
            IncomingPacket::LinkRequest(lr),
            IncomingPacket::LinkProof(lp),
        ],
    )
    .await;
}

/// A scene of two packets: the PROOF is addressed by `packet_hash`, and without a
/// return-path record it dies BEFORE the hop gate ("Proof without return path").
/// The record is laid down by the Data pass-through.
///
/// `packet_hash` is computed over the ORIGINAL bytes, not over the relayed copy, and this is
/// not a guess: `compute_packet_hash` hashes the tail from the address field, skipping the
/// `hops` byte and `transport_id`. If the invariant did not hold, the arm would not reach
/// the gate and the delta would be zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proof_hop_gate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let data = DataPacket::new(dest.hash, vec![0x5A; 160], 0);
    let packet_hash = min_packet::compute_packet_hash(&data.to_bytes())
        .expect("a data packet longer than the header");

    let mut proof = ProofPacket::build(packet_hash, ProofKind::Packet, &stranger);
    proof.hops = OVER_HOP_LIMIT;

    assert_only_gate(
        5,
        vec![IncomingPacket::Data(data), IncomingPacket::Proof(proof)],
    )
    .await;
}
