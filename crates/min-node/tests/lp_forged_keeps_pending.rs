// SPDX-License-Identifier: Apache-2.0
//! `LP-FORGED-DROPS-PENDING-HANDSHAKE`: a forged `LinkProof` does NOT remove the
//! pending record of the initiator.
//!
//! `min_packet::link::compute_link_id` is a plain SHA-256 over the fields of the
//! broadcast `LinkRequest`, so `link_id` is computed by anyone who HEARD the LR;
//! no keys are needed for this. The `IncomingPacket::LinkProof` arm removed the
//! record from the pending map BEFORE the signature check, and the branch 'signature did not match'
//! did not put it back ⇒ a single packet with a garbage signature burned someone else's handshake
//! and printed an error to the user on behalf of the peer.
//!
//! The arm claims that it **executed the transition**, not merely that it 'did not crash', and does
//! this with two independent readings:
//!
//! 1. **The gate counter.** `link_proof_verify_rejected` must grow by exactly
//!    1 after the forgery. Zero here would read as 'the forgery did not reach the gate',
//!    and the other asserts would become impossible to read.
//! 2. **A positive control after the forgery.** Right after the forgery a GENUINE LP arrives,
//!    signed by the peer's long-term key, and the node must
//!    start a PQ upgrade on this Link (`link_pq_upgrade_started`; since
//!    `LINK-PQ-DELIVERY-LEGS` `LinkEstablished` waits for
//!    `Upgraded`, which this scripted peer never answers). This is
//!    proof that the record survived the forgery: before the fix the genuine LP
//!    fell into the branch 'LP without a pending match' and did nothing.
//!
//! The negative half (`SecureSessionFailed` is not emitted on the forgery)
//! sits alongside, but on its own it would be weak: 'the event did not arrive' coincides with
//! 'the node did not live to reach the arm'.
//!
//! Harness — a mirror of `announce_resume_lr.rs` (`RecordingTransport` +
//! `node_loop`), the processing barrier — a mirror of `silent_drop_gates_counted.rs`
//! (`PeerConnected` is handled by the same arm as packets, and arrives
//! strictly after them).

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, RNS_MTU, SIGNALLING_MODE,
};
use min_packet::{AnnouncePacket, LinkRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::E2E_STAGE_TIMEOUT;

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

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

/// The first broadcast that parses as a `LinkRequest`.
fn first_lr(all: &[Vec<u8>]) -> Option<LinkRequest> {
    all.iter().find_map(|b| LinkRequest::from_bytes(b).ok())
}

/// Wait until the predicate over the accumulated broadcasts becomes `Some`.
async fn wait_broadcast<T>(
    broadcasts: &Arc<Mutex<Vec<Vec<u8>>>>,
    pick: impl Fn(&[Vec<u8>]) -> Option<T>,
) -> Option<T> {
    tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            if let Some(v) = pick(&broadcasts.lock().unwrap().clone()) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
}

/// Wait for an event satisfying the predicate among those already collected.
async fn wait_event(
    events: &Arc<Mutex<Vec<NodeEvent>>>,
    pred: impl Fn(&NodeEvent) -> bool,
) -> Option<NodeEvent> {
    tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            if let Some(ev) = events.lock().unwrap().iter().find(|e| pred(e)).cloned() {
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
}

/// The GENUINE LP: signed with the peer's LONG-TERM key over the same transcript
/// that `complete_initiated_link` verifies. A mirror of the responder crypto
/// `handlers::handle_incoming_link_request`.
fn genuine_lp(lr: &LinkRequest, responder_long_term: &PrivateIdentity) -> LinkProof {
    let link_id = compute_link_id(lr);
    let ephemeral = PrivateIdentity::generate();
    let responder_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let responder_ed25519_pub = responder_long_term.public().sign_pub_bytes();
    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let signed = signed_data_for_proof(
        &link_id,
        &responder_x25519_pub,
        &responder_ed25519_pub,
        Some(&signalling),
    );
    LinkProof {
        link_id,
        hops: 0,
        signature: responder_long_term.sign(&signed),
        responder_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    }
}

/// The forgery: the same `link_id` (computed from the heard LR), a garbage signature.
/// The third party has no keys and does not need any.
fn forged_lp(lr: &LinkRequest) -> LinkProof {
    LinkProof {
        link_id: compute_link_id(lr),
        hops: 0,
        signature: [0u8; 64],
        responder_x25519_pub: PrivateIdentity::generate().public().encryption_pub_bytes(),
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_lp_does_not_burn_pending_ratchet_link() {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

    let peer = PrivateIdentity::generate();
    let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

    // The peer's identity is already verified (bundle fetched) ⇒ secure-send issues a
    // handshake LR, not a bundle-fetch LR (see `announce_resume_lr.rs`).
    let store = Store::open_in_memory().expect("in-memory store");
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer_dest.hash,
            identity_pub: peer.public().stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .expect("seeding the bound record");

    let mut config = Config::default();
    // Our own card must not tick within the run window.
    config.announce.self_interval_secs = 3600;
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retries = 0;

    let metrics = Arc::new(Metrics::default());
    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (commands_tx, commands_rx) = mpsc::channel::<NodeCommand>(64);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(64);

    let broadcasts = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport {
        rx: transport_rx,
        broadcasts: Arc::clone(&broadcasts),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "lp-forged".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: Some(commands_rx),
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    // Collect events on the side: the asserts below read them several times, and a
    // one-shot `recv` would be eaten by the first assert.
    let events = Arc::new(Mutex::new(Vec::<NodeEvent>::new()));
    let events_sink = Arc::clone(&events);
    let collector = tokio::spawn(async move {
        while let Some(ev) = events_rx.recv().await {
            events_sink.lock().unwrap().push(ev);
        }
    });

    // 1. The peer's card → an entry in the path table (without it secure-send would go to MISS).
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::Announce(AnnouncePacket::build(
                &peer, &peer_dest, [0x01; 10], b"",
            ))),
        })
        .await
        .expect("node_loop is alive");

    // 2. A 1-1 send → auto-establish → LR onto the air. We do not answer the LP.
    commands_tx
        .send(NodeCommand::SendLxmf {
            send_id: "lp-forged-1".into(),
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
        .expect("node_loop is alive");

    let lr = wait_broadcast(&broadcasts, first_lr)
        .await
        .expect("secure-send must emit a LinkRequest");

    // 3. A third party heard the LR ⇒ it computes `link_id` itself and sends an LP with
    //    a garbage signature.
    let before = metrics.snapshot().link_proof_verify_rejected;
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::LinkProof(forged_lp(&lr))),
        })
        .await
        .expect("node_loop is alive");
    // Barrier: `PeerConnected` is handled by the same `select!` arm as
    // packets, and strictly after the forgery ⇒ its arrival means the forgery
    // was ALREADY processed. Without a barrier, zero in the delta would read as 'not visible'.
    transport_tx
        .send(TransportEvent::PeerConnected(from_addr()))
        .await
        .expect("node_loop is alive");
    wait_event(&events, |e| matches!(e, NodeEvent::PeerConnected { .. }))
        .await
        .expect("barrier: the node must finish processing the forgery");

    let after = metrics.snapshot().link_proof_verify_rejected;
    assert_eq!(
        after - before,
        1,
        "the gate must neutralize exactly one forgery; \
         zero would mean the arm did not reach the gate"
    );

    // No false error on behalf of the peer must appear.
    let false_failure = events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, NodeEvent::SecureSessionFailed { .. }));
    assert!(
        !false_failure,
        "a forgery must not be allowed to show the user a refusal on behalf of the peer"
    );

    // 4. Positive control: the peer's GENUINE LP MUST raise the Link —
    //    which means the pending record survived the forgery.
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::LinkProof(genuine_lp(&lr, &peer))),
        })
        .await
        .expect("node_loop is alive");

    // §16.5 D5: a genuine LP starts the upgrade on the proved Link.
    let started = tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        while metrics.snapshot().link_pq_upgrade_started == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        started.is_ok(),
        "the genuine LP after the forgery must bring up the Link; \
         its absence = the pending record was burned by the forgery"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
    collector.abort();
}
