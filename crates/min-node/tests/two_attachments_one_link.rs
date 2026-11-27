// SPDX-License-Identifier: Apache-2.0
//! `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT` — acceptance: the proof of one transfer
//! closes THAT transfer, not the Resource context of the whole Link.
//!
//! ## What was there
//!
//! On `r.delivered` there was a bare `resource_links.remove(&link_id)`. The context is
//! per-Link, and it holds as many transfers as needed: the first proof took along with the
//! closed transfer **all the other** outgoing senders and the receiving
//! half.
//!
//! ## Correction to the consequence wording
//!
//! The record promised "they stall silently, with no retransmit and no timeout, in the UI
//! 'in transit' forever". The measurement says it more softly and precisely: a higher-level
//! queue retry picks up the loss, and the defect's cost is **a full re-send of the body**,
//! not a lost message. Both arms deliver both attachments; what tells them apart is
//! `resource_tx_started` (2 vs 3) and time (2.76 s vs 11.00 s for 400 KB).
//! So the acceptance rests on the count of started transfers, not on "did it arrive".
//!
//! ## Discriminator (also the removal of the record's `UNCONFIRMED`)
//!
//! The record marked the premise itself `UNCONFIRMED`: "two tracked sends really
//! coexist on one Link" was **read in the code but not run**.
//! So the arm does not only check delivery of both attachments but also **asserts
//! the coexistence**: the second send must produce at least one
//! `ResourceSendProgress` **before** the first `Delivered` — by the ORDER of entries in the
//! sender's event log, not by the clock. If they do not match, the scene did not
//! reproduce the subject of the line, and green must not be read; this is a separate `panic`
//! with its own text, not a "test passed".
//!
//! The second attachment is not here "for completeness": with a single transfer the context
//! teardown breaks nothing by construction, and the scene would stay silent under any code.
//!
//! The scene mirrors `attachment_e2e.rs` (two full `node_loop`s over
//! REAL loopback TCP sockets): node-B `serve()` + responder,
//! node-A `connect_persistent()` + initiator, mutual announce, the attachment
//! travels as a Resource over the MLS Link.

#![allow(clippy::print_stdout)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, Metrics, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// The sizes of the two attachments are DELIBERATELY different, and this is half the instrument.
///
/// The first draft of the arm gave both 150 KB — and the counterfactual (bare `remove`)
/// stayed green: equal transfers finish the remaining sending almost simultaneously,
/// so by the time the first proof came, the second had nothing left to lose. The measurement
/// showed exactly that: the `delivered` branch ran once, with
/// `has_pending_transfers() == true`, while the body of the second attachment had already
/// been assembled at the recipient by that moment.
///
/// So the overlap must be **asymmetric**: the short transfer
/// completes and produces its proof while the long one is still in flight. Both `>
/// SECURE_BODY_LXMF_MAX (268), i.e. both travel as a Resource.
const SHORT_LEN: usize = 2_000;
const LONG_LEN: usize = 400_000;

fn make_image(seed: u32, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut s = seed;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

/// What the node-A collector writes into the ordered log. It is the ORDER
/// of entries that is the coexistence instrument; a clock would not do, since it would measure
/// the moment of reading from the channel, not the moment of emission.
#[derive(Debug, Clone, PartialEq)]
enum AEvt {
    Progress(String),
    Delivered(String),
    Failed(String, String),
}

/// What the node-B collector lifts up.
enum BMsg {
    AliceAnnounced,
    Lxmf {
        image: Option<(String, Vec<u8>)>,
        rhash: Option<String>,
    },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_of_the_first_attachment_does_not_kill_the_second_one() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B: TCP-server + node_loop (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(64);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::LxmfReceived {
                    image,
                    resource_rhash_hex,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Lxmf {
                            image,
                            rhash: resource_rhash_hex,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A: TCP-client + node_loop (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let a_metrics = Arc::new(Metrics::default());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx).with_metrics(Arc::clone(&a_metrics))),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. node-A learned the path to bob (HIT precondition).
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed before bob-announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("node-A must receive the node-B announce (path HIT)");

    // The node-A event collector: the log is kept CONTINUOUSLY, not drained from the
    // channel at the end. Progress events go into `Band::Droppable`, and an overflow of the
    // channel would throw away exactly the element by which the
    // coexistence is proven — a green arm with no transition executed.
    let a_log = Arc::new(Mutex::new(Vec::<AEvt>::new()));
    let (a_done_tx, mut a_done_rx) = mpsc::channel::<()>(1);
    let acoll = tokio::spawn({
        let a_log = Arc::clone(&a_log);
        async move {
            let mut delivered = 0usize;
            while let Some(ev) = eva_rx.recv().await {
                let rec = match ev {
                    NodeEvent::ResourceSendProgress { send_id, .. } => {
                        Some(AEvt::Progress(send_id))
                    }
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Delivered { .. },
                    } => {
                        delivered += 1;
                        Some(AEvt::Delivered(send_id))
                    }
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed { reason },
                    } => Some(AEvt::Failed(send_id, reason)),
                    _ => None,
                };
                if let Some(r) = rec {
                    a_log.lock().unwrap().push(r);
                }
                if delivered == 2 {
                    let _ = a_done_tx.try_send(());
                }
            }
        }
    });

    // 2. node-B learned alice (source-verify precondition).
    let saw_alice = async {
        // No loops — the first message must be the announce.
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf { .. }) => panic!("LXMF before the commands were sent?!"),
            None => panic!("node-B collector closed before alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("node-B must receive the node-A announce (verify)");

    // 3. TWO attachments in a row to one peer — exactly the discriminator of the record.
    let img1 = make_image(0xA77AC4ED, SHORT_LEN);
    let img2 = make_image(0x5EC0_9D11, LONG_LEN);
    for (send_id, img) in [("attach-1", &img1), ("attach-2", &img2)] {
        cmd_tx
            .send(NodeCommand::SendLxmf {
                send_id: send_id.to_string(),
                recipient_hash: bob_dest_hash,
                title: Vec::new(),
                content: format!("photo {send_id}").into_bytes(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: Some(("png".to_string(), img.clone())),
                files: Vec::new(),
                channel_id_hex: None,
                rel_from_hex: None,
            })
            .await
            .unwrap();
    }

    // 4. Both bodies must arrive. We wait for exactly two `LxmfReceived` with a picture.
    let both = async {
        let mut got: Vec<(String, Vec<u8>, Option<String>)> = Vec::new();
        while got.len() < 2 {
            match b_rx.recv().await {
                Some(BMsg::Lxmf { image, rhash }) => {
                    if let Some((kind, bytes)) = image {
                        got.push((kind, bytes, rhash));
                    }
                }
                Some(BMsg::AliceAnnounced) => continue,
                None => panic!("node-B collector closed, {} of 2 arrived", got.len()),
            }
        }
        got
    };
    let got = tokio::time::timeout(Duration::from_secs(90), both)
        .await
        .expect(
        "node-B received NOT BOTH attachments: the proof of the first transfer wiped the Link's \
             Resource context along with the second",
    );
    for (kind, _, rhash) in &got {
        assert_eq!(kind, "png");
        assert!(
            rhash.is_some(),
            "the attachment must travel as a Resource — otherwise the scene measures the wrong transport"
        );
    }
    let bodies: Vec<&Vec<u8>> = got.iter().map(|(_, b, _)| b).collect();
    assert!(
        bodies.contains(&&img1) && bodies.contains(&&img2),
        "both bodies must arrive byte-equal: {:?}",
        bodies.iter().map(|b| b.len()).collect::<Vec<_>>()
    );

    // 5. Execution proof: the scene ACTUALLY held two transfers on
    //    one Link simultaneously. Without this the green means nothing —
    //    sequential transfers do not break on context teardown by construction.
    //
    //    The instrument is the order of entries in the sender's log: at least one
    //    `ResourceSendProgress` of the second send must stand BEFORE the
    //    `Delivered` of the first. This also removes the record's `UNCONFIRMED` ("two
    //    tracked sends coexist on one Link" was read in the code,
    //    but not run).
    tokio::time::timeout(Duration::from_secs(30), a_done_rx.recv())
        .await
        .expect("both sends must get Delivered at the sender")
        .expect("node-A collector closed before the second Delivered");

    let log = a_log.lock().unwrap().clone();
    let failed: Vec<&AEvt> = log
        .iter()
        .filter(|e| matches!(e, AEvt::Failed(..)))
        .collect();
    assert!(failed.is_empty(), "sends failed: {failed:?}");
    let d1 = log
        .iter()
        .position(|e| e == &AEvt::Delivered("attach-1".to_string()));
    let p2 = log
        .iter()
        .position(|e| e == &AEvt::Progress("attach-2".to_string()));
    let m = a_metrics.snapshot();
    println!(
        "node-A log ({} entries): progress#2={p2:?}, delivered#1={d1:?}; \
         tx_started={} retransmits={} rx_gave_up={} tx_rejected={} budget_drift={}",
        log.len(),
        m.resource_tx_started,
        m.resource_retransmits,
        m.resource_rx_gave_up,
        m.resource_tx_rejected,
        m.resource_rx_budget_drift,
    );
    // The main discriminator is an integer, not a time. Two attachments = TWO
    // started tracked transfers. A third means the body of the second
    // attachment was re-sent from zero: the proof of the first transfer tore down its
    // sender's context, the queue noticed and re-sent everything whole.
    //
    // This is also the correction to the record: the consequence (a) was worded there as
    // "they stall silently … in the UI 'in transit' forever". The measurement is softer —
    // a higher-level queue retry picks up the loss, and the defect's cost is not the loss of a
    // message but a full re-send of the body (measurement: 400 KB and 10.96 s vs
    // 2.72 s).
    assert_eq!(
        m.resource_tx_started, 2,
        "{} tracked transfers started instead of two: the body of the second attachment was resent \
         from scratch, because the proof of the first wiped its sender",
        m.resource_tx_started
    );

    match (p2, d1) {
        (Some(p), Some(d)) => assert!(
            p < d,
            "the transfers did NOT overlap: the first progress of the second send ({p}) comes AFTER the \
             verdict of the first ({d}). The scene did not reproduce the subject of the line — \
             the green must not be read. Log: {log:?}"
        ),
        other => panic!(
            "nothing to check coexistence against (progress#2 / delivery#1): {other:?}; \
             log: {log:?} — the arm did not execute the checkable transition"
        ),
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
    acoll.abort();
}
