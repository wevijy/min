// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.2–§3.3 end to end at B: a pair body sealed to B's live prekey
//! slot comes through a propagation node's delivery Link. B opens it, delivers
//! the message that rode along, takes the pair and acks it. The topology
//! mirrors `pq_offline_delivery_open_e2e.rs`; the envelope is sealed to the
//! slot the node will load at boot, not to the seed-derived epoch 0, which
//! carries no pair. When B does not know A, the message is held for A's
//! bundle and the pair waits with it (§3.2 step 3).

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, Metrics, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// TASK-626, class "announce" for Bob and "permanent address" for node C:
/// the storage node pushes Bob's mail on Bob's announce, and it is a service
/// that announces and answers on its permanent address. The app's client
/// pulls instead (`propagation_pull_e2e.rs`).
fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pair_body_through_a_node_is_delivered_taken_and_acked() {
    scene(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pair_body_from_an_unknown_sender_waits_with_its_held_message() {
    scene(false).await;
}

/// `alice_known`: B's store holds A's identity, so A's signature checks.
async fn scene(alice_known: bool) {
    let bob = PrivateIdentity::generate(); // B — the offline recipient (later online)
    let alice = PrivateIdentity::generate(); // A — the original sender of the envelope
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    // The A→B body — the full signed LXMF wire (as the sender builds it in P3-C.2).
    let content = b"pq-offline-hello-from-alice".to_vec();
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1_700.0, &content);

    // B's live slot: created in its store now, loaded by its node at boot.
    let b_db = tmp_db("b");
    let now = min_store::now_ms() as u64 / 1000;
    let slot = {
        let s = Store::open(&b_db, None).unwrap();
        min_node::pq_bundle_session::load_own_prekeys(&s, now)
            .unwrap()
            .current()
    };
    let body =
        min_ratchet::pair_secret::encode_pair_body(&alice, &bob_dest, now, &[0x5E; 32], &lxmf_raw);
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &slot.x25519_pub,
        &slot.mlkem_ek,
        &body,
    )
    .expect("seal to the live slot");
    let tid = min_lxmf::transient_id(&envelope);

    // --- node-C: propagation node (server), pre-seeded with a ver=3 envelope for B ---
    let c_db = tmp_db("c");
    {
        let s = Store::open(&c_db, None).unwrap();
        assert!(s
            .propagation_store(&tid, &bob_dest, &envelope, 1000, None)
            .unwrap());
    }
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let mut c_config = fast_announce_config();
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: recipient (client). Store seeded with identity A → verify will pass.
    if alice_known {
        let s = Store::open(&b_db, None).unwrap();
        s.known_dest_upsert(&KnownDest {
            dest_hash: alice_lxmf.hash,
            identity_pub: alice.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    let metrics = Arc::new(Metrics::default());
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    if !alice_known {
        // Nothing goes up: the message waits for A's bundle, the pair with it.
        let wait_held = async {
            while metrics.snapshot().pair_held == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(25), wait_held)
            .await
            .expect("B opened the envelope and held the pair with its message");
        let counts = metrics.snapshot();
        assert_eq!(counts.pair_held, 1);
        assert_eq!(counts.pair_refused_unverified, 0, "held, not lost");
        assert_eq!(counts.pair_ack_sent_single + counts.pair_ack_sent_link, 0);
        assert!(
            !std::iter::from_fn(|| evb_rx.try_recv().ok())
                .any(|e| matches!(e, NodeEvent::LxmfReceived { .. })),
            "the held message does not go up"
        );
    } else {
        // Wait until B opens the ver=3 envelope and emits LxmfReceived with the A→B body.
        let wait_recv = async {
            loop {
                match evb_rx.recv().await {
                    Some(NodeEvent::LxmfReceived {
                        content: got,
                        verified,
                        ..
                    }) => break (got, verified),
                    Some(_) => continue,
                    None => panic!("B events closed before LxmfReceived"),
                }
            }
        };
        let (got_content, verified) = tokio::time::timeout(Duration::from_secs(25), wait_recv)
            .await
            .expect("B opened the ver=3 envelope and delivered the LXMF to the UI (P3-D)");
        assert_eq!(got_content, content, "the decrypted body A→B");
        assert!(
            verified,
            "A's signature verified (source seeded in path_table)"
        );

        // The ack goes out after the pair is recorded, in the same turn of B's
        // loop as the delivery.
        let counts = metrics.snapshot();
        assert_eq!(
            counts.pair_refused_legacy_epoch, 0,
            "opened by the live slot"
        );
        assert_eq!(counts.pair_refused_unverified, 0);
        assert_eq!(
            counts.pair_ack_sent_single, 1,
            "the delivery Link is not a Link to A: the ack goes as a single packet"
        );
    }

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}
