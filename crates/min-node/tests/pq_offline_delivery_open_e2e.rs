// SPDX-License-Identifier: Apache-2.0
//! PQ-BODY-1 **P3-D**: receipt of an offline PQ envelope (ver=3) at the recipient. It closes the
//! full offline PQ 1-1 path: previously (P2-A.2) B, on assembling the Resource, sent a
//! proof, but could NOT open the envelope (`0xC0` opaque). Now B recognises ver=3,
//! `open_offline_envelope` (static ML-KEM dk + long-term X25519) → LXMF wire
//! → `ingest_link_lxmf` → `LxmfReceived` in the UI.
//!
//! The topology mirrors `propagation_resource_delivery_e2e.rs` (2 full
//! `node_loop`s), but the envelope is sealed ver=3 to REAL prekeys of B:
//!   node-C = propagation node (server), store pre-seeded with a ver=3 envelope for B;
//!   node-B = recipient (client), self-announces → C initiates the delivery Link,
//!            uploads the Resource; B opens the envelope and emits `LxmfReceived`.
//!
//! So that `min_lxmf::verify` passes (otherwise SEC-5 strips the plaintext), B's store
//! is pre-seeded with the identity of sender A (`known_dest_upsert`) — at boot
//! `warm_up_path_table` puts it into the PathTable.
//!
//! Assert: (1) B emits `LxmfReceived{ verified=true, content=<A→B body> }`;
//! (2) C's queue for B is empty (delete-on-proof still works).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeContext, NodeEvent};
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
async fn pq_offline_delivery_ver3_opened_and_delivered_to_ui() {
    let bob = PrivateIdentity::generate(); // B — the offline recipient (later online)
    let alice = PrivateIdentity::generate(); // A — the original sender of the envelope
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    // The A→B body — the full signed LXMF wire (as the sender builds it in P3-C.2).
    let content = b"pq-offline-hello-from-alice".to_vec();
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1_700.0, &content);
    let tid = min_lxmf::transient_id(&lxmf_raw);

    // ver=3 PQ envelope to B's STATIC prekeys (its announce profile):
    // X25519 = the long-term enc key, ML-KEM ek = derive_static_mlkem_from_seed.
    let bob_x25519_pub = bob.public().encryption_pub_bytes();
    let (_bob_dk, bob_mlkem_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob_x25519_pub,
        &bob_mlkem_ek,
        &lxmf_raw,
    )
    .expect("seal ver=3 envelope");
    assert_eq!(envelope[0], 0xC0, "prefix 0xC0");
    assert_eq!(
        envelope[1],
        min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER,
        "ver=3 PQ offline"
    );
    assert!(
        envelope.len() > 1500,
        "the ML-KEM ct makes the envelope multi-part: {}",
        envelope.len()
    );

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
    let b_db = tmp_db("b");
    {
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
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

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

    // Settle margin for proof→delete on C before the pickup.
    // `TEST-SLEEP-W2` (measured 2026-08-10): NOT cargo cult — without it 1 out of 3.
    // It guards the same proof→delete race as in `propagation_pull_e2e`.
    // Settle margin for proof→delete on C before the pickup.
    tokio::time::sleep(Duration::from_secs(2)).await;

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Delete-on-proof (P2-A.2 not broken by P3-D): after delivery C's queue is empty.
    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof: the envelope was deleted after the Resource proof (left {})",
        q.len()
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}
