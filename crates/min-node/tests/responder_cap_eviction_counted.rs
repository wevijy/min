// SPDX-License-Identifier: Apache-2.0
//! `LINK-COUNT-UNCAPPED`: an unsolicited Link session evicted by the responder
//! cap is counted in `responder_links_evicted`, and nothing else is.
//!
//! The counter had no reader in tests. `check-metrics-asserted` took a comment
//! in `handlers.rs` for one: that file's first `#[cfg(test)]` stood above its
//! production code, so the checker read the production half as test code.
//! Moving the Link-request handler into `handlers/link_request.rs` (TASK-309)
//! took the comment away and showed the counter unread.
//!
//! The scene is one node and one TCP peer that sends Link requests and never
//! proves any of them, so every session stays an unproven responder and the
//! cap evicts the oldest one per request above it. Execution proof: the
//! number of LinkProofs the peer got back, one per accepted request.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::link::initiator::build_direct_link_request;
use min_node::link::state::MAX_RESPONDER_LINKS;
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{IncomingPacket, TcpAnnounceClient};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{discard_scene_dirs, tmp_db, E2E_SHUTDOWN_WAIT};

/// Ceiling on the whole flood; on loopback it takes well under a second.
const FLOOD_DEADLINE: Duration = Duration::from_secs(30);

/// Send `requests` Link requests to a fresh node; return the LinkProofs seen
/// and the eviction counter.
async fn flood(requests: usize) -> (usize, u64) {
    let me = PrivateIdentity::generate();
    let delivery = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let delivery_hash = delivery.hash;
    let core64 = me.public().to_bytes();
    let db = tmp_db("responder-cap");

    // TASK-626, class "permanent address": the test sends Link requests to the node's own delivery
    // address.
    let mut config = common::met_by_announce();
    // Silent on the air: the arm reads LinkProofs, not announces.
    config.announce.rate_cap_percent = 0.0;

    let server = min_transport::serve("127.0.0.1:0", None)
        .await
        .expect("serve bind");
    let addr = server.local_addr.to_string();
    let metrics = Arc::new(Metrics::default());
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    tokio::spawn(async move { while ev_rx.recv().await.is_some() {} });
    let cancel = CancellationToken::new();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "responder".to_string(),
        me,
        my_lxmf_dest: delivery,
        my_propagation_dest: None,
        store: Store::open(&db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move { node_loop(server, ctx).await });

    let mut client = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("connect");
    let mut proofs = 0;
    let deadline = tokio::time::Instant::now() + FLOOD_DEADLINE;
    for _ in 0..requests {
        // A fresh ephemeral key per request, so every request is its own Link.
        let built = build_direct_link_request(delivery_hash, core64);
        client.send_link_request(&built.lr).await.expect("send LR");
        // One request at a time: the order of arrival is the order of
        // eviction, and the proof says the node took the request in.
        while tokio::time::Instant::now() < deadline {
            match client.recv_packet(Duration::from_millis(500)).await {
                Ok(Some(IncomingPacket::LinkProof(_))) => {
                    proofs += 1;
                    break;
                }
                Ok(Some(_)) | Ok(None) => continue,
                Err(e) => panic!("recv LP: {e:?}"),
            }
        }
    }
    let evicted = metrics.snapshot().responder_links_evicted;

    cancel.cancel();
    let joined = tokio::time::timeout(E2E_SHUTDOWN_WAIT, join).await;
    assert!(joined.is_ok(), "the node loop did not exit after cancel()");
    discard_scene_dirs(&[db]);
    (proofs, evicted)
}

/// One request above the cap evicts exactly one unproven session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_request_above_the_cap_is_counted_as_one_eviction() {
    let (proofs, evicted) = flood(MAX_RESPONDER_LINKS + 1).await;
    assert_eq!(
        proofs,
        MAX_RESPONDER_LINKS + 1,
        "execution proof: the node answered every request, the last one included"
    );
    assert_eq!(
        evicted, 1,
        "the cap evicted a session for the request above it, and the counter must say so"
    );
}

/// Control arm: exactly the cap evicts nobody. Without it "count every
/// request" would pass the arm above only if the cap were 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_up_to_the_cap_evict_nobody() {
    let (proofs, evicted) = flood(MAX_RESPONDER_LINKS).await;
    assert_eq!(
        proofs, MAX_RESPONDER_LINKS,
        "execution proof: every request answered"
    );
    assert_eq!(evicted, 0, "the registry is at the cap, not above it");
}
