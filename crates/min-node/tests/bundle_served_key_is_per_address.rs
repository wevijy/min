// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-KEY-FROM-BUNDLE` tail, closed by `PROP-PEER-SYNC-DRIVER`: the
//! dedup of "this bundle was already served on this Link" is keyed by the
//! **address** as well as by the Link and the part.
//!
//! One identity answers for two addresses — its delivery destination and, on a
//! propagation node, its `lxmf.propagation` storage address (part A only,
//! `pq_bundle_session::own_bundle_dest`). Keyed by `(Link, part)` alone, the
//! second part-A request over one Link was dropped **in silence**: the asker
//! got nothing and waited out its own timeout, and nothing on either side said
//! why.
//!
//! The arm asks for both over one Link and counts what the node served.
//! Execution proof: `pq_bundle_request_rx` must read 2, so a served count
//! below that is the dedup and not a request that never arrived.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::link::state::LinkRole;
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_packet::DataPacket;
use min_ratchet::pq_bundle::{encode_split_bundle_request, PqBundleWant, FRESHNESS_LEN};
use min_store::Store;
use min_transport::{IncomingPacket, TcpAnnounceClient};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Ceiling on one step; on loopback each step takes milliseconds.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_link_serves_part_a_for_both_addresses_of_a_node() {
    let me = PrivateIdentity::generate();
    let delivery = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let propagation = Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let delivery_hash = delivery.hash;
    let propagation_hash: [u8; ADDRESS_LEN] = propagation.hash;
    let core64 = me.public().to_bytes();
    assert_ne!(
        delivery_hash, propagation_hash,
        "scene: one identity, two addresses"
    );

    // TASK-626, class "permanent address": the test itself asks the node for its bundles on its own
    // addresses.
    let mut config = common::met_by_announce();
    config.propagation.enabled = true;
    // Silent on the air: the arm is about answers to requests, not announces.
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
        identity_name: "pn".to_string(),
        me,
        my_lxmf_dest: delivery,
        my_propagation_dest: Some(propagation),
        store: Store::open(tmp_db("bundle-key"), None).unwrap(),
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
    let built = build_direct_link_request(delivery_hash, core64);
    client.send_link_request(&built.lr).await.expect("send LR");
    let key = loop {
        match client.recv_packet(STEP_DEADLINE).await {
            Ok(Some(IncomingPacket::LinkProof(lp))) => {
                break complete_initiated_link(&built.pending, &lp).expect("LP validates");
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("no LinkProof from the node"),
            Err(e) => panic!("recv LP: {e:?}"),
        }
    };
    let link_id = built.pending.expected_link_id;

    // Both requests go over this one Link, part A for each address in turn.
    for wanted in [delivery_hash, propagation_hash] {
        let req = encode_split_bundle_request(&wanted, PqBundleWant::Verify, &[0; FRESHNESS_LEN]);
        let sealed = min_crypto::seal_link(
            &key,
            &link_id,
            LinkRole::Initiator.tx_dir(),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            0,
            &req,
        );
        client
            .send_data(&DataPacket::new_for_link(
                link_id,
                sealed,
                min_packet::CONTEXT_PQ_BUNDLE_REQ,
            ))
            .await
            .expect("send bundle request");
    }

    // Drain whatever the node sends back until both are served or the window
    // closes; the count, not the bytes, is what this arm reads.
    let deadline = tokio::time::Instant::now() + STEP_DEADLINE;
    let mut seen = metrics.snapshot();
    while tokio::time::Instant::now() < deadline {
        seen = metrics.snapshot();
        if seen.pq_bundle_request_served >= 2 {
            break;
        }
        let _ = client.recv_packet(Duration::from_millis(50)).await;
    }

    assert_eq!(
        seen.pq_bundle_request_rx, 2,
        "execution proof: both requests reached the node, so the served count \
         below is about the dedup and not about a lost packet"
    );
    assert_eq!(
        seen.pq_bundle_request_served, 2,
        "the second part-A request, for the node's other address, was swallowed \
         by a dedup keyed without the address"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}
