// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.0: the owner answering a bundle request about **its own**
//! address puts the asker's challenge into part B's `freshness` — through
//! `pull_freshness`, never raw: a field the asker could set to any value
//! would sign a contact card's commitment for it (TASK-595).
//!
//! That is what lets the asker accept such a part B past the forward-only
//! rule: the hybrid signature covers `freshness`, so a part B carrying the
//! asker's challenge was issued by the owner after the request, and neither a
//! replay nor a cache can produce it.
//!
//! The arm asks the node for part B twice over one Link — as `Prekey` and as
//! `Cached` — each with its own challenge, and reads `freshness` back.
//! Execution proof: each answer is parsed as part B, so a mismatch is about
//! the field and not about an answer that never came.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::link::state::LinkRole;
use min_node::resource_session::{is_resource_context, ResourceLinkContext};
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_packet::{DataPacket, DataTarget};
use min_ratchet::pq_bundle::{
    encode_split_bundle_request, PqBundleCached, PqBundlePartB, PqBundleWant, FRESHNESS_LEN,
};
use min_store::Store;
use min_transport::{IncomingPacket, TcpAnnounceClient};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Ceiling on one step; on loopback each step takes milliseconds.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_answers_about_itself_with_the_askers_challenge() {
    let me = PrivateIdentity::generate();
    let delivery = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let delivery_hash = delivery.hash;
    let core64 = me.public().to_bytes();

    // TASK-626, class "permanent address": the test itself asks the node for part B on its own
    // address.
    let mut config = common::met_by_announce();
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
        identity_name: "owner".to_string(),
        me,
        my_lxmf_dest: delivery,
        my_propagation_dest: None,
        store: Store::open(tmp_db("bundle-challenge"), None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move { node_loop(server, ctx).await });

    let mut client = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("connect");
    let built = build_direct_link_request(delivery_hash, core64);
    client.send_link_request(&built.lr).await.expect("send LR");
    // TASK-354: the Link settles on the MTU the node's LP names, and this
    // end slices its Resources by it, as a real initiator does.
    let (key, mtu) = loop {
        match client.recv_packet(STEP_DEADLINE).await {
            Ok(Some(IncomingPacket::LinkProof(lp))) => {
                let key = complete_initiated_link(&built.pending, &lp).expect("LP validates");
                break (key, min_node::link::initiator::settled_mtu(&lp));
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("no LinkProof from the node"),
            Err(e) => panic!("recv LP: {e:?}"),
        }
    };
    let link_id = built.pending.expected_link_id;
    let mut rctx = ResourceLinkContext::new(key, link_id, LinkRole::Initiator, mtu);

    for (want, challenge) in [
        (PqBundleWant::Prekey, [0xA1; FRESHNESS_LEN]),
        (PqBundleWant::Cached, [0xB2; FRESHNESS_LEN]),
    ] {
        let req = encode_split_bundle_request(&delivery_hash, want, &challenge);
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

        let raw = receive_resource(&mut client, &mut rctx, link_id).await;
        let part_b = match want {
            PqBundleWant::Prekey => PqBundlePartB::from_bytes(&raw).expect("answer is part B"),
            _ => {
                PqBundleCached::from_bytes(&raw)
                    .expect("answer is a cache answer")
                    .part_b
            }
        };
        assert_eq!(
            part_b.freshness,
            min_node::pq_bundle_session::pull_freshness(&challenge),
            "{want:?}: the owner answering about itself must answer the asker's challenge"
        );
        assert_ne!(
            part_b.freshness, challenge,
            "{want:?}: the asker set the signed field to a value of its choice"
        );
    }

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// Drive the Resource receiver on `link_id` until one transfer completes.
async fn receive_resource(
    client: &mut TcpAnnounceClient,
    rctx: &mut ResourceLinkContext,
    link_id: [u8; 16],
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + STEP_DEADLINE;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no bundle answer from the node"
        );
        let sends = match client
            .recv_packet(Duration::from_millis(250))
            .await
            .expect("recv")
        {
            Some(IncomingPacket::Data(d))
                if d.target == DataTarget::Link(link_id) && is_resource_context(d.context) =>
            {
                let mut out = rctx.on_link_packet(d.context, &d.encrypted_token, unix_now_f64());
                if let Some(raw) = out.completed_lxmf.take() {
                    flush(client, link_id, out.sends).await;
                    return raw;
                }
                out.sends
            }
            Some(_) => continue,
            None => rctx.tick(unix_now_f64()).sends,
        };
        flush(client, link_id, sends).await;
    }
}

async fn flush(client: &mut TcpAnnounceClient, link_id: [u8; 16], sends: Vec<(u8, Vec<u8>)>) {
    for (ctx, payload) in sends {
        client
            .send_data(&DataPacket::new_for_link(link_id, payload, ctx))
            .await
            .expect("send resource packet");
    }
}

/// Resource timers run on wall-clock seconds, like the node loop's driver.
fn unix_now_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
