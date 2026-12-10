// SPDX-License-Identifier: Apache-2.0
//! PQ-BODY-1 **P2-A**: propagation upload leg switched single-packet →
//! **Link+Resource**. Proves that a large (multi-part) SEC-3 envelope
//! is uploaded to the propagation node via a direct Link + Resource split, and
//! the node stores it **opaque** (it cannot decrypt — it lacks the private key of the
//! recipient). This lifts the single-packet size limit that blocked the
//! PQ envelope ver=3 (ML-KEM CT 1568B) from getting through.
//!
//! Topology (mirror of `resource_e2e.rs` inline-driver ↔ a real server, but
//! the server = a FULL prop-node `node_loop`):
//!   node-C = TCP-server `node_loop`, `my_propagation_dest = Some(C.prop)`.
//!   A      = inline `TcpAnnounceClient` — it drives LR→LP→Resource ADV/parts itself,
//!            imitating the upload arm of `try_pq_offline_propagation` with exact
//!            control over the bytes (envelope-agnostic transport).
//!
//! The receiving branch (Edit D) is genuinely new code: a Resource over the
//! Propagation link carries a `0xC0` envelope, and node.rs routes it to
//! `ingest_propagation_envelope`, WITHOUT trying to parse it as LXMF.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::resource_session::ResourceLinkContext;
use min_node::{node_loop, NodeContext};
use min_packet::DataPacket;
use min_store::Store;
use min_transport::{Iface, IncomingPacket, MultiTransport, TcpAnnounceClient};
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// PoW cost for this run: both for the sender and for the node. Production
/// 13 bits cost seconds (`stamp_cost_price_measured`) — in e2e that would be a tax,
/// not a check.
const UPLOAD_STAMP_COST: u32 = 4;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn propagation_upload_resource_multipart_opaque() {
    // --- participants ---
    let sender = PrivateIdentity::generate(); // A (offline sender)
    let bob = PrivateIdentity::generate(); // B (offline recipient, only the envelope's target)
    let node = PrivateIdentity::generate(); // C (propagation node)
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let node_prop_hash = node_prop.hash;
    let node_pub64 = node.public().to_bytes();

    // A large SEC-3 envelope (>single-part) — forces the Resource to split.
    // The body of ~3 KB models the size of the PQ envelope (ML-KEM CT 1568B + LXMF).
    let big_content = vec![0x5Au8; 3000];
    let lxmf_raw = min_lxmf::build(&sender, bob_dest, 1_700.0, &big_content);
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    // `PKT-F10b`: we upload what production uploads by default — a paid
    // `ver=4`. The cost is a test cost (the search must be instant), and the node below
    // is configured for the same value: if these two numbers diverge, the upload is rejected.
    let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &lxmf_raw,
    )
    .expect("seal ver=4 envelope body");
    let material = min_node::stamp::envelope_stamp_material(&envelope);
    envelope.extend_from_slice(&min_node::stamp::generate_envelope_stamp(
        &material,
        UPLOAD_STAMP_COST,
    ));
    assert_eq!(envelope[0], 0xC0, "seal_offline_envelope → 0xC0 prefix");
    assert!(
        envelope.len() > 1500,
        "the envelope must be multi-part (>single-packet MDU): {}",
        envelope.len()
    );

    // --- node C: a full node_loop as the propagation node (TCP server) ---
    let c_db = tmp_db("c");
    let server = min_transport::serve("127.0.0.1:0", None)
        .await
        .expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let mut config = Config::default();
    config.propagation.enabled = true;
    // Anti-spam stays ENABLED (production default) — only the cost of
    // the search is reduced: the test is about envelope transport, not about the cost of work.
    config.propagation.stamp_cost = UPLOAD_STAMP_COST;
    let c_lxmf =
        Destination::single_input(&PrivateIdentity::generate().public(), "lxmf", &["delivery"])
            .unwrap();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(node_prop),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let tc = MultiTransport::new(vec![Iface::Server(server)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // --- A: inline driver (upload arm) ---
    let mut client = TcpAnnounceClient::connect(&c_addr, None)
        .await
        .expect("A connect to C");

    // 1. LR to the node's prop-dest (node_pub is needed for the link handshake — in reality
    //    it is taken from path_table after the prop self-announce).
    let built = build_direct_link_request(node_prop_hash, node_pub64);
    client.send_link_request(&built.lr).await.expect("send LR");

    // 2. LP from C → derive session key.
    //    TASK-354: the Link settles on the MTU C's LP names; A slices its
    //    Resource by it, as a real initiator does.
    let (dk_a, mtu_a) = loop {
        match client.recv_packet(Duration::from_secs(10)).await {
            Ok(Some(IncomingPacket::LinkProof(lp))) => {
                let dk = complete_initiated_link(&built.pending, &lp)
                    .expect("LP must validate (symmetric session key)");
                break (dk, min_node::link::initiator::settled_mtu(&lp));
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("timeout waiting LP from prop-node"),
            Err(e) => panic!("recv LP: {e:?}"),
        }
    };
    let lid = built.pending.expected_link_id;

    // 3. Resource ADV with the envelope as payload. We use ResourceLinkContext
    //    (NOT ResourceLinkState) — its seal_link/open_link (WIRE-CRYPTO-2 S4
    //    directional AEAD) matches what node_loop C expects; a manual
    //    Token::encrypt (CBC) does not fit here.
    let mut a_ctx =
        ResourceLinkContext::new(dk_a, lid, min_node::events::LinkRole::Initiator, mtu_a);
    let (ctx0, adv0) = a_ctx
        .start_send_tracked(
            &envelope,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[0xC1, 0xC2, 0xC3, 0xC4],
            "upload".to_string(),
            1,
        )
        .expect("start_send envelope")
        .expect("not queued (serialize_outgoing off)");
    client
        .send_data(&DataPacket::new_for_link(lid, adv0, ctx0))
        .await
        .expect("send ADV");

    // 4. Drive REQ↔parts until silence (loopback multi-part settles in <1s; 3s
    //    without a packet from C = transfer settled → C has already ingested into the loop).
    loop {
        match client.recv_packet(Duration::from_secs(3)).await {
            Ok(Some(IncomingPacket::Data(dp))) => {
                let out = a_ctx.on_link_packet(dp.context, &dp.encrypted_token, 0.0);
                for (ctx, pl) in out.sends {
                    if client
                        .send_data(&DataPacket::new_for_link(lid, pl, ctx))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Ok(Some(_)) => continue,
            Ok(None) => break, // silence = transfer complete
            Err(_) => break,
        }
    }

    // 5. Stop C, reopen the db, check the opaque ingest.
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert_eq!(q.len(), 1, "the prop node C must store exactly 1 envelope");
    assert_eq!(
        q[0].payload, envelope,
        "the stored payload is byte-equal to the uploaded envelope (opaque pass-through)"
    );
    assert_eq!(
        q[0].payload[0], 0xC0,
        "stored as an opaque envelope (0xC0), NOT decrypted"
    );
    // C cannot decrypt (no B's priv) — structurally; parse_outer sees
    // only the routing dest_hash (= B).
    let outer =
        min_crypto::propagation::parse_envelope_outer(&q[0].payload).expect("parse_envelope_outer");
    assert_eq!(
        outer.dest_hash, bob_dest,
        "outer dest_hash = recipient B (routing), the body is unavailable to the node"
    );
}
