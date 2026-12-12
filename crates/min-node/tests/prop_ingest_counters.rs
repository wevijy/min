// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-INSTRUMENT`, step 1: envelope-ingest counters on the node.
//!
//! `ingest_propagation_envelope` has three production entry points: a Resource over a Link
//! (`node/recv_resource.rs`), a single packet to the propagation destination, and a
//! link packet (`handlers.rs`). Until now the ingest outcome went only to `tracing`,
//! and "B accepted the body from a peer" in the simulator scene had nothing to read it by.
//!
//! An arm for EACH entry: a new envelope gives `prop_ingest_stored + 1`, a repeat of the
//! same bytes — `prop_ingest_duplicate + 1`. An entry not wired to a counter turns red on its
//! own step, and the message names the entry. Separately — the F2 rejections
//! (stamp and admission): their fields must move too, otherwise "zero rejections" in
//! the peer scene would read as "the body passed".
//!
//! The node is a full `node_loop` behind a TCP server; the uploader is an inline driver,
//! as in `propagation_resource_upload_e2e.rs`: it drives LR→LP→packets and the
//! Resource itself, so the test sets the envelope bytes and the order of entries.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, PropagationAdmission};
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::link::state::LinkRole;
use min_node::resource_session::ResourceLinkContext;
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;
use min_transport::{IncomingPacket, TcpAnnounceClient};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// The node's stamp cost. A test value: the search must be instant, while the stamp
/// check stays real (`enforce_stamps` remains enabled).
const STAMP_COST: u32 = 4;

/// How long to wait for `node_loop` to finish a step. On loopback a step takes
/// milliseconds; the window is only a ceiling, after which the step is declared red.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

/// The ingest outcomes this task measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Ingest {
    stored: u64,
    duplicate: u64,
    refused_stamp: u64,
    refused_admission: u64,
}

fn ingest_of(s: &MetricsSnapshot) -> Ingest {
    Ingest {
        stored: s.prop_ingest_stored,
        duplicate: s.prop_ingest_duplicate,
        refused_stamp: s.prop_ingest_refused_stamp,
        refused_admission: s.prop_ingest_refused_admission,
    }
}

/// The node behind a TCP server and its counters.
struct Node {
    addr: String,
    prop_hash: [u8; ADDRESS_LEN],
    prop_pub64: [u8; 64],
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

async fn spawn_node(tag: &str, admission: PropagationAdmission) -> Node {
    let me = PrivateIdentity::generate();
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let prop = Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let prop_hash = prop.hash;
    let prop_pub64 = me.public().to_bytes();

    let mut config = Config::default();
    config.propagation.enabled = true;
    config.propagation.enforce_stamps = true;
    config.propagation.stamp_cost = STAMP_COST;
    config.propagation.admission = admission;

    let server = min_transport::serve("127.0.0.1:0", None)
        .await
        .expect("serve bind");
    let addr = server.local_addr.to_string();
    let metrics = Arc::new(Metrics::default());
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    // We drain the event band: a full band does not change counters, but the
    // test must not rely on that either.
    tokio::spawn(async move { while ev_rx.recv().await.is_some() {} });
    let cancel = CancellationToken::new();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: format!("pn-{tag}"),
        me,
        my_lxmf_dest: lxmf,
        my_propagation_dest: Some(prop),
        store: Store::open(tmp_db(tag), None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move { node_loop(server, ctx).await });
    Node {
        addr,
        prop_hash,
        prop_pub64,
        metrics,
        cancel,
        join,
    }
}

/// An envelope `ver=3` (without a stamp) or a paid `ver=4` for a random
/// recipient. The body is unique per `tag`, so `transient_id` is too.
fn envelope(tag: &str, stamped: bool) -> Vec<u8> {
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let lxmf = min_lxmf::build(&alice, bob_dest, 1_700.0, tag.as_bytes());
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let x25519 = bob.public().encryption_pub_bytes();
    if !stamped {
        return min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest, &x25519, &ek, &lxmf,
        )
        .expect("seal ver=3");
    }
    let mut env = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &bob_dest, &x25519, &ek, &lxmf,
    )
    .expect("seal ver=4 body");
    let material = min_node::stamp::envelope_stamp_material(&env);
    env.extend_from_slice(&min_node::stamp::generate_envelope_stamp(
        &material, STAMP_COST,
    ));
    env
}

/// The uploader's driver: a TCP client raised to the node's Link and Resource context.
struct Uploader {
    client: TcpAnnounceClient,
    link_id: [u8; 16],
    key: [u8; 64],
    resource: ResourceLinkContext,
}

impl Uploader {
    async fn connect(node: &Node) -> Self {
        let mut client = TcpAnnounceClient::connect(&node.addr, None)
            .await
            .expect("connect to node");
        let built = build_direct_link_request(node.prop_hash, node.prop_pub64);
        client.send_link_request(&built.lr).await.expect("send LR");
        // TASK-354: the Link settles on the MTU the node's LP names, and
        // the uploader slices its Resources by it, as a real initiator does.
        let (key, mtu) = loop {
            match client.recv_packet(STEP_DEADLINE).await {
                Ok(Some(IncomingPacket::LinkProof(lp))) => {
                    let key = complete_initiated_link(&built.pending, &lp).expect("LP validates");
                    break (key, min_node::link::initiator::settled_mtu(&lp));
                }
                Ok(Some(_)) => continue,
                Ok(None) => panic!("the node did not answer with a LinkProof"),
                Err(e) => panic!("recv LP: {e:?}"),
            }
        };
        let link_id = built.pending.expected_link_id;
        Self {
            client,
            link_id,
            key,
            resource: ResourceLinkContext::new(key, link_id, LinkRole::Initiator, mtu),
        }
    }

    async fn send_single(&mut self, node: &Node, env: &[u8]) {
        let packet = DataPacket::new(node.prop_hash, env.to_vec(), CONTEXT_NONE);
        self.client.send_data(&packet).await.expect("send single");
    }

    async fn send_link_packet(&mut self, env: &[u8]) {
        let sealed = min_crypto::seal_link(
            &self.key,
            &self.link_id,
            LinkRole::Initiator.tx_dir(),
            CONTEXT_NONE,
            0,
            env,
        );
        let packet = DataPacket::new_for_link(self.link_id, sealed, CONTEXT_NONE);
        self.client
            .send_data(&packet)
            .await
            .expect("send link packet");
    }

    /// Start a Resource with the envelope. `nonce` separates the random fields of two
    /// transfers of the same bytes: the Resource hash is then different, and the node
    /// must reach envelope ingest rather than discard the transfer as a repeat.
    async fn start_resource(&mut self, env: &[u8], nonce: u8) {
        let (ctx, adv) = self
            .resource
            .start_send_tracked(
                env,
                &[0xA0, nonce, 0xA2, 0xA3],
                &[0xC0, nonce, 0xC2, 0xC3],
                format!("upload-{nonce}"),
                i64::from(nonce),
            )
            .expect("start_send envelope")
            .expect("not queued");
        self.client
            .send_data(&DataPacket::new_for_link(self.link_id, adv, ctx))
            .await
            .expect("send ADV");
    }

    /// Drive the exchange (REQ ↔ the Resource's parts) and wait until the node's counters
    /// reach `want`. Returns the last value seen: on a failed step the message shows how far
    /// it got.
    async fn pump_until(&mut self, node: &Node, want: Ingest) -> Ingest {
        let deadline = tokio::time::Instant::now() + STEP_DEADLINE;
        loop {
            let seen = ingest_of(&node.metrics.snapshot());
            if seen == want || tokio::time::Instant::now() >= deadline {
                return seen;
            }
            if let Ok(Some(IncomingPacket::Data(dp))) =
                self.client.recv_packet(Duration::from_millis(50)).await
            {
                let out = self
                    .resource
                    .on_link_packet(dp.context, &dp.encrypted_token, 0.0);
                for (ctx, payload) in out.sends {
                    let _ = self
                        .client
                        .send_data(&DataPacket::new_for_link(self.link_id, payload, ctx))
                        .await;
                }
            }
        }
    }
}

async fn stop(node: Node) {
    node.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
}

/// Each of the three entries moves `stored` on a new envelope and `duplicate` on a
/// repeat. Steps run one at a time, and after each the WHOLE set of fields is checked:
/// an extra move (a duplicate counted as new, or a rejection) is seen just as
/// the absence of a move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_ingest_entry_counts_stored_and_duplicate() {
    let node = spawn_node("sites", PropagationAdmission::Open).await;
    let mut up = Uploader::connect(&node).await;
    assert_eq!(
        ingest_of(&node.metrics.snapshot()),
        Ingest::default(),
        "before the flood the counters must be zero"
    );

    let single = envelope("via-single-packet", true);
    let link = envelope("via-link-packet", true);
    let resource = envelope("via-resource", true);
    let mut want = Ingest::default();

    // Entry 1: a single packet to the propagation destination.
    up.send_single(&node, &single).await;
    want.stored += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "single packet: a new envelope was not counted as Stored"
    );
    up.send_single(&node, &single).await;
    want.duplicate += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "single packet: a repeat was not counted as Duplicate"
    );

    // Entry 2: a link packet over the Link to the propagation destination.
    up.send_link_packet(&link).await;
    want.stored += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "link packet: a new envelope was not counted as Stored"
    );
    up.send_link_packet(&link).await;
    want.duplicate += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "link packet: a repeat was not counted as Duplicate"
    );

    // Entry 3: a Resource over the same Link — the path the uploader uses and, by
    // decision F9, the one the peer will use.
    up.start_resource(&resource, 1).await;
    want.stored += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "Resource: a new envelope was not counted as Stored"
    );
    up.start_resource(&resource, 2).await;
    want.duplicate += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "Resource: a repeat was not counted as Duplicate"
    );

    stop(node).await;
}

/// F2: stamp and admission rejections each move their own field and do not touch
/// `stored`. Two nodes, because admission is checked BEFORE the stamp: on a
/// private node an unpaid envelope would be rejected by admission, and the
/// stamp rejection would not be observable there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stamp_and_admission_refusals_have_their_own_counters() {
    // Open node, price > 0: `ver=3` without a stamp is unpaid.
    let open = spawn_node("refuse-stamp", PropagationAdmission::Open).await;
    let mut up = Uploader::connect(&open).await;
    up.send_single(&open, &envelope("unpaid", false)).await;
    let want = Ingest {
        refused_stamp: 1,
        ..Ingest::default()
    };
    let seen = up.pump_until(&open, want).await;
    assert_eq!(
        seen, want,
        "an unpaid envelope was not counted as a stamp refusal"
    );
    stop(open).await;

    // Private node with an empty list: nobody is let in, payment does not help.
    let private = spawn_node("refuse-admission", PropagationAdmission::AllowList).await;
    let mut up = Uploader::connect(&private).await;
    up.send_single(&private, &envelope("paid-but-private", true))
        .await;
    let want = Ingest {
        refused_admission: 1,
        ..Ingest::default()
    };
    let seen = up.pump_until(&private, want).await;
    assert_eq!(
        seen, want,
        "an admission refusal was not counted in its own field"
    );
    stop(private).await;
}
