// SPDX-License-Identifier: Apache-2.0
//! Step 6 S6a relay mechanism + **SIM-FIND-1 multi-hop secure 1-1**: the relay
//! (BLE+Wi-Fi dual transport) forwards announce/path across interfaces (mutual
//! path learning A↔C through B), AND **after SIM-FIND-1** it also forwards
//! LinkRequest/LinkProof (flood, hops guard) ⇒ a secure Link A↔C comes up transiting
//! through B, and the 1-1 body is delivered over **secure MLS** (`verified=true`). Fail-closed
//! is kept in its STRONG form: the body arrives ONLY via secure (opportunistic fallback
//! removed by P1b) — no plaintext leak. The direct 1-1 is covered by `ratchet_e2e::
//! secure_default_flip_*`; multi-hop simulator coverage is `topology_sim::
//! line3_relay_delivers_end_to_end`.
//!
//! Topology (3 FULL `node_loop`s):
//!   A = MultiTransport[Iface::Ble]            (BLE only, peer = B)
//!   B = MultiTransport[Iface::Ble, Iface::Server]  transport.mode=On
//!                                             (dual-transport RELAY)
//!   C = MultiTransport[Iface::Client → B]     (Wi-Fi/TCP-only)
//!
//! No emulator/hardware is NEEDED (S6b = physical radio, honest boundary).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, mock_ble_pair, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

fn fast_announce(relay: bool) -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On; // B forwards foreign traffic
    }
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn relay_forwards_secure_1to1_body_across_dual_transport() {
    let a_id = PrivateIdentity::generate();
    let b_id = PrivateIdentity::generate();
    let c_id = PrivateIdentity::generate();
    let a_lxmf = Destination::single_input(&a_id.public(), "lxmf", &["delivery"]).unwrap();
    let b_lxmf = Destination::single_input(&b_id.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&c_id.public(), "lxmf", &["delivery"]).unwrap();
    let a_dest = a_lxmf.hash;
    let c_dest = c_lxmf.hash;

    // B = relay node: BLE (to A) + TCP server (to C) at the same time.
    let pair = mock_ble_pair(); // pair.a ↔ pair.b (BLE A↔B)
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    // --- B (relay) ---
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob-relay".to_string(),
        me: b_id,
        my_lxmf_dest: b_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: None,
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let tb = MultiTransport::new(vec![Iface::Ble(pair.b), Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // --- C (Wi-Fi/TCP-only recipient) ---
    let client = connect_persistent(&addr, None).await.expect("C connect");
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "carol".to_string(),
        me: c_id,
        my_lxmf_dest: c_lxmf.clone(),
        my_propagation_dest: None,
        store: Store::open(tmp_db("c"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let tc = MultiTransport::new(vec![Iface::Client(client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // --- A (BLE-only initiator) ---
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: a_id,
        my_lxmf_dest: a_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let ta = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    // 1. A learns the path to C — the C announce must come through the relay B
    //    over BLE (proves the Wi-Fi→BLE relay direction).
    let saw_c = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_dest => break,
                Some(_) => continue,
                None => panic!("A events closed before C-announce (relay did not arrive)"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), saw_c)
        .await
        .expect("A must learn C via BLE relay from B (Wi-Fi→BLE)");

    // 2. C learns A (verify) — the A announce is relayed through B over TCP
    //    (proves the BLE→Wi-Fi relay direction).
    let saw_a = async {
        loop {
            match evc_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == a_dest => break,
                Some(_) => continue,
                None => panic!("C events closed before A-announce (relay did not arrive)"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), saw_a)
        .await
        .expect("C must learn A via TCP relay from B (BLE→Wi-Fi)");

    // 3. A sends a plain 1-1 SendLxmf to C. After P1b this is intercepted by
    //    secure routing: A brings up a secure Link to C. After SIM-FIND-1
    //    LinkRequest/LinkProof are relayed by flood through B (BLE↔TCP) ⇒ the Link
    //    comes up transiting, the MLS handshake (BUNDLE over Data, also relayed)
    //    completes, and the body is delivered securely.
    let payload = b"relayed across bluetooth and wifi".to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "relay-1".to_string(),
            recipient_hash: c_dest,
            title: Vec::new(),
            content: payload.clone(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // 4. SIM-FIND-1 GUARANTEE: C receives the 1-1 body in transit through the relay —
    //    ONLY via secure (`verified=true`). Fail-closed is kept: the opportunistic
    //    fallback was removed by P1b, so the only path of the body is the secure Link, and
    //    its establishment is now possible thanks to the relay LR/LP. The handshake over
    //    the dual transport (BLE↔TCP) is not instantaneous — the window is 30s.
    let received = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match evc_rx.recv().await {
                Some(NodeEvent::LxmfReceived {
                    content, verified, ..
                }) => break Some((content, verified)),
                Some(_) => continue,
                None => break None,
            }
        }
    })
    .await
    .expect("C must receive the 1-1 body over a secure Link via relay B within 30s");
    let (content, verified) = received.expect("C events closed before the body was delivered");
    assert_eq!(content, payload, "the delivered body matches the sent one");
    assert!(
        verified,
        "the 1-1 body via relay MUST be secure-verified (fail-closed: not opportunistic)"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
}
