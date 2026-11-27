// SPDX-License-Identifier: Apache-2.0
//! A-S4c2 load-bearing gate: **secure session (PQXDH→MLS) over two
//! FULL `node_loop`s over REAL loopback TCP sockets.**
//!
//! A parallel of `attachment_e2e.rs` (R4b-integ): `NodeCommand::EstablishSecureSession`
//! → direct-Link initiator → `LinkProof` → BUNDLE_REQUEST → RESPONSE_AND_KP
//! → WELCOME → both sides get `NodeEvent::SecureSessionEstablished`.
//! Then `NodeCommand::SendLxmfSecure` → wire app message → node-B
//! `NodeEvent::LxmfReceived` **byte-for-byte**, node-A `SendStatus::Sending`.
//! NOT simulated — the real TCP+HDLC+DataPacket+Link-handshake+MLS-ratchet
//! through a live `select!`.
//!
//! node-B = `serve()` (responder), node-A = `connect_persistent()` (initiator).

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::{LinkRole, SendStatus};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

enum BMsg {
    AliceAnnounced,
    SecureEstablished {
        dest: [u8; ADDRESS_LEN],
        role: LinkRole,
    },
    SecureFailed {
        _dest: [u8; ADDRESS_LEN],
        reason: String,
    },
    Lxmf {
        content: Vec<u8>,
        verified: bool,
        /// `PKT-F12-mtu-policy`: `Some` ⇒ the body arrived as a Resource. This is the
        /// only transport discriminator visible from outside: by a single
        /// delivery fact on the loopback-TCP path it cannot be told apart (TCP carries
        /// even an outgrown packet whole).
        rhash: Option<String>,
    },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_session_2node_loopback_handshake_then_app_msg() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    // `PKT-F12-mtu-policy` step 9: Bob must also be able to SEND a long
    // body — the reverse direction checks the other half of the wiring
    // (the Resource context on the initiator side of the Link).
    let (cmd_b_tx, cmd_b_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_b_rx),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(32);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::SecureSessionEstablished { dest_hash, role } => {
                    let _ = b_tx
                        .send(BMsg::SecureEstablished {
                            dest: dest_hash,
                            role,
                        })
                        .await;
                }
                NodeEvent::SecureSessionFailed { dest_hash, reason } => {
                    let _ = b_tx
                        .send(BMsg::SecureFailed {
                            _dest: dest_hash,
                            reason,
                        })
                        .await;
                }
                NodeEvent::LxmfReceived {
                    content,
                    verified,
                    resource_rhash_hex,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Lxmf {
                            content,
                            verified,
                            rhash: resource_rhash_hex,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let store_a = Store::open(tmp_db("a"), None).unwrap();
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Wait for path HIT (alice knows bob).
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("path HIT bob");

    // 2. Wait for bob to learn alice (identity-binding precond).
    let saw_alice = async {
        // No loops — the first message must be AliceAnnounced.
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::SecureEstablished { .. }) => {
                panic!("Established before EstablishSecureSession?")
            }
            Some(BMsg::SecureFailed { reason, .. }) => panic!("SecureFailed: {reason}"),
            Some(BMsg::Lxmf { .. }) => panic!("LXMF before establish?"),
            None => panic!("node-B collector is closed"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("alice's announce accepted by bob");

    // 3. Alice initiates a secure session.
    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    // 4. Both sides must see SecureSessionEstablished.
    // node-A: Initiator role, peer=bob.
    let alice_established = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SecureSessionEstablished { dest_hash, role })
                    if dest_hash == bob_dest_hash =>
                {
                    assert_eq!(role, LinkRole::Initiator, "alice = Initiator");
                    break;
                }
                Some(NodeEvent::SecureSessionFailed { reason, .. }) => {
                    panic!("alice SecureSessionFailed: {reason}");
                }
                Some(_) => continue,
                None => panic!("alice events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), alice_established)
        .await
        .expect("alice SecureSessionEstablished");

    // node-B: Responder role, peer=alice.
    let bob_established = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::SecureEstablished { dest, role }) => {
                    assert_eq!(dest, alice_dest_hash, "bob sees alice as a peer");
                    assert_eq!(role, LinkRole::Responder, "bob = Responder");
                    break;
                }
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("bob SecureSessionFailed: {reason}");
                }
                Some(BMsg::AliceAnnounced) => continue, // drain periodic announces
                Some(BMsg::Lxmf { .. }) => panic!("LXMF before establish?"),
                None => panic!("bob coll closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), bob_established)
        .await
        .expect("bob SecureSessionEstablished");

    // 5. Alice sends secure LXMF.
    let secure_content = b"hello from secure session";
    cmd_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: secure_content.to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
        })
        .await
        .unwrap();

    // 6. Bob must receive LxmfReceived with the correct content (byte-equal).
    let bob_lxmf = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Lxmf {
                    content,
                    verified,
                    rhash,
                }) => break (content, verified, rhash),
                Some(BMsg::AliceAnnounced) => continue,
                Some(BMsg::SecureEstablished { .. }) => continue,
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("late SecureFailed: {reason}")
                }
                None => panic!("bob coll closed"),
            }
        }
    };
    let (content, verified, rhash) = tokio::time::timeout(Duration::from_secs(15), bob_lxmf)
        .await
        .expect("bob LxmfReceived (secure path)");
    assert_eq!(
        content, secure_content,
        "secure LXMF content byte-for-byte through the MLS ratchet"
    );
    assert!(
        verified,
        "secure LXMF signature verified (source in path_table)"
    );
    // `PKT-F12-mtu-policy`: a short body must stay single-packet —
    // otherwise step 8 below would prove not the transport choice but 'all via Resource'.
    assert!(
        rhash.is_none(),
        "a short body travels as a single packet, not as a Resource"
    );

    // 7. PQ-BODY-1 P1a parity: a secure message with ttl+reply arrives byte-equal —
    // the same `build_with_attachments` as opportunistic ⇒ a symmetric wire
    // (the receive side parses ttl/reply without changes).
    let parity_content = b"secure ttl+reply body";
    cmd_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-parity".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: parity_content.to_vec(),
            ttl_secs: Some(60),
            reply_to: None,
            reply_quote: Some("quoted".to_string()),
            image: None,
            files: Vec::new(),
        })
        .await
        .unwrap();
    let parity_got = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Lxmf { content, .. }) => break content,
                Some(_) => continue,
                None => panic!("bob coll closed (parity)"),
            }
        }
    };
    let pc = tokio::time::timeout(Duration::from_secs(15), parity_got)
        .await
        .expect("bob LxmfReceived (parity ttl+reply)");
    assert_eq!(pc, parity_content, "P1a: ttl+reply secure body byte-equal");

    // 8. `PKT-F12-mtu-policy`, REVERSE direction — **deliberately goes first.**
    // Bob (the Link's responder) sends a long body to Alice (the initiator). The receiving
    // side needs a Resource context, and the ratchet Link's initiator never
    // set one up at all: the symmetry 'a peer may send a Resource' held on the
    // responder and on the PQ Link, but not here — an incoming ADV would be dropped
    // silently.
    //
    // The order is load-bearing: if Alice sent the long body first, she would create
    // the context herself (the sender does it on the way), and the missing symmetry
    // would stop being visible — the counterfactual was checked: with the reverse order of steps,
    // the fix could be removed and the test would still pass.
    let back_content = vec![b'R'; 4096];
    cmd_b_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-long-back".to_string(),
            recipient_hash: alice_dest_hash,
            title: Vec::new(),
            content: back_content.clone(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
        })
        .await
        .unwrap();
    let back_got = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::LxmfReceived {
                    content,
                    resource_rhash_hex,
                    ..
                }) => break (content, resource_rhash_hex),
                Some(_) => continue,
                None => panic!("alice events closed (the reverse long body)"),
            }
        }
    };
    let (back_rx, back_rhash) = tokio::time::timeout(Duration::from_secs(30), back_got)
        .await
        .expect("alice LxmfReceived (long body from the responder)");
    assert_eq!(
        back_rx, back_content,
        "PKT-F12-mtu-policy: the reverse long body is byte-equal"
    );
    assert!(
        back_rhash.is_some(),
        "PKT-F12-mtu-policy: the reverse long body also travels as a Resource"
    );

    // 9. Forward direction: **a long body is NO LONGER a verdict.** Previously this
    // step recorded `Failed{too large}` — the `SECURE_BODY_LXMF_MAX` gate was
    // a refusal. Now it selects the TRANSPORT: the body travels as a Resource over the
    // same secure Link.
    //
    // The crypto class is checked not on trust: Bob gets the body only if it decrypted the
    // MLS ciphertext with its session (the Resource carries `0xC5||ver||ct`, not an open
    // LXMF). Delivered byte-equal ⇒ the long text travels NO weaker than the
    // short one.
    //
    // `resource_rhash_hex = Some` is the only external transport discriminator:
    // on loopback TCP an outgrown single-packet would also arrive, so the bare fact of
    // delivery proves nothing.
    let long_content = vec![b'L'; 4096]; // >> SECURE_BODY_LXMF_MAX (268)
    cmd_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-long".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: long_content.clone(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
        })
        .await
        .unwrap();
    let long_got = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Lxmf { content, rhash, .. }) => break (content, rhash),
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("late SecureFailed: {reason}")
                }
                Some(_) => continue,
                None => panic!("bob coll closed (long body)"),
            }
        }
    };
    let (long_rx, long_rhash) = tokio::time::timeout(Duration::from_secs(30), long_got)
        .await
        .expect("bob LxmfReceived (long body via Resource over the secure Link)");
    assert_eq!(
        long_rx, long_content,
        "PKT-F12-mtu-policy: the long body is byte-equal through MLS+Resource"
    );
    assert!(
        long_rhash.is_some(),
        "PKT-F12-mtu-policy: the long body must travel as a Resource, \
         not as an oversized single packet"
    );
    // The sender must not see a refusal — the old `Failed{too large}` is removed.
    let long_receipt = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt { send_id, status }) if send_id == "secure-long" => {
                    break status
                }
                Some(_) => continue,
                None => panic!("alice events closed (long body)"),
            }
        }
    };
    let status = tokio::time::timeout(Duration::from_secs(15), long_receipt)
        .await
        .expect("alice SendReceipt for secure-long");
    assert!(
        !matches!(status, SendStatus::Failed { .. }),
        "PKT-F12-mtu-policy: the long body is no longer Failed, got {status:?}"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}

/// A-S4c2-miss-resume: `EstablishSecureSession` is called when the path to the peer
/// is NOT yet known (MISS at t=0 — alice's `path_table` is empty until the first announce).
/// Previously this gave an instant `SecureSessionFailed{no path}`; now the node
/// sends a PathRequest, puts dest into `pending_secure_establish` and **resumes**
/// the establish on `AnnounceReceived`. Both sides must reach
/// `SecureSessionEstablished` (the HIT path is covered by the sibling test above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_session_2node_miss_then_resume() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("miss-b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(32);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::SecureSessionEstablished { dest_hash, role } => {
                    let _ = b_tx
                        .send(BMsg::SecureEstablished {
                            dest: dest_hash,
                            role,
                        })
                        .await;
                }
                NodeEvent::SecureSessionFailed { dest_hash, reason } => {
                    let _ = b_tx
                        .send(BMsg::SecureFailed {
                            _dest: dest_hash,
                            reason,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let store_a = Store::open(tmp_db("miss-a"), None).unwrap();
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // MISS: establish IMMEDIATELY — alice's path_table is empty at t=0 (before the first
    // announce from bob). The node sends a PathRequest and sets pending_secure_establish;
    // the resume fires on AnnounceReceived(bob).
    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    // node-A → Established (via MISS→PathRequest→announce(bob)→resume).
    let alice_established = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SecureSessionEstablished { dest_hash, role })
                    if dest_hash == bob_dest_hash =>
                {
                    assert_eq!(role, LinkRole::Initiator, "alice = Initiator");
                    break;
                }
                Some(NodeEvent::SecureSessionFailed { reason, .. }) => {
                    panic!("alice SecureSessionFailed: {reason}");
                }
                Some(_) => continue,
                None => panic!("alice events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), alice_established)
        .await
        .expect("alice SecureSessionEstablished via MISS-resume");

    // node-B → Established (Responder, peer=alice).
    let bob_established = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::SecureEstablished { dest, role }) => {
                    assert_eq!(dest, alice_dest_hash, "bob sees alice as a peer");
                    assert_eq!(role, LinkRole::Responder, "bob = Responder");
                    break;
                }
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("bob SecureSessionFailed: {reason}");
                }
                Some(_) => continue,
                None => panic!("bob coll closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), bob_established)
        .await
        .expect("bob SecureSessionEstablished");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}

/// PQ-BODY-1 P1b load-bearing gate: **the default flip** — an ordinary
/// `NodeCommand::SendLxmf` (NOT `SendLxmfSecure`, `channel_id_hex==None`, WITHOUT a
/// preliminary `EstablishSecureSession`) for a 1-1 dest is routed through
/// secure MLS: node_loop auto-establishes the Link and delivers the body over the
/// ratchet. We check: (a) the send ITSELF triggers
/// `SecureSessionEstablished` (auto-establish — previously only the explicit
/// `EstablishSecureSession` did this); (b) bob receives the body byte-equal (queue flush
/// on Established via `secure_flush_tick`). If the flip did not work —
/// the message would have gone opportunistically WITHOUT `SecureSessionEstablished`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_default_flip_1to1_auto_establish_and_deliver() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;
    let alice_dest_hash = alice_lxmf.hash;

    // --- node-B (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("flip-b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(32);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::SecureSessionEstablished { dest_hash, role } => {
                    let _ = b_tx
                        .send(BMsg::SecureEstablished {
                            dest: dest_hash,
                            role,
                        })
                        .await;
                }
                NodeEvent::LxmfReceived {
                    content,
                    verified,
                    resource_rhash_hex,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Lxmf {
                            content,
                            verified,
                            rhash: resource_rhash_hex,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let store_a = Store::open(tmp_db("flip-a"), None).unwrap();
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Path HIT (alice knows bob) — precondition for HIT auto-establish.
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("path HIT bob");

    // 2. Bob learns alice (identity-binding precond for the secure handshake).
    let saw_alice = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::AliceAnnounced) => break,
                Some(_) => continue,
                None => panic!("node-B collector is closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("alice's announce accepted by bob");

    // 3. FLIP: an ordinary SendLxmf (channel None) WITHOUT EstablishSecureSession.
    let body = b"default send goes secure now";
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "flip-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: body.to_vec(),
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

    // 4. The send ITSELF raised the secure session (the flip: previously an explicit
    //    EstablishSecureSession was needed). node-A sees Established as Initiator.
    let alice_established = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SecureSessionEstablished { dest_hash, role })
                    if dest_hash == bob_dest_hash =>
                {
                    assert_eq!(role, LinkRole::Initiator, "alice = Initiator");
                    break;
                }
                Some(NodeEvent::SecureSessionFailed { reason, .. }) => {
                    panic!("alice SecureSessionFailed: {reason}");
                }
                Some(_) => continue,
                None => panic!("alice events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), alice_established)
        .await
        .expect("auto-establish from SendLxmf (flip)");

    // 5. The body arrives byte-equal through the ratchet (queue flush on Established).
    let got = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Lxmf {
                    content, verified, ..
                }) => break (content, verified),
                Some(_) => continue,
                None => panic!("bob coll closed"),
            }
        }
    };
    let (content, verified) = tokio::time::timeout(Duration::from_secs(20), got)
        .await
        .expect("bob LxmfReceived (secure default path)");
    assert_eq!(
        content, body,
        "P1b: the 1-1 body is byte-equal through secure MLS"
    );
    assert!(verified, "P1b: secure LXMF signature verified");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
