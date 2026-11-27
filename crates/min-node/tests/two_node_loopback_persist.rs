// SPDX-License-Identifier: Apache-2.0
//! A-S1 S5 — 2-node loopback integ test for the receive-side handling of
//! restore-LR with a foreign `restore_marker`.
//!
//! ## What is checked, and why this is exactly the opposite of the former behaviour
//!
//! This test was written as a drift-detection check: the responder, on receiving
//! a `LinkRequest` with `restore_marker { epoch = ours, fingerprint = corrupted }`,
//! emitted `NodeEvent::SessionDesyncDetected` for the UI prompt.
//!
//! A-S1-RESTORE-SCAN-PREAUTH: the test scenario is itself the exploit. The 'initiator'
//! here is a fresh TCP client that proved NOTHING: it is not a participant in the
//! session, it has no Alice keys, it merely sent 24 bytes. A `LinkRequest`
//! in principle carries no long-term identity of the initiator
//! (`link/initiator.rs` puts a fresh `PrivateIdentity::generate()` into both key fields),
//! and `epoch` is a small integer, guessable by brute force. The former behaviour meant that
//! any neighbour on the interface raises a dialog for the user, 'the session with Alice
//! diverged', and `ResetRatchet` from this dialog tears down a session that is fine.
//! That is, a HEALTHY session.
//!
//! Therefore the test now asserts the opposite: B raises nothing in the UI (no
//! event) and keeps its session. On the wire B no longer stays silent: since
//! TASK-469 it answers with a refusal LP, the answer any vanilla LR gets plus
//! "no resume" (`link::restore` module docs); this test does not read the wire.
//!
//! ## Scenario
//!
//! 1. Bring up node-B (responder) + node-A (initiator) over loopback TCP.
//! 2. Wait for a mutual `AnnounceReceived` (path HIT on both sides).
//! 3. Alice initiates `EstablishSecureSession{bob}`; both sides see
//!    `SecureSessionEstablished` (the save-before-emit invariant is proven in
//!    `ratchet_session.rs:430-433` and `:493`).
//! 4. Cancel node-A; wait for join_a to finish → Alice's DB file is free.
//! 5. Open Alice's `Store` directly from disk, read `mls_state[bob_dest]`,
//!    rebuild `Session::from_snapshot`, take `state_fingerprint`.
//! 6. Create a `LinkRequest` with `restore_marker { epoch=real_epoch,
//!    fingerprint = real_fp XOR 0xFF[0] }` — broadcast it via a fresh
//!    `TcpClient` to B.
//! 7. Assert: B does NOT emit `SessionDesyncDetected`, and B keeps the healthy
//!    persisted session with Alice (nobody nudged it to delete).

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::LinkRole;
use min_node::link::initiator::build_restore_link_request;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_ratchet::{Session as RatchetSession, StateFingerprint};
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

#[derive(Debug)]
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
    Desync {
        peer_credential_pk: Vec<u8>,
        own_epoch: u64,
        peer_epoch: u64,
    },
}

/// Messages of the node-B collector for the happy-resume test (S3c). A separate enum
/// from [`BMsg`] — extending the shared one would break the exhaustive match of the drift test.
#[derive(Debug)]
enum B2Msg {
    AliceAnnounced,
    SecureEstablished {
        dest: [u8; ADDRESS_LEN],
        role: LinkRole,
    },
    SecureFailed {
        reason: String,
    },
    LxmfGot {
        content: Vec<u8>,
        verified: bool,
    },
}

/// A-S1 S3c (S5 happy path): restart node-A → re-establish via restore-LR →
/// both sides resume the persisted session WITHOUT BUNDLE, then a secure app message
/// passes through the resumed ratchet.
///
/// ## Scenario
/// 1. Establish A↔B (vanilla BUNDLE) — both see `SecureSessionEstablished`,
///    persist `mls_state`.
/// 2. Cancel node-A, wait for join → Alice's DB is free; persisted session alive.
/// 3. **Restart** node-A: fresh client + `Store::open(same alice_db)`.
/// 4. Re-announce → Alice again sees path HIT bob, bob again gets alice-announce.
/// 5. `EstablishSecureSession{bob}` again → now restore mode (the store keeps the
///    session) → restore-LR.
/// 6. Assert both sides `SecureSessionEstablished` **within < RATCHET_LINK_
///    TTL** (resume is near-instant; vanilla fallback would take > 10s ⇒ tight timeout
///    = proof of the resume path, not timeout→BUNDLE).
/// 7. `SendLxmfSecure` Alice→Bob → bob `LxmfReceived` byte-equal + verified ⇒
///    the resumed MLS ratchet encrypts/decrypts correctly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_then_restore_lr_resumes_session_no_bundle() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    // PrivateIdentity is not Clone — we capture the private bytes to recreate
    // the same identity for node-A after the restart (mirrors loading .identity from disk).
    let alice_priv: [u8; 64] = *alice.private_bytes();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    let alice_db = tmp_db("a-resume");

    // --- node-B (responder, server) — lives for the whole test ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b-resume"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<B2Msg>(64);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(B2Msg::AliceAnnounced).await;
                }
                NodeEvent::SecureSessionEstablished { dest_hash, role } => {
                    let _ = b_tx
                        .send(B2Msg::SecureEstablished {
                            dest: dest_hash,
                            role,
                        })
                        .await;
                }
                NodeEvent::SecureSessionFailed { reason, .. } => {
                    let _ = b_tx.send(B2Msg::SecureFailed { reason }).await;
                }
                NodeEvent::LxmfReceived {
                    content, verified, ..
                } => {
                    let _ = b_tx.send(B2Msg::LxmfGot { content, verified }).await;
                }
                _ => {}
            }
        }
    });

    // Helper: wait from node-A for the SecureSessionEstablished{bob, Initiator} event.
    async fn wait_alice_established(
        rx: &mut mpsc::Receiver<NodeEvent>,
        bob_dest_hash: [u8; ADDRESS_LEN],
    ) {
        loop {
            match rx.recv().await {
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
    }
    async fn wait_alice_path_hit(
        rx: &mut mpsc::Receiver<NodeEvent>,
        bob_dest_hash: [u8; ADDRESS_LEN],
    ) {
        loop {
            match rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed"),
            }
        }
    }
    async fn wait_bob_established(
        rx: &mut mpsc::Receiver<B2Msg>,
        alice_dest_hash: [u8; ADDRESS_LEN],
    ) {
        loop {
            match rx.recv().await {
                Some(B2Msg::SecureEstablished { dest, role }) => {
                    assert_eq!(dest, alice_dest_hash, "bob sees alice");
                    assert_eq!(role, LinkRole::Responder, "bob = Responder");
                    break;
                }
                Some(B2Msg::AliceAnnounced) => continue,
                Some(B2Msg::SecureFailed { reason }) => panic!("bob SecureFailed: {reason}"),
                Some(B2Msg::LxmfGot { .. }) => continue,
                None => panic!("bob coll closed"),
            }
        }
    }

    // ===== Phase 1: initial establish (vanilla BUNDLE) =====
    let alice_client = connect_persistent(&bob_addr, None)
        .await
        .expect("alice connect #1");
    let store_a = Store::open(&alice_db, None).unwrap();
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf.clone(),
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(alice_client, ctx_a).await });

    tokio::time::timeout(
        Duration::from_secs(15),
        wait_alice_path_hit(&mut eva_rx, bob_dest_hash),
    )
    .await
    .expect("path HIT bob #1");
    // Bob must know alice (identity-binding precondition for verify).
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match b_rx.recv().await {
                Some(B2Msg::AliceAnnounced) => break,
                Some(_) => continue,
                None => panic!("bob coll closed"),
            }
        }
    })
    .await
    .expect("bob saw alice announce #1");

    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_alice_established(&mut eva_rx, bob_dest_hash),
    )
    .await
    .expect("alice Established #1 (vanilla)");
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_bob_established(&mut b_rx, alice_dest_hash),
    )
    .await
    .expect("bob Established #1 (vanilla)");

    // ===== Phase 2: cancel node-A (the persisted session stays on disk) =====
    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a)
        .await
        .expect("node-A join after cancel");
    // Sanity: alice's persisted session with bob exists on disk.
    {
        let ro = Store::open(&alice_db, None).expect("reopen alice");
        assert!(
            ro.mls_state_load(&bob_dest_hash).unwrap().is_some(),
            "alice persisted session with bob after Established #1"
        );
    }

    // ===== Phase 3: RESTART node-A on the same store → restore mode =====
    let alice_client2 = connect_persistent(&bob_addr, None)
        .await
        .expect("alice connect #2 (restart)");
    let store_a2 = Store::open(&alice_db, None).unwrap();
    let cancel_a2 = CancellationToken::new();
    let (eva_tx2, mut eva_rx2) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx2, cmd_rx2) = mpsc::channel::<NodeCommand>(16);
    let ctx_a2 = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: PrivateIdentity::from_private_bytes(&alice_priv),
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a2,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx2)),
        shutdown: Some(cancel_a2.clone()),
        commands: Some(cmd_rx2),
    };
    let join_a2 = tokio::spawn(async move { node_loop(alice_client2, ctx_a2).await });

    tokio::time::timeout(
        Duration::from_secs(15),
        wait_alice_path_hit(&mut eva_rx2, bob_dest_hash),
    )
    .await
    .expect("path HIT bob #2 (restart)");

    cmd_tx2
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    // Tight timeout: resume = near-instant (one LR/LP round-trip). If the
    // restore did NOT match, the initiator would wait RATCHET_LINK_TTL (10s) and only
    // then fall back to vanilla → Established would arrive > 10s. A 9s window ⇒
    // passing proves the resume path (S3c), not timeout→BUNDLE.
    tokio::time::timeout(
        Duration::from_secs(9),
        wait_alice_established(&mut eva_rx2, bob_dest_hash),
    )
    .await
    .expect("alice Established #2 via RESUME (<9s ⇒ not vanilla fallback)");
    tokio::time::timeout(
        Duration::from_secs(9),
        wait_bob_established(&mut b_rx, alice_dest_hash),
    )
    .await
    .expect("bob Established #2 via RESUME");

    // ===== Phase 4: secure app message through the resumed ratchet =====
    let secure_content = b"resumed-session message";
    cmd_tx2
        .send(NodeCommand::SendLxmfSecure {
            send_id: "resume-secure-1".to_string(),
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

    let got = async {
        loop {
            match b_rx.recv().await {
                Some(B2Msg::LxmfGot { content, verified }) => break (content, verified),
                Some(B2Msg::SecureFailed { reason }) => panic!("unexpected SecureFailed: {reason}"),
                Some(_) => continue,
                None => panic!("bob collector closed before LxmfReceived"),
            }
        }
    };
    let (content, verified) = tokio::time::timeout(Duration::from_secs(15), got)
        .await
        .expect("bob LxmfReceived (resumed secure path)");
    assert_eq!(
        content, secure_content,
        "secure LXMF byte-equal through the resumed MLS ratchet"
    );
    assert!(
        verified,
        "secure LXMF signature verified (alice in path_table)"
    );

    // Shutdown.
    cancel_a2.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a2).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthenticated_restore_lr_stays_silent_on_wire_and_in_ui() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    // Capture the long-term public key before moving bob into ctx_b — needed for restore-LR.
    let bob_long_term_pub = bob.public().to_bytes();

    let alice_db = tmp_db("a");
    let bob_db = tmp_db("b");

    // --- node-B (responder, server) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(&bob_db, None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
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
                NodeEvent::SessionDesyncDetected {
                    peer_credential_pk,
                    own_epoch,
                    peer_epoch,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Desync {
                            peer_credential_pk,
                            own_epoch,
                            peer_epoch,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (initiator, client) ---
    let alice_client = connect_persistent(&bob_addr, None)
        .await
        .expect("alice connect");
    let store_a = Store::open(&alice_db, None).unwrap();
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
    let join_a = tokio::spawn(async move { node_loop(alice_client, ctx_a).await });

    // 1. Alice waits for path HIT to Bob.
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

    // 2. Bob waits for an announce from Alice (identity-binding precondition).
    let saw_alice = async {
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::SecureEstablished { .. }) => {
                panic!("Established before EstablishSecureSession?")
            }
            Some(BMsg::SecureFailed { reason, .. }) => panic!("SecureFailed: {reason}"),
            Some(BMsg::Desync { .. }) => {
                panic!("Desync before Establish? practically impossible")
            }
            None => panic!("node-B collector closed"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("alice announce accepted by bob");

    // 3. Alice initiates a secure session.
    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    // 4. Alice sees SecureSessionEstablished (Initiator role).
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

    // 4b. Bob sees SecureSessionEstablished (Responder role).
    let bob_established = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::SecureEstablished { dest, role }) => {
                    assert_eq!(dest, alice_dest_hash, "bob sees alice as a peer");
                    assert_eq!(role, LinkRole::Responder, "bob = Responder");
                    break;
                }
                Some(BMsg::AliceAnnounced) => continue,
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("bob SecureSessionFailed: {reason}")
                }
                Some(BMsg::Desync { .. }) => {
                    panic!("Desync before Establish? practically impossible")
                }
                None => panic!("bob coll closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), bob_established)
        .await
        .expect("bob SecureSessionEstablished");

    // 5. Cancel node-A — frees alice's DB file.
    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a)
        .await
        .expect("node-A join after cancel");

    // 6. Read alice's mls_state[bob_dest] directly from disk,
    //    rebuild Session, take state_fingerprint.
    let store_a_ro = Store::open(&alice_db, None).expect("reopen alice store");
    let row = store_a_ro
        .mls_state_load(&bob_dest_hash)
        .expect("mls_state_load")
        .expect("alice persisted session with bob after Established (save-before-emit)");
    let sess = RatchetSession::from_snapshot(&row.blob).expect("rebuild session");
    let real_fp = sess.state_fingerprint();
    drop(store_a_ro);

    // 7. Build a corrupted restore-LR: epoch correct, fingerprint XOR'ed.
    //    Exactly what a stranger would forge: the epoch is enumerable, the fingerprint
    //    is not guessable — so there is no proof and no signal should appear.
    let mut bad_fingerprint = [0u8; 16];
    bad_fingerprint.copy_from_slice(&real_fp.fingerprint);
    bad_fingerprint[0] ^= 0xFF;
    let corrupted = StateFingerprint {
        epoch: real_fp.epoch,
        fingerprint: bad_fingerprint,
    };
    // Dest = bob's lxmf destination hash, responder long-term = bob's identity.
    let built = build_restore_link_request(bob_dest_hash, bob_long_term_pub, corrupted);

    // 8. Open a fresh TCP client to Bob, send the broken restore-LR.
    //    (alice's old client died together with join_a.)
    let fake_client = connect_persistent(&bob_addr, None)
        .await
        .expect("fake-initiator connect");
    let sender = fake_client.sender();
    sender
        .send(built.lr.to_bytes())
        .await
        .expect("send restore-LR");

    // 9. Assert: bob STAYS SILENT. We wait for a window clearly larger than the old path
    //    (there the event arrived right after parsing the LR) — and we catch Desync as
    //    a test failure, not as an expected result.
    let desync = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Desync {
                    peer_credential_pk,
                    own_epoch,
                    peer_epoch,
                }) => break (peer_credential_pk, own_epoch, peer_epoch),
                Some(BMsg::AliceAnnounced) => continue,
                Some(BMsg::SecureEstablished { .. }) => continue,
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("unexpected SecureFailed: {reason}")
                }
                None => break (Vec::new(), 0, 0),
            }
        }
    };
    if let Ok((cred_pk, own_epoch, peer_epoch)) =
        tokio::time::timeout(Duration::from_secs(5), desync).await
    {
        panic!(
            "an unauthenticated LR raised SessionDesyncDetected: peer={} own_epoch={}              peer_epoch={} — this is the path to ResetRatchet on top of a healthy session",
            hex::encode(&cred_pk),
            own_epoch,
            peer_epoch
        );
    }

    // Shut down node-B — frees its DB file for the check below.
    drop(fake_client);
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();

    // 10. And the session is in place: there is nothing to suggest to the user, nothing to delete.
    let store_b_ro = Store::open(&bob_db, None).expect("reopen bob store");
    let row = store_b_ro
        .mls_state_load(&alice_dest_hash)
        .expect("mls_state_load")
        .expect("bob still holds the persisted session with alice");
    let sess = RatchetSession::from_snapshot(&row.blob).expect("rebuild bob session");
    assert_eq!(
        sess.state_fingerprint().epoch,
        real_fp.epoch,
        "bob's state is not touched by a foreign marker"
    );
}
