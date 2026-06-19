//! A-S1 S5 — 2-node loopback integ-test для receive-side
//! restore-LR drift-detection.
//!
//! ## Scope (v1, advisor-санкц.)
//!
//! Тест **только receive-side detect через `state_fingerprint`-mismatch**.
//! Полный restart+resume (send-side `build_restore_link_request` initiator,
//! Match-fast-path, tie-breaker) = carry для S3c (см. STATUS §10.5). Здесь
//! проверяем: если responder получает `LinkRequest` с `restore_marker`,
//! где `epoch` совпадает с persisted MLS-state, но `fingerprint` повреждён,
//! то responder эмитит `NodeEvent::SessionDesyncDetected` для UI-prompt'а.
//!
//! ## Сценарий
//!
//! 1. Поднять node-B (responder) + node-A (initiator) поверх loopback-TCP.
//! 2. Дождаться mutual `AnnounceReceived` (path HIT обеих сторон).
//! 3. Alice инициирует `EstablishSecureSession{bob}`; обе стороны видят
//!    `SecureSessionEstablished` (save-before-emit инвариант доказан в
//!    `ratchet_session.rs:430-433` и `:493`).
//! 4. Cancel node-A; дождаться join_a finish → DB-файл Alice свободен.
//! 5. Открыть Alice's `Store` напрямую с диска, прочитать `mls_state[bob_dest]`,
//!    rebuild `Session::from_snapshot`, взять `state_fingerprint`.
//! 6. Создать `LinkRequest` с `restore_marker { epoch=real_epoch,
//!    fingerprint = real_fp XOR 0xFF[0] }` (corrupted) — broadcast'нуть его
//!    свежим `TcpClient` к B.
//! 7. Assert B эмитит `SessionDesyncDetected { peer_credential_pk = alice_dest,
//!    own_epoch = real_epoch, peer_epoch = real_epoch }` в течение таймаута.
//!
//! Силитель: B silent на wire (LP НЕ отправляется) — гарантировано
//! `node.rs:2102-2160` (silent-drop arm).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::LinkRole;
use min_node::link_initiator::build_restore_link_request;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_ratchet::{Session as RatchetSession, StateFingerprint};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-twonode-persist-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

#[derive(Debug)]
enum BMsg {
    AliceAnnounced,
    SecureEstablished {
        dest: [u8; 16],
        role: LinkRole,
    },
    SecureFailed {
        _dest: [u8; 16],
        reason: String,
    },
    Desync {
        peer_credential_pk: Vec<u8>,
        own_epoch: u64,
        peer_epoch: u64,
    },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_lr_with_bad_fingerprint_emits_session_desync_detected() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_id_hash = alice.public().hash();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    // Захватить long-term public до move bob в ctx_b — нужен для restore-LR.
    let bob_long_term_pub = bob.public().to_bytes();

    let alice_db = tmp_db("a");

    // --- node-B (responder, server) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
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
                NodeEvent::AnnounceReceived { identity_hash, .. }
                    if identity_hash == alice_id_hash =>
                {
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

    // 1. Alice ждёт path HIT к Bob.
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

    // 2. Bob ждёт announce от Alice (identity-binding precond).
    let saw_alice = async {
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::SecureEstablished { .. }) => {
                panic!("Established до EstablishSecureSession?")
            }
            Some(BMsg::SecureFailed { reason, .. }) => panic!("SecureFailed: {reason}"),
            Some(BMsg::Desync { .. }) => {
                panic!("Desync до Establish? фактически невозможен")
            }
            None => panic!("node-B коллектор закрыт"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("alice announce принят bob'ом");

    // 3. Alice инициирует secure session.
    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    // 4. Alice видит SecureSessionEstablished (Initiator role).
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

    // 4b. Bob видит SecureSessionEstablished (Responder role).
    let bob_established = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::SecureEstablished { dest, role }) => {
                    assert_eq!(dest, alice_dest_hash, "bob видит alice как peer");
                    assert_eq!(role, LinkRole::Responder, "bob = Responder");
                    break;
                }
                Some(BMsg::AliceAnnounced) => continue,
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("bob SecureSessionFailed: {reason}")
                }
                Some(BMsg::Desync { .. }) => {
                    panic!("Desync до Establish? фактически невозможен")
                }
                None => panic!("bob coll closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), bob_established)
        .await
        .expect("bob SecureSessionEstablished");

    // 5. Cancel node-A — освобождает alice's DB файл.
    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a)
        .await
        .expect("node-A join after cancel");

    // 6. Прочитать alice's mls_state[bob_dest] напрямую с диска,
    //    rebuild Session, взять state_fingerprint.
    let store_a_ro = Store::open(&alice_db, None).expect("reopen alice store");
    let row = store_a_ro
        .mls_state_load(&bob_dest_hash)
        .expect("mls_state_load")
        .expect("alice persisted session с bob после Established (save-before-emit)");
    let sess = RatchetSession::from_snapshot(&row.blob).expect("rebuild session");
    let real_fp = sess.state_fingerprint();
    drop(store_a_ro);

    // 7. Build corrupted restore-LR: epoch правильный, fingerprint XOR'нут.
    //    Same-epoch + divergent-fingerprint = drift-сигнал
    //    (link_restore.rs:114-118 → RestoreOutcome::DriftDetected).
    let mut bad_fingerprint = [0u8; 16];
    bad_fingerprint.copy_from_slice(&real_fp.fingerprint);
    bad_fingerprint[0] ^= 0xFF;
    let corrupted = StateFingerprint {
        epoch: real_fp.epoch,
        fingerprint: bad_fingerprint,
    };
    // Dest = bob's lxmf destination hash, responder long-term = bob's identity.
    let built = build_restore_link_request(bob_dest_hash, bob_long_term_pub, corrupted);

    // 8. Открыть свежий TCP-клиент к Bob, отправить broken restore-LR.
    //    (alice's old client помер вместе с join_a.)
    let fake_client = connect_persistent(&bob_addr, None)
        .await
        .expect("fake-initiator connect");
    let sender = fake_client.sender();
    sender
        .send(built.lr.to_bytes())
        .await
        .expect("send restore-LR");

    // 9. Assert: bob эмитит SessionDesyncDetected с правильными полями.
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
                    panic!("неожиданный SecureFailed: {reason}")
                }
                None => panic!("bob coll closed до Desync"),
            }
        }
    };
    let (cred_pk, own_epoch, peer_epoch) = tokio::time::timeout(Duration::from_secs(15), desync)
        .await
        .expect("bob SessionDesyncDetected");

    assert_eq!(
        cred_pk,
        alice_dest_hash.to_vec(),
        "peer_credential_pk = alice's dest_hash (ratchet_session ключует mls_state по peer_dest)",
    );
    assert_eq!(
        own_epoch, real_fp.epoch,
        "own_epoch = реальный epoch persisted MLS-state'а bob'а"
    );
    assert_eq!(
        peer_epoch, real_fp.epoch,
        "peer_epoch = epoch из corrupted-marker'а (= real_fp.epoch by construction)",
    );

    // Shutdown.
    drop(fake_client);
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
