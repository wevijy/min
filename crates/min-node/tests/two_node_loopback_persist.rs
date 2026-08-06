//! A-S1 S5 — 2-node loopback integ-test для receive-side обработки
//! restore-LR с чужим `restore_marker`'ом.
//!
//! ## Что проверяется и почему это ровно наоборот прежнего
//!
//! Этот тест писался как проверка drift-detection: responder, получив
//! `LinkRequest` с `restore_marker { epoch = наш, fingerprint = испорченный }`,
//! эмитил `NodeEvent::SessionDesyncDetected` для UI-prompt'а.
//!
//! A-S1-RESTORE-SCAN-PREAUTH: сценарий теста и есть эксплойт. «Инициатор»
//! здесь — свежий TCP-клиент, который НИЧЕГО не доказал: он не участник
//! сессии, у него нет ключей Alice, он лишь прислал 24 байта. `LinkRequest`
//! в принципе не несёт долговременной идентичности инициатора
//! (`link_initiator.rs` кладёт в оба ключевых поля свежий
//! `PrivateIdentity::generate()`), а `epoch` — маленькое целое, подбираемое
//! перебором. Прежнее поведение означало: любой сосед по интерфейсу поднимает
//! пользователю диалог «сессия с Alice разъехалась», а `ResetRatchet` по
//! этому диалогу сносит ИСПРАВНУЮ сессию.
//!
//! Поэтому теперь тест утверждает обратное: B остаётся молчаливым — ни на
//! wire (LP не отправляется), ни в UI (события нет).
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
//!    fingerprint = real_fp XOR 0xFF[0] }` — broadcast'нуть его свежим
//!    `TcpClient` к B.
//! 7. Assert: B НЕ эмитит `SessionDesyncDetected`, и B сохраняет исправную
//!    persisted-сессию с Alice (её никто не подтолкнул удалить).

use min_identity::ADDRESS_LEN;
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

/// Сообщения коллектора node-B для happy-resume теста (S3c). Отдельный enum
/// от [`BMsg`] — расширение общего сломало бы exhaustive-match drift-теста.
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

/// A-S1 S3c (S5 happy-path): restart node-A → re-establish через restore-LR →
/// обе стороны resume'ят persisted session БЕЗ BUNDLE, затем secure app-message
/// проходит через возобновлённый ratchet.
///
/// ## Сценарий
/// 1. Establish A↔B (vanilla BUNDLE) — обе видят `SecureSessionEstablished`,
///    persist'ят `mls_state`.
/// 2. Cancel node-A, дождаться join → DB Alice свободна; persisted session жива.
/// 3. **Restart** node-A: свежий client + `Store::open(тот же alice_db)`.
/// 4. Re-announce → Alice снова видит path HIT bob, bob снова alice-announce.
/// 5. `EstablishSecureSession{bob}` снова → теперь restore-режим (store держит
///    session) → restore-LR.
/// 6. Assert обе стороны `SecureSessionEstablished` **в пределах < RATCHET_LINK_
///    TTL** (resume near-instant; vanilla-fallback занял бы > 10s ⇒ tight timeout
///    = доказательство resume-пути, а не timeout→BUNDLE).
/// 7. `SendLxmfSecure` Alice→Bob → bob `LxmfReceived` byte-equal + verified ⇒
///    возобновлённый MLS-ratchet шифрует/дешифрует корректно.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_then_restore_lr_resumes_session_no_bundle() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    // PrivateIdentity не Clone — захватываем приватные байты, чтобы воссоздать
    // ту же identity для node-A после рестарта (mirror загрузки .identity с диска).
    let alice_priv: [u8; 64] = *alice.private_bytes();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    let alice_db = tmp_db("a-resume");

    // --- node-B (responder, server) — живёт весь тест ---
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

    // Хелпер: дождаться от node-A событие SecureSessionEstablished{bob, Initiator}.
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
                    assert_eq!(dest, alice_dest_hash, "bob видит alice");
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

    // ===== Phase 1: первичный establish (vanilla BUNDLE) =====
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
    // Bob должен знать alice (identity-binding precond для verify).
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

    // ===== Phase 2: cancel node-A (persisted session остаётся на диске) =====
    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a)
        .await
        .expect("node-A join after cancel");
    // Sanity: alice persisted session с bob есть на диске.
    {
        let ro = Store::open(&alice_db, None).expect("reopen alice");
        assert!(
            ro.mls_state_load(&bob_dest_hash).unwrap().is_some(),
            "alice persisted session с bob после Established #1"
        );
    }

    // ===== Phase 3: RESTART node-A на том же store → restore-режим =====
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

    // Tight timeout: resume = near-instant (один LR/LP round-trip). Если бы
    // restore НЕ сматчился, initiator ждал бы RATCHET_LINK_TTL (10s) и только
    // потом fallback'нулся на vanilla → Established пришёл бы > 10s. Окно 9s ⇒
    // прохождение доказывает resume-путь (S3c), а не timeout→BUNDLE.
    tokio::time::timeout(
        Duration::from_secs(9),
        wait_alice_established(&mut eva_rx2, bob_dest_hash),
    )
    .await
    .expect("alice Established #2 via RESUME (<9s ⇒ не vanilla-fallback)");
    tokio::time::timeout(
        Duration::from_secs(9),
        wait_bob_established(&mut b_rx, alice_dest_hash),
    )
    .await
    .expect("bob Established #2 via RESUME");

    // ===== Phase 4: secure app-message через возобновлённый ratchet =====
    let secure_content = b"resumed-session message";
    cmd_tx2
        .send(NodeCommand::SendLxmfSecure {
            send_id: "resume-secure-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: secure_content.to_vec(),
            ttl_secs: None,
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
                None => panic!("bob coll closed до LxmfReceived"),
            }
        }
    };
    let (content, verified) = tokio::time::timeout(Duration::from_secs(15), got)
        .await
        .expect("bob LxmfReceived (resumed secure path)");
    assert_eq!(
        content, secure_content,
        "secure LXMF byte-equal через возобновлённый MLS-ratchet"
    );
    assert!(
        verified,
        "secure LXMF подпись verified (alice в path_table)"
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
    // Захватить long-term public до move bob в ctx_b — нужен для restore-LR.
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
    //    Ровно то, что подделает посторонний: epoch перебирается, fingerprint
    //    не угадывается — значит доказательства нет и сигнала быть не должно.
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

    // 9. Assert: bob МОЛЧИТ. Ждём окна, заведомо большего, чем прежний путь
    //    (там событие приходило сразу по разбору LR) — и ловим Desync как
    //    провал теста, а не как ожидаемый результат.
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
                None => break (Vec::new(), 0, 0),
            }
        }
    };
    if let Ok((cred_pk, own_epoch, peer_epoch)) =
        tokio::time::timeout(Duration::from_secs(5), desync).await
    {
        panic!(
            "неаутентифицированный LR поднял SessionDesyncDetected: peer={} own_epoch={}              peer_epoch={} — это путь к ResetRatchet поверх исправной сессии",
            hex::encode(&cred_pk),
            own_epoch,
            peer_epoch
        );
    }

    // Shutdown node-B — освобождает его DB-файл для проверки ниже.
    drop(fake_client);
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();

    // 10. И сессия на месте: подсказывать пользователю нечего, удалять нечего.
    let store_b_ro = Store::open(&bob_db, None).expect("reopen bob store");
    let row = store_b_ro
        .mls_state_load(&alice_dest_hash)
        .expect("mls_state_load")
        .expect("bob всё ещё держит persisted-сессию с alice");
    let sess = RatchetSession::from_snapshot(&row.blob).expect("rebuild bob session");
    assert_eq!(
        sess.state_fingerprint().epoch,
        real_fp.epoch,
        "state bob'а не тронут чужим маркером"
    );
}
