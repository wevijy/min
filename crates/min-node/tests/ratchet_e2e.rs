//! A-S4c2 load-bearing gate: **secure session (PQXDH→MLS) через два
//! ПОЛНЫХ `node_loop` поверх РЕАЛЬНЫХ loopback-TCP сокетов.**
//!
//! Параллель `attachment_e2e.rs` (R4b-integ): `NodeCommand::EstablishSecureSession`
//! → direct-Link initiator → `LinkProof` → BUNDLE_REQUEST → RESPONSE_AND_KP
//! → WELCOME → обе стороны `NodeEvent::SecureSessionEstablished`.
//! Затем `NodeCommand::SendLxmfSecure` → wire app-message → node-B
//! `NodeEvent::LxmfReceived` **байт-в-байт**, node-A `SendStatus::Sending`.
//! НЕ имитировано — настоящий TCP+HDLC+DataPacket+Link-handshake+MLS-ratchet
//! через живой `select!`.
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

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ratchet-e2e-{tag}-{}-{}",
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
        /// `PKT-F12-mtu-policy`: `Some` ⇒ тело приехало Resource'ом. Это
        /// единственный различитель транспорта, видимый снаружи: по одному
        /// факту доставки на loopback-TCP пути не отличить (TCP несёт и
        /// переросший пакет целиком).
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
    // `PKT-F12-mtu-policy` шаг 9: Bob тоже должен уметь ОТПРАВИТЬ длинное
    // тело — обратное направление проверяет другую половину проводки
    // (Resource-контекст на стороне инициатора Link'а).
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

    // 1. Wait для path HIT (alice знает bob).
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events закрылся"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("path HIT bob");

    // 2. Wait для bob узнаёт alice (identity-binding precond).
    let saw_alice = async {
        // Никаких loop'ов — первое сообщение должно быть AliceAnnounced.
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::SecureEstablished { .. }) => {
                panic!("Established до EstablishSecureSession?")
            }
            Some(BMsg::SecureFailed { reason, .. }) => panic!("SecureFailed: {reason}"),
            Some(BMsg::Lxmf { .. }) => panic!("LXMF до establish?"),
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

    // 4. Обе стороны должны видеть SecureSessionEstablished.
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
                    assert_eq!(dest, alice_dest_hash, "bob видит alice как peer");
                    assert_eq!(role, LinkRole::Responder, "bob = Responder");
                    break;
                }
                Some(BMsg::SecureFailed { reason, .. }) => {
                    panic!("bob SecureSessionFailed: {reason}");
                }
                Some(BMsg::AliceAnnounced) => continue, // дренаж периодических announce
                Some(BMsg::Lxmf { .. }) => panic!("LXMF до establish?"),
                None => panic!("bob coll closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), bob_established)
        .await
        .expect("bob SecureSessionEstablished");

    // 5. Alice шлёт secure LXMF.
    let secure_content = b"hello from secure session";
    cmd_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-1".to_string(),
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

    // 6. Bob должен получить LxmfReceived с правильным content (byte-equal).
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
        "secure LXMF content байт-в-байт через MLS-ratchet"
    );
    assert!(
        verified,
        "secure LXMF подпись verified (source в path_table)"
    );
    // `PKT-F12-mtu-policy`: короткое тело обязано остаться на single-packet —
    // иначе шаг 8 ниже доказывал бы не выбор транспорта, а «всё через Resource».
    assert!(
        rhash.is_none(),
        "короткое тело идёт single-packet, не Resource'ом"
    );

    // 7. PQ-BODY-1 P1a parity: ttl+reply secure-сообщение доходит byte-equal —
    // тот же `build_with_attachments`, что opportunistic ⇒ симметричный wire
    // (receive-side парсит ttl/reply без изменений).
    let parity_content = b"secure ttl+reply body";
    cmd_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-parity".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: parity_content.to_vec(),
            ttl_secs: Some(60),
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

    // 8. `PKT-F12-mtu-policy`, ОБРАТНОЕ направление — **идёт первым намеренно.**
    // Bob (responder Link'а) шлёт длинное тело Alice (инициатору). Принимающей
    // стороне нужен Resource-контекст, а у инициатора ratchet-Link'а его не
    // заводили вовсе: симметрия «пир вправе прислать Resource» стояла у
    // responder'а и у PQ-Link'а, но не здесь — входящий ADV отбрасывался бы
    // молча.
    //
    // Порядок load-bearing: если сперва отправить длинное тело от Alice, она
    // заведёт себе контекст САМА (отправитель делает это по дороге), и
    // недостающая симметрия перестанет быть видна — контрфакт проверен, при
    // обратном порядке шагов правку можно снять, и тест всё равно проходит.
    let back_content = vec![b'R'; 4096];
    cmd_b_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-long-back".to_string(),
            recipient_hash: alice_dest_hash,
            title: Vec::new(),
            content: back_content.clone(),
            ttl_secs: None,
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
                None => panic!("alice events closed (обратное длинное тело)"),
            }
        }
    };
    let (back_rx, back_rhash) = tokio::time::timeout(Duration::from_secs(30), back_got)
        .await
        .expect("alice LxmfReceived (длинное тело от responder'а)");
    assert_eq!(
        back_rx, back_content,
        "PKT-F12-mtu-policy: обратное длинное тело byte-equal"
    );
    assert!(
        back_rhash.is_some(),
        "PKT-F12-mtu-policy: обратное длинное тело тоже едет Resource'ом"
    );

    // 9. Прямое направление: **длинное тело больше НЕ приговор.** Прежде этот
    // шаг фиксировал `Failed{too large}` — гейт `SECURE_BODY_LXMF_MAX` был
    // отказом. Теперь он выбирает ТРАНСПОРТ: тело едет Resource'ом поверх того
    // же secure-Link'а.
    //
    // Криптокласс проверяется не на слово: Bob получает тело только если
    // расшифровал MLS-шифротекст своей сессией (Resource везёт `0xC5||ver||ct`,
    // а не открытый LXMF). Дошло byte-equal ⇒ длинный текст едет НЕ слабее
    // короткого.
    //
    // `resource_rhash_hex = Some` — единственный внешний различитель
    // транспорта: на loopback-TCP переросший single-packet тоже дошёл бы,
    // так что сам факт доставки ничего не доказывает.
    let long_content = vec![b'L'; 4096]; // >> SECURE_BODY_LXMF_MAX (440)
    cmd_tx
        .send(NodeCommand::SendLxmfSecure {
            send_id: "secure-long".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: long_content.clone(),
            ttl_secs: None,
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
        .expect("bob LxmfReceived (длинное тело через Resource поверх secure-Link)");
    assert_eq!(
        long_rx, long_content,
        "PKT-F12-mtu-policy: длинное тело byte-equal через MLS+Resource"
    );
    assert!(
        long_rhash.is_some(),
        "PKT-F12-mtu-policy: длинное тело обязано ехать Resource'ом, \
         а не переросшим single-packet"
    );
    // Отправитель не должен видеть отказа — старый `Failed{too large}` снят.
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
        .expect("alice SendReceipt для secure-long");
    assert!(
        !matches!(status, SendStatus::Failed { .. }),
        "PKT-F12-mtu-policy: длинное тело больше не Failed, got {status:?}"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}

/// A-S4c2-miss-resume: `EstablishSecureSession` вызывается, когда path к peer
/// ещё НЕ известен (MISS на t=0 — `path_table` alice пуст до первого announce).
/// Прежде это давало мгновенный `SecureSessionFailed{no path}`; теперь нода
/// шлёт PathRequest, ставит dest в `pending_secure_establish` и **resume'ит**
/// establish на `AnnounceReceived`. Обе стороны должны прийти к
/// `SecureSessionEstablished` (HIT-путь покрыт sibling-тестом выше).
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

    // MISS: establish НЕМЕДЛЕННО — path_table alice пуст на t=0 (до первого
    // announce bob'а). Нода шлёт PathRequest и ставит pending_secure_establish;
    // resume сработает на AnnounceReceived(bob).
    cmd_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    // node-A → Established (через MISS→PathRequest→announce(bob)→resume).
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
                    assert_eq!(dest, alice_dest_hash, "bob видит alice как peer");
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

/// PQ-BODY-1 P1b load-bearing gate: **флип дефолта** — обычный
/// `NodeCommand::SendLxmf` (НЕ `SendLxmfSecure`, `channel_id_hex==None`, БЕЗ
/// предварительного `EstablishSecureSession`) для 1-1 dest'а роутится через
/// secure-MLS: node_loop авто-establish'ит Link и доставляет тело поверх
/// ratchet'а. Проверяем: (a) отправка САМА триггерит
/// `SecureSessionEstablished` (auto-establish — раньше это делал только явный
/// `EstablishSecureSession`); (b) bob получает тело byte-equal (флаш очереди
/// на Established через `secure_flush_tick`). Если бы флип не работал —
/// сообщение ушло бы opportunistic'ом БЕЗ `SecureSessionEstablished`.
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

    // 1. Path HIT (alice знает bob) — precond для HIT auto-establish.
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events закрылся"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("path HIT bob");

    // 2. Bob узнаёт alice (identity-binding precond для secure handshake).
    let saw_alice = async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::AliceAnnounced) => break,
                Some(_) => continue,
                None => panic!("node-B коллектор закрыт"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("alice announce принят bob'ом");

    // 3. ФЛИП: обычный SendLxmf (channel None) БЕЗ EstablishSecureSession.
    let body = b"default send goes secure now";
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "flip-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: body.to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // 4. Отправка САМА подняла secure session (флип: раньше нужен был явный
    //    EstablishSecureSession). node-A видит Established как Initiator.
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
        .expect("auto-establish от SendLxmf (флип)");

    // 5. Тело доходит byte-equal через ratchet (флаш очереди на Established).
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
    assert_eq!(content, body, "P1b: тело 1-1 byte-equal через secure-MLS");
    assert!(verified, "P1b: secure LXMF подпись verified");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
