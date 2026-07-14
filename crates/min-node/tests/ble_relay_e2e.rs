//! Шаг 6 S6a relay-механизм + **SIM-FIND-1 multi-hop secure 1-1**: релей
//! (BLE+Wi-Fi dual-transport) форвардит announce/path кросс-iface (взаимное
//! path-обучение A↔C через B), И **после SIM-FIND-1** форвардит также
//! LinkRequest/LinkProof (флуд, hops-guard) ⇒ secure-Link A↔C встаёт транзитом
//! через B, тело 1-1 доставляется **secure-MLS** (`verified=true`). Fail-closed
//! сохранён в СИЛЬНОЙ форме: тело приходит ТОЛЬКО secure (opportunistic-fallback
//! убран P1b) — никакой plaintext-утечки. Прямая 1-1 — `ratchet_e2e::
//! secure_default_flip_*`; simulator-покрытие multi-hop — `topology_sim::
//! line3_relay_delivers_end_to_end`.
//!
//! Топология (3 ПОЛНЫХ `node_loop`):
//!   A = MultiTransport[Iface::Ble]            (BLE-only, пир = B)
//!   B = MultiTransport[Iface::Ble, Iface::Server]  transport.mode=On
//!                                             (dual-transport RELAY)
//!   C = MultiTransport[Iface::Client → B]     (Wi-Fi/TCP-only)
//!
//! Эмулятор/железо НЕ нужны (S6b = физ-радио honest-boundary).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, mock_ble_pair, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ble-relay-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

fn fast_announce(relay: bool) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On; // B форвардит чужой трафик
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
    let a_hash = a_id.public().hash();
    let c_dest = c_lxmf.hash;

    // B = relay-нода: BLE (к A) + TCP-server (к C) одновременно.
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

    // 1. A узнаёт path к C — C-announce должен прийти РЕЛЕЕМ через B
    //    по BLE (доказывает Wi-Fi→BLE relay-направление).
    let saw_c = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_dest => break,
                Some(_) => continue,
                None => panic!("A events закрылся до C-announce (relay не дошёл)"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), saw_c)
        .await
        .expect("A должен узнать C через BLE-relay от B (Wi-Fi→BLE)");

    // 2. C узнаёт A (verify) — A-announce релеем через B по TCP
    //    (доказывает BLE→Wi-Fi relay-направление).
    let saw_a = async {
        loop {
            match evc_rx.recv().await {
                Some(NodeEvent::AnnounceReceived { identity_hash, .. })
                    if identity_hash == a_hash =>
                {
                    break
                }
                Some(_) => continue,
                None => panic!("C events закрылся до A-announce (relay не дошёл)"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), saw_a)
        .await
        .expect("C должен узнать A через TCP-relay от B (BLE→Wi-Fi)");

    // 3. A шлёт обычный 1-1 SendLxmf к C. После P1b это перехватывается
    //    secure-роутингом: A поднимает secure-Link к C. После SIM-FIND-1
    //    LinkRequest/LinkProof релеятся флудом через B (BLE↔TCP) ⇒ Link
    //    встаёт транзитом, MLS-handshake (BUNDLE поверх Data, тоже релеится)
    //    завершается, тело доставляется secure.
    let payload = b"relayed across bluetooth and wifi".to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "relay-1".to_string(),
            recipient_hash: c_dest,
            title: Vec::new(),
            content: payload.clone(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // 4. SIM-FIND-1 ГАРАНТИЯ: C получает тело 1-1 транзитом через релей —
    //    ТОЛЬКО secure (`verified=true`). Fail-closed сохранён: opportunistic-
    //    fallback убран P1b, поэтому единственный путь тела = secure-Link, и
    //    его установка теперь возможна благодаря relay LR/LP. Handshake через
    //    dual-transport (BLE↔TCP) не мгновенен — окно 30s.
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
    .expect("C должен получить тело 1-1 secure-Link'ом через релей B за 30s");
    let (content, verified) = received.expect("C events закрылся до доставки тела");
    assert_eq!(
        content, payload,
        "доставленное тело совпадает с отправленным"
    );
    assert!(
        verified,
        "тело 1-1 через релей ДОЛЖНО быть secure-verified (fail-closed: не opportunistic)"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
}
