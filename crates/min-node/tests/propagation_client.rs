//! Шаг 4.5 Phase 3 Slice 2 — client-side NoPath → propagation fallback.
//!
//! Клиент с `config.propagation.node_dest_hex` и известным path к ноде: при
//! исчерпании pathfinder'а для недостижимого получателя НЕ эмитит
//! `Failed{NoPath}`, а пушит оригинальный LXMF (пересобран+подписан клиентом,
//! адресован получателю) `0xC0`-batch'ем, identity-зашифрованным к ключу
//! ноды, обычным DataPacket на её `lxmf.propagation`-dest. `[ARCH-2]`.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::handlers::build_self_announce;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_packet::DataPacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct MemTransport {
    rx: mpsc::Receiver<TransportEvent>,
}
impl Transport for MemTransport {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nopath_exhaustion_triggers_propagation_fallback() {
    let dir = std::env::temp_dir().join(format!(
        "min-prop-client-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("messages.db");

    let client = PrivateIdentity::generate();
    let client_pub = client.public();
    let node = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let client_lxmf = Destination::single_input(&client_pub, "lxmf", &["delivery"]).unwrap();
    let client_dest_hash = client_lxmf.hash;
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;
    config.propagation.node_dest_hex = Some(hex::encode(node_prop.hash));

    // C-S2 SEC-3: bob_pub известен sender'у через persistent `known_dest`
    // (закэшированный announce из прошлой сессии), НО без active path
    // (path_table пуст, GC после offline). Sender lookup в node.rs пробует
    // path_table → миссит → fallback'ит на store.known_dest.
    let store = Store::open(&db, None).unwrap();
    // last_seen_ms старше DEFAULT_PATH_TTL (7 дней) — warm_up_path_table
    // НЕ загрузит этот entry в active path_table (stale), но `recipient_pub`-
    // lookup в node.rs read'нет напрямую из persistent known_dest.
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: bob_lxmf.hash,
            // S8c: known_dest.identity_pub персистится как hybrid (2016B);
            // recipient_pub-lookup читает его через from_hybrid_bytes.
            identity_pub: bob.public_hybrid_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms() - 8 * 24 * 60 * 60 * 1000,
        })
        .unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let (tr_tx, tr_rx) = mpsc::channel::<TransportEvent>(16);
    let ctx = NodeContext {
        identity_name: "client".to_string(),
        me: client,
        my_lxmf_dest: client_lxmf,
        my_propagation_dest: None, // клиент НЕ нода
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(MemTransport { rx: tr_rx }, ctx).await });

    // Нода анонсит свой lxmf.propagation-dest → клиентский path_table узнаёт
    // её pubkey (предусловие fallback'а).
    let node_ann = build_self_announce(&node, b"node", &node_prop);
    tr_tx
        .send(TransportEvent::Packet {
            from: TransportAddr::Tcp("127.0.0.1:7".parse().unwrap()),
            packet: Box::new(IncomingPacket::Announce(node_ann)),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Отправляем bob'у — он НИКОГДА не анонсился в этой сессии (только
    // persistent known_dest хранит его pubkey) → pathfinder MISS → exhaust.
    let send_id = "client-1".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_lxmf.hash,
            title: Vec::new(),
            content: b"offline hi".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // Должны увидеть Sending (fallback), НЕ Failed{NoPath}.
    let mut saw_sending = false;
    let mut saw_failed = false;
    for _ in 0..10 {
        let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv()).await else {
            continue;
        };
        if let NodeEvent::SendReceipt {
            send_id: ref s,
            ref status,
        } = ev
        {
            if s != &send_id {
                continue;
            }
            match status {
                SendStatus::Sending => {
                    saw_sending = true;
                    break;
                }
                SendStatus::Failed { reason } if reason.contains("NoPath") => {
                    saw_failed = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_sending, "ожидался Sending (propagation fallback)");
    assert!(
        !saw_failed,
        "Failed{{NoPath}} не должен эмититься при fallback"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // C-S2 SEC-3: outbox payload — DataPacket{dest=node_prop} с envelope
    // в encrypted_token. Нода физически НЕ может decrypt (privacy).
    // Bob (recipient_priv) — может.
    let s2 = Store::open(&db, None).unwrap();
    let rows = s2.outbox_list(100).unwrap();
    let row = rows
        .iter()
        .find(|r| r.send_id.as_deref() == Some(send_id.as_str()))
        .expect("outbox-строка для send_id");
    assert!(
        !row.payload.is_empty(),
        "payload перезаписан node-DataPacket'ом"
    );
    assert_eq!(
        row.dest_hash, bob_lxmf.hash,
        "dest_hash = оригинальный получатель"
    );

    let dp = DataPacket::from_bytes(&row.payload).expect("DataPacket parse");
    assert_eq!(dp.destination_hash, node_prop.hash);
    // SEC-3 acceptance: нода НЕ может open envelope.
    assert!(
        min_crypto::propagation::open_envelope(&node, &dp.encrypted_token, None).is_err(),
        "нода без recipient_priv физически не может decrypt envelope"
    );
    // Bob — может. И inner LXMF подписан клиентом.
    let (got_dest, lxmf_raw) =
        min_crypto::propagation::open_envelope(&bob, &dp.encrypted_token, None)
            .expect("bob может decrypt envelope");
    assert_eq!(got_dest, bob_lxmf.hash);
    let inner = min_lxmf::parse(&lxmf_raw).unwrap();
    assert_eq!(inner.destination_hash, bob_lxmf.hash, "LXMF адресован bob");
    // source_hash = delivery-dest клиента (python-LXMF compat), не identity-hash.
    assert_eq!(inner.source_hash, client_dest_hash, "подписан клиентом");
    min_lxmf::verify(&inner, &client_pub, &lxmf_raw).unwrap();
    assert_eq!(inner.content, b"offline hi");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nopath_without_configured_node_still_fails() {
    // Нет node_dest_hex → обычный Failed{NoPath} (регрессия-страховка).
    let dir = std::env::temp_dir().join(format!(
        "min-prop-client-nofb-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("messages.db");

    let client = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let client_lxmf = Destination::single_input(&client.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;
    // node_dest_hex НЕ задан.

    let store = Store::open(&db, None).unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let (_tr_tx, tr_rx) = mpsc::channel::<TransportEvent>(16);
    let ctx = NodeContext {
        identity_name: "client".to_string(),
        me: client,
        my_lxmf_dest: client_lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(MemTransport { rx: tr_rx }, ctx).await });

    let send_id = "nofb-1".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_lxmf.hash,
            title: Vec::new(),
            content: b"x".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    let mut saw_failed = false;
    for _ in 0..10 {
        let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv()).await else {
            continue;
        };
        if let NodeEvent::SendReceipt {
            send_id: ref s,
            status: SendStatus::Failed { reason },
        } = ev
        {
            if s == &send_id && reason.contains("NoPath") {
                saw_failed = true;
                break;
            }
        }
    }
    assert!(saw_failed, "без node_dest_hex → Failed{{NoPath}}");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;
    std::fs::remove_dir_all(&dir).ok();
}
