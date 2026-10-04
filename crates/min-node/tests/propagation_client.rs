// SPDX-License-Identifier: Apache-2.0
//! Шаг 4.5 Phase 3 Slice 2 + **PQ-BODY-1 P1b fail-closed граница**.
//!
//! ДО P1b: client-side NoPath для 1-1 → propagation fallback (X25519-envelope
//! к propagation-ноде для store-forward). ПОСЛЕ флипа дефолта тело 1-1 больше
//! НЕ уходит opportunistic/propagation'ом (X25519 = harvest-now, red-line
//! PQ-BODY-1): 1-1 роутится через secure-MLS, а offline-получатель (нет path)
//! ⇒ secure-Link не встаёт ⇒ **fail-closed** (сообщение висит в очереди на
//! establish, НЕ пишется propagation-envelope). Propagation-store-forward для
//! secure 1-1 = carry (нужен PQ-SINGLE-envelope, P3). Здесь гейтим, что даже
//! при СКОНФИГУРИРОВАННОЙ propagation-ноде тело 1-1 НЕ утекает X25519-envelope'ом.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::handlers::build_self_announce;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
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
async fn nopath_1to1_fail_closed_no_propagation_leak() {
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
            prekey: None,
        })
        .unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let (tr_tx, tr_rx) = mpsc::channel::<TransportEvent>(16);
    let ctx = NodeContext {
        clock: Default::default(),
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
    let node_ann = build_self_announce(&node, b"node", &node_prop, min_node::Clock::real());
    tr_tx
        .send(TransportEvent::Packet {
            from: TransportAddr::Tcp("127.0.0.1:7".parse().unwrap()),
            packet: Box::new(IncomingPacket::Announce(node_ann)),
        })
        .await
        .unwrap();
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3, но снятие
    // считает ассерт раньше обработки announce — зелень на скорости машины.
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

    // P1b fail-closed: НЕ должно быть propagation-Sending. Ожидаем Queued
    // (сообщение принято secure-роутингом в очередь на establish); НЕ Sending,
    // НЕ Delivered — иначе тело 1-1 утекло бы opportunistic/propagation'ом.
    let mut saw_queued = false;
    for _ in 0..6 {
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
                SendStatus::Queued => saw_queued = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => panic!(
                    "P1b fail-closed нарушён: тело 1-1 ушло ({status:?}) при offline-получателе \
                     (opportunistic/propagation-утечка)"
                ),
                _ => {}
            }
        }
    }
    assert!(
        saw_queued,
        "secure-роутинг должен принять 1-1 в очередь (Queued)"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // FAIL-CLOSED ГАРАНТИЯ: несмотря на СКОНФИГУРИРОВАННУЮ propagation-ноду,
    // outbox-строка НЕ содержит X25519 propagation-envelope — payload ПУСТ
    // (P1b persist: тело secure держится in-memory до establish, на wire
    // ничего не ушло). Раньше здесь был DataPacket{dest=node_prop}.
    let s2 = Store::open(&db, None).unwrap();
    let rows = s2.outbox_list(100).unwrap();
    let row = rows
        .iter()
        .find(|r| r.send_id.as_deref() == Some(send_id.as_str()))
        .expect("outbox-строка для send_id");
    assert!(
        row.payload.is_empty(),
        "P1b fail-closed нарушён: outbox содержит propagation/opportunistic payload \
         для тела 1-1 (ожидался пустой — secure держится in-memory до establish)"
    );
    assert_eq!(
        row.dest_hash, bob_lxmf.hash,
        "dest_hash = оригинальный получатель"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nopath_1to1_no_node_fail_closed_no_leak() {
    // P1b: нет node_dest_hex, нет path → тело 1-1 fail-closed'ится (Queued в
    // очередь на secure-establish, НЕ propagation, НЕ opportunistic). Раньше
    // здесь был Failed{NoPath}; теперь fail-closed = Queued + пустой outbox
    // (регрессия-страховка: тело 1-1 НЕ утекает на wire без секьюрной сессии).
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
        clock: Default::default(),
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

    // P1b fail-closed: тело 1-1 принято в очередь (Queued), НЕ утекло на wire
    // (никакого Sending/Delivered — нет secure-сессии, нет opportunistic-
    // fallback). Eventual Failed (establish-timeout) — отдельный TTL-механизм.
    let mut saw_queued = false;
    for _ in 0..6 {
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
                SendStatus::Queued => saw_queued = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => {
                    panic!("P1b fail-closed нарушён: тело 1-1 ушло ({status:?}) без secure-сессии")
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_queued,
        "secure-роутинг должен принять 1-1 в очередь (Queued)"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // Outbox-строка пуста (тело secure держится in-memory до establish; на wire
    // ничего не ушло) — fail-closed для тела 1-1 без секьюрной сессии.
    let s2 = Store::open(&db, None).unwrap();
    let row = s2
        .outbox_list(100)
        .unwrap()
        .into_iter()
        .find(|r| r.send_id.as_deref() == Some(send_id.as_str()))
        .expect("outbox-строка для send_id");
    assert!(
        row.payload.is_empty(),
        "P1b fail-closed нарушён: outbox содержит payload для тела 1-1 без secure-сессии"
    );

    std::fs::remove_dir_all(&dir).ok();
}
