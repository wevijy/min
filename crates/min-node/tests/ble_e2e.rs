//! Шаг 6 S2 load-bearing gate: **два ПОЛНЫХ `node_loop` обмениваются
//! реальным Reticulum-трафиком поверх BLE-транспорта.**
//!
//! Параллель `attachment_e2e.rs` (TCP), только «провод» = mock-BLE
//! (`mock_ble_pair`: фрагментация + reassembly + identity-keyed
//! peer-map через tokio-mpsc, имитирующий GATT-чанк-трубу). Эмулятор
//! не имеет BLE-радио (honest-boundary) → реальное радио = S6
//! (2 физ-устройства); здесь доказываем, что Reticulum едет через
//! `BleTransportHandle` сквозь живой `select!` обоих узлов.
//!
//! Двунаправленность доказана: announce A→B (node-B verify alice) +
//! announce B→A (node-A path HIT к bob) + LXMF-контент A→B
//! байт-в-байт + verified. Малое сообщение ⇒ opportunistic direct
//! (без Resource-over-Link) — фокус на «BLE несёт пакеты», не на
//! Resource (тот доказан `attachment_e2e` transport-agnostic).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ble-e2e-{tag}-{}-{}",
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
    Lxmf { content: Vec<u8>, verified: bool },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lxmf_over_ble_2node_mock_pair() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // Mock-BLE пара: a↔b уже «видят» друг друга как connected-пиров
    // (PeerConnected эмитится релеем сразу); фрагментация реальна.
    let pair = mock_ble_pair();

    // --- node-B (responder) над Iface::Ble(b) ---
    let store_b = Store::open(tmp_db("b"), None).unwrap();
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
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(16);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::LxmfReceived {
                    content, verified, ..
                } => {
                    let _ = b_tx.send(BMsg::Lxmf { content, verified }).await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (initiator) над Iface::Ble(a) ---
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
    let transport_a = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // 1. node-A узнаёт path к bob (B→A announce через BLE = HIT).
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events закрылся до bob-announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), saw_bob)
        .await
        .expect("node-A должен получить announce node-B по BLE (path HIT)");

    // 2. node-B узнаёт alice (A→B announce через BLE = verify).
    let saw_alice = async {
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf { .. }) => panic!("LXMF до команды?!"),
            None => panic!("node-B коллектор закрылся до alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(20), saw_alice)
        .await
        .expect("node-B должен получить announce node-A по BLE (verify)");

    // 3. node-A шлёт малый LXMF (opportunistic direct через BLE).
    let payload = b"hello over bluetooth".to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "ble-1".to_string(),
            recipient_hash: bob_dest_hash,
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

    // 4. node-B собрал LXMF байт-в-байт + verified (дренируем повторные
    //    alice-announce, идущие каждую 1s).
    let (content, verified) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Lxmf { content, verified }) => break (content, verified),
                Some(BMsg::AliceAnnounced) => continue,
                None => panic!("node-B коллектор закрыт"),
            }
        }
    })
    .await
    .expect("node-B не доставил LXMF по BLE за 30s");

    assert_eq!(content, payload, "LXMF-контент байт-в-байт через BLE");
    assert!(
        verified,
        "подпись отправителя verified (alice в path_table)"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
