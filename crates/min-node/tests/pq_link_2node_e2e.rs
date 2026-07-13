//! S6-A4c capstone: **два полных `node_loop`'а завершают PQ-Link handshake
//! end-to-end поверх живого транспорта.**
//!
//! Зеркало `ble_e2e.rs` (mock-BLE пара = фрагментация + reassembly через
//! tokio-mpsc, имитирующая GATT-чанк-трубу), но вместо classical LXMF —
//! pre-Link PQ-handshake (X25519 + ML-KEM-1024, suite-tag 0x02). Доказывает
//! async-проводку A4c: `NodeCommand::InitiatePqLink` → фрагментация LR →
//! transport → recv-dispatch `IncomingPacket::PreauthFragment` → PreauthGuard
//! reassembly → `respond_pq_link` → фрагментация LP → reassembly → finish →
//! **обе стороны эмитят `LinkEstablished` с идентичным `link_id`**.
//!
//! Honest-boundary: эмулятор без BLE-радио — реальное радио = A5 (2 физ-
//! устройства). Здесь «провод» = mpsc; крипто/codec/dispatch — реальные.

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
        "min-pq-link-e2e-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_link_handshake_2node_mock_pair() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_pub64 = bob.public().to_bytes();
    let bob_mldsa_pub = bob.mldsa_public_bytes();
    let bob_dest_hash = bob_lxmf.hash;

    let pair = mock_ble_pair();

    // --- node-B (responder) ---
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
        config: Config::default(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (initiator) ---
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
        config: Config::default(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // node-A инициирует PQ-Link к bob (responder_pub64 = bob long-term,
    // responder_mldsa_pub = bob bound ML-DSA; в реале резолвятся из announce/
    // path-table — тут даём прямо). S8c-6: bound ML-DSA pub ⇒ инициатор verify'ит
    // ML-DSA подпись LP против него (полный anti-PQ-театр путь через node_loop).
    cmd_tx
        .send(NodeCommand::InitiatePqLink {
            dest_hash: bob_dest_hash,
            responder_pub64: bob_pub64,
            responder_mldsa_pub: Some(Box::new(bob_mldsa_pub)),
        })
        .await
        .unwrap();

    // node-B должен установить PQ-Link (responder).
    let b_link = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LinkEstablished { link_id, role }) => break (link_id, role),
                Some(_) => continue,
                None => panic!("node-B events закрылся до LinkEstablished"),
            }
        }
    })
    .await
    .expect("node-B должен установить PQ-Link (responder)");

    // node-A должен finish'нуть PQ-Link (initiator) с тем же link_id.
    let a_link = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::LinkEstablished { link_id, role }) => break (link_id, role),
                Some(_) => continue,
                None => panic!("node-A events закрылся до LinkEstablished"),
            }
        }
    })
    .await
    .expect("node-A должен finish'нуть PQ-Link (initiator)");

    assert_eq!(
        a_link.0, b_link.0,
        "обе стороны установили PQ-Link с ИДЕНТИЧНЫМ link_id"
    );
    assert_eq!(
        a_link.1,
        min_node::events::LinkRole::Initiator,
        "node-A = initiator"
    );
    assert_eq!(
        b_link.1,
        min_node::events::LinkRole::Responder,
        "node-B = responder"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}
