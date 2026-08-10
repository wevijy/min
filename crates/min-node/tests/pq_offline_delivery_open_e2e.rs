//! PQ-BODY-1 **P3-D**: приём офлайн PQ-конверта (ver=3) на получателе. Замыкает
//! полный офлайн-путь PQ 1-1: раньше (P2-A.2) B по факту сборки Resource слал
//! proof, но конверт открыть НЕ мог (`0xC0` opaque). Теперь B распознаёт ver=3,
//! `open_offline_envelope` (статич. ML-KEM dk + долговременный X25519) → LXMF-wire
//! → `ingest_link_lxmf` → `LxmfReceived` в UI.
//!
//! Топология = зеркало `propagation_resource_delivery_e2e.rs` (2 полных
//! `node_loop`), но конверт запечатан ver=3 к РЕАЛЬНЫМ пре-ключам B:
//!   node-C = propagation-нода (server), store pre-seeded ver=3 конвертом для B;
//!   node-B = получатель (client), само-анонсится → C инициирует delivery-Link,
//!            заливает Resource; B открывает конверт и эмитит `LxmfReceived`.
//!
//! Чтобы `min_lxmf::verify` прошёл (иначе SEC-5 срезает plaintext), B'шный store
//! предварительно засеян identity отправителя A (`known_dest_upsert`) — на boot
//! `warm_up_path_table` кладёт его в PathTable.
//!
//! Assert: (1) B эмитит `LxmfReceived{ verified=true, content=<A→B тело> }`;
//! (2) очередь C для B пуста (delete-on-proof по-прежнему работает).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-p3d-open-{tag}-{}-{}",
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_offline_delivery_ver3_opened_and_delivered_to_ui() {
    let bob = PrivateIdentity::generate(); // B — офлайн-получатель (потом онлайн)
    let alice = PrivateIdentity::generate(); // A — исходный отправитель конверта
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    // Тело A→B — полный подписанный LXMF-wire (как строит sender в P3-C.2).
    let content = b"pq-offline-hello-from-alice".to_vec();
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1_700.0, &content);
    let tid = min_lxmf::transient_id(&lxmf_raw);

    // ver=3 PQ-конверт к СТАТИЧЕСКИМ пре-ключам B (его announce-профиль):
    // X25519 = долговременный enc-ключ, ML-KEM ek = derive_static_mlkem_from_seed.
    let bob_x25519_pub = bob.public().encryption_pub_bytes();
    let (_bob_dk, bob_mlkem_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob_x25519_pub,
        &bob_mlkem_ek,
        &lxmf_raw,
    )
    .expect("seal ver=3 envelope");
    assert_eq!(envelope[0], 0xC0, "prefix 0xC0");
    assert_eq!(
        envelope[1],
        min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER,
        "ver=3 PQ offline"
    );
    assert!(
        envelope.len() > 1500,
        "ML-KEM ct делает конверт multi-part: {}",
        envelope.len()
    );

    // --- node-C: propagation-нода (server), pre-seeded ver=3 конвертом для B ---
    let c_db = tmp_db("c");
    {
        let s = Store::open(&c_db, None).unwrap();
        assert!(s
            .propagation_store(&tid, &bob_dest, &envelope, 1000, None)
            .unwrap());
    }
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let mut c_config = fast_announce_config();
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: получатель (client). Store засеян identity A → verify пройдёт.
    let b_db = tmp_db("b");
    {
        let s = Store::open(&b_db, None).unwrap();
        s.known_dest_upsert(&KnownDest {
            dest_hash: alice_lxmf.hash,
            identity_pub: alice.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            mlkem_prekey: None,
        })
        .unwrap();
    }
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    // Ждём, пока B откроет ver=3 конверт и эмитит LxmfReceived с телом A→B.
    let wait_recv = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LxmfReceived {
                    content: got,
                    verified,
                    ..
                }) => break (got, verified),
                Some(_) => continue,
                None => panic!("B events закрыты до LxmfReceived"),
            }
        }
    };
    let (got_content, verified) = tokio::time::timeout(Duration::from_secs(25), wait_recv)
        .await
        .expect("B открыл ver=3 конверт и доставил LXMF в UI (P3-D)");
    assert_eq!(got_content, content, "расшифрованное тело A→B");
    assert!(verified, "подпись A проверена (source засеян в path_table)");

    // Settle-запас для proof→delete на C перед снятием.
    // `TEST-SLEEP-W2` (замер 2026-08-10): НЕ карго-культ — без него 1 из 3.
    // Сторожит ту же гонку proof→delete, что и в `propagation_pull_e2e`.
    // Settle-запас для proof→delete на C перед снятием.
    tokio::time::sleep(Duration::from_secs(2)).await;

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Delete-on-proof (P2-A.2 не сломан P3-D): после доставки очередь C пуста.
    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof: конверт удалён после Resource-proof (осталось {})",
        q.len()
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}
