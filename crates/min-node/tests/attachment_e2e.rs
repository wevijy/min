//! RES-R4b-integ load-bearing gate: **крупное вложение через
//! Resource-over-Link, два ПОЛНЫХ `node_loop` поверх РЕАЛЬНЫХ
//! loopback-TCP сокетов.**
//!
//! Параллель `resource_e2e.rs` (доказывает протокол Resource) →
//! `attachment_e2e.rs` (доказывает **production node_loop-driving**:
//! `NodeCommand::SendLxmf` с большим image → direct-Link initiator →
//! `LinkProof` → Resource ADV/REQ/parts/HMU/PRF → node-B
//! `NodeEvent::LxmfReceived` с image **байт-в-байт**, node-A
//! `SendStatus::Delivered`). НЕ имитировано — настоящий TCP+HDLC+
//! DataPacket+Link-handshake+Resource через живой `select!`.
//!
//! node-B = `serve()` (responder), node-A = `connect_persistent()`
//! (initiator). node-B анонсит delivery-dest → node-A path HIT;
//! взаимный announce → source-verify.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// ~200 KB детерминированное псевдослучайное «изображение» —
/// заведомо > `OPPORTUNISTIC_LXMF_MAX` (440) и < `MAX_EFFICIENT_SIZE`
/// (1 MiB-1) ⇒ путь = Resource-over-Link, а не opportunistic.
fn make_image(seed: u32, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut s = seed;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    v
}

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-attach-e2e-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1; // peer узнаёт нас быстро
    c
}

/// Что node-B-коллектор поднимает наверх из своего `events_tx`.
enum BMsg {
    AliceAnnounced,
    Lxmf {
        image: Option<(String, Vec<u8>)>,
        verified: bool,
        content: Vec<u8>,
    },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_attachment_resource_over_link_2node_loopback() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_id_hash = alice.public().hash();

    // --- node-B: TCP server + node_loop (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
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

    // node-B-коллектор: пробрасывает alice-announce + LxmfReceived.
    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(16);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived { identity_hash, .. }
                    if identity_hash == alice_id_hash =>
                {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::LxmfReceived {
                    image,
                    verified,
                    content,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Lxmf {
                            image,
                            verified,
                            content,
                        })
                        .await;
                }
                _ => {}
            }
        }
    });

    // --- node-A: TCP client + node_loop (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let store_a = Store::open(tmp_db("a"), None).unwrap();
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
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Ждём, пока node-A узнает path к bob (HIT-предусловие).
    let bob_dest_hash = bob_lxmf.hash;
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
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("node-A должен получить announce node-B (path HIT)");

    // 2. Ждём, пока node-B узнает alice (source-verify предусловие).
    let saw_alice = async {
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf { .. }) => panic!("LXMF до отправки команды?!"),
            None => panic!("node-B коллектор закрылся до alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("node-B должен получить announce node-A (verify)");

    // 3. node-A шлёт ~200 KB изображение → R4b-integ Resource-over-Link.
    let img = make_image(0xA77AC4ED, 200_000);
    let send_id = "attach-1".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: b"big photo".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: Some(("png".to_string(), img.clone())),
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // 4. node-B обязан собрать image байт-в-байт + verified.
    // Дренируем лишние повторные alice-announce (anons каждую 1s).
    let (image, verified, content) = tokio::time::timeout(
        Duration::from_secs(30),
        async {
            loop {
                match b_rx.recv().await {
                    Some(BMsg::Lxmf {
                        image,
                        verified,
                        content,
                    }) => break (image, verified, content),
                    Some(BMsg::AliceAnnounced) => continue,
                    None => panic!("node-B коллектор закрыт"),
                }
            }
        },
    )
    .await
    .expect("node-B не доставил LXMF за 30s (Resource-over-Link)");
    let (ity, ibytes) = image.expect("image-вложение присутствует");
    assert_eq!(ity, "png", "image type");
    assert_eq!(
        ibytes, img,
        "200 KB image байт-в-байт через Resource-over-Link (production node_loop)"
    );
    assert_eq!(content, b"big photo", "content цел");
    assert!(verified, "подпись отправителя verified (source в path_table)");

    // 5. node-A обязан увидеть Delivered (Resource-proof round-trip).
    let delivered = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    status: SendStatus::Delivered { .. },
                }) if s == &send_id => break,
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    status: SendStatus::Failed { ref reason },
                }) if s == &send_id => panic!("node-A получил Failed: {reason}"),
                Some(_) => continue,
                None => panic!("node-A events закрылся до Delivered"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), delivered)
        .await
        .expect("node-A должен увидеть Delivered (Resource PRF round-trip)");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
