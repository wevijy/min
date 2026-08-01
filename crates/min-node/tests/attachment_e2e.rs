//! `PKT-F12-mtu-policy` (было: PQ-BODY-1 P1b fail-closed gate): крупное 1-1
//! вложение **доезжает** — Resource'ом поверх secure-Link'а. Прежде этот файл
//! фиксировал ровно обратное: `Resource-over-secure-Link = carry`, и крупное
//! вложение получало честный `Failed`. Проводка приёмного плеча этот приговор
//! сняла.
//!
//! Что осталось red-line'ом и проверяется здесь: **тихого opportunistic-
//! fallback'а нет**. Вложение едет по MLS-сессии (обе стороны видят
//! `SecureSessionEstablished` до доставки) и приходит `resource_rhash_hex =
//! Some`, то есть Resource'ом, а не переросшим single-packet'ом.
//!
//! Граница не исчезла, а переехала: тело больше `MAX_EFFICIENT_SIZE` по-
//! прежнему даёт честный `Failed` — шаг 6.
//!
//! Два ПОЛНЫХ `node_loop` поверх РЕАЛЬНЫХ loopback-TCP сокетов.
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
/// заведомо > `SECURE_BODY_LXMF_MAX` (440) ⇒ в secure single-packet не лезет
/// ⇒ `PKT-F12-mtu-policy` выбирает Resource поверх secure-Link'а.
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
    /// `PKT-F12-mtu-policy`: теперь доставка ДОЛЖНА случиться, поэтому носим
    /// и payload (byte-equal), и `rhash` (различитель транспорта).
    Lxmf {
        image: Option<(String, Vec<u8>)>,
        rhash: Option<String>,
    },
    SecureEstablished,
}

/// `PKT-F12-mtu-policy`: крупное 1-1 вложение доезжает Resource'ом поверх
/// secure-Link'а — byte-equal и по MLS-сессии. Red-line PQ-BODY-1 держится:
/// тихого opportunistic-fallback'а нет. Граница переехала на
/// `MAX_EFFICIENT_SIZE` (шаг 6), а не исчезла.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_1to1_attachment_rides_secure_resource() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;

    // --- node-B: TCP server + node_loop (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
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
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // node-B-коллектор: пробрасывает alice-announce + LxmfReceived.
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
                    image,
                    resource_rhash_hex,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Lxmf {
                            image,
                            rhash: resource_rhash_hex,
                        })
                        .await;
                }
                NodeEvent::SecureSessionEstablished { dest_hash, .. }
                    if dest_hash == alice_dest_hash =>
                {
                    let _ = b_tx.send(BMsg::SecureEstablished).await;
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
        // Никаких loop'ов — первым сообщением обязан быть announce.
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf { .. }) => panic!("LXMF до отправки команды?!"),
            Some(BMsg::SecureEstablished) => panic!("secure-сессия до команды?!"),
            None => panic!("node-B коллектор закрылся до alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("node-B должен получить announce node-A (verify)");

    // 3. node-A шлёт ~200 KB изображение обычным 1-1 SendLxmf (channel None).
    //    После флипа P1b это перехватывается secure-роутингом.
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

    // 4. node-B получает вложение — и получает его ПО MLS-СЕССИИ. Порядок
    //    событий у получателя load-bearing: `SecureSessionEstablished` обязан
    //    прийти РАНЬШЕ тела. Тихий opportunistic-fallback (red-line
    //    PQ-BODY-1) сессии не поднимал бы вовсе — он бы просто шёл в обход.
    let got = async {
        let mut secure_seen = false;
        loop {
            match b_rx.recv().await {
                Some(BMsg::SecureEstablished) => secure_seen = true,
                Some(BMsg::Lxmf { image, rhash }) => break (image, rhash, secure_seen),
                Some(BMsg::AliceAnnounced) => continue,
                None => panic!("node-B коллектор закрылся до доставки"),
            }
        }
    };
    let (got_image, got_rhash, secure_seen) = tokio::time::timeout(Duration::from_secs(30), got)
        .await
        .expect("node-B должен получить крупное вложение через Resource поверх secure-Link'а");
    assert!(
        secure_seen,
        "PQ-BODY-1 red-line: тело пришло БЕЗ поднятой MLS-сессии — \
         это тихий opportunistic-fallback"
    );
    let (kind, bytes) = got_image.expect("вложение должно быть в LxmfReceived.image");
    assert_eq!(kind, "png");
    assert_eq!(
        bytes, img,
        "PKT-F12-mtu-policy: крупное вложение byte-equal через MLS+Resource"
    );
    assert!(
        got_rhash.is_some(),
        "PKT-F12-mtu-policy: вложение обязано ехать Resource'ом"
    );

    // 5. Отправитель не должен видеть отказа — прежний carry-`Failed` снят.
    let receipt = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    ref status,
                }) if s == &send_id => break status.clone(),
                Some(_) => continue,
                None => panic!("node-A events закрылся до SendReceipt"),
            }
        }
    };
    let status = tokio::time::timeout(Duration::from_secs(15), receipt)
        .await
        .expect("node-A должен увидеть SendReceipt");
    assert!(
        !matches!(status, SendStatus::Failed { .. }),
        "PKT-F12-mtu-policy: крупное вложение больше не Failed, got {status:?}"
    );

    // 6. Граница не исчезла, а переехала: тело больше `MAX_EFFICIENT_SIZE`
    //    Resource собрать не может ⇒ честный `Failed` ДО handshake и ДО
    //    encrypt'а (иначе `ResourceSender::new` упал бы internal'ом, а ratchet
    //    успел бы продвинуться на неотправленное).
    let huge = make_image(0x0BADF00D, min_resource::consts::MAX_EFFICIENT_SIZE + 4096);
    let huge_id = "attach-huge".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: huge_id.clone(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: b"too big even for Resource".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: Some(("png".to_string(), huge)),
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();
    let huge_reason = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    status: SendStatus::Failed { ref reason },
                }) if s == &huge_id => break reason.clone(),
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    status: SendStatus::Delivered { .. },
                }) if s == &huge_id => {
                    panic!("тело сверх MAX_EFFICIENT_SIZE не может быть Delivered")
                }
                Some(_) => continue,
                None => panic!("node-A events закрылся до Failed (huge)"),
            }
        }
    };
    let reason = tokio::time::timeout(Duration::from_secs(20), huge_reason)
        .await
        .expect("node-A должен увидеть честный Failed для тела сверх Resource-потолка");
    assert!(
        reason.contains("MAX_EFFICIENT_SIZE"),
        "ожидался отказ по потолку Resource'а, got: {reason}"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
