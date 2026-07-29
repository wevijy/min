//! PQ-BODY-1 P1b fail-closed gate (было: RES-R4b-integ): после флипа дефолта
//! крупное 1-1 вложение больше НЕ уходит opportunistic Resource-over-Link —
//! тело 1-1 роутится через secure-MLS, а крупное вложение по secure =
//! Resource-over-secure-Link = carry (не реализован). Два ПОЛНЫХ `node_loop`
//! поверх РЕАЛЬНЫХ loopback-TCP сокетов: `NodeCommand::SendLxmf` с большим
//! image (channel None) → secure-роутинг → early size-gate → node-A честный
//! `SendStatus::Failed`, node-B НИЧЕГО (НЕ тихий opportunistic-fallback).
//! Сам протокол Resource-over-Link по-прежнему доказан в `resource_e2e.rs`.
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
/// заведомо > `OPPORTUNISTIC_LXMF_MAX` (440) ⇒ не влезает в secure single-
/// packet ⇒ P1b early size-gate → fail-closed carry (Resource-over-secure-Link).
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
    /// P1b: получателя интересует лишь ФАКТ доставки тела 1-1 (её быть НЕ
    /// должно — fail-closed carry), поэтому payload не носим.
    Lxmf,
}

/// PQ-BODY-1 P1b fail-closed gate: после флипа дефолта **крупное 1-1
/// вложение больше НЕ уходит opportunistic Resource-over-Link** — тело 1-1
/// роутится через secure-MLS, а крупное вложение по secure =
/// Resource-over-secure-Link = carry (не реализован). Ожидаем честный
/// `Failed` у отправителя и НИЧЕГО у получателя (НЕ тихий opportunistic-
/// fallback — red-line PQ-BODY-1). Сам протокол Resource-over-Link по-прежнему
/// доказан в `resource_e2e.rs`; здесь — граница флипа.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_1to1_attachment_fail_closed_carry() {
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
                NodeEvent::LxmfReceived { .. } => {
                    let _ = b_tx.send(BMsg::Lxmf).await;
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
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf) => panic!("LXMF до отправки команды?!"),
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

    // 4. node-A обязан увидеть честный `Failed` (carry: крупное вложение по
    //    secure = Resource-over-secure-Link, не реализован) — БЕЗ тихого
    //    opportunistic-fallback. Early size-gate ⇒ Fail быстрый (до establish).
    let failed_reason = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    status: SendStatus::Failed { ref reason },
                }) if s == &send_id => break reason.clone(),
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    status: SendStatus::Delivered { .. },
                }) if s == &send_id => {
                    panic!("P1b fail-closed нарушён: крупное 1-1 вложение Delivered (opportunistic-fallback?)")
                }
                Some(_) => continue,
                None => panic!("node-A events закрылся до Failed"),
            }
        }
    };
    let reason = tokio::time::timeout(Duration::from_secs(15), failed_reason)
        .await
        .expect("node-A должен увидеть fail-closed Failed для крупного 1-1 вложения");
    assert!(
        reason.contains("too large") || reason.contains("Resource-over-secure-Link"),
        "ожидался carry-Failed (Resource-over-secure-Link), got: {reason}"
    );

    // 5. node-B НЕ должен получить вложение (fail-closed: ничего не ушло на
    //    wire — early-gate вернул до persist/establish). Короткое окно + drain
    //    периодических alice-announce; любой Lxmf = утечка в opportunistic.
    let leaked = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::Lxmf) => break true,
                Some(BMsg::AliceAnnounced) => continue,
                None => break false,
            }
        }
    })
    .await;
    assert!(
        leaked.is_err(),
        "P1b fail-closed нарушён: node-B получил тело 1-1 (opportunistic-fallback?)"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
