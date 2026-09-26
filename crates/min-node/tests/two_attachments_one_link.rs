// SPDX-License-Identifier: Apache-2.0
//! `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT` — приёмка: proof одной передачи
//! закрывает ЕЁ, а не Resource-контекст всего Link'а.
//!
//! ## Что было
//!
//! На `r.delivered` стоял голый `resource_links.remove(&link_id)`. Контекст
//! per-Link, а передач в нём сколько угодно: первый же proof уносил вместе с
//! закрытой передачей **всех остальных** исходящих отправителей и приёмную
//! половину.
//!
//! ## Поправка к формулировке последствия
//!
//! Запись обещала «встают молча, без ре-трансмита и таймаута, в UI „в пути“
//! навсегда». Замер говорит мягче и точнее: потерю подбирает вышестоящий
//! повтор очереди, и цена дефекта — **полная пересылка тела с нуля**, а не
//! потерянное сообщение. Обе руки доставляют оба вложения; различает их
//! `resource_tx_started` (2 против 3) и время (2.76 с против 11.00 с на 400 КБ).
//! Поэтому приёмка стоит на счётчике стартовавших передач, а не на «дошло ли».
//!
//! ## Различитель (он же — снятие `UNCONFIRMED` записи)
//!
//! Запись помечала `UNCONFIRMED` саму посылку: «две tracked-отправки реально
//! сосуществуют на одном Link'е» было **прочитано в коде, но не прогнано**.
//! Поэтому рука не только проверяет доставку обоих вложений, но и **утверждает
//! сосуществование**: у второй отправки обязан прийти хотя бы один
//! `ResourceSendProgress` **до** `Delivered` первой — по ПОРЯДКУ записей в
//! журнале событий отправителя, не по часам. Не сошлись — сцена не
//! воспроизвела предмет строки, и зелень читать нельзя; это отдельный `panic`
//! с собственным текстом, а не «тест прошёл».
//!
//! Второе вложение здесь — не «для полноты»: с одной передачей снос контекста
//! ничего не ломает по построению, и сцена молчала бы при любом коде.
//!
//! Сцена — зеркало `attachment_e2e.rs` (два полных `node_loop` поверх
//! РЕАЛЬНЫХ loopback-TCP сокетов): node-B `serve()` + responder,
//! node-A `connect_persistent()` + initiator, взаимный announce, вложение
//! едет Resource'ом поверх MLS-Link'а.

#![allow(clippy::print_stdout)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, Metrics, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Размеры двух вложений НАМЕРЕННО разные, и это половина прибора.
///
/// Первый заход руки давал обоим по 150 КБ — и контрфакт (голый `remove`)
/// оставался зелёным: равные передачи заканчивают досылку почти одновременно,
/// поэтому к моменту первого proof'а второй уже нечего было терять. Замер
/// показал ровно это: ветка `delivered` исполнилась один раз, при
/// `has_pending_transfers() == true`, а тело второго вложения к тому моменту
/// уже собралось у получателя.
///
/// Значит перекрытие должно быть **асимметричным**: короткая передача
/// завершается и приносит proof, пока длинная ещё летит. Обе `>
/// SECURE_BODY_LXMF_MAX` (440), то есть обе едут Resource'ом.
const SHORT_LEN: usize = 2_000;
const LONG_LEN: usize = 400_000;

fn make_image(seed: u32, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut s = seed;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Что коллектор node-A записывает в упорядоченный журнал. Именно ПОРЯДОК
/// записей — прибор сосуществования; часы тут не годятся, они бы мерили момент
/// чтения из канала, а не момент эмита.
#[derive(Debug, Clone, PartialEq)]
enum AEvt {
    Progress(String),
    Delivered(String),
    Failed(String, String),
}

/// Что коллектор node-B поднимает наверх.
enum BMsg {
    AliceAnnounced,
    Lxmf {
        image: Option<(String, Vec<u8>)>,
        rhash: Option<String>,
    },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_of_the_first_attachment_does_not_kill_the_second_one() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B: TCP-server + node_loop (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(64);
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
                _ => {}
            }
        }
    });

    // --- node-A: TCP-client + node_loop (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let a_metrics = Arc::new(Metrics::default());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx).with_metrics(Arc::clone(&a_metrics))),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. node-A узнал path к bob (HIT-предусловие).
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

    // Коллектор событий node-A: журнал ведём НЕПРЕРЫВНО, а не вычитываем
    // канал в конце. Прогресс-события идут в `Band::Droppable`, и переполнение
    // канала выбросило бы ровно тот элемент, которым доказывается
    // сосуществование, — зелёная рука без исполненного перехода.
    let a_log = Arc::new(Mutex::new(Vec::<AEvt>::new()));
    let (a_done_tx, mut a_done_rx) = mpsc::channel::<()>(1);
    let acoll = tokio::spawn({
        let a_log = Arc::clone(&a_log);
        async move {
            let mut delivered = 0usize;
            while let Some(ev) = eva_rx.recv().await {
                let rec = match ev {
                    NodeEvent::ResourceSendProgress { send_id, .. } => {
                        Some(AEvt::Progress(send_id))
                    }
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Delivered { .. },
                    } => {
                        delivered += 1;
                        Some(AEvt::Delivered(send_id))
                    }
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed { reason },
                    } => Some(AEvt::Failed(send_id, reason)),
                    _ => None,
                };
                if let Some(r) = rec {
                    a_log.lock().unwrap().push(r);
                }
                if delivered == 2 {
                    let _ = a_done_tx.try_send(());
                }
            }
        }
    });

    // 2. node-B узнал alice (source-verify предусловие).
    let saw_alice = async {
        // Никаких loop'ов — первым сообщением обязан быть announce.
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf { .. }) => panic!("LXMF до отправки команд?!"),
            None => panic!("node-B коллектор закрылся до alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("node-B должен получить announce node-A (verify)");

    // 3. ДВА вложения подряд одному пиру — тот самый различитель записи.
    let img1 = make_image(0xA77AC4ED, SHORT_LEN);
    let img2 = make_image(0x5EC0_9D11, LONG_LEN);
    for (send_id, img) in [("attach-1", &img1), ("attach-2", &img2)] {
        cmd_tx
            .send(NodeCommand::SendLxmf {
                send_id: send_id.to_string(),
                recipient_hash: bob_dest_hash,
                title: Vec::new(),
                content: format!("photo {send_id}").into_bytes(),
                ttl_secs: None,
                reply_quote: None,
                image: Some(("png".to_string(), img.clone())),
                files: Vec::new(),
                channel_id_hex: None,
                rel_from_hex: None,
            })
            .await
            .unwrap();
    }

    // 4. Оба тела обязаны доехать. Ждём ровно два `LxmfReceived` с картинкой.
    let both = async {
        let mut got: Vec<(String, Vec<u8>, Option<String>)> = Vec::new();
        while got.len() < 2 {
            match b_rx.recv().await {
                Some(BMsg::Lxmf { image, rhash }) => {
                    if let Some((kind, bytes)) = image {
                        got.push((kind, bytes, rhash));
                    }
                }
                Some(BMsg::AliceAnnounced) => continue,
                None => panic!("node-B коллектор закрылся, доехало {} из 2", got.len()),
            }
        }
        got
    };
    let got = tokio::time::timeout(Duration::from_secs(90), both)
        .await
        .expect(
            "node-B получил НЕ ОБА вложения: proof первой передачи снёс \
             Resource-контекст Link'а вместе со второй",
        );
    for (kind, _, rhash) in &got {
        assert_eq!(kind, "png");
        assert!(
            rhash.is_some(),
            "вложение обязано ехать Resource'ом — иначе сцена меряет не тот транспорт"
        );
    }
    let bodies: Vec<&Vec<u8>> = got.iter().map(|(_, b, _)| b).collect();
    assert!(
        bodies.contains(&&img1) && bodies.contains(&&img2),
        "оба тела обязаны прийти byte-equal: {:?}",
        bodies.iter().map(|b| b.len()).collect::<Vec<_>>()
    );

    // 5. Справка об исполнении: сцена ДЕЙСТВИТЕЛЬНО держала две передачи на
    //    одном Link'е одновременно. Без этого зелень ничего не значит —
    //    последовательные передачи снос контекста не ломает по построению.
    //
    //    Прибор — порядок записей в журнале отправителя: хотя бы один
    //    `ResourceSendProgress` второй отправки обязан стоять РАНЬШЕ
    //    `Delivered` первой. Это же снимает `UNCONFIRMED` записи («две
    //    tracked-отправки сосуществуют на одном Link'е» было прочитано в коде,
    //    но не прогнано).
    tokio::time::timeout(Duration::from_secs(30), a_done_rx.recv())
        .await
        .expect("обе отправки обязаны получить Delivered у отправителя")
        .expect("коллектор node-A закрылся до второго Delivered");

    let log = a_log.lock().unwrap().clone();
    let failed: Vec<&AEvt> = log
        .iter()
        .filter(|e| matches!(e, AEvt::Failed(..)))
        .collect();
    assert!(failed.is_empty(), "отправки провалились: {failed:?}");
    let d1 = log
        .iter()
        .position(|e| e == &AEvt::Delivered("attach-1".to_string()));
    let p2 = log
        .iter()
        .position(|e| e == &AEvt::Progress("attach-2".to_string()));
    let m = a_metrics.snapshot();
    println!(
        "журнал node-A ({} записей): progress#2={p2:?}, delivered#1={d1:?}; \
         tx_started={} retransmits={} rx_gave_up={} tx_rejected={} budget_drift={}",
        log.len(),
        m.resource_tx_started,
        m.resource_retransmits,
        m.resource_rx_gave_up,
        m.resource_tx_rejected,
        m.resource_rx_budget_drift,
    );
    // Главный различитель — целое число, а не время. Два вложения = ДВЕ
    // стартовавшие tracked-передачи. Третья означает, что тело второго
    // вложения поехало ЗАНОВО с нуля: proof первой передачи снёс её
    // отправителя, очередь это заметила и переслала всё целиком.
    //
    // Это же поправка к записи: последствие (а) сформулировано там как
    // «встают молча… в UI „в пути“ навсегда». Замер говорит мягче —
    // вышестоящий повтор очереди подбирает потерю, и цена дефекта не потеря
    // сообщения, а полная пересылка тела (замер: 400 КБ и 10.96 с против
    // 2.72 с).
    assert_eq!(
        m.resource_tx_started, 2,
        "стартовало {} tracked-передач вместо двух: тело второго вложения \
         переслано с нуля, потому что proof первой снёс её отправителя",
        m.resource_tx_started
    );

    match (p2, d1) {
        (Some(p), Some(d)) => assert!(
            p < d,
            "передачи НЕ пересеклись: первый прогресс второй отправки ({p}) стоит \
             ПОСЛЕ приговора первой ({d}). Сцена не воспроизвела предмет строки — \
             зелень читать нельзя. Журнал: {log:?}"
        ),
        other => panic!(
            "не с чем сверять сосуществование (прогресс#2 / доставка#1): {other:?}; \
             журнал: {log:?} — рука не исполнила проверяемый переход"
        ),
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
    acoll.abort();
}
