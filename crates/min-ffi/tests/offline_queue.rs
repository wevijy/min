//! `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: сообщение, сочинённое при
//! выключенных транспортах.
//!
//! Сцена: узла нет вовсе — Android не запускает `node_loop`, пока не включён
//! ни один транспорт (`MinService.applyTransport`, ветка «else off»). В этом
//! состоянии командный путь (`dispatch_command`) отдаёт `NotRunning` **до**
//! любой записи в БД, поэтому написанное пользователем не сохранялось нигде.
//!
//! Контрольная рука на той же сцене — заметка «Избранного»
//! (`tests/saved_notes.rs`): она store-direct и переживает выключенный
//! транспорт. Отсюда и форма лечения: очередь «ждёт транспорта» пишется тем
//! же store-direct путём, а узел разбирает её на старте.

use min_ffi::{FfiError, MsgStatus, NodeApi, NodeEvent, SendStatus};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-offline-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn api_with_identity(tag: &str) -> (Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    (api, dir)
}

/// Чужой LXMF-адрес доставки: 24 байта, отличный от собственного.
fn peer_hash_hex() -> String {
    hex::encode([0x7Au8; min_identity::ADDRESS_LEN])
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// ЗАМЕР (до правки): обычная отправка без узла не оставляет в БД **ничего**.
///
/// Тест остаётся зелёным и после лечения: семантику `send_lxmf` мы не меняем —
/// она по-прежнему честно отказывает, когда отправлять нечем. Меняется то, что
/// у вызывающего появляется куда сложить написанное.
#[test]
fn plain_send_without_a_running_node_persists_nothing() {
    let (api, _dir) = api_with_identity("plain");
    let err = rt()
        .block_on(api.send_lxmf(
            None,
            peer_hash_hex(),
            String::new(),
            "это сообщение пропадало".to_string(),
            None,
            None,
            None,
            Vec::new(),
        ))
        .expect_err("узел не запущен — командный путь обязан отказать");
    assert!(
        matches!(err, FfiError::NotRunning),
        "ожидали NotRunning, получили {err:?}"
    );
    assert_eq!(
        api.history("alice".to_string(), 50).unwrap().len(),
        0,
        "строк в outbox после отказа быть не должно — это и есть потеря"
    );
}

/// ПРАВКА: та же сцена через очередь «ждёт транспорта» — строка есть, текст
/// цел, статус не врёт про доставку.
#[test]
fn queued_message_survives_with_the_node_never_started() {
    let (api, _dir) = api_with_identity("queue");
    let peer = peer_hash_hex();

    let send_id = api
        .queue_lxmf_offline(
            "alice".to_string(),
            None,
            peer.clone(),
            String::new(),
            "напишу, включу сеть позже".to_string(),
            None,
            None,
            None,
            Vec::new(),
        )
        .expect("очередь обязана принять сообщение при выключенных транспортах");
    assert!(!send_id.is_empty());

    let hist = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1, "ровно одна строка очереди");
    let item = &hist[0];
    assert_eq!(item.peer_hash_hex, peer);
    assert!(item.mine, "строка исходящая");
    assert_eq!(item.text, "напишу, включу сеть позже");
    assert_eq!(
        item.status,
        MsgStatus::AwaitingTransport,
        "не Sending: ничего никуда не летит, транспорта нет"
    );
    assert_eq!(item.send_id.as_deref(), Some(send_id.as_str()));
}

/// Очередь переживает перезапуск процесса: второй `NodeApi` над тем же
/// каталогом видит ту же строку. Без этого «сохранили» означало бы «до первого
/// свайпа из списка задач».
#[test]
fn queued_message_survives_a_process_restart() {
    let (api, dir) = api_with_identity("restart");
    let send_id = api
        .queue_lxmf_offline(
            "alice".to_string(),
            None,
            peer_hash_hex(),
            String::new(),
            "переживёт рестарт".to_string(),
            None,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
    drop(api);

    let reopened = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let hist = reopened.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].text, "переживёт рестарт");
    assert_eq!(hist[0].status, MsgStatus::AwaitingTransport);
    assert_eq!(hist[0].send_id.as_deref(), Some(send_id.as_str()));
}

/// Вложение и цитата тоже обязаны пережить выключенный транспорт: терять
/// картинку молча — та же потеря данных, только тише.
#[test]
fn queued_message_keeps_the_quote_and_the_attachment() {
    let (api, _dir) = api_with_identity("attach");
    let send_id = api
        .queue_lxmf_offline(
            "alice".to_string(),
            None,
            peer_hash_hex(),
            String::new(),
            "смотри".to_string(),
            Some(3600),
            Some("процитированное".to_string()),
            Some(min_ffi::Attachment {
                name: "png".to_string(),
                bytes: vec![0x89, 0x50, 0x4E, 0x47],
            }),
            Vec::new(),
        )
        .unwrap();
    let hist = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].send_id.as_deref(), Some(send_id.as_str()));
    assert_eq!(hist[0].reply_quote.as_deref(), Some("процитированное"));
    assert_eq!(hist[0].image_type.as_deref(), Some("png"));
    assert_eq!(hist[0].image_size, Some(4));
}

/// Главная проверка лечения: узел стартовал — очередь уехала адресату.
///
/// Сцена собрана в том порядке, в каком её видит пользователь: сперва
/// собеседник известен (визитка услышана), затем транспорт выключается,
/// сообщение пишется «в пустоту», и только потом сеть возвращается.
/// `known_destinations` переживает остановку узла, поэтому на старте путь
/// известен и разбор очереди идёт быстрым путём (HIT) — без гонки с
/// path-request'ом.
#[test]
fn queued_message_is_delivered_after_the_transport_comes_back() {
    let dir_a = temp_dir("e2e-alice");
    let dir_b = temp_dir("e2e-bob");
    for d in [&dir_a, &dir_b] {
        std::fs::write(
            d.join("config.toml"),
            "[announce]\nself_interval_secs = 1\n",
        )
        .unwrap();
    }
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();
    let alice_dest = alice
        .identity_load("alice".to_string())
        .unwrap()
        .destination_hash_hex;

    let test_rt = rt();
    test_rt.block_on(async {
        // 1. Транспорт включён, визитка alice услышана → путь запомнен на диск.
        let addr = alice
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice listen");
        bob.start_client("bob".to_string(), addr.clone(), "delivery".to_string())
            .await
            .expect("bob client");

        let mut heard = false;
        for _ in 0..20 {
            match tokio::time::timeout(Duration::from_secs(3), bob.recv_event()).await {
                Ok(Ok(Some(NodeEvent::AnnounceReceived {
                    ref destination_hash_hex,
                    ..
                }))) if *destination_hash_hex == alice_dest => {
                    heard = true;
                    break;
                }
                Ok(Ok(Some(_))) => continue,
                _ => break,
            }
        }
        assert!(heard, "bob не услышал визитку alice — сцена не собралась");

        // 2. Пользователь выключает все транспорты: узел останавливается.
        bob.stop().await.expect("bob stop");

        // Выгребаем накопленное у alice (визитки bob'а за время шага 1), чтобы
        // ниже её лента содержала только события доставки. Иначе бюджет
        // ожидания уходит на разбор старого хвоста, и «не пришло» означало бы
        // «не досмотрели», а не «не доехало».
        while tokio::time::timeout(Duration::from_millis(300), alice.recv_event())
            .await
            .is_ok()
        {}

        // 3. Пишет сообщение в этом состоянии.
        let send_id = bob
            .queue_lxmf_offline(
                "bob".to_string(),
                None,
                alice_dest.clone(),
                String::new(),
                "догонит, когда включу".to_string(),
                None,
                None,
                None,
                Vec::new(),
            )
            .expect("очередь принимает при остановленном узле");

        // 4. Транспорт возвращается — узел обязан разобрать очередь сам.
        bob.start_client("bob".to_string(), addr, "delivery".to_string())
            .await
            .expect("bob client restart");

        // Ждём по СМЫСЛУ, а не по числу событий: между `Queued` и `Sending`
        // легитимно стоит первый контакт по ANNOUNCE-A5 (подтяжка PQ-бандла
        // через Link+Resource). Порядок ожидания — как в `ffi_lifecycle`:
        // сперва обе квитанции отправителя, и только потом чтение получателя,
        // иначе события alice выгребаются вхолостую, пока bob ещё жмёт руку.
        let mut queued = false;
        let mut sending = false;
        for _ in 0..40 {
            let ev = tokio::time::timeout(Duration::from_secs(5), bob.recv_event())
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten()
                .expect("bob recv timeout (queued/sending)");
            if let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            {
                assert_eq!(sid, &send_id, "чужая квитанция в сцене");
                match status {
                    SendStatus::Queued => queued = true,
                    SendStatus::Sending => sending = true,
                    other => panic!("отложенное сообщение упало: {other:?}"),
                }
            }
            if queued && sending {
                break;
            }
        }
        assert!(
            queued && sending,
            "узел не поднял отложенное сообщение при старте (queued={queued}, sending={sending})"
        );

        let mut delivered = false;
        for _ in 0..30 {
            let ev = tokio::time::timeout(Duration::from_secs(3), alice.recv_event())
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten()
                .expect("alice recv timeout (lxmf)");
            if let NodeEvent::LxmfReceived {
                ref content,
                verified,
                ..
            } = ev
            {
                assert_eq!(content, "догонит, когда включу");
                assert!(verified, "подпись отправителя обязана проверяться");
                delivered = true;
                break;
            }
        }
        assert!(delivered, "alice не получила отложенное сообщение");

        bob.stop().await.ok();
        alice.stop().await.ok();

        // 5. Строка больше не «ждёт транспорта» — её забрал обычный send-путь.
        // Читаем после остановки: `history` открывает вторую связь с той же
        // БД, и живой узел держит запись (`database is locked`).
        let hist = bob.history("bob".to_string(), 50).unwrap();
        let row = hist
            .iter()
            .find(|h| h.send_id.as_deref() == Some(send_id.as_str()))
            .expect("строка отправки на месте");
        assert_ne!(
            row.status,
            MsgStatus::AwaitingTransport,
            "очередь разобрана — статус обязан смениться"
        );
    });
    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}
