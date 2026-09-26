// SPDX-License-Identifier: Apache-2.0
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
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Стена ожидания в `queued_message_is_delivered_after_the_transport_comes_back`
/// — на каждый из двух циклов (квитанции bob'а, доставка alice).
///
/// Число снято замером, а не выбрано: 288 одновременных прогонов бинаря на
/// 24 ядрах (12-кратная пересадка) дали максимум **10.6 с** от рестарта
/// транспорта до `LxmfReceived`, при медиане 1.3 с; на 192 одновременных —
/// максимум 7.1 с. Стена в 60 с это 5.7 максимума и называет «доставка не
/// успела», а не «сцена досмотрела N кадров». Худший случай пары циклов —
/// 120 с, меньше прежних 200 с у одного только цикла bob'а (40 событий по
/// 5 с). Постоянной печати статистики здесь нет — `print_stdout`/`print_stderr`
/// запрещены на весь workspace, — поэтому число пересчитывается временной
/// печатью `delivered_ms`, как оно и снималось.
const DELIVERY_WAIT: Duration = Duration::from_secs(60);

/// Имя варианта события — и только оно: `Debug` у [`NodeEvent`] несёт тела
/// сообщений и адреса, а в отчёт прибора нужен вид, а не содержимое.
fn kind(ev: &NodeEvent) -> String {
    format!("{ev:?}")
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or("?")
        .to_string()
}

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

/// Removes its directory on drop, so a red arm cleans up as well as a green
/// one. `temp_dir()` is a tmpfs here, i.e. RAM (TASK-144).
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// The directory comes first so that `let (_dir, api) = ...` drops the node
/// before its directory: bindings of one pattern drop in reverse order.
fn api_with_identity(tag: &str) -> (ScratchDir, Arc<NodeApi>) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    (ScratchDir(dir), api)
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
    let (_dir, api) = api_with_identity("plain");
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
    let (_dir, api) = api_with_identity("queue");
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
    let (dir, api) = api_with_identity("restart");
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

    let reopened = NodeApi::new(dir.0.to_string_lossy().into_owned(), None).unwrap();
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
    let (_dir, api) = api_with_identity("attach");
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
///
/// `OFFLINE-QUEUE-TEST-STARVES-UNDER-LOAD` (2026-09-21): гонка жила **в
/// сцене**, и прод-код не тронут. Оба предела сцены были счётчиками событий,
/// а число событий здесь задаёт не сцена.
///
/// 1. Цикл доставки читал 30 событий и сдавался. Прибор в момент отказа
///    (`alice_rx_messages`, `alice_dropped_events`, гистограмма по видам)
///    показал `rx=0`, `dropped=0` и **19 `ResourceReceiveProgress` из 30
///    прочитанных**: бюджет тратился на прогресс-кадры ТОЙ передачи, которую
///    рука ждёт, а сообщение в этот момент ещё летело. Чтение «полоса
///    переполнилась» опровергнуто тем же прибором — `dropped_events=0`.
/// 2. Цикл квитанций объявлял крахом любой статус, кроме `Queued`/`Sending`,
///    и под нагрузкой падал на `WaitingForPeer` — а тот определён как «не
///    терминален и не ошибка» (`min-node/src/events.rs`).
///
/// Счёт снят прогоном бинаря целиком, `--test-threads=2`, на 24 ядрах.
/// Исходное дерево — 2 красных из 96 одновременных. Контрфакты на 288
/// одновременных, по одному на лечение: предел в 30 событий возвращён —
/// **270 красных из 288**; `WaitingForPeer` снова терминален — **123 из
/// 288**. Это же дерево — 0 из 96 и 0 из 288. Что предел был тесен, а не
/// просто невезуч, видно по замеру: доставки стоило дождаться более чем 30
/// событий в 269 прогонах из 288.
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
        let restarted_at = std::time::Instant::now();
        let mut queued = false;
        let mut sending = false;
        let mut waiting_for_peer = 0usize;
        let mut bob_events_read = 0usize;
        let mut bob_kinds: BTreeMap<String, usize> = BTreeMap::new();
        while restarted_at.elapsed() < DELIVERY_WAIT {
            let left = DELIVERY_WAIT.saturating_sub(restarted_at.elapsed());
            let ev = match tokio::time::timeout(left, bob.recv_event()).await {
                Ok(Ok(Some(ev))) => ev,
                Err(_elapsed) => break,
                Ok(Ok(None)) => panic!(
                    "bob: канал событий закрыт до квитанций \
                     (events_read={bob_events_read} kinds={bob_kinds:?})"
                ),
                Ok(Err(e)) => panic!(
                    "bob: node_loop умер до квитанций: {e:?} \
                     (events_read={bob_events_read} kinds={bob_kinds:?})"
                ),
            };
            bob_events_read += 1;
            *bob_kinds.entry(kind(&ev)).or_default() += 1;
            if let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            {
                assert_eq!(sid, &send_id, "чужая квитанция в сцене");
                match status {
                    SendStatus::Queued => queued = true,
                    SendStatus::Sending => sending = true,
                    // Доставка состоялась ⇒ отправка тем более была; ждать
                    // `Sending` после неё значило бы ждать прошлого.
                    SendStatus::Delivered { .. } => sending = true,
                    // НЕ падение и не конец — так эти два статуса и определены
                    // (`min-node/src/events.rs`, §`WaitingForPeer`): строка
                    // остаётся в очереди и уедет, когда адресат появится.
                    // Под нагрузкой первый контакт не складывается с первой
                    // попытки, и объявлять это крахом — читать транзиентное
                    // состояние как терминальное.
                    SendStatus::Resolving | SendStatus::WaitingForPeer => waiting_for_peer += 1,
                    // Терминальные: дальше по этой строке событий не будет,
                    // и это другой диагноз, чем «не успело».
                    other => panic!(
                        "отложенное сообщение ушло в терминальный статус: {other:?} \
                         (events_read={bob_events_read} waiting_for_peer={waiting_for_peer})"
                    ),
                }
            }
            if queued && sending {
                break;
            }
        }
        assert!(
            queued && sending,
            "узел не поднял отложенное сообщение при старте: queued={queued} sending={sending} \
             waiting_for_peer={waiting_for_peer} events_read={bob_events_read} \
             kinds={bob_kinds:?} waited_ms={}",
            restarted_at.elapsed().as_millis()
        );

        // Ждём по СМЫСЛУ, а не по числу событий — как в цикле bob'а выше.
        // Прежний предел «30 событий подряд» тратился на `ResourceReceiveProgress`
        // ТОЙ САМОЙ передачи, которую рука ждёт: доставка едет Resource-over-Link,
        // и число её прогресс-кадров задаёт нарезка, а не сцена. Под нагрузкой
        // кадров больше, поэтому бюджет кончался раньше доставки — замер у
        // `DELIVERY_WAIT`. Предел здесь — стена времени: она называет
        // «доставка не успела за N секунд», а не «сцена досмотрела 30 кадров».
        let alice_unread_ms = restarted_at.elapsed().as_millis();
        let wait_started = std::time::Instant::now();
        let mut delivered = false;
        let mut alice_events_read = 0usize;
        let mut alice_kinds: BTreeMap<String, usize> = BTreeMap::new();
        while wait_started.elapsed() < DELIVERY_WAIT {
            let left = DELIVERY_WAIT.saturating_sub(wait_started.elapsed());
            let ev = match tokio::time::timeout(left, alice.recv_event()).await {
                Ok(Ok(Some(ev))) => ev,
                // Тишина до стены — не отказ сама по себе: выходим из цикла и
                // отчитываемся прибором ниже, вместе со всем прочитанным.
                Err(_elapsed) => break,
                // Канал закрыт / узел умер сам — ждать больше нечего, и это
                // другой диагноз, чем «не успело».
                Ok(Ok(None)) => panic!(
                    "alice: канал событий закрыт до доставки \
                     (events_read={alice_events_read} kinds={alice_kinds:?})"
                ),
                Ok(Err(e)) => panic!(
                    "alice: node_loop умер до доставки: {e:?} \
                     (events_read={alice_events_read} kinds={alice_kinds:?})"
                ),
            };
            alice_events_read += 1;
            *alice_kinds.entry(kind(&ev)).or_default() += 1;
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
        if !delivered {
            // Диагноз снимается прибором, а не рассуждением: `rx_messages`
            // считается в `emit` ДО `try_send`, то есть «дошло и разобрано»
            // независимо от того, доехало ли событие до потребителя;
            // `dropped_events` — переполнения bounded-полосы.
            let am = alice.metrics();
            let bm = bob.metrics();
            alice.stop().await.ok();
            let inbox = alice
                .history("alice".to_string(), 50)
                .map(|h| h.len())
                .unwrap_or(usize::MAX);
            panic!(
                "alice не получила отложенное сообщение: \
                 alice_events_read={alice_events_read} alice_kinds={alice_kinds:?} \
                 alice_rx_messages={} alice_dropped_events={} alice_inbox_rows={inbox} \
                 bob_events_read={bob_events_read} bob_kinds={bob_kinds:?} \
                 bob_tx_messages={} alice_unread_ms={alice_unread_ms} \
                 waited_ms={}",
                am.rx_messages,
                am.dropped_events,
                bm.tx_messages,
                wait_started.elapsed().as_millis()
            );
        }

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
