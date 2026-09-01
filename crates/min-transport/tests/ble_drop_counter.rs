//! `QUEUE-2`: BLE отвечал на [`Transport::dropped_frames`] дефолтным нулём.
//!
//! Цена этого была не абстрактной. Продакшн-конфиг Android —
//! `MultiTransport[Iface::Ble, Iface::Auto]`, и ни один из двух метод не
//! реализовывал, поэтому `dropped_frames_per_iface()` возвращала `[0, 0]`
//! ВСЕГДА. Ровно это число (какой линк захлёбывается) и было причиной, по
//! которой разбивку заводили: сумма отвечает «сколько», но не «где», а лечение
//! у перегруженного TCP и у перегруженного BLE разное.
//!
//! Дропы при этом были настоящие и уходили в `trace!`, то есть не видны даже
//! под `RUST_LOG=debug`. Ноль без различителя читается как «потерь не было» —
//! `feedback_no_instrument_reads_as_coverage`.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::{BleFragmenter, BleReassembler, HEADER_SIZE};
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Iface, MultiTransport,
    Transport, TransportAddr,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Подключить пира и НЕ дренировать outbound: очередь заполнится и начнёт
/// отбрасывать. Возвращаем `port`, чтобы `inbound_tx` не закрылся —
/// иначе converter-task выйдет и пир «отключится» сам по себе.
async fn handle_with_stalled_radio(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, BleRadioPort) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    (h, port)
}

/// Сколько чанков радио уже забрало из outbound — рандеву отправителя с
/// drain-задачей.
type DrainedCount = Arc<AtomicU64>;

/// Тот же пир, но радио исправно сливает очередь — контрольная рука.
///
/// Счётчик слитого возвращается наружу не для красоты. `broadcast` внутри не
/// имеет ни одной точки yield'а (`peers.read()` без конкурента возвращается
/// сразу, `try_send_packet_to` синхронна), поэтому цикл из сотни отправок
/// подряд обгонял drain-задачу везде, где ей не досталось ОТДЕЛЬНОГО ядра.
/// Очередь честно переполнялась, best-effort `broadcast` по делу отказывал —
/// падал тест, а не продукт. Воспроизводится детерминированно под
/// `taskset -c 0`; на загруженной машине (11 параллельных сборок волны) —
/// примерно один красный прогон из десяти.
async fn handle_with_draining_radio(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, DrainedCount) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    let drained: DrainedCount = Arc::new(AtomicU64::new(0));
    let drained_task = Arc::clone(&drained);
    tokio::spawn(async move {
        let _keep = keep_tx;
        while out.recv().await.is_some() {
            drained_task.fetch_add(1, Ordering::Relaxed);
        }
    });
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    (h, drained)
}

/// Дождаться, пока радио заберёт всё отправленное. `yield_now` отдаёт
/// управление drain-задаче явно, поэтому сцена перестаёт зависеть от того,
/// нашлось ли для неё свободное ядро.
async fn wait_until_drained(drained: &DrainedCount, expected: u64) {
    while drained.load(Ordering::Relaxed) < expected {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_counts_its_own_drops_when_the_radio_stops_draining() {
    let (h, _port) = handle_with_stalled_radio([0x21; ADDRESS_LEN]).await;
    assert_eq!(h.dropped_frames(), 0, "до отправок дропов быть не может");

    // Шлём заведомо больше кадров, чем вмещает очередь; `broadcast` —
    // best-effort путь, он не ждёт места, а отбрасывает пакет целиком.
    // Число берётся ОТ глубины очереди, а не литералом: сцена обязана
    // переполнять её и после того, как глубину поменяли под резерв
    // (`BLE-OUTBOUND-QUEUE-SHARED-PEER-CONTROLLED-MTU`) — прежние 100 кадров
    // после этого перестали переполнять что-либо и тест зеленел бы впустую.
    let rounds = BLE_OUTBOUND_QUEUE_DEPTH + 36;
    let mut refused = 0usize;
    for _ in 0..rounds {
        if h.broadcast(vec![0xAB; 64]).await == 0 {
            refused += 1;
        }
    }

    // Справка об исполнении: кадр при MTU 185 — ровно один чанк, поэтому
    // отказов обязано быть ровно столько, на сколько кадров мы перебрали
    // глубину. «> 0» пропустило бы сцену, переполнившуюся на единицу.
    assert_eq!(
        refused,
        rounds - BLE_OUTBOUND_QUEUE_DEPTH,
        "сцена переполнила очередь не на столько кадров, на сколько собиралась"
    );
    assert_eq!(
        h.dropped_frames(),
        refused as u64,
        "счётчик обязан совпасть С ЧИСЛОМ отказов, а не просто быть ненулевым: \
         счётчик, срабатывающий не на то событие, иначе прошёл бы тест"
    );
}

/// Контрольная рука. Без неё «счётчик всегда 0» и «счётчик всегда > 0»
/// одинаково выглядели бы работающими.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_reports_zero_when_nothing_is_dropped() {
    let (h, drained) = handle_with_draining_radio([0x22; ADDRESS_LEN]).await;
    // 64-байтовый пакет при MTU 185 = ровно один чанк ⇒ после i-й отправки
    // радио обязано было забрать ровно i чанков.
    for sent in 1..=100u64 {
        assert_eq!(h.broadcast(vec![0xCD; 64]).await, 1);
        wait_until_drained(&drained, sent).await;
    }
    assert_eq!(
        h.dropped_frames(),
        0,
        "радио сливает очередь — отбрасывать нечего"
    );
}

/// Собственно то число, ради которого разбивку и заводили. До правки этот
/// ассерт нельзя было написать: обе ячейки были дефолтными нулями.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_transport_breakdown_names_the_choking_iface() {
    let (stalled, _port) = handle_with_stalled_radio([0x31; ADDRESS_LEN]).await;
    let (healthy, drained) = handle_with_draining_radio([0x32; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(stalled), Iface::Ble(healthy)]);

    // Как и выше: раундов больше, чем глубина очереди, иначе захлебнуться
    // застоявшемуся плечу не на чем.
    for sent in 1..=(BLE_OUTBOUND_QUEUE_DEPTH as u64 + 36) {
        mt.broadcast(vec![0xEF; 64]).await;
        wait_until_drained(&drained, sent).await;
    }

    let per_iface = mt.dropped_frames_per_iface();
    assert_eq!(per_iface.len(), 2);
    assert!(
        per_iface[0] > 0,
        "захлебнувшийся iface обязан назваться, а не раствориться в сумме"
    );
    assert_eq!(
        per_iface[1], 0,
        "здоровый iface не должен получить чужие дропы"
    );
    assert_eq!(
        mt.dropped_frames(),
        per_iface.iter().sum::<u64>(),
        "сумма обязана сходиться с разбивкой"
    );
}

// ---------------------------------------------------------------------------
// `BLE-SEND-PACKET-TO-NOT-ATOMIC` — адресный путь (`send_to`) обязан класть в
// outbound ЛИБО все фрагменты пакета, ЛИБО ни одного.
// ---------------------------------------------------------------------------

/// MTU, с которым `handle_with_stalled_radio` регистрирует пира.
const TEST_MTU: u16 = 185;

/// Полезная нагрузка одного фрагмента при [`TEST_MTU`]: пакет ровно такой
/// длины даёт РОВНО один чанк — им удобно набивать очередь по одному месту.
const PAYLOAD: usize = TEST_MTU as usize - HEADER_SIZE;

/// Сколько фрагментов у «большого» пакета в этих сценах. Взято больше, чем
/// свободных мест в набитой очереди, и меньше [`BLE_OUTBOUND_QUEUE_DEPTH`],
/// чтобы отказ был из-за занятости, а не из-за принципиальной невместимости.
const BIG_FRAGMENTS: usize = 10;

/// Задержка «просыпания» радио в контрольной руке. Заметно меньше
/// `SEND_ENQUEUE_TIMEOUT` (5 с) ⇒ отправитель обязан её пересидеть, а не
/// отказать сразу.
const RADIO_WAKEUP_DELAY: Duration = Duration::from_millis(100);

/// Поле `total` из заголовка фрагмента (`[type:u8][seq:u16 BE][total:u16 BE]`)
/// — по нему чанки разных пакетов различимы в общей очереди.
fn fragment_total(chunk: &[u8]) -> u16 {
    u16::from_be_bytes([chunk[3], chunk[4]])
}

/// Набить outbound одно-фрагментными пакетами, оставив ровно `free` мест.
async fn fill_outbound_leaving(h: &BleTransportHandle, peer: [u8; ADDRESS_LEN], free: usize) {
    for _ in 0..(BLE_OUTBOUND_QUEUE_DEPTH - free) {
        h.send_to(TransportAddr::Ble(peer), vec![0x01; PAYLOAD])
            .await
            .expect("одно-фрагментный пакет обязан влезть в свободную очередь");
    }
}

/// Собственно свойство «всё или ничего». До правки `send_packet_to` слал
/// чанки по одному и делал `return false` ПОСРЕДИ цикла: уже поставленные
/// фрагменты оставались в очереди и уезжали в эфир.
///
/// Ассерт на ТОЧНОЕ число чанков, а не «меньше 64»: обрыв на любом другом
/// фрагменте — тот же дефект, и «просто не полный пакет» его бы пропустил.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_send_to_leaves_not_one_fragment_behind_when_the_packet_does_not_fit() {
    let peer = [0x41; ADDRESS_LEN];
    let (h, mut port) = handle_with_stalled_radio(peer).await;

    let free = 4usize;
    fill_outbound_leaving(&h, peer, free).await;
    let filler = BLE_OUTBOUND_QUEUE_DEPTH - free;

    // BIG_FRAGMENTS чанков в `free` свободных мест не влезут.
    let err = h
        .send_to(
            TransportAddr::Ble(peer),
            vec![0x02; PAYLOAD * BIG_FRAGMENTS],
        )
        .await
        .expect_err("пакет не помещается — send_to обязан отказать");
    // `BLE-SEND-ERROR-REASON-LOST`: здесь стоял `BrokenPipe` — не потому, что
    // радио сломалось, а потому, что ВСЕ причины отказа сводились к нему.
    // Радио в этой сцене живо, просто не сливает очередь ⇒ затор временный,
    // и вызывающему это читается как «повторяй позже».
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(
        h.dropped_frames(),
        1,
        "отказ — это ОДИН дропнутый кадр, а не по дропу на каждый неушедший чанк"
    );

    let mut drained = Vec::new();
    while let Ok(o) = port.outbound_rx.try_recv() {
        drained.push(o);
    }
    assert_eq!(
        drained.len(),
        filler,
        "в очереди обязаны остаться только набивочные чанки: \
         отказавший пакет не имеет права оставить в эфире свой префикс"
    );
    assert!(
        drained.iter().all(|o| fragment_total(&o.chunk) == 1),
        "ни один чанк отказавшего пакета (total={BIG_FRAGMENTS}) не должен уехать"
    );
}

/// Зачем «всё или ничего» вообще нужно: полупосланный пакет ОТРАВЛЯЕТ
/// реассемблер получателя, а не просто теряется.
///
/// `BleReassembler` ключует буфер парой `(sender, total)` и сбрасывает
/// состояние только при рассогласовании `total`. Хвост обрезанного пакета
/// поэтому переживает следующий пакет ТОГО ЖЕ размера, и через один пакет
/// собирается химера из половинок двух разных сообщений.
///
/// Сцена намеренно прогоняет обрезок через РЕАЛЬНЫЙ `send_to`, а не через
/// собранный руками префикс: тест обязан падать из-за отправителя.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_send_to_does_not_poison_the_peer_reassembler_with_a_half_sent_packet() {
    let peer = [0x42; ADDRESS_LEN];
    let (h, mut port) = handle_with_stalled_radio(peer).await;

    // Одно свободное место при пакете на два фрагмента ⇒ обрыв ровно посередине.
    fill_outbound_leaving(&h, peer, 1).await;
    let truncated = vec![0x11; PAYLOAD * 2];
    h.send_to(TransportAddr::Ble(peer), truncated)
        .await
        .expect_err("двух-фрагментный пакет в одно место не влезает");

    // Всё, что реально уехало бы в эфир от этого пакета.
    let mut leaked = Vec::new();
    while let Ok(o) = port.outbound_rx.try_recv() {
        if fragment_total(&o.chunk) == 2 {
            leaked.push(o.chunk);
        }
    }

    // Сторона получателя: сначала утечка, затем два целых пакета того же размера.
    let mut reasm = BleReassembler::new();
    for chunk in &leaked {
        let _ = reasm.receive_fragment(chunk, peer);
    }
    let fragmenter = BleFragmenter::new(TEST_MTU);
    let second = vec![0x22; PAYLOAD * 2];
    let third = vec![0x33; PAYLOAD * 2];
    let mut assembled: Vec<Vec<u8>> = Vec::new();
    for packet in [&second, &third] {
        for fragment in fragmenter.fragment_packet(packet) {
            if let Ok(Some(done)) = reasm.receive_fragment(&fragment, peer) {
                assembled.push(done);
            }
        }
    }

    assert_eq!(
        assembled,
        vec![second, third],
        "получатель обязан собрать РОВНО два отправленных пакета; \
         хвост обрезанного склеивается со следующим в химеру, \
         которая проходит try_parse_packet как настоящий пакет"
    );
}

/// Контрольная рука: доказывает, что первые два теста зелены не случайно, и
/// заодно защищает от «починки» через голую проверку `capacity() < len` в
/// начале. `send_packet_to` асинхронна и по построению рассчитана на то, что
/// очередь РАЗГРЕБАЮТ во время отправки: превратить ожидание в мгновенный
/// отказ — это регресс полезного поведения, а не фикс.
///
/// Проходит и до правки, и после.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_send_to_still_waits_out_a_slow_radio_instead_of_refusing_outright() {
    let peer = [0x43; ADDRESS_LEN];
    let (h, port) = handle_with_stalled_radio(peer).await;

    // Свободных мест ноль: голая проверка ёмкости отказала бы здесь сразу.
    fill_outbound_leaving(&h, peer, 0).await;

    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _keep = keep_tx;
        tokio::time::sleep(RADIO_WAKEUP_DELAY).await;
        let mut seen = Vec::new();
        while let Some(o) = out.recv().await {
            seen.push(o);
            if seen.len() == BLE_OUTBOUND_QUEUE_DEPTH + BIG_FRAGMENTS {
                break;
            }
        }
        let _ = seen_tx.send(seen);
    });

    h.send_to(
        TransportAddr::Ble(peer),
        vec![0x02; PAYLOAD * BIG_FRAGMENTS],
    )
    .await
    .expect("радио разгребло очередь в пределах SEND_ENQUEUE_TIMEOUT");

    let seen = seen_rx.await.expect("drain-задача обязана дособрать чанки");
    assert_eq!(
        seen.iter()
            .filter(|o| fragment_total(&o.chunk) == BIG_FRAGMENTS as u16)
            .count(),
        BIG_FRAGMENTS,
        "все фрагменты дождавшегося пакета обязаны уехать"
    );
    assert_eq!(
        h.dropped_frames(),
        0,
        "ожидание места не должно превращаться в отказ"
    );
}
