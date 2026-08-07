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
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Iface, MultiTransport,
    Transport,
};
use std::time::Duration;

/// Подключить пира и НЕ дренировать outbound: очередь (64) заполнится и
/// начнёт отбрасывать. Возвращаем `port`, чтобы `inbound_tx` не закрылся —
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

/// Тот же пир, но радио исправно сливает очередь — контрольная рука.
async fn handle_with_draining_radio(peer: [u8; ADDRESS_LEN]) -> BleTransportHandle {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    tokio::spawn(async move {
        let _keep = keep_tx;
        while out.recv().await.is_some() {}
    });
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    h
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_counts_its_own_drops_when_the_radio_stops_draining() {
    let (h, _port) = handle_with_stalled_radio([0x21; ADDRESS_LEN]).await;
    assert_eq!(h.dropped_frames(), 0, "до отправок дропов быть не может");

    // Очередь 64 чанка. Шлём заведомо больше, чем влезет; `broadcast` —
    // best-effort путь, он не ждёт места, а отбрасывает пакет целиком.
    let mut refused = 0usize;
    for _ in 0..100 {
        if h.broadcast(vec![0xAB; 64]).await == 0 {
            refused += 1;
        }
    }

    assert!(refused > 0, "сцена не воспроизвела переполнение");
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
    let h = handle_with_draining_radio([0x22; ADDRESS_LEN]).await;
    for _ in 0..100 {
        assert_eq!(h.broadcast(vec![0xCD; 64]).await, 1);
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
    let healthy = handle_with_draining_radio([0x32; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(stalled), Iface::Ble(healthy)]);

    for _ in 0..100 {
        mt.broadcast(vec![0xEF; 64]).await;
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
