// SPDX-License-Identifier: Apache-2.0
//! `BLE-SEND-ERROR-REASON-LOST`: три разные причины отказа отправки
//! возвращались вызывающему одним `ErrorKind::BrokenPipe` с текстом
//! «BLE outbound закрыт».
//!
//! Цена не косметическая. Причины лечатся по-разному, и по ошибке это должно
//! быть видно БЕЗ чтения логов:
//!   * очередь не сливается — затор временный, повтор осмыслен;
//!   * радио отвалилось — до реконнекта повторять нечего;
//!   * пакет длиннее всей очереди — не влезет никогда, повтор бессмыслен.
//!
//! Класс — «инструмент есть, а показания ничего не значат»: отказ был виден,
//! но неотличим, поэтому вызывающий не мог выбрать поведение.
//!
//! Различитель — `ErrorKind`, а не текст: на текст никто не программирует.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::HEADER_SIZE;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Transport, TransportAddr,
};
use std::io::ErrorKind;
use std::time::Duration;

const TEST_MTU: u16 = 185;
const PAYLOAD: usize = TEST_MTU as usize - HEADER_SIZE;

async fn connected(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, BleRadioPort) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer,
            mtu: TEST_MTU,
        })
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

/// Пакет длиннее всей очереди: мест больше, чем есть всего, не освободится
/// никогда. Отказ обязан быть немедленным и постоянным — `InvalidInput`,
/// а не «повторяй позже».
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_longer_than_the_whole_queue_is_permanent_refusal() {
    let peer = [0x51; ADDRESS_LEN];
    let (h, _port) = connected(peer).await;

    let too_big = vec![0x01; PAYLOAD * (BLE_OUTBOUND_QUEUE_DEPTH + 1)];
    let err = h
        .send_to(TransportAddr::Ble(peer), too_big)
        .await
        .expect_err("пакет длиннее всей очереди обязан отказать");

    assert_eq!(
        err.kind(),
        ErrorKind::InvalidInput,
        "постоянный отказ по свойству пакета обязан отличаться от заторов"
    );
}

/// Радио отвалилось (outbound-приёмник закрыт) ⇒ `BrokenPipe`. Повторять
/// нечего до реконнекта.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dead_radio_is_broken_pipe() {
    let peer = [0x52; ADDRESS_LEN];
    let (h, port) = connected(peer).await;

    // Приёмник outbound'а закрыт, inbound держим — иначе пир «отключится» сам
    // и мы померяем NotConnected вместо причины отказа отправки.
    let _keep = port.inbound_tx;
    drop(port.outbound_rx);

    let err = h
        .send_to(TransportAddr::Ble(peer), vec![0x02; PAYLOAD])
        .await
        .expect_err("закрытый outbound обязан отказать");

    assert_eq!(
        err.kind(),
        ErrorKind::BrokenPipe,
        "мёртвое радио — это BrokenPipe, а не временный затор"
    );
}

/// Очередь набита и не сливается ⇒ `TimedOut`: затор ВРЕМЕННЫЙ, и это
/// единственная из трёх причин, при которой повтор имеет смысл.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_queue_is_timed_out_not_broken_pipe() {
    let peer = [0x53; ADDRESS_LEN];
    let (h, _port) = connected(peer).await;

    for _ in 0..BLE_OUTBOUND_QUEUE_DEPTH {
        h.send_to(TransportAddr::Ble(peer), vec![0x03; PAYLOAD])
            .await
            .expect("набивка обязана влезать, пока есть места");
    }

    let err = h
        .send_to(TransportAddr::Ble(peer), vec![0x04; PAYLOAD])
        .await
        .expect_err("в полную несливающуюся очередь пакет не влезет");

    assert_eq!(
        err.kind(),
        ErrorKind::TimedOut,
        "временный затор обязан читаться как «повторяй», а не как «радио умерло»"
    );
}

/// Собственно свойство, ради которого правка делалась: три причины дают три
/// РАЗНЫХ `ErrorKind`. Без этой руки каждый тест по отдельности прошёл бы и
/// на старом коде, если бы кто-то выбрал для всех один и тот же вариант.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_three_reasons_are_pairwise_distinguishable() {
    let (h1, _p1) = connected([0x61; ADDRESS_LEN]).await;
    let too_long = h1
        .send_to(
            TransportAddr::Ble([0x61; ADDRESS_LEN]),
            vec![0x01; PAYLOAD * (BLE_OUTBOUND_QUEUE_DEPTH + 1)],
        )
        .await
        .unwrap_err()
        .kind();

    let (h2, p2) = connected([0x62; ADDRESS_LEN]).await;
    let _keep = p2.inbound_tx;
    drop(p2.outbound_rx);
    let radio_gone = h2
        .send_to(TransportAddr::Ble([0x62; ADDRESS_LEN]), vec![0x02; PAYLOAD])
        .await
        .unwrap_err()
        .kind();

    let (h3, _p3) = connected([0x63; ADDRESS_LEN]).await;
    for _ in 0..BLE_OUTBOUND_QUEUE_DEPTH {
        h3.send_to(TransportAddr::Ble([0x63; ADDRESS_LEN]), vec![0x03; PAYLOAD])
            .await
            .unwrap();
    }
    let stalled = h3
        .send_to(TransportAddr::Ble([0x63; ADDRESS_LEN]), vec![0x04; PAYLOAD])
        .await
        .unwrap_err()
        .kind();

    let kinds = [too_long, radio_gone, stalled];
    for (i, a) in kinds.iter().enumerate() {
        for b in kinds.iter().skip(i + 1) {
            assert_ne!(
                a, b,
                "причины обязаны различаться попарно: {kinds:?} — иначе \
                 вызывающий по-прежнему не может выбрать поведение"
            );
        }
    }
}
