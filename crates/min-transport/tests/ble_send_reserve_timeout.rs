// SPDX-License-Identifier: Apache-2.0
//! `BLE-SEND-RESERVE-TIMEOUT-MULTIPLIES-PER-FRAGMENT`: докблок `send_packet_to`
//! обещал «зависнуть нельзя — каждое ожидание ограничено `SEND_ENQUEUE_TIMEOUT`».
//! Ограничено было КАЖДОЕ, а не вызов: `timeout` стоял внутри цикла
//! резервирования, по одному пермиту на фрагмент, поэтому верхняя граница
//! одного `send_to` равнялась `chunks.len() × SEND_ENQUEUE_TIMEOUT`.
//!
//! Обе ручки держит сосед: число фрагментов задаёт объявленный им GATT-MTU
//! (при минимальных 23 Б полезная нагрузка 18 Б, и 500-байтовый пакет режется
//! на 28 чанков), а темп слива — его connection-интервал, который по спеке
//! доходит до 4 с. При таком темпе **каждый отдельный `reserve` укладывается в
//! 5 с, то есть страж не срабатывает ни разу**, а сумма вешает `node_loop`,
//! который ждёт `send_to` прямо в своей петле.
//!
//! Сцена детерминированная: виртуальные часы (`start_paused`) — величина стойла
//! не зависит от загрузки машины.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::HEADER_SIZE;
use min_transport::transport::SEND_ENQUEUE_TIMEOUT;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, Transport, TransportAddr, MIN_BLE_MTU,
};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Верх диапазона BLE connection-интервала (докблок `capacity_bps`: 7.5 мс…4 с).
/// Меньше [`SEND_ENQUEUE_TIMEOUT`] ⇒ таймаут НА ИТЕРАЦИЮ не срабатывает никогда.
const SLOW_DRAIN_PERIOD: Duration = Duration::from_secs(4);

const PEER: [u8; ADDRESS_LEN] = [0x77; ADDRESS_LEN];
/// Реальный потолок Reticulum-пакета.
const PACKET_LEN: usize = 500;

#[tokio::test(start_paused = true)]
async fn one_send_to_is_bounded_by_one_timeout_not_by_the_fragment_count() {
    assert!(
        SLOW_DRAIN_PERIOD < SEND_ENQUEUE_TIMEOUT,
        "сцена бессмысленна, если каждый отдельный reserve и так упирается в таймаут"
    );

    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;

    // Сосед объявляет минимальный по спеке GATT-MTU — максимум фрагментов.
    inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: MIN_BLE_MTU,
        })
        .await
        .unwrap();
    for _ in 0..200 {
        if handle.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(handle.peer_count().await, 1, "peer не зарегистрировался");

    let chunks_per_packet = PACKET_LEN.div_ceil(MIN_BLE_MTU as usize - HEADER_SIZE);
    assert_eq!(chunks_per_packet, 28, "арифметика сцены разошлась с файлом");

    // Забиваем очередь, ничего не сливая: столько пакетов уезжает целиком.
    let packet = vec![0xAB; PACKET_LEN];
    let addr = TransportAddr::Ble(PEER);
    let prefill = BLE_OUTBOUND_QUEUE_DEPTH / chunks_per_packet;
    assert_eq!(
        prefill, 32,
        "очередь вмещает не столько пакетов — сцена сдвинулась"
    );
    for _ in 0..prefill {
        handle
            .send_to(addr, packet.clone())
            .await
            .expect("пустая очередь обязана принять пакет");
    }

    // Радио сливает по одному слоту раз в SLOW_DRAIN_PERIOD.
    let drained = Arc::new(AtomicUsize::new(0));
    let drained_task = Arc::clone(&drained);
    let drain = tokio::spawn(async move {
        loop {
            tokio::time::sleep(SLOW_DRAIN_PERIOD).await;
            match outbound_rx.recv().await {
                Some(_) => {
                    drained_task.fetch_add(1, Ordering::Relaxed);
                }
                None => return,
            }
        }
    });

    // Третьему пакету свободных мест не хватает: он ждёт слива.
    let started = tokio::time::Instant::now();
    let err = handle
        .send_to(addr, packet.clone())
        .await
        .expect_err("очередь не сливается — отправка обязана отказать, а не уехать");
    let elapsed = started.elapsed();
    drain.abort();

    assert_eq!(
        err.kind(),
        ErrorKind::TimedOut,
        "затор временный ⇒ различитель «повторяй позже»"
    );
    // Справка об исполнении: путь ДЕЙСТВИТЕЛЬНО ждал (а не отказал сразу по
    // ёмкости) и радио за это время слило хотя бы один слот — значит отдельные
    // `reserve` в свой таймаут укладывались, и прежний код не отказал бы вовсе.
    assert!(
        elapsed >= SEND_ENQUEUE_TIMEOUT,
        "ожидание не исполнялось: {elapsed:?}"
    );
    assert!(
        drained.load(Ordering::Relaxed) >= 1,
        "сцена не слила ни одного слота — отдельный reserve упирался в таймаут"
    );
    // Собственно граница: ОДИН таймаут на вызов, а не 28.
    assert!(
        elapsed < SEND_ENQUEUE_TIMEOUT * 2,
        "верхняя граница send_to умножилась на число фрагментов: {elapsed:?}"
    );
}
