//! `BLE-OUTBOUND-QUEUE-SHARED-PEER-CONTROLLED-MTU`: очередь «ядро → радио» одна
//! на всех пиров, а сколько мест в ней займёт ОДИН пакет, задаёт объявленный
//! соседом GATT-MTU.
//!
//! Поправка к посылке записи: очереди у `BleRadioManager` нет. Её `startOutboundPump`
//! (`BleRadioManager.kt:211-247`) тянет по одному чанку long-poll'ом
//! `recvBleOutbound` и пишет его fire-and-forget (`writeCharacteristic` /
//! `notifyCharacteristicChanged`, `:250-284`) — грепом по файлу не находится ни
//! `ArrayDeque`, ни `Channel`, ни иного накопителя. Очередь ровно одна и живёт
//! в Rust: `mpsc::channel::<BleOutbound>(BLE_OUTBOUND_QUEUE_DEPTH)`
//! (`ble/transport_handle.rs`). Механизм от этого не исчезает, но чинится он на
//! Rust-стороне.
//!
//! Этот тест — **граница, а не лечение**: он закрепляет, во сколько мест общей
//! очереди упирается один пакет одному пиру при худшем законном MTU. Раньше
//! верхнюю границу держало только Kotlin-плечо (`coerceIn(MIN_MTU, MAX_MTU)`);
//! FFI-граница MTU не смотрела вовсе, и объявленные 13 Б дали бы payload 8 Б,
//! то есть 63 чанка — один пакет одного соседа занимал бы очередь целиком.
//! Теперь диапазон проверяется на входе (`BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`),
//! и худший случай — 28 из 64.
//!
//! Что тест НЕ закрывает и что осталось решением: под затором порядок обхода
//! `fanout` рандомизирован `HashMap`'ом, поэтому КОГО именно обделит
//! `BroadcastQueueFull`, решает случай. Кого ронять под затором — политика
//! (дешёвых вперёд = голодание дорогого; round-robin = своя цена), и она
//! требует решения, а не тихой правки.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::HEADER_SIZE;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, Transport, TransportAddr, MIN_BLE_MTU,
};
use std::time::Duration;

const PEER: [u8; ADDRESS_LEN] = [0x91; ADDRESS_LEN];
/// Потолок Reticulum-пакета.
const PACKET_LEN: usize = 500;
/// Худшая законная доля одного пакета в общей очереди: 500 Б при MTU 23.
const WORST_CHUNKS_PER_PACKET: usize = 28;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_packet_at_the_worst_legal_mtu_claims_a_named_share_of_the_shared_queue() {
    // Литерал-трипвайр: числа сняты руками, а не выведены из тех же констант,
    // которыми считает код, — иначе тест пошёл бы за константой и не покраснел.
    assert_eq!(MIN_BLE_MTU, 23);
    assert_eq!(BLE_OUTBOUND_QUEUE_DEPTH, 64);
    assert_eq!(
        PACKET_LEN.div_ceil(MIN_BLE_MTU as usize - HEADER_SIZE),
        WORST_CHUNKS_PER_PACKET
    );

    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;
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

    handle
        .send_to(TransportAddr::Ble(PEER), vec![0xAB; PACKET_LEN])
        .await
        .expect("пустая очередь обязана принять пакет");

    // Справка об исполнении: считаем реально уехавшие чанки, а не «не упало».
    let mut queued = 0usize;
    while let Ok(Some(out)) =
        tokio::time::timeout(Duration::from_millis(200), outbound_rx.recv()).await
    {
        assert_eq!(out.to, PEER);
        queued += 1;
    }
    assert_eq!(queued, WORST_CHUNKS_PER_PACKET);

    // Собственно граница: один сосед не может занять очередь целиком — половина
    // мест остаётся остальным даже в худшем законном случае.
    assert!(
        queued * 2 <= BLE_OUTBOUND_QUEUE_DEPTH,
        "один пакет одного пира занял больше половины общей очереди: {queued} из {BLE_OUTBOUND_QUEUE_DEPTH}"
    );
}
