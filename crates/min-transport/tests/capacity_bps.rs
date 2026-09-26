// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-CAP-BANDWIDTH`: полоса интерфейса как ответ транспорта.
//!
//! Бюджет лимитера announce'ов — процент от полосы, и до появления
//! [`Transport::capacity_bps`] полоса приходила ТОЛЬКО из конфига узла
//! (дефолт 1 Мбит/с). На медленном интерфейсе такой бюджет завышен на
//! порядки, то есть лимитера там фактически нет.
//!
//! Здесь проверяется не арифметика лимитера (она в `min-node`), а контракт
//! транспортного слоя: продакшн-транспорт отвечает на вопрос ЯВНО, и его
//! ответ доезжает через обёртки `Iface`/`MultiTransport`, не подменяясь
//! дефолтом трейта по дороге.
//!
//! Сегодня все продакшн-плечи честно отвечают «не знаю» (`None`) — каждое со
//! своим разбором причины в докблоке. Это и есть приёмка «на дефолте ничего
//! не меняется»: пока никто не измеряет полосу, значение остаётся конфигурным.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Iface, MultiTransport,
    Transport,
};
use std::time::Duration;

async fn connected_ble(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, BleRadioPort) {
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

/// BLE знает согласованный MTU, но не connection-interval, а без него полоса
/// GATT-нотификаций не выводится. Ответ — `None`, и он написан в `impl`'е
/// явно: «не реализовано» и «измерено: неизвестно» обязаны различаться.
#[tokio::test]
async fn ble_answers_unknown_explicitly() {
    let (h, _port) = connected_ble([0xB1; ADDRESS_LEN]).await;
    assert_eq!(
        h.capacity_bps(),
        None,
        "BLE не знает своей полосы и обязан это сказать, а не назвать догадку"
    );
}

/// Обёртка над вариантами своего мнения о полосе не имеет — только
/// делегирует. Тест держит именно цепочку: `MultiTransport` → `Iface` → плечо.
/// Без него подмена дефолтом трейта где-нибудь по дороге прошла бы незаметно,
/// ровно как это случилось с `dropped_frames` (`QUEUE-2`).
#[tokio::test]
async fn the_wrappers_pass_the_answer_through() {
    let (h, _port) = connected_ble([0xB2; ADDRESS_LEN]).await;
    let iface = Iface::Ble(h);
    assert_eq!(iface.capacity_bps(), None, "Iface делегирует, а не решает");

    let multi = MultiTransport::new(vec![iface]);
    assert_eq!(
        multi.capacity_bps(),
        None,
        "плечо не знает полосы ⇒ и узел её не знает; выдумывать число здесь неоткуда"
    );
}
