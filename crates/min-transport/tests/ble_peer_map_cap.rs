// SPDX-License-Identifier: Apache-2.0
//! `BLE-HANDLE-PEER-MAP-UNCAPPED`: карта `peers` в `BleTransportHandle` росла
//! на каждый `PeerConnected` без потолка и без вытеснения, а ключом ей служит
//! **заявленный** соседом identity-hash.
//!
//! ⚠️ Посылка про доказательство владения ЧАСТИЧНО отменена 2026-09-01
//! (`SEC-BLE-SYMMETRIC-AUTH` закрыта): peripheral теперь верифицирует
//! id-binding central'а вторым раундом до `Authed`, поэтому под ИЗВЕСТНЫМ
//! id чужак сюда больше не попадает. Для НЕЗНАКОМОГО пира (`UNKNOWN_PEER`,
//! принятый компромисс «права визитки») ключ по-прежнему всего лишь
//! заявленный — то есть потолок ниже остаётся нужен, но заполнять карту
//! фиктивными пирами теперь можно только не выдавая себя за знакомого.
//!
//! Последствие не сводится к памяти (~48 Б на запись): `broadcast` обходит
//! снимок карты целиком и на каждого зовёт `try_send_chunks_to`, который
//! отказывает, как только свободных мест меньше, чем фрагментов. Мест в общей
//! очереди 64, порядок обхода `HashMap` рандомизирован ⇒ при N фиктивных пирах
//! announce перестаёт доходить до настоящего соседа.
//!
//! Сиблинг-класс на соседнем транспорте уже закрыт потолком
//! (`AUTOIFACE-PEER-TABLE-UNCAPPED`); Rust-плечо BLE было последним местом, где
//! потолок ещё мог бы стоять.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, Transport, TransportEvent, DEFAULT_BLE_MTU, MAX_BLE_PEERS,
};
use std::time::Duration;

/// Насколько сосед перебирает потолок.
const OVERSHOOT: usize = 8;

fn claimed_id(n: usize) -> [u8; ADDRESS_LEN] {
    let mut id = [0u8; ADDRESS_LEN];
    id[..std::mem::size_of::<usize>()].copy_from_slice(&n.to_be_bytes());
    id
}

/// Считать `PeerConnected`-события, пока они идут.
async fn drain_connected(handle: &mut min_transport::BleTransportHandle) -> usize {
    let mut seen = 0usize;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), handle.recv()).await {
        if matches!(ev, TransportEvent::PeerConnected(_)) {
            seen += 1;
        }
    }
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claimed_peer_ids_cannot_grow_the_map_past_the_cap() {
    let (mut handle, port) = start_ble_transport();

    let attempts = MAX_BLE_PEERS + OVERSHOOT;
    for n in 0..attempts {
        port.inbound_tx
            .send(BleInbound::PeerConnected {
                peer: claimed_id(n),
                mtu: DEFAULT_BLE_MTU,
            })
            .await
            .expect("inbound-канал обязан принять событие");
    }

    // Справка об исполнении: считаем именно ПРОШЕДШИЕ события, а не «не упало».
    let connected = drain_connected(&mut handle).await;
    assert_eq!(
        connected, MAX_BLE_PEERS,
        "наверх поднялось {connected} PeerConnected из {attempts} заявленных"
    );
    assert_eq!(
        handle.peer_count().await,
        MAX_BLE_PEERS,
        "карта пиров выросла за потолок"
    );

    // Уже известный пир потолком не отсекается: он переобъявляет MTU.
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer: claimed_id(0),
            mtu: DEFAULT_BLE_MTU + 1,
        })
        .await
        .unwrap();
    assert_eq!(
        drain_connected(&mut handle).await,
        1,
        "переподключение известного пира обязано доходить наверх"
    );
    assert_eq!(handle.peer_count().await, MAX_BLE_PEERS);

    // Освободившееся место занимает следующий: потолок — не «навсегда закрыто».
    port.inbound_tx
        .send(BleInbound::PeerDisconnected {
            peer: claimed_id(0),
        })
        .await
        .unwrap();
    while handle.peer_count().await == MAX_BLE_PEERS {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = drain_connected(&mut handle).await;
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer: claimed_id(attempts),
            mtu: DEFAULT_BLE_MTU,
        })
        .await
        .unwrap();
    assert_eq!(
        drain_connected(&mut handle).await,
        1,
        "после дисконнекта место обязано освободиться"
    );
    assert_eq!(handle.peer_count().await, MAX_BLE_PEERS);
}
