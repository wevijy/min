// SPDX-License-Identifier: Apache-2.0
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
//! **Лечение — резерв на каждого пира** (решение автора 2026-09-01, после того
//! как замер ниже назвал цену бездействия числом). За каждым соседом держится
//! доля общей очереди, считаемая от ЧИСЛА АКТИВНЫХ ПИРОВ; сосед, объявивший
//! малый MTU, больше не может выбрать чужие места. Цена принята осознанно и
//! тоже замерена — `the_reserve_costs_the_ceiling_and_the_number_is_named`.
//!
//! Что резерв НЕ лечит: порядок обхода `fanout` по-прежнему из `HashMap`, то
//! есть при отказе не определено, кто откажет первым. После резерва это уже не
//! про справедливость (доля у каждого своя независимо от порядка), а только про
//! порядок диагностики.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::{
    BLE_OUTBOUND_QUEUE_DEPTH, PER_PEER_RESERVE, WORST_CHUNKS_PER_PACKET,
};
use min_transport::ble::HEADER_SIZE;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, Transport, TransportAddr, DEFAULT_BLE_MTU,
    MAX_BLE_MTU, MAX_BLE_PEERS, MIN_BLE_MTU,
};
use std::time::Duration;

const PEER: [u8; ADDRESS_LEN] = [0x91; ADDRESS_LEN];
/// Потолок Reticulum-пакета.
const PACKET_LEN: usize = 500;
/// Числа сегодняшнего дня, выписанные РУКАМИ, а не взятые из тех констант,
/// которыми считает код: тест, идущий за константой, от смены её значения не
/// краснеет. Проверяются против неё в [`the_budget_numbers_are_what_we_think`].
const WORST_CHUNKS_BY_HAND: usize = 28;
const QUEUE_DEPTH_BY_HAND: usize = 896;

/// Литерал-трипвайр на весь файл. Отдельным тестом, а не преамбулой в каждом:
/// проверяемое одно и то же, а падать оно обязано с одним внятным диагнозом.
#[test]
fn the_budget_numbers_are_what_we_think() {
    assert_eq!(MIN_BLE_MTU, 23);
    assert_eq!(DEFAULT_BLE_MTU, 185);
    assert_eq!(MAX_BLE_MTU, 517);
    assert_eq!(MAX_BLE_PEERS, 32);
    // 500 Б при payload 23−5=18 ⇒ 28 фрагментов.
    assert_eq!(PACKET_LEN.div_ceil(MIN_BLE_MTU as usize - HEADER_SIZE), 28);
    assert_eq!(WORST_CHUNKS_PER_PACKET, WORST_CHUNKS_BY_HAND);
    // Резерв — один худший пакет на каждого из 32 пиров ⇒ 32×28 = 896.
    assert_eq!(PER_PEER_RESERVE, WORST_CHUNKS_BY_HAND);
    assert_eq!(BLE_OUTBOUND_QUEUE_DEPTH, QUEUE_DEPTH_BY_HAND);
    assert_eq!(MAX_BLE_PEERS * WORST_CHUNKS_BY_HAND, QUEUE_DEPTH_BY_HAND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_packet_at_the_worst_legal_mtu_claims_a_named_share_of_the_shared_queue() {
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
    assert_eq!(queued, WORST_CHUNKS_BY_HAND);

    // Собственно граница: худший законный пакет обязан помещаться в долю
    // ОДНОГО пира при полном составе соседей. Не поместись он — резерв стал бы
    // запретом слать, а не гарантией места.
    assert!(
        queued <= PER_PEER_RESERVE,
        "худший пакет {queued} чанков не влезает в долю пира {PER_PEER_RESERVE}"
    );
}

/// Резерв: **ни один сосед не теряет кадр из-за чужого MTU**.
///
/// Прибор: три пира, один broadcast, очередь никто не драйнит (радио молчит —
/// это и есть худший законный случай). Считается, скольким пирам кадр реально
/// уехал, а не «не упало».
///
/// До резерва этот же прибор на этой же сцене давал **2 из 3** (56 из 64 мест
/// занимали первые двое, третьему нужно было ещё 28) — замер 2026-09-01, он и
/// был красной рукой этой правки.
///
/// Контрфактная рука обязательна и стоит рядом: та же тройка при дефолтном
/// MTU. Она отделяет «резерв работает» от «просто стало больше мест»: числа
/// чанков в очереди у рук РАЗНЫЕ (84 против 9), то есть сцена различает MTU, а
/// вырожденный «всем всегда да» удовлетворил бы обе одинаково.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_connected_peer_keeps_its_reserved_share_of_the_queue() {
    /// При дефолтном MTU 185 тот же пакет — 3 чанка.
    const DEFAULT_CHUNKS_PER_PACKET: usize = 3;
    assert_eq!(
        PACKET_LEN.div_ceil(DEFAULT_BLE_MTU as usize - HEADER_SIZE),
        DEFAULT_CHUNKS_PER_PACKET
    );

    // Рука 1: худший законный MTU — тот самый случай, на котором ломалось.
    let (sent_worst, queued_worst, dropped_worst) = broadcast_to_three(MIN_BLE_MTU).await;
    assert_eq!(
        sent_worst, 3,
        "кадр обязан уехать ВСЕМ трём: у каждого свой резерв"
    );
    assert_eq!(
        queued_worst,
        3 * WORST_CHUNKS_BY_HAND,
        "справка об исполнении: столько чанков реально легло в очередь"
    );
    assert_eq!(dropped_worst, 0, "обделённых быть не должно");

    // Рука 2 (контрфакт): тот же пакет, те же три пира, дефолтный MTU.
    let (sent_default, queued_default, dropped_default) = broadcast_to_three(DEFAULT_BLE_MTU).await;
    assert_eq!(
        sent_default, 3,
        "при дефолтном MTU обделённых быть не должно"
    );
    assert_eq!(queued_default, 3 * DEFAULT_CHUNKS_PER_PACKET);
    assert_eq!(dropped_default, 0);
}

/// Поднять транспорт с тремя пирами одного `mtu`, разослать один пакет и
/// вернуть `(кому уехало, сколько чанков в очереди, сколько дропов)`.
///
/// Очередь драйнится **после** broadcast'а: во время него радио обязано
/// молчать, иначе мерился бы темп слива, а не доля очереди.
async fn broadcast_to_three(mtu: u16) -> (usize, usize, u64) {
    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;

    let peers: [[u8; ADDRESS_LEN]; 3] = [
        [0xA1; ADDRESS_LEN],
        [0xB2; ADDRESS_LEN],
        [0xC3; ADDRESS_LEN],
    ];
    for peer in peers {
        inbound_tx
            .send(BleInbound::PeerConnected { peer, mtu })
            .await
            .unwrap();
    }
    for _ in 0..200 {
        if handle.peer_count().await == peers.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        handle.peer_count().await,
        peers.len(),
        "не все пиры зарегистрировались — мерить нечего"
    );

    let sent = handle.broadcast(vec![0xCD; PACKET_LEN]).await;

    let mut queued = 0usize;
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_millis(200), outbound_rx.recv()).await
    {
        queued += 1;
    }
    (sent, queued, handle.dropped_frames())
}

/// **Цена резерва, названная числом.** Резерв обязан стоить потолка суммарных
/// доставок — иначе это не резерв, а просто увеличенная очередь.
///
/// Сцена подобрана так, чтобы цена была видна ОДНИМ прогоном, без второй
/// сборки: два соседа с РАЗНЫМ аппетитом. `slow` на минимальном MTU берёт 28
/// мест за кадр, `fast` на максимальном — 1. Доля у обоих одна и та же
/// (`BLE_OUTBOUND_QUEUE_DEPTH / 2` = 448), поэтому `slow` выбирает свою за
/// 16 кадров, а `fast` за те же 16 кадров тратит 16 мест.
///
/// Дальше и лежит цена: на 17-м кадре `slow` получает отказ, **хотя в очереди
/// свободно больше, чем ему нужно**. Без резерва этот кадр уехал бы — потолок
/// `slow` был бы 896/28 = 32 кадра вместо 16. Ровно за это заплачено, и
/// заплачено сознательно.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reserve_costs_the_ceiling_and_the_number_is_named() {
    const SLOW: [u8; ADDRESS_LEN] = [0xD4; ADDRESS_LEN];
    const FAST: [u8; ADDRESS_LEN] = [0xE5; ADDRESS_LEN];
    /// Доля при двух подключённых соседях.
    const SHARE_OF_TWO: usize = QUEUE_DEPTH_BY_HAND / 2;
    /// Сколько худших кадров помещается в долю: 448 / 28.
    const SLOW_CEILING_UNDER_RESERVE: usize = SHARE_OF_TWO / WORST_CHUNKS_BY_HAND;
    /// Сколько их уехало бы, будь потолком вся очередь: 896 / 28.
    const SLOW_CEILING_WITHOUT_RESERVE: usize = QUEUE_DEPTH_BY_HAND / WORST_CHUNKS_BY_HAND;

    assert_eq!(SHARE_OF_TWO, 448);
    assert_eq!(SLOW_CEILING_UNDER_RESERVE, 16);
    assert_eq!(SLOW_CEILING_WITHOUT_RESERVE, 32);
    // На максимальном MTU пакет — один чанк; без этого «аппетиты разные» было
    // бы словом, а не свойством сцены.
    assert_eq!(PACKET_LEN.div_ceil(MAX_BLE_MTU as usize - HEADER_SIZE), 1);

    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;
    for (peer, mtu) in [(SLOW, MIN_BLE_MTU), (FAST, MAX_BLE_MTU)] {
        inbound_tx
            .send(BleInbound::PeerConnected { peer, mtu })
            .await
            .unwrap();
    }
    for _ in 0..200 {
        if handle.peer_count().await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(handle.peer_count().await, 2, "сцена не собралась");

    // Радио молчит весь цикл: очередь между кадрами не пустеет, а именно это и
    // делает резерв наблюдаемым.
    let mut rounds_with_both = 0usize;
    let mut first_partial_round = None;
    for round in 1..=SLOW_CEILING_UNDER_RESERVE + 1 {
        let sent = handle.broadcast(vec![0x5A; PACKET_LEN]).await;
        if sent == 2 {
            rounds_with_both += 1;
        } else if first_partial_round.is_none() {
            first_partial_round = Some((round, sent));
        }
    }

    // Справка об исполнении: цикл реально прогнал столько кадров, сколько
    // обещал, и отказ случился НЕ на первом.
    assert_eq!(
        rounds_with_both, SLOW_CEILING_UNDER_RESERVE,
        "оба пира получали кадр ровно пока хватало доли slow'а"
    );
    assert_eq!(
        first_partial_round,
        Some((SLOW_CEILING_UNDER_RESERVE + 1, 1)),
        "на 17-м кадре обязан отказать ровно один пир — slow, выбравший долю"
    );

    // И вот цена: сколько мест стояло свободными в момент отказа.
    let mut queued_slow = 0usize;
    let mut queued_fast = 0usize;
    while let Ok(Some(out)) =
        tokio::time::timeout(Duration::from_millis(200), outbound_rx.recv()).await
    {
        match out.to {
            SLOW => queued_slow += 1,
            FAST => queued_fast += 1,
            _ => panic!("чанк неизвестному пиру"),
        }
    }
    assert_eq!(
        queued_slow,
        SLOW_CEILING_UNDER_RESERVE * WORST_CHUNKS_BY_HAND,
        "slow занял ровно свою долю, не больше"
    );
    assert_eq!(
        queued_fast,
        SLOW_CEILING_UNDER_RESERVE + 1,
        "fast не пострадал: его кадры уехали все, включая 17-й"
    );

    let free_at_refusal = QUEUE_DEPTH_BY_HAND - queued_slow - queued_fast;
    assert!(
        free_at_refusal >= WORST_CHUNKS_BY_HAND,
        "цена не воспроизведена: в момент отказа свободных мест {free_at_refusal}, \
         кадру нужно {WORST_CHUNKS_BY_HAND} — если места не хватало, отказал бы и \
         прежний код, и резерв тут ни при чём"
    );
    // Потолок slow'а срезан ВДВОЕ — это и есть заплаченное.
    assert_eq!(SLOW_CEILING_WITHOUT_RESERVE / SLOW_CEILING_UNDER_RESERVE, 2);
}
