// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DOES-NOT-CHECK-MTU`: композиция [`Transport::mtu`] по плечам.
//!
//! Метод заведён как шов для решения о дропе на релее (сегодня оно меряет
//! глобальной RNS-константой 499 Б, и на ней 2026-09-01 уже полегла групповая
//! доставка). Потребитель шва живёт в `min-node` и переводится отдельным
//! ходом; здесь пинится ПРАВИЛО, потому что оно неочевидное и его легко
//! «починить» обратно.
//!
//! Правило: у `MultiTransport` неизвестный потолок **обнуляет** ответ, а не
//! выпадает из минимума — в отличие от соседнего `capacity_bps`. Релейный
//! fan-out уходит на все плечи разом, поэтому плечо, не знающее своего
//! потолка, делает неизвестным общий.

use min_transport::ble::fragment::MAX_REASSEMBLY_BYTES;
use min_transport::{serve, start_ble_transport, Iface, MultiTransport, Transport};

/// 64 КиБ, выписанные руками: тест не должен ходить за той же константой,
/// которой считает код.
const BLE_CEILING_BY_HAND: usize = 64 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_leg_makes_the_whole_answer_unknown() {
    assert_eq!(MAX_REASSEMBLY_BYTES, BLE_CEILING_BY_HAND);

    // Рука 1: одно плечо, потолок которого известен.
    let (ble_a, _port_a) = start_ble_transport();
    assert_eq!(
        ble_a.mtu(),
        Some(BLE_CEILING_BY_HAND),
        "BLE знает свой потолок: его задаёт наш же реассемблер, а не GATT-MTU"
    );
    let only_known = MultiTransport::new(vec![Iface::Ble(ble_a)]);
    assert_eq!(only_known.mtu(), Some(BLE_CEILING_BY_HAND));

    // Рука 2: два известных плеча — минимум, и он реально СЧИТАЕТСЯ.
    // Оба BLE дают одно и то же число, поэтому минимум здесь не различал бы
    // «min» от «первого попавшегося»; различает его рука 3.
    let (ble_b, _port_b) = start_ble_transport();
    let (ble_c, _port_c) = start_ble_transport();
    let both_known = MultiTransport::new(vec![Iface::Ble(ble_b), Iface::Ble(ble_c)]);
    assert_eq!(both_known.mtu(), Some(BLE_CEILING_BY_HAND));

    // Рука 3 — собственно правило: плечо, не знающее потолка, обнуляет ответ.
    // TCP отвечает `None` намеренно: на том конце может стоять посторонний
    // RNS-узел с потолком 500 Б, и из типа плеча это не следует.
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    assert_eq!(server.mtu(), None, "TCP не вправе называть чужой потолок");
    let (ble_d, _port_d) = start_ble_transport();
    let mixed = MultiTransport::new(vec![Iface::Ble(ble_d), Iface::Server(server)]);
    assert_eq!(
        mixed.mtu(),
        None,
        "известное плечо не вправе отвечать за неизвестное: fan-out уйдёт на оба"
    );

    // Справка об исполнении: правило проверено на ОБОИХ исходах — при всех
    // известных ответ есть, при одном неизвестном его нет. Вырожденная
    // реализация («всегда None» либо «всегда min известных») не удовлетворяет
    // обе руки сразу.
}
