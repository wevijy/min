// SPDX-License-Identifier: Apache-2.0
//! Шаг 6 S2.5: G9 tunnel-table — anti-loop при dual-transport relay.
//!
//! Проверяет на границе `MultiTransport::broadcast_except`
//! (== relay-путь node.rs:499/508/520):
//!  (1) N=1 ⇒ G9 прозрачен (S0-инвариант: тот же пакет релеится
//!      каждый раз — Reticulum сам анти-loop'ит single-iface);
//!  (2) N≥2 ⇒ повторный тот же пакет (петля через другой iface)
//!      подавляется (return 0), различный — релеится;
//!  (3) `broadcast` (self-announce путь) НЕ дедуплицируется даже при
//!      N≥2 — легит-ретрансмиты целы.

use min_identity::ADDRESS_LEN;
use min_transport::{
    start_ble_transport, BleInbound, BleTransportHandle, Iface, MultiTransport, Transport,
    TransportAddr,
};
use std::net::SocketAddr;
use std::time::Duration;

/// Поднять BLE-handle с одним подключённым пиром `peer`; outbound
/// дренируется фоном (иначе backpressure застопорит send).
async fn handle_with_peer(peer: [u8; ADDRESS_LEN]) -> BleTransportHandle {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    // держим inbound_tx живым + дренируем outbound.
    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    tokio::spawn(async move {
        let _keep = keep_tx;
        while out.recv().await.is_some() {}
    });
    // дождаться регистрации пира converter-task'ой.
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    h
}

/// Не-Ble адрес — не матчит Ble-пиров ⇒ полный fan-out по всем iface
/// (моделирует relay пакета, пришедшего с TCP/UDP, на BLE-iface'ы).
fn other_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:9".parse::<SocketAddr>().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_transparent_at_n1() {
    let h = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h)]);

    // N=1: тот же пакет релеится КАЖДЫЙ раз (G9 неактивен).
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
    assert_eq!(mt.broadcast_except(other_addr(), b"pkt".to_vec()).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_dedups_relay_at_n2() {
    let h1 = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let h2 = handle_with_peer([0x22; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h1), Iface::Ble(h2)]);

    // Первый relay пакета: fan-out на оба iface (по 1 пиру) = 2.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"loop-pkt".to_vec())
            .await,
        2
    );
    // Тот же пакет вернулся петлёй через другой iface ⇒ G9 подавил.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"loop-pkt".to_vec())
            .await,
        0
    );
    assert_eq!(
        mt.broadcast_except(other_addr(), b"loop-pkt".to_vec())
            .await,
        0
    );
    // Другой пакет — релеится нормально.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"other-pkt".to_vec())
            .await,
        2
    );
    // И он тоже теперь под dedup.
    assert_eq!(
        mt.broadcast_except(other_addr(), b"other-pkt".to_vec())
            .await,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn g9_does_not_touch_broadcast_path() {
    let h1 = handle_with_peer([0x11; ADDRESS_LEN]).await;
    let h2 = handle_with_peer([0x22; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(h1), Iface::Ble(h2)]);

    // `broadcast` (self-announce путь, node.rs:269) — НЕ дедуплицируется
    // даже при N≥2: идентичный self-announce каждую секунду должен
    // уходить каждый раз.
    assert_eq!(mt.broadcast(b"announce".to_vec()).await, 2);
    assert_eq!(mt.broadcast(b"announce".to_vec()).await, 2);
    assert_eq!(mt.broadcast(b"announce".to_vec()).await, 2);
}
