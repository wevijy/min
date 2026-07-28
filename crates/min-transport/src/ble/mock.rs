//! `mock_ble_pair` — два связанных [`BleTransportHandle`] поверх
//! tokio-mpsc, имитирующих GATT-чанк-трубу (Шаг 6 S2, D8).
//!
//! CI-«почти-e2e» слой: эмулятор не имеет BLE-радио (honest-boundary),
//! но фрагмент-codec + Transport-контракт + node_loop-драйв над BLE
//! проверяемы in-process. Зеркало `attachment_e2e.rs` two-node-
//! loopback, только «провод» = mpsc вместо TCP. Реальная радио-
//! интеграция = S6 (2 физ-устройства).
//!
//! Тест-support API (как `tcp_server::serve("127.0.0.1:0")`): малый,
//! pure-tokio, без unsafe — не gate'им фичей.

use min_identity::ADDRESS_LEN;
use tokio::task::JoinHandle;

use crate::ble::transport_handle::{
    start_ble_transport, BleInbound, BleTransportHandle, DEFAULT_BLE_MTU,
};

/// Идентичности сторон мок-пары (identity-hash, D2).
pub const MOCK_PEER_A: [u8; ADDRESS_LEN] = [0xAA; ADDRESS_LEN];
pub const MOCK_PEER_B: [u8; ADDRESS_LEN] = [0xBB; ADDRESS_LEN];

/// Связанная мок-BLE-пара: A↔B. Каждая сторона видит другую как
/// подключённого пира; outbound одной = inbound-чанки другой
/// (`from` = identity отправителя). Релейная task держится в
/// возвращаемом handle, чтобы не дропнуться.
pub struct MockBlePair {
    pub a: BleTransportHandle,
    pub b: BleTransportHandle,
    _relay: JoinHandle<()>,
}

/// Поднять мок-пару с заданным MTU (фрагментация реально работает при
/// малом MTU). Сразу эмитит `PeerConnected` обеим сторонам.
pub fn mock_ble_pair_with_mtu(mtu: u16) -> MockBlePair {
    let (a, port_a) = start_ble_transport();
    let (b, port_b) = start_ble_transport();

    let a_in = port_a.inbound_tx.clone();
    let b_in = port_b.inbound_tx.clone();
    let mut a_out = port_a.outbound_rx;
    let mut b_out = port_b.outbound_rx;
    let a_in_relay = port_a.inbound_tx;
    let b_in_relay = port_b.inbound_tx;

    let relay = tokio::spawn(async move {
        // handshake: каждая сторона «видит» другую.
        let _ = a_in
            .send(BleInbound::PeerConnected {
                peer: MOCK_PEER_B,
                mtu,
            })
            .await;
        let _ = b_in
            .send(BleInbound::PeerConnected {
                peer: MOCK_PEER_A,
                mtu,
            })
            .await;
        loop {
            tokio::select! {
                Some(o) = a_out.recv() => {
                    // A послал пиру B → B принимает чанк «от A».
                    if b_in_relay
                        .send(BleInbound::Chunk { from: MOCK_PEER_A, chunk: o.chunk })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Some(o) = b_out.recv() => {
                    if a_in_relay
                        .send(BleInbound::Chunk { from: MOCK_PEER_B, chunk: o.chunk })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                else => return,
            }
        }
    });

    MockBlePair {
        a,
        b,
        _relay: relay,
    }
}

/// Мок-пара с дефолтным GATT MTU (185).
pub fn mock_ble_pair() -> MockBlePair {
    mock_ble_pair_with_mtu(DEFAULT_BLE_MTU)
}
