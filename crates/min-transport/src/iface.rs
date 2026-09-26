// SPDX-License-Identifier: Apache-2.0
//! `Iface` — статический enum-диспетчер над конкретными транспортами.
//!
//! Шаг 6 (S0): подготовка multi-iface. `trait Transport` объявлен
//! `#[allow(async_fn_in_trait)]` (RPITIT) → НЕ dyn-compatible без
//! `async-trait`-зависимости. Enum со статической диспетчеризацией даёт
//! единообразную итерацию (`Vec<Iface>` в [`MultiTransport`]) без новых
//! зависимостей. `Iface::Ble` добавляется в S2.
//!
//! [`MultiTransport`]: crate::multi::MultiTransport

use std::io;

use crate::auto_iface::AutoInterfaceHandle;
use crate::ble::BleTransportHandle;
use crate::tcp_client::TcpClientHandle;
use crate::tcp_server::ServerHandle;
use crate::transport::{Transport, TransportAddr, TransportEvent};

/// Один сетевой интерфейс узла. Делегирует [`Transport`] нижележащему
/// конкретному хендлу через `match` (static dispatch, ноль dyn).
///
/// Полностью квалифицированный вызов `Transport::method(h, …)` —
/// чтобы не словить inherent-метод (`AutoInterfaceHandle::broadcast`
/// имеет одноимённый inherent с другой сигнатурой).
pub enum Iface {
    Server(ServerHandle),
    Client(TcpClientHandle),
    Auto(AutoInterfaceHandle),
    Ble(BleTransportHandle),
}

impl Transport for Iface {
    fn owns(&self, addr: &TransportAddr) -> bool {
        match self {
            Iface::Server(h) => Transport::owns(h, addr),
            Iface::Client(h) => Transport::owns(h, addr),
            Iface::Auto(h) => Transport::owns(h, addr),
            Iface::Ble(h) => Transport::owns(h, addr),
        }
    }

    fn dropped_frames(&self) -> u64 {
        match self {
            Iface::Server(t) => t.dropped_frames(),
            Iface::Client(t) => t.dropped_frames(),
            Iface::Auto(t) => t.dropped_frames(),
            Iface::Ble(t) => t.dropped_frames(),
        }
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: чистая делегация — знание о полосе живёт
    /// у конкретного плеча, а не у обёртки над вариантами.
    fn capacity_bps(&self) -> Option<u64> {
        match self {
            Iface::Server(t) => t.capacity_bps(),
            Iface::Client(t) => t.capacity_bps(),
            Iface::Auto(t) => t.capacity_bps(),
            Iface::Ble(t) => t.capacity_bps(),
        }
    }

    fn mtu(&self) -> Option<usize> {
        match self {
            Iface::Server(t) => t.mtu(),
            Iface::Client(t) => t.mtu(),
            Iface::Auto(t) => t.mtu(),
            Iface::Ble(t) => t.mtu(),
        }
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        match self {
            Iface::Server(h) => Transport::broadcast(h, bytes).await,
            Iface::Client(h) => Transport::broadcast(h, bytes).await,
            Iface::Auto(h) => Transport::broadcast(h, bytes).await,
            Iface::Ble(h) => Transport::broadcast(h, bytes).await,
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match self {
            Iface::Server(h) => Transport::broadcast_except(h, except, bytes).await,
            Iface::Client(h) => Transport::broadcast_except(h, except, bytes).await,
            Iface::Auto(h) => Transport::broadcast_except(h, except, bytes).await,
            Iface::Ble(h) => Transport::broadcast_except(h, except, bytes).await,
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        match self {
            Iface::Server(h) => Transport::send_to(h, addr, bytes).await,
            Iface::Client(h) => Transport::send_to(h, addr, bytes).await,
            Iface::Auto(h) => Transport::send_to(h, addr, bytes).await,
            Iface::Ble(h) => Transport::send_to(h, addr, bytes).await,
        }
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        match self {
            Iface::Server(h) => Transport::recv(h).await,
            Iface::Client(h) => Transport::recv(h).await,
            Iface::Auto(h) => Transport::recv(h).await,
            Iface::Ble(h) => Transport::recv(h).await,
        }
    }
}
