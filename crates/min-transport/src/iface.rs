// SPDX-License-Identifier: Apache-2.0
//! `Iface` — a static enum dispatcher over the concrete transports.
//!
//! Step 6 (S0): multi-iface preparation. `trait Transport` is declared
//! `#[allow(async_fn_in_trait)]` (RPITIT) → NOT dyn-compatible without
//! an `async-trait` dependency. An enum with static dispatch gives uniform
//! iteration (`Vec<Iface>` in [`MultiTransport`]) without new dependencies.
//! `Iface::Ble` is added in S2.
//!
//! [`MultiTransport`]: crate::multi::MultiTransport

use std::io;

use crate::auto_iface::AutoInterfaceHandle;
use crate::ble::BleTransportHandle;
use crate::interface_kind::{InterfaceKind, InterfaceSet};
use crate::tcp_client::TcpClientHandle;
use crate::tcp_server::ServerHandle;
use crate::transport::{Transport, TransportAddr, TransportEvent};

/// One network interface of the node. Delegates [`Transport`] to the underlying
/// concrete handle via `match` (static dispatch, zero dyn).
///
/// A fully qualified call `Transport::method(h, …)` — to avoid hitting the inherent method
/// (`AutoInterfaceHandle::broadcast` has an inherent method of the same name with a
/// different signature).
pub enum Iface {
    /// A TCP server accepting inbound connections.
    Server(ServerHandle),
    /// An outbound TCP client connection.
    Client(TcpClientHandle),
    /// An IPv6 link-local AutoInterface.
    Auto(AutoInterfaceHandle),
    /// A BLE transport fed by the platform radio.
    Ble(BleTransportHandle),
}

impl Iface {
    /// TASK-477: the kind of this interface, the unit a switch adds or removes.
    pub fn kind(&self) -> InterfaceKind {
        match self {
            Iface::Server(_) | Iface::Client(_) => InterfaceKind::Tcp,
            Iface::Auto(_) => InterfaceKind::Auto,
            Iface::Ble(_) => InterfaceKind::Ble,
        }
    }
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

    /// `ANNOUNCE-CAP-BANDWIDTH`: pure delegation — knowledge of the bandwidth lives
    /// in the concrete arm, not in the wrapper over the variants.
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

    async fn broadcast_except_over(
        &self,
        except: TransportAddr,
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        match self {
            Iface::Server(h) => Transport::broadcast_except_over(h, except, bytes, egress).await,
            Iface::Client(h) => Transport::broadcast_except_over(h, except, bytes, egress).await,
            Iface::Auto(h) => Transport::broadcast_except_over(h, except, bytes, egress).await,
            Iface::Ble(h) => Transport::broadcast_except_over(h, except, bytes, egress).await,
        }
    }

    async fn broadcast_except_neighbour_over(
        &self,
        from: TransportAddr,
        also: &[TransportAddr],
        bytes: Vec<u8>,
        egress: InterfaceSet,
    ) -> usize {
        match self {
            Iface::Server(h) => {
                Transport::broadcast_except_neighbour_over(h, from, also, bytes, egress).await
            }
            Iface::Client(h) => {
                Transport::broadcast_except_neighbour_over(h, from, also, bytes, egress).await
            }
            Iface::Auto(h) => {
                Transport::broadcast_except_neighbour_over(h, from, also, bytes, egress).await
            }
            Iface::Ble(h) => {
                Transport::broadcast_except_neighbour_over(h, from, also, bytes, egress).await
            }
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

    async fn try_send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        match self {
            Iface::Server(h) => Transport::try_send_to(h, addr, bytes).await,
            Iface::Client(h) => Transport::try_send_to(h, addr, bytes).await,
            Iface::Auto(h) => Transport::try_send_to(h, addr, bytes).await,
            Iface::Ble(h) => Transport::try_send_to(h, addr, bytes).await,
        }
    }

    async fn try_send_to_lane(
        &self,
        addr: TransportAddr,
        bytes: Vec<u8>,
        lane: crate::Lane,
    ) -> io::Result<()> {
        match self {
            Iface::Server(h) => Transport::try_send_to_lane(h, addr, bytes, lane).await,
            Iface::Client(h) => Transport::try_send_to_lane(h, addr, bytes, lane).await,
            Iface::Auto(h) => Transport::try_send_to_lane(h, addr, bytes, lane).await,
            Iface::Ble(h) => Transport::try_send_to_lane(h, addr, bytes, lane).await,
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
