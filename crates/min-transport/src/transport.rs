//! Абстракция транспорта для `min-node::node_loop`.
//!
//! Объединяет [`tcp_server::ServerHandle`] и [`auto_iface::AutoInterfaceHandle`]
//! (а в Шаге 6 — BLE) под единым trait'ом, чтобы event-loop не дублировался
//! по числу транспортов.
//!
//! [`tcp_server::ServerHandle`]: crate::tcp_server::ServerHandle
//! [`auto_iface::AutoInterfaceHandle`]: crate::auto_iface::AutoInterfaceHandle

use std::io;
use std::net::{Ipv6Addr, SocketAddr};

use crate::IncomingPacket;

/// Адрес peer'а внутри одного транспорта. Opaque для caller'а — сравнивается на
/// equality для anti-loop (broadcast_except) и адресной отправки.
///
/// `Udp` хранит `scope_id` (ifindex), потому что link-local IPv6 `fe80::*` без
/// scope не маршрутизируется.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportAddr {
    Tcp(SocketAddr),
    Udp { addr: Ipv6Addr, scope_id: u32 },
    /// BLE-пир (Шаг 6). Ключ = 16-байтовый identity-hash, НЕ MAC/RPA
    /// (D2: ble-reticulum ключует `spawned_interfaces[id_hash]`;
    /// MAC-ротация решается Kotlin-стороной, в Rust не протекает).
    Ble([u8; 16]),
}

/// Событие, прилетевшее наверх в `node_loop` от транспорта.
#[derive(Debug)]
pub enum TransportEvent {
    PeerConnected(TransportAddr),
    PeerDisconnected(TransportAddr),
    Packet {
        from: TransportAddr,
        packet: Box<IncomingPacket>,
    },
}

/// Общий контракт транспорта.
///
/// Send-операции на `&self` (без `mut`), чтобы можно было клонировать sender
/// в спавн'нутые обработчики. `recv` берёт `&mut self`, потому что эксклюзивно
/// читает из канала событий.
///
/// Stage 4 будет использовать `tokio::select! { ev = transport.recv() => ... }`.
#[allow(async_fn_in_trait)]
pub trait Transport: Send {
    /// Broadcast `bytes` всем подключённым peer'ам. Возвращает число успешных отправок.
    async fn broadcast(&self, bytes: Vec<u8>) -> usize;

    /// Broadcast всем КРОМЕ `except` (anti-loop при relay).
    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize;

    /// Послать одному peer'у. `Err` если peer не найден / disconnected.
    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()>;

    /// Следующее событие. `None` = транспорт закрылся.
    async fn recv(&mut self) -> Option<TransportEvent>;
}

// ---- impls ----

use crate::auto_iface::{AutoInterfaceHandle, PeerEvent};
use crate::tcp_client::{ClientEvent, TcpClientHandle};
use crate::tcp_server::{ServerEvent, ServerHandle};

impl Transport for ServerHandle {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sender().broadcast(bytes).await
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Tcp(addr) => self.sender().broadcast_except(addr, bytes).await,
            // Не наше адресное пространство → полный broadcast всем
            // TCP-пирам (корректный relay fan-out на другой iface).
            TransportAddr::Udp { .. } | TransportAddr::Ble(_) => {
                self.sender().broadcast(bytes).await
            }
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Tcp(sock) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ServerHandle поддерживает только Tcp-адреса",
            ));
        };
        self.sender()
            .send_to_peer(sock, bytes)
            .await
            .map_err(io::Error::other)
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        let ev = self.events.recv().await?;
        Some(match ev {
            ServerEvent::PeerConnected { from } => {
                TransportEvent::PeerConnected(TransportAddr::Tcp(from))
            }
            ServerEvent::PeerDisconnected { from } => {
                TransportEvent::PeerDisconnected(TransportAddr::Tcp(from))
            }
            ServerEvent::Packet { from, packet } => TransportEvent::Packet {
                from: TransportAddr::Tcp(from),
                packet,
            },
        })
    }
}

impl Transport for AutoInterfaceHandle {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let total = self.live_peer_count().await;
        let errors = AutoInterfaceHandle::broadcast(self, &bytes).await;
        total.saturating_sub(errors.len())
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Udp { addr, .. } => {
                let total = self.live_peer_count().await.saturating_sub(1);
                let errors = AutoInterfaceHandle::broadcast_except(self, addr, &bytes).await;
                total.saturating_sub(errors.len())
            }
            // Не наше адресное пространство → полный broadcast всем
            // UDP-пирам (корректный relay fan-out на другой iface).
            TransportAddr::Tcp(_) | TransportAddr::Ble(_) => {
                let total = self.live_peer_count().await;
                let errors = AutoInterfaceHandle::broadcast(self, &bytes).await;
                total.saturating_sub(errors.len())
            }
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Udp { addr, scope_id } = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AutoInterfaceHandle поддерживает только Udp-адреса",
            ));
        };
        self.send_to_peer(addr, scope_id, &bytes).await
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        let live_peers = self.live_peers.clone();
        tokio::select! {
            peer_ev = self.peer_events.recv() => {
                let peer_ev = peer_ev?;
                Some(match peer_ev {
                    PeerEvent::Connected(state) => TransportEvent::PeerConnected(
                        TransportAddr::Udp { addr: state.addr, scope_id: state.scope_id },
                    ),
                    PeerEvent::Disconnected(addr) => {
                        // peer уже удалён из live_peers — fallback 0 ok, scope не нужен
                        // для post-disconnect: send_to не вызывается, anti-loop match
                        // не запускается.
                        TransportEvent::PeerDisconnected(
                            TransportAddr::Udp { addr, scope_id: 0 },
                        )
                    }
                })
            }
            packet = self.incoming.recv() => {
                let (from, pkt) = packet?;
                // Lookup scope_id из live_peers: пакет только что пришёл, peer ещё
                // должен быть в кеше. Без этого PROOF-reply через `send_to` уходит
                // c scope_id=0 и не маршрутизируется на fe80::*.
                let scope_id = live_peers.read().await.get(&from).copied().unwrap_or(0);
                Some(TransportEvent::Packet {
                    from: TransportAddr::Udp { addr: from, scope_id },
                    packet: Box::new(pkt),
                })
            }
        }
    }
}

impl Transport for TcpClientHandle {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        // У client'а только один peer → broadcast ≡ send_to_peer.
        if self.sender().send(bytes).await.is_ok() {
            1
        } else {
            0
        }
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Tcp(addr) if addr == self.peer_addr() => 0,
            _ => self.broadcast(bytes).await,
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        match addr {
            TransportAddr::Tcp(a) if a == self.peer_addr() => self
                .sender()
                .send(bytes)
                .await
                .map_err(io::Error::other),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TcpClientHandle: send_to address is not the connected peer",
            )),
        }
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        Some(match self.events.recv().await? {
            ClientEvent::Connected { peer_addr } => {
                TransportEvent::PeerConnected(TransportAddr::Tcp(peer_addr))
            }
            ClientEvent::Packet { from, packet } => TransportEvent::Packet {
                from: TransportAddr::Tcp(from),
                packet,
            },
            ClientEvent::Disconnected { peer_addr } => {
                TransportEvent::PeerDisconnected(TransportAddr::Tcp(peer_addr))
            }
        })
    }
}
