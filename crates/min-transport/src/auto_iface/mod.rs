//! AutoInterface: IPv6 link-local multicast peer discovery + UDP data plane.
//!
//! Wire-compat с reference `RNS/Interfaces/AutoInterface.py`. Шаг 3d MVP покрывает:
//! - multicast group address вычисление,
//! - peering hash + descope link-local,
//! - discovery socket (join/send/recv) + peer table + peer_jobs (timeout + reverse_announce),
//! - data UDP socket (порт 42671, unicast, raw Reticulum packets без HDLC).
//!
//! OUT-of-scope для 3d (документировано как known limits):
//! - IFAC (`ifac_netname`/`ifac_netkey` encryption layer),
//! - Multi-interface auto-detect (мы требуем явный `--device <ifname>`),
//! - Link-local address refresh,
//! - Multicast echo carrier-loss detection.

pub mod data;
pub mod discovery;
pub mod group;
pub mod iface;
pub mod peer_table;
pub mod supervisor;

pub use iface::find_link_local;

use std::collections::HashMap;
use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tracing::info;

use crate::tcp_client::IncomingPacket;

pub use discovery::{
    if_nametoindex, start as start_discovery, DiscoveryConfig, DiscoveryEvent, DiscoveryHandle,
};
pub use group::{
    compute_multicast_group, descope_link_local, peering_hash, MulticastAddressType,
    MulticastScope, DEFAULT_GROUP_ID, DEFAULT_DISCOVERY_PORT, DEFAULT_DATA_PORT,
    ANNOUNCE_INTERVAL, PEER_JOB_INTERVAL, PEERING_TIMEOUT, REVERSE_PEERING_INTERVAL,
    PEERING_HASH_LEN,
};
pub use peer_table::{PeerEvent, PeerState, PeerTable, TickOutcome};
pub use supervisor::{start as start_supervisor, SupervisorHandle};

/// Live-peers cache для broadcast'а: `addr → scope_id`.
///
/// Обновляется middleware'ной task'ой на каждое `PeerEvent::{Connected,Disconnected}`.
type LivePeers = Arc<RwLock<HashMap<Ipv6Addr, u32>>>;

/// Полноценный handle на работающий AutoInterface — discovery + supervisor + data plane.
pub struct AutoInterfaceHandle {
    /// События пир-таблицы: первое появление и таймаут.
    pub peer_events: mpsc::Receiver<PeerEvent>,
    /// Входящие data-пакеты (любого типа: Announce / Data / LR / LP / PathRequest).
    /// Tuple: `(sender_addr, scope_id, packet)`. `scope_id` берётся из source-
    /// адреса датаграммы (`SocketAddrV6::scope_id`), потребитель не делает
    /// второй `.await` на live_peers — см. BUG-2.
    pub incoming: mpsc::Receiver<(Ipv6Addr, u32, IncomingPacket)>,

    data_sock: Arc<UdpSocket>,
    data_port: u16,
    pub(crate) live_peers: LivePeers,

    // background tasks — храним handle'ы чтобы они не дропались.
    _announce_task: JoinHandle<()>,
    _discovery_recv_task: JoinHandle<()>,
    _coordinator_task: JoinHandle<()>,
    _peer_event_forwarder: JoinHandle<()>,
    _data_recv_task: JoinHandle<()>,
}

impl AutoInterfaceHandle {
    /// Послать `bytes` одному пиру (unicast).
    ///
    /// `scope_id` — ifindex для link-local addresses (из `PeerState.scope_id`).
    pub async fn send_to_peer(
        &self,
        addr: Ipv6Addr,
        scope_id: u32,
        bytes: &[u8],
    ) -> io::Result<()> {
        data::send_to(&self.data_sock, addr, scope_id, self.data_port, bytes).await
    }

    /// Послать `bytes` всем живым пирам (N unicast'ов). Возвращает список ошибок per-peer.
    /// Если все ушли успешно — пустой Vec.
    pub async fn broadcast(&self, bytes: &[u8]) -> Vec<(Ipv6Addr, io::Error)> {
        let snapshot: Vec<(Ipv6Addr, u32)> = {
            let map = self.live_peers.read().await;
            map.iter().map(|(a, s)| (*a, *s)).collect()
        };
        let mut errors = Vec::new();
        for (addr, scope_id) in snapshot {
            if let Err(e) =
                data::send_to(&self.data_sock, addr, scope_id, self.data_port, bytes).await
            {
                errors.push((addr, e));
            }
        }
        errors
    }

    /// Broadcast всем КРОМЕ `except` (anti-loop для transport-relay).
    pub async fn broadcast_except(
        &self,
        except: Ipv6Addr,
        bytes: &[u8],
    ) -> Vec<(Ipv6Addr, io::Error)> {
        let snapshot: Vec<(Ipv6Addr, u32)> = {
            let map = self.live_peers.read().await;
            map.iter()
                .filter(|(a, _)| **a != except)
                .map(|(a, s)| (*a, *s))
                .collect()
        };
        let mut errors = Vec::new();
        for (addr, scope_id) in snapshot {
            if let Err(e) =
                data::send_to(&self.data_sock, addr, scope_id, self.data_port, bytes).await
            {
                errors.push((addr, e));
            }
        }
        errors
    }

    /// Сколько пиров в live-cache.
    pub async fn live_peer_count(&self) -> usize {
        self.live_peers.read().await.len()
    }
}

/// Запустить полный AutoInterface: discovery + supervisor + data plane.
pub fn start_auto_interface(cfg: DiscoveryConfig) -> io::Result<AutoInterfaceHandle> {
    let group_id = cfg.group_id.clone();
    let discovery_port = cfg.discovery_port;
    let data_port = DEFAULT_DATA_PORT;
    let own_addr = cfg.own_link_local;

    let discovery = start_discovery(cfg)?;
    let supervisor = start_supervisor(discovery, group_id, discovery_port);

    let data_sock = Arc::new(data::build_data_socket(data_port)?);
    info!(port = data_port, "auto_iface data socket bound");

    // Middleware: пишет в live_peers cache И форвардит наружу.
    let live_peers: LivePeers = Arc::new(RwLock::new(HashMap::new()));
    let (user_peer_tx, user_peer_rx) = mpsc::channel::<PeerEvent>(64);
    let live_for_forwarder = Arc::clone(&live_peers);
    let mut supervisor_events = supervisor.peer_events;

    let peer_event_forwarder = tokio::spawn(async move {
        while let Some(event) = supervisor_events.recv().await {
            match &event {
                PeerEvent::Connected(state) => {
                    live_for_forwarder
                        .write()
                        .await
                        .insert(state.addr, state.scope_id);
                }
                PeerEvent::Disconnected(addr) => {
                    live_for_forwarder.write().await.remove(addr);
                }
            }
            if user_peer_tx.send(event).await.is_err() {
                return;
            }
        }
    });

    let (data_tx, data_rx) = mpsc::channel::<(Ipv6Addr, u32, IncomingPacket)>(64);
    let data_recv_task = tokio::spawn(data::recv_loop(
        Arc::clone(&data_sock),
        own_addr,
        data_tx,
    ));

    Ok(AutoInterfaceHandle {
        peer_events: user_peer_rx,
        incoming: data_rx,
        data_sock,
        data_port,
        live_peers,
        _announce_task: supervisor.announce_task,
        _discovery_recv_task: supervisor.recv_task,
        _coordinator_task: supervisor.coordinator_task,
        _peer_event_forwarder: peer_event_forwarder,
        _data_recv_task: data_recv_task,
    })
}
