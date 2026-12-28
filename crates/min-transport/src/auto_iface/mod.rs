// SPDX-License-Identifier: Apache-2.0
//! AutoInterface: IPv6 link-local multicast peer discovery + UDP data plane.
//!
//! Wire-compat with the reference `RNS/Interfaces/AutoInterface.py`. The step-3d MVP covers:
//! - computing the multicast group address,
//! - peering hash + descope link-local,
//! - discovery socket (join/send/recv) + peer table + peer_jobs (timeout + reverse_announce),
//! - data UDP socket (port 42671, unicast, raw Reticulum packets without HDLC).
//!
//! `IFACE-AUTO-LIMITS` — four gaps, recorded as out-of-scope for 3d.
//! State as of 2026-08-10 (the canonical status of these lines is kept in the
//! internal task tracker; here are pins to the code):
//! - item 1 IFAC (`ifac_netname`/`ifac_netkey`) — **closed**: `data::send_to` /
//!   `data::recv_loop` call `ifac::apply_outbound`/`apply_inbound` exactly as the
//!   TCP arm does. Default `None` — a node with IFAC and a node without it otherwise stop
//!   hearing each other. The discovery arm (peering hash) is NOT wrapped with IFAC
//!   — likewise in the reference: there `Transport` is wrapped, not the peering protocol
//!   of the interface (`Transport.py:1042-1069` vs `AutoInterface.py:477-494`).
//! - item 2 Auto-detect — **closed** 2026-08-14: `iface::select_all_auto_interfaces` +
//!   `iface::find_all_auto_interfaces`; `--device` became optional. The selection rule
//!   is a pure function over the list of candidates (tested on a
//!   synthetic list, not only on the author's machine). The deliberate difference from the
//!   reference
//!   is an added filter for `IFF_POINTOPOINT` (the reference has none, and a VPN
//!   can be named anything — a name filter does not catch it), and the name lists
//!   are prefixes (`rmnet` instead of `rmnet0`..`rmnet7`).
//!   The "multi" remainder (the reference adopts EVERY suitable interface,
//!   `AutoInterface.py:215-250`) is closed by `IFACE-AUTO-SINGLE-INTERFACE-ONLY`:
//!   [`start_auto_interface`] takes one [`DiscoveryConfig`] per interface.
//!   Receiving is shared — one socket per role (multicast discovery, reverse
//!   announces, data), the multicast one joined once per ifindex — and only
//!   sending is per interface (`IPV6_MULTICAST_IF` per socket, backed by the
//!   scoped announce destination).
//!   Per-interface receive sockets on a shared `SO_REUSEPORT` port would lose
//!   unicast stickily (`tests/netns_two_ifaces.rs`). Disclosed compromise: the
//!   carrier detector (`PeerTable`) is shared too and does not tell which
//!   interface lost its echo.
//! - item 3 Link-local address refresh — **closed**: `iface::LinkLocalWatcher` +
//!   `iface::spawn_address_refresh`; the address is published via `watch`.
//! - item 4 Multicast echo carrier-loss detection — **closed** 2026-08-07:
//!   `peer_table::CarrierEvent`, consumer — `supervisor`.

pub mod data;
pub mod discovery;
pub mod group;
pub mod iface;
pub mod peer_table;
pub mod supervisor;

pub use iface::{find_all_auto_interfaces, find_link_local};

use std::collections::HashMap;
use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tracing::info;

use crate::ifac::{apply_outbound, IfacContext};
use crate::tcp_client::IncomingPacket;

pub use discovery::{
    if_nametoindex, start as start_discovery, DiscoveryConfig, DiscoveryEvent, DiscoveryHandle,
};
pub use group::{
    compute_multicast_group, descope_link_local, peering_hash, unicast_discovery_port,
    MulticastAddressType, MulticastScope, ANNOUNCE_INTERVAL, DEFAULT_DATA_PORT,
    DEFAULT_DISCOVERY_PORT, DEFAULT_GROUP_ID, PEERING_HASH_LEN, PEERING_TIMEOUT, PEER_JOB_INTERVAL,
    REVERSE_PEERING_INTERVAL,
};
pub use peer_table::{PeerEvent, PeerState, PeerTable, TickOutcome};
pub use supervisor::{start as start_supervisor, CarrierWatch, SupervisorHandle};

/// Live-peers cache for broadcast: `addr → scope_id`.
///
/// Updated by the middleware task on every `PeerEvent::{Connected,Disconnected}`.
type LivePeers = Arc<RwLock<HashMap<Ipv6Addr, u32>>>;

/// Full handle to a running AutoInterface — discovery + supervisor + data plane.
pub struct AutoInterfaceHandle {
    /// Peer-table events: first appearance and timeout.
    pub peer_events: mpsc::Receiver<PeerEvent>,
    /// Incoming data packets (of any type: Announce / Data / LR / LP / PathRequest).
    /// Tuple: `(sender_addr, scope_id, packet)`. `scope_id` is taken from the source
    /// address of the datagram (`SocketAddrV6::scope_id`); the consumer does not do a
    /// second `.await` on live_peers — see BUG-2.
    pub incoming: mpsc::Receiver<(Ipv6Addr, u32, IncomingPacket)>,

    data_sock: Arc<UdpSocket>,
    data_port: u16,
    /// `IFACE-AUTO-LIMITS` item 1: the IFAC segment of the data arm. `None` — bytes as-is;
    /// see `start_auto_interface`.
    ifac: Option<IfacContext>,
    pub(crate) live_peers: LivePeers,

    // background tasks — we keep the handles so that they are not dropped.
    /// Receive loop of the shared multicast discovery socket.
    _mcast_recv_task: JoinHandle<()>,
    /// `IFACE-AUTO-CARRY-2b` per adopted interface: each owns its interface's
    /// announce loop and rebuilds it on an ifindex change.
    _announce_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-LIMITS` item 3, per adopted interface.
    _address_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-REVERSE-PORT`: reverse reception on `discovery_port + 1`.
    _unicast_recv_task: JoinHandle<()>,
    _coordinator_task: JoinHandle<()>,
    _peer_event_forwarder: JoinHandle<()>,
    _data_recv_task: JoinHandle<()>,
    /// `IFAC-DROP-SILENT`. There is deliberately NO public access: the numbers here are
    /// not telemetry but a way to check the one-shot nature of the warning with a test.
    /// Exposing them would mean adding a fourth instrument that nobody
    /// looks at — exactly what `dropped` already became for TCP and BLE.
    _data_drops: Arc<data::DataDropCounts>,
    /// TASK-857: see [`Self::carrier`].
    carrier: CarrierWatch,
}

impl AutoInterfaceHandle {
    /// TASK-857: whether this AutoInterface hears its own multicast on some
    /// interface, as the supervisor's last tick saw it — what "listens over
    /// Wi-Fi" means to the app. Outlives the handle: a dropped interface
    /// stops updating it, so the holder drops it with the interface.
    pub fn carrier(&self) -> CarrierWatch {
        self.carrier.clone()
    }

    /// Send `bytes` to one peer (unicast).
    ///
    /// `scope_id` — the ifindex for link-local addresses (from `PeerState.scope_id`).
    pub async fn send_to_peer(
        &self,
        addr: Ipv6Addr,
        scope_id: u32,
        bytes: &[u8],
    ) -> io::Result<()> {
        let framed = apply_outbound(self.ifac.as_ref(), bytes).ok_or_else(too_long_to_wrap)?;
        data::send_to(&self.data_sock, addr, scope_id, self.data_port, &framed).await
    }

    /// Send `bytes` to all live peers (N unicasts). Returns the list of per-peer errors.
    /// If all went out successfully — an empty Vec.
    pub async fn broadcast(&self, bytes: &[u8]) -> Vec<(Ipv6Addr, io::Error)> {
        let snapshot: Vec<(Ipv6Addr, u32)> = {
            let map = self.live_peers.read().await;
            map.iter().map(|(a, s)| (*a, *s)).collect()
        };
        // One IFAC wrapper for the whole broadcast: it is deterministic from (bytes,
        // key), and the signature costs more than the send itself.
        let Some(framed) = apply_outbound(self.ifac.as_ref(), bytes) else {
            return snapshot
                .into_iter()
                .map(|(addr, _)| (addr, too_long_to_wrap()))
                .collect();
        };
        let mut errors = Vec::new();
        for (addr, scope_id) in snapshot {
            if let Err(e) =
                data::send_to(&self.data_sock, addr, scope_id, self.data_port, &framed).await
            {
                errors.push((addr, e));
            }
        }
        errors
    }

    /// Broadcast to everyone EXCEPT `except` (anti-loop for transport relay).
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
        let Some(framed) = apply_outbound(self.ifac.as_ref(), bytes) else {
            return snapshot
                .into_iter()
                .map(|(addr, _)| (addr, too_long_to_wrap()))
                .collect();
        };
        let mut errors = Vec::new();
        for (addr, scope_id) in snapshot {
            if let Err(e) =
                data::send_to(&self.data_sock, addr, scope_id, self.data_port, &framed).await
            {
                errors.push((addr, e));
            }
        }
        errors
    }

    /// How many peers are in the live cache.
    pub async fn live_peer_count(&self) -> usize {
        self.live_peers.read().await.len()
    }
}

/// `IFACE-AUTO-CARRY-FOUR` item 3: background tasks are stopped together with the handle.
///
/// A dropped `JoinHandle` DETACHES the task, it does not cancel it, and neither of the two
/// discovery loops can exit by themselves: a socket error sends them to `continue`, a closed
/// channel is swallowed via `let _ = tx.send(..)`, and the socket itself sits in an `Arc`
/// inside the task — there is no way to close it from outside. Without an explicit stop they spin
/// until the process ends. (`data::recv_loop` is the exception: it exits on
/// `is_err()`; we stop it too, so that there is one rule.)
/// The send error for a packet IFAC cannot wrap ([`crate::ifac::wrap_outbound`]).
fn too_long_to_wrap() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "packet too long to wrap with IFAC",
    )
}

impl Drop for AutoInterfaceHandle {
    fn drop(&mut self) {
        self.abort_all();
    }
}

impl AutoInterfaceHandle {
    /// Stop all background tasks.
    ///
    /// Destructuring `self` by name and WITHOUT `..` — deliberately. An eighth background task
    /// must break the build **here**: an unbound field is a pattern error,
    /// a bound one that is not stopped is an unused variable, and `clippy
    /// -D warnings` in the gate makes it an error. A guard in the compiler, not in
    /// a test: a test catches only the tasks that are already listed.
    fn abort_all(&mut self) {
        let Self {
            peer_events: _,
            incoming: _,
            data_sock: _,
            data_port: _,
            ifac: _,
            live_peers: _,
            _mcast_recv_task: mcast_recv,
            _announce_tasks: announces,
            _address_tasks: addresses,
            _unicast_recv_task: unicast_recv,
            _coordinator_task: coordinator,
            _peer_event_forwarder: forwarder,
            _data_recv_task: data_recv,
            _data_drops: _,
            carrier: _,
        } = self;
        for task in announces.iter().chain(addresses.iter()) {
            task.abort();
        }
        mcast_recv.abort();
        unicast_recv.abort();
        coordinator.abort();
        forwarder.abort();
        data_recv.abort();
    }
}

/// Build the [`DiscoveryConfig`] for an interface from the node's peering group.
///
/// `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: the group determines TWO things at once —
/// the multicast address ([`compute_multicast_group`]) and the peering hash by which
/// discovery validates a foreign datagram. While the config assembly was copied into
/// two places (`min-cli` `run_auto`, `min-ffi` `start_combined` —
/// `start_auto`/`start_ble_auto` do not exist in the code; the former phrase named them
/// wrongly), both halves had to be kept consistent
/// by hand, and both were hard-wired to [`DEFAULT_GROUP_ID`] — that is, to the
/// **public RNS constant**. Here they are derived from one input, and
/// they can no longer diverge.
///
/// The discovery port stays [`DEFAULT_DISCOVERY_PORT`]: it is part of compatibility
/// with the reference, not segmentation.
pub fn discovery_config_for(
    group_id: &[u8],
    ifname: String,
    ifindex: u32,
    own_link_local: Ipv6Addr,
) -> DiscoveryConfig {
    DiscoveryConfig {
        group_id: group_id.to_vec(),
        mcast_addr: compute_multicast_group(
            group_id,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        ),
        ifname,
        ifindex,
        own_link_local,
        discovery_port: DEFAULT_DISCOVERY_PORT,
        announce_interval: ANNOUNCE_INTERVAL,
    }
}

/// Start the full AutoInterface: discovery + supervisor + data plane.
///
/// `cfgs` — one [`DiscoveryConfig`] per interface to adopt
/// (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`); all of them share the group and the
/// port. An empty list is the caller's error, not a panic: building a `Vec` of
/// zero interfaces unnoticed is easy, and there is nothing to listen on.
///
/// `ifac` (`IFACE-AUTO-LIMITS` item 1) — the IFAC segment of the DATA arm; resolved
/// by the caller from `Config::resolve_ifac()`. `None` is the default, and this is not
/// a matter of style: `apply_outbound` appends the token bytes to the frame, and
/// `apply_inbound` drops everything not signed with the token, so a node with
/// IFAC and a node without it stop hearing each other. Enabling it must be
/// opt-in, exactly as on TCP (`tcp_server::serve`).
pub fn start_auto_interface(
    cfgs: Vec<DiscoveryConfig>,
    ifac: Option<IfacContext>,
) -> io::Result<AutoInterfaceHandle> {
    let Some(first) = cfgs.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "start_auto_interface: empty interface list, nothing to adopt",
        ));
    };
    let group_id = first.group_id.clone();
    let discovery_port = first.discovery_port;
    let data_port = DEFAULT_DATA_PORT;
    let adopted_names: Vec<String> = cfgs.iter().map(|c| c.ifname.clone()).collect();

    // `SINGLE-IFACE-CHOICE-NOT-REVISITED`: we take the label ONE time, here, where
    // the choice is already made. After that it only renders phrases — see `InterfaceLabel`.
    // With several adopted interfaces `chosen` names them all, and `others`
    // keeps only the suitable interfaces we do NOT listen on — an adopted one
    // listed there would be a lie.
    let mut label = iface::InterfaceLabel::probe(&adopted_names.join(", "));
    label.others.retain(|other| !adopted_names.contains(other));
    let label = Arc::new(label);

    let discovery = start_discovery(cfgs, Arc::clone(&label))?;
    // `IFACE-AUTO-MULTI-REMAINDER` (3): discovery skips an interface whose group
    // join was refused, so from here on only the served ones may be named. The
    // supervisor names each served interface from `discovery.adopted` itself
    // (`IFACE-AUTO-MULTI-REMAINDER` (4)) and takes only `others` from `label`.
    let served_names = discovery.adopted.clone();
    // `IFACE-AUTO-LIMITS` item 3: the address is no longer a startup constant — the data arm
    // must filter its own echo by the same values as discovery.
    let own_addrs: Vec<_> = discovery.own.iter().map(|own| own.addr.clone()).collect();
    let supervisor = start_supervisor(discovery, group_id, discovery_port, label);

    let data_sock = Arc::new(data::build_data_socket(data_port)?);
    // `ifac` in the log — after the pattern of `tcp_server::serve` (:260). Without it an enabled
    // IFAC would be invisible, and its symptom is treacherous: the discovery arm is NOT wrapped,
    // so neighbours are visible in the peer table, while the data silently does not arrive.
    info!(
        port = data_port,
        ifac = ifac.is_some(),
        ifaces = ?served_names,
        "auto_iface data socket bound"
    );

    // Middleware: writes to the live_peers cache AND forwards outward.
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
                PeerEvent::Disconnected(state) => {
                    live_for_forwarder.write().await.remove(&state.addr);
                }
            }
            if user_peer_tx.send(event).await.is_err() {
                return;
            }
        }
    });

    let (data_tx, data_rx) = mpsc::channel::<(Ipv6Addr, u32, IncomingPacket)>(64);
    // `IFAC-DROP-SILENT`: we keep the counters here, so that they live exactly as long as
    // the loop itself. The instrument here is the `warn!` in the loop, not these numbers;
    // see the doc block of `data::DataDropCounts`.
    let data_drops = Arc::new(data::DataDropCounts::default());
    let data_recv_task = tokio::spawn(data::recv_loop(
        Arc::clone(&data_sock),
        own_addrs,
        Arc::clone(&live_peers),
        ifac.clone(),
        crate::ifac::IfacVerifyBudget::default(),
        data_tx,
        Arc::clone(&data_drops),
        supervisor.confirmations,
    ));

    Ok(AutoInterfaceHandle {
        peer_events: user_peer_rx,
        incoming: data_rx,
        data_sock,
        data_port,
        ifac,
        live_peers,
        _mcast_recv_task: supervisor.mcast_recv_task,
        _announce_tasks: supervisor.announce_tasks,
        _address_tasks: supervisor.address_tasks,
        _unicast_recv_task: supervisor.unicast_recv_task,
        _coordinator_task: supervisor.coordinator_task,
        _peer_event_forwarder: peer_event_forwarder,
        _data_recv_task: data_recv_task,
        _data_drops: data_drops,
        carrier: supervisor.carrier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// How many background tasks the handle holds for `N_LEGS` adopted
    /// interfaces. Listed by name in [`AutoInterfaceHandle::abort_all`];
    /// here — only their count. Two interfaces, not one: the test must hit the
    /// `Vec` fields past their first element too.
    const N_LEGS: usize = 2;
    const BACKGROUND_TASKS: usize = N_LEGS * 2 // _announce_tasks + _address_tasks
        + 5; // _mcast_recv_task, _unicast_recv_task, _coordinator_task, _peer_event_forwarder,
             // _data_recv_task

    /// Handle of `BACKGROUND_TASKS` tasks, each of which holds a clone of
    /// `alive` and never finishes by itself. The liveness of a task is observable
    /// from outside via `Arc::strong_count`: an aborted task drops its clone.
    async fn handle_with_pending_tasks(alive: &Arc<()>) -> AutoInterfaceHandle {
        handle_with_events(alive).await.0
    }

    /// The same handle with the senders of its peer events and its data: a
    /// dropped one reads as a closed interface.
    async fn handle_with_events(
        alive: &Arc<()>,
    ) -> (
        AutoInterfaceHandle,
        mpsc::Sender<PeerEvent>,
        mpsc::Sender<(Ipv6Addr, u32, IncomingPacket)>,
    ) {
        let spawn_pending = || {
            let held = Arc::clone(alive);
            tokio::spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            })
        };
        let (peer_tx, peer_events) = mpsc::channel(2);
        let (data_tx, incoming) = mpsc::channel(1);
        let handle = AutoInterfaceHandle {
            peer_events,
            incoming,
            data_sock: Arc::new(data::build_data_socket(0).expect("bind data socket")),
            data_port: 0,
            ifac: None,
            live_peers: Arc::new(RwLock::new(HashMap::new())),
            _mcast_recv_task: spawn_pending(),
            _announce_tasks: (0..N_LEGS).map(|_| spawn_pending()).collect(),
            _address_tasks: (0..N_LEGS).map(|_| spawn_pending()).collect(),
            _unicast_recv_task: spawn_pending(),
            _coordinator_task: spawn_pending(),
            _peer_event_forwarder: spawn_pending(),
            _data_recv_task: spawn_pending(),
            _data_drops: Arc::new(data::DataDropCounts::default()),
            carrier: CarrierWatch::up_for_tests(),
        };
        (handle, peer_tx, data_tx)
    }

    /// TASK-903: the node keeps a neighbour under the address it came with.
    /// A departure told with another scope is about a neighbour it never
    /// had, and the real one stays for good.
    #[tokio::test]
    async fn a_wifi_neighbour_leaves_under_the_address_it_came_with() {
        use crate::transport::{Transport, TransportEvent};
        use discovery::DiscoveryEvent;

        let mut table = PeerTable::with_default_timings();
        let at = std::time::Instant::now();
        let came = table
            .apply_event(DiscoveryEvent::PeerAlive {
                addr: "fe80::1".parse().unwrap(),
                scope_id: 47,
                at,
            })
            .expect("a new peer");
        let gone = table.tick(at + Duration::from_secs(60)).disconnected;
        assert_eq!(gone.len(), 1, "control: the silent peer expired");

        let (mut handle, peer_tx, _data_tx) = handle_with_events(&Arc::new(())).await;
        peer_tx.send(came).await.unwrap();
        peer_tx
            .send(PeerEvent::Disconnected(gone[0].clone()))
            .await
            .unwrap();
        let Some(TransportEvent::PeerConnected(came)) = handle.recv().await else {
            panic!("PeerConnected");
        };
        let Some(TransportEvent::PeerDisconnected(gone)) = handle.recv().await else {
            panic!("PeerDisconnected");
        };
        assert_eq!(came, gone);
    }

    /// `IFACE-AUTO-CARRY-FOUR` item 3. What is checked is not "`abort` was called" but
    /// "the tasks have ceased to exist": each holds an `Arc` clone, and an aborted
    /// task drops it. A detached one (today's behaviour without `Drop`)
    /// holds its clone forever, and the arm turns red on timeout.
    ///
    /// Control arm — `strong_count` BEFORE the drop. Without it "no clones
    /// remain" would be green even for tasks that were never started at all:
    /// zero liveness is indistinguishable from a stopped one.
    #[tokio::test]
    async fn dropping_the_handle_stops_every_background_task() {
        let alive = Arc::new(());
        let handle = handle_with_pending_tasks(&alive).await;

        assert_eq!(
            Arc::strong_count(&alive),
            BACKGROUND_TASKS + 1,
            "control: all {BACKGROUND_TASKS} tasks must be alive BEFORE the drop"
        );

        drop(handle);

        // `abort` is asynchronous — the task is removed at the nearest
        // scheduling point. We wait for CONVERGENCE with a ceiling, rather than sleeping a fixed
        // time:
        // a fixed sleep turns a slow machine into a flake.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&alive) > 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "5 s after the drop {} task(s) still alive — the handle detached them rather than stopping them",
                Arc::strong_count(&alive) - 1
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
