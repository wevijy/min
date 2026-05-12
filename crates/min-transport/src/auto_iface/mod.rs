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

pub mod discovery;
pub mod group;
pub mod peer_table;
pub mod supervisor;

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

/// Высокоуровневый запуск AutoInterface: discovery + supervisor одной функцией.
///
/// Возвращает [`SupervisorHandle`] с каналом `peer_events` (Connected/Disconnected)
/// и тремя background задачами (announce, recv, coordinator).
pub fn start_auto_interface(cfg: DiscoveryConfig) -> std::io::Result<SupervisorHandle> {
    let group_id = cfg.group_id.clone();
    let port = cfg.discovery_port;
    let discovery = start_discovery(cfg)?;
    Ok(start_supervisor(discovery, group_id, port))
}
