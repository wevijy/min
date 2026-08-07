//! Supervisor: связывает [`DiscoveryHandle`] с [`PeerTable`], шлёт реверс-announce'ы.
//!
//! Запускает одну координирующую async task:
//! - читает `discovery.events` (`PeerAlive`/`SelfEcho`) → `peer_table.apply_event` →
//!   эмитит `PeerEvent::Connected` наружу;
//! - каждые `PEER_JOB_INTERVAL` (4s) делает `peer_table.tick` → эмитит
//!   `PeerEvent::Disconnected` и шлёт unicast peering_hash к каждому
//!   `reverse_target`.
//!
//! Reverse-target unicast уходит на `[addr%scope_id]:DISCOVERY_PORT` через **тот же**
//! discovery-сокет (ядро различает по dest IP, нам важно лишь чтобы IPV6_MULTICAST_IF
//! был выставлен на правильный ifindex — это уже сделано в `discovery::build_socket`).

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Instant;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::discovery::DiscoveryHandle;
use super::group::{peering_hash, PEERING_HASH_LEN, PEER_JOB_INTERVAL};
use super::peer_table::{CarrierEvent, PeerEvent, PeerTable};

/// Handle на supervisor: события пир-таблицы наружу + JoinHandle на координатора.
///
/// Background `announce_task` и `recv_task` discovery'я мы сюда же переносим — все
/// background задачи AutoInterface'а удобно держать в одном handle.
pub struct SupervisorHandle {
    pub peer_events: mpsc::Receiver<PeerEvent>,
    pub announce_task: JoinHandle<()>,
    pub recv_task: JoinHandle<()>,
    pub coordinator_task: JoinHandle<()>,
}

/// Запустить supervisor поверх готового [`DiscoveryHandle`].
///
/// `sock` — тот же `Arc<UdpSocket>` что используется discovery (для unicast реверсов).
/// `group_id` нужен чтобы для каждого реверса считать целевой peering_hash *получателя*
/// (auth payload = SHA-256(group_id || peer_addr_str)).
///
/// `discovery_port` — куда слать реверсы (тот же что и mcast discovery port).
pub fn start(
    mut discovery: DiscoveryHandle,
    group_id: Vec<u8>,
    discovery_port: u16,
) -> SupervisorHandle {
    let (peer_tx, peer_rx) = mpsc::channel::<PeerEvent>(64);
    let announce_task = discovery.announce_task;
    let recv_task = discovery.recv_task;
    let sock = discovery.sock;

    let coordinator_task = tokio::spawn(async move {
        let mut table = PeerTable::with_default_timings();
        let mut peer_jobs = tokio::time::interval(PEER_JOB_INTERVAL);
        peer_jobs.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        info!("auto_iface supervisor started");

        loop {
            tokio::select! {
                maybe_event = discovery.events.recv() => {
                    let Some(event) = maybe_event else {
                        warn!("discovery channel closed, supervisor exiting");
                        return;
                    };
                    if let Some(peer_event) = table.apply_event(event) {
                        if peer_tx.send(peer_event).await.is_err() {
                            debug!("peer_events receiver dropped, supervisor exiting");
                            return;
                        }
                    }
                }
                _ = peer_jobs.tick() => {
                    let now = Instant::now();
                    let outcome = table.tick(now);

                    // `IFACE-AUTO-LIMITS` п.4: состояние несущей. До этой
                    // правки `SelfEcho` доезжал сюда и выбрасывался, поэтому
                    // «наш multicast не ходит» было неотличимо от «соседей
                    // рядом нет» — а это ровно симптом `FT-net-1-discovery`,
                    // и лечится он в трёх случаях по-разному.
                    match outcome.carrier {
                        Some(CarrierEvent::NeverHeard) => warn!(
                            "auto_iface: собственный multicast не вернулся НИ РАЗУ — \
                             похоже, его режет сетевое железо или firewall; \
                             обнаружение соседей по Wi-Fi работать не будет"
                        ),
                        Some(CarrierEvent::Lost) => {
                            warn!("auto_iface: несущая потеряна (нет своего multicast-эха)")
                        }
                        Some(CarrierEvent::Recovered) => {
                            info!("auto_iface: несущая восстановлена")
                        }
                        None => {}
                    }

                    for addr in outcome.disconnected {
                        let _ = peer_tx.send(PeerEvent::Disconnected(addr)).await;
                    }

                    for (peer_addr, scope_id) in outcome.reverse_targets {
                        let hash = reverse_hash_for(&group_id, peer_addr);
                        let dest = SocketAddr::V6(SocketAddrV6::new(
                            peer_addr,
                            discovery_port,
                            0,
                            scope_id,
                        ));
                        match sock.send_to(&hash, dest).await {
                            Ok(n) if n == PEERING_HASH_LEN => {
                                debug!(%peer_addr, "reverse announce sent");
                                table.mark_reverse_sent(peer_addr, Instant::now());
                            }
                            Ok(n) => warn!(sent = n, "short send on reverse announce"),
                            Err(e) => warn!(error=?e, %peer_addr, "reverse announce send failed"),
                        }
                    }
                }
            }
        }
    });

    SupervisorHandle {
        peer_events: peer_rx,
        announce_task,
        recv_task,
        coordinator_task,
    }
}

/// Peering hash для unicast реверса к `peer_addr`.
///
/// **Важно:** auth-payload реверса — это hash того адреса, КУДА мы шлём (т.е.
/// получатель должен увидеть hash *своего* собственного адреса; это позволяет ему
/// проверить что отправитель знает правильный group_id для этой сети).
fn reverse_hash_for(group_id: &[u8], peer_addr: Ipv6Addr) -> [u8; PEERING_HASH_LEN] {
    let addr_str = super::group::descope_link_local(&peer_addr.to_string());
    peering_hash(group_id, &addr_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_hash_targets_peer_address() {
        // Реверс к fe80::1 должен зашить hash *этого* адреса (а не нашего).
        let h = reverse_hash_for(b"reticulum", "fe80::1".parse().unwrap());
        let expected = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163";
        assert_eq!(hex::encode(h), expected);
    }
}
