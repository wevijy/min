//! Discovery socket: IPv6 multicast peer detection через peering hash.
//!
//! Один UDP-сокет делает и send (announce наш peering_hash на multicast group каждые
//! ANNOUNCE_INTERVAL), и recv (валидация incoming hash'ей от пиров на том же mcast group).
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:peer_announce` + `discovery_handler`.
//!
//! Wire-format напоминание:
//! - UDP payload = ровно 32 байта peering_hash (без HDLC, без header).
//! - sender'a идентифицируем по `SocketAddrV6::ip()` (link-local адрес).
//! - validation: `recv_hash == SHA-256(group_id || descope(sender_addr.to_string()))`.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use super::group::{descope_link_local, peering_hash, PEERING_HASH_LEN};

/// Параметры для запуска discovery socket'а.
///
/// `mcast_addr` — пред-вычисленный `compute_multicast_group(...)`.
/// `ifindex` — результат `if_nametoindex(ifname)`.
/// `own_link_local` — наш собственный `fe80::*` на этом интерфейсе (используем чтобы
///   отфильтровать self-echo и чтобы НЕ слать announce на свой же hash).
#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    pub group_id: Vec<u8>,
    pub mcast_addr: Ipv6Addr,
    pub ifname: String,
    pub ifindex: u32,
    pub own_link_local: Ipv6Addr,
    pub discovery_port: u16,
    pub announce_interval: Duration,
}

/// События от discovery loop'а в peer table (Task #25).
///
/// "Тонкий" вариант (A): discovery только сообщает факт "услышали валидный peering_hash
/// от такого-то IPv6 в момент `at`". Различение new/refresh — ответственность peer table.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// Валидный peering_hash принят от пира.
    PeerAlive {
        addr: Ipv6Addr,
        scope_id: u32,
        at: Instant,
    },
    /// Услышали свой же multicast (loop-back от ядра).
    ///
    /// `IFACE-AUTO-LIMITS` п.4: это не только observability. Отсутствие
    /// собственного эха дольше `MCAST_ECHO_TIMEOUT` = несущей нет, а полное
    /// его отсутствие с самого старта = multicast режется железом или
    /// firewall'ом. Оба диагноза раньше были невидимы.
    ///
    /// `at` — по той же причине, что у `PeerAlive`: [`super::peer_table`]
    /// сознательно без часов, чтобы тест мог проиграть окно детерминированно.
    SelfEcho { at: Instant },
}

/// Handle вокруг запущенного discovery: rx-канал событий + join-handles на background задачи.
/// `sock` экспонирован чтобы supervisor мог слать unicast реверс-announce'ы через тот же сокет.
pub struct DiscoveryHandle {
    pub events: mpsc::Receiver<DiscoveryEvent>,
    pub sock: Arc<UdpSocket>,
    pub announce_task: JoinHandle<()>,
    pub recv_task: JoinHandle<()>,
}

/// `libc::if_nametoindex(3)` wrapper. Нужен потому что IPv6 multicast join работает
/// с interface **index** (u32), а не именем.
pub fn if_nametoindex(name: &str) -> io::Result<u32> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: c_name живёт до конца вызова; libc::if_nametoindex возвращает 0 при ошибке.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(idx)
    }
}

/// Построить и сконфигурировать multicast UDP-сокет.
///
/// Pipeline (зеркало `AutoInterface.__init__`):
/// 1. IPv6 UDP, IPV6_V6ONLY=1.
/// 2. SO_REUSEADDR + SO_REUSEPORT — обязательно для двух Min на одной машине.
/// 3. IPV6_MULTICAST_IF = ifindex — outbound multicast уйдёт через указанный интерфейс.
/// 4. IPV6_MULTICAST_LOOP=1 — оставляем echo включённым, фильтруем self по адресу в recv_loop.
///    (Это позволяет двум Min-процессам на одной машине видеть друг друга.)
/// 5. IPV6_JOIN_GROUP(mcast_addr, ifindex).
/// 6. bind to `[::]:port` — слушаем любые входящие на этом порту; multicast filter
///    обеспечивает IGMP membership.
pub fn build_socket(cfg: &DiscoveryConfig) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;

    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;

    sock.set_multicast_if_v6(cfg.ifindex)?;
    sock.set_multicast_loop_v6(true)?;

    sock.join_multicast_v6(&cfg.mcast_addr, cfg.ifindex)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, cfg.discovery_port, 0, 0);
    sock.bind(&bind_addr.into())?;

    // socket2::Socket → std::net::UdpSocket → tokio::net::UdpSocket.
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Multicast destination, куда мы шлём свой peering_hash.
fn multicast_dest(cfg: &DiscoveryConfig) -> SocketAddrV6 {
    SocketAddrV6::new(cfg.mcast_addr, cfg.discovery_port, 0, cfg.ifindex)
}

/// Loop: каждые `announce_interval` шлём peering_hash на multicast group.
async fn announce_loop(sock: Arc<UdpSocket>, dest: SocketAddrV6, hash: [u8; PEERING_HASH_LEN]) {
    let mut ticker = tokio::time::interval(super::group::ANNOUNCE_INTERVAL);
    // Первый tick срабатывает мгновенно — это нам и нужно (быстро объявиться).
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match sock.send_to(&hash, SocketAddr::V6(dest)).await {
            Ok(n) if n == PEERING_HASH_LEN => {
                trace!(dest=%dest, "discovery announce sent");
            }
            Ok(n) => {
                warn!(
                    sent = n,
                    expected = PEERING_HASH_LEN,
                    "short send on discovery announce"
                );
            }
            Err(e) => {
                warn!(error=?e, "discovery announce send failed");
            }
        }
    }
}

/// Loop: принимаем UDP datagram'ы, валидируем `recv_hash == peering_hash(group_id, sender_addr)`.
async fn recv_loop(
    sock: Arc<UdpSocket>,
    group_id: Vec<u8>,
    own_link_local: Ipv6Addr,
    tx: mpsc::Sender<DiscoveryEvent>,
) {
    let mut buf = [0u8; 128];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                warn!(error=?e, "discovery recv failed");
                continue;
            }
        };

        let SocketAddr::V6(src_v6) = src else {
            continue; // не v6 — игнорим
        };

        let sender_addr = *src_v6.ip();

        // Self-echo: ядро отдаёт нам обратно наш же multicast, потому что
        // IPV6_MULTICAST_LOOP=1.
        if sender_addr == own_link_local {
            let _ = tx
                .send(DiscoveryEvent::SelfEcho { at: Instant::now() })
                .await;
            continue;
        }

        if n != PEERING_HASH_LEN {
            trace!(received = n, expected = PEERING_HASH_LEN, %sender_addr, "drop: wrong size");
            continue;
        }

        // Computed peering hash = SHA-256(group_id || descoped sender addr).
        let addr_str = descope_link_local(&sender_addr.to_string());
        let expected = peering_hash(&group_id, &addr_str);
        if buf[..PEERING_HASH_LEN] != expected[..] {
            // Hash mismatch — другой `group_id` или подделка. Silently drop:
            // в reference RNS это разные "сети" живут на одном mcast address.
            trace!(%sender_addr, "drop: peering hash mismatch");
            continue;
        }

        debug!(%sender_addr, scope_id = src_v6.scope_id(), "discovery: peer alive");
        let _ = tx
            .send(DiscoveryEvent::PeerAlive {
                addr: sender_addr,
                scope_id: src_v6.scope_id(),
                at: Instant::now(),
            })
            .await;
    }
}

/// Запустить discovery: построить socket, рассчитать свой peering_hash, заспаунить
/// announce_loop + recv_loop.
pub fn start(cfg: DiscoveryConfig) -> io::Result<DiscoveryHandle> {
    let own_addr_str = descope_link_local(&cfg.own_link_local.to_string());
    let own_hash = peering_hash(&cfg.group_id, &own_addr_str);

    let sock = Arc::new(build_socket(&cfg)?);
    let dest = multicast_dest(&cfg);

    info!(
        ifname = %cfg.ifname,
        ifindex = cfg.ifindex,
        mcast = %cfg.mcast_addr,
        port = cfg.discovery_port,
        own_addr = %cfg.own_link_local,
        "discovery started"
    );

    let (tx, rx) = mpsc::channel(64);

    let announce_task = {
        let sock = Arc::clone(&sock);
        tokio::spawn(announce_loop(sock, dest, own_hash))
    };
    let recv_task = {
        let sock = Arc::clone(&sock);
        let group_id = cfg.group_id.clone();
        let own = cfg.own_link_local;
        tokio::spawn(recv_loop(sock, group_id, own, tx))
    };

    Ok(DiscoveryHandle {
        events: rx,
        sock,
        announce_task,
        recv_task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_nametoindex_loopback_resolves() {
        // На Linux 'lo' всегда index=1. На macOS тоже.
        let idx = if_nametoindex("lo").or_else(|_| if_nametoindex("lo0"));
        assert!(idx.is_ok(), "expected `lo`/`lo0` to resolve to ifindex");
        assert!(idx.unwrap() > 0);
    }

    #[test]
    fn if_nametoindex_unknown_errors() {
        // На Linux ядро возвращает ENODEV(19), который std сегодня маппит как
        // `Uncategorized`. Главное — что это ошибка, а не tихий 0.
        let result = if_nametoindex("definitely_not_a_real_iface_zzz9");
        assert!(result.is_err(), "expected error, got {result:?}");
    }
}
