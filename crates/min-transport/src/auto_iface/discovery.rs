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
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use super::group::{descope_link_local, peering_hash, PEERING_HASH_LEN, PEER_JOB_INTERVAL};
use super::iface::spawn_address_refresh;

/// Параметры для запуска discovery socket'а.
///
/// `mcast_addr` — пред-вычисленный `compute_multicast_group(...)`.
/// `ifindex` — результат `if_nametoindex(ifname)`.
/// `own_link_local` — наш собственный `fe80::*` на этом интерфейсе (используем чтобы
///   отфильтровать self-echo и чтобы НЕ слать announce на свой же hash). С
///   закрытием `IFACE-AUTO-LIMITS` п.3 это только СТАРТОВОЕ значение: дальше
///   адрес переспрашивается по `ifname` и раздаётся через `DiscoveryHandle::own_addr`.
/// `announce_interval` — период multicast-анонса. До п.3 поле было мёртвым:
///   `announce_loop` брал `group::ANNOUNCE_INTERVAL` напрямую, игнорируя конфиг.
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
    /// `IFACE-AUTO-LIMITS` п.3: наш link-local, который МОЖЕТ смениться под
    /// нами. Клонируется в data-плечо (фильтр self-echo) — оно должно судить
    /// о «своём» по тому же адресу, что и анонс.
    pub own_addr: watch::Receiver<Ipv6Addr>,
    pub announce_task: JoinHandle<()>,
    pub recv_task: JoinHandle<()>,
    pub address_task: JoinHandle<()>,
}

/// `libc::if_nametoindex(3)` wrapper. Нужен потому что IPv6 multicast join работает
/// с interface **index** (u32), а не именем.
// ЕДИНСТВЕННЫЙ `unsafe` в боевом коде всего workspace'а. Workspace-линт
// `unsafe_code` включён именно ради этого: не запретить, а обязать каждый сайт
// назваться вслух — новый `unsafe`, добавленный не глядя, уронит гейт, а этот
// снят адресно и с обоснованием ниже.
#[allow(unsafe_code)]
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

/// Peering hash, который мы анонсируем от своего имени — и в multicast-анонсе,
/// и в unicast-реверсе (`AutoInterface.py:480` и `:494` — один и тот же токен).
///
/// Считается от ТЕКУЩЕГО адреса на каждую отправку, а не один раз при старте:
/// получатель сверяет его с `peering_hash(group_id, descope(src_addr))` из
/// самой датаграммы (`recv_loop` ниже, зеркало `AutoInterface.py:365`), поэтому
/// замороженный hash после смены адреса делает нас невидимыми для всех соседей
/// сразу и без единого лога.
pub(super) fn own_announce_token(group_id: &[u8], own_addr: Ipv6Addr) -> [u8; PEERING_HASH_LEN] {
    peering_hash(group_id, &descope_link_local(&own_addr.to_string()))
}

/// Loop: каждые `announce_interval` шлём peering_hash на multicast group.
async fn announce_loop(
    sock: Arc<UdpSocket>,
    dest: SocketAddrV6,
    group_id: Vec<u8>,
    own_addr: watch::Receiver<Ipv6Addr>,
    announce_interval: Duration,
) {
    let mut ticker = tokio::time::interval(announce_interval);
    // Первый tick срабатывает мгновенно — это нам и нужно (быстро объявиться).
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        // `borrow()` держит lock — считаем hash и отпускаем ДО await.
        let hash = own_announce_token(&group_id, *own_addr.borrow());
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
    own_link_local: watch::Receiver<Ipv6Addr>,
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
        // IPV6_MULTICAST_LOOP=1. Сверяемся с ТЕКУЩИМ адресом (п.3): со старым
        // собственное эхо перестало бы опознаваться, и детектор несущей (п.4)
        // доложил бы `Lost` там, где сменился всего лишь адрес.
        if sender_addr == *own_link_local.borrow() {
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

    // `IFACE-AUTO-LIMITS` п.3: адрес перестаёт быть константой запуска.
    let (own_addr, address_task) =
        spawn_address_refresh(cfg.ifname.clone(), cfg.own_link_local, PEER_JOB_INTERVAL);

    let announce_task = {
        let sock = Arc::clone(&sock);
        let group_id = cfg.group_id.clone();
        let own = own_addr.clone();
        tokio::spawn(announce_loop(
            sock,
            dest,
            group_id,
            own,
            cfg.announce_interval,
        ))
    };
    let recv_task = {
        let sock = Arc::clone(&sock);
        let group_id = cfg.group_id.clone();
        let own = own_addr.clone();
        tokio::spawn(recv_loop(sock, group_id, own, tx))
    };

    Ok(DiscoveryHandle {
        events: rx,
        sock,
        own_addr,
        announce_task,
        recv_task,
        address_task,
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

    /// Анонс-цикл на loopback: `dest` — обычный unicast-сокет вместо multicast
    /// group, поэтому проверка не требует ни multicast-capable интерфейса, ни
    /// root (см. границу в `scripts/e2e_auto_iface.sh`).
    async fn spawn_announce_to_loopback(
        interval: Duration,
        initial: Ipv6Addr,
    ) -> (UdpSocket, watch::Sender<Ipv6Addr>, JoinHandle<()>) {
        let receiver = UdpSocket::bind("[::1]:0").await.expect("bind receiver");
        let port = receiver.local_addr().unwrap().port();
        let sender = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind sender"));
        let dest = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);

        let (tx, rx) = watch::channel(initial);
        let task = tokio::spawn(announce_loop(
            sender,
            dest,
            super::super::group::DEFAULT_GROUP_ID.to_vec(),
            rx,
            interval,
        ));
        (receiver, tx, task)
    }

    async fn next_token(sock: &UdpSocket) -> [u8; PEERING_HASH_LEN] {
        let mut buf = [0u8; PEERING_HASH_LEN];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("анонса не дождались")
            .expect("recv");
        assert_eq!(n, PEERING_HASH_LEN, "анонс — ровно 32 байта peering hash");
        buf
    }

    fn token_of(addr: &str) -> [u8; PEERING_HASH_LEN] {
        own_announce_token(
            super::super::group::DEFAULT_GROUP_ID,
            addr.parse::<Ipv6Addr>().unwrap(),
        )
    }

    /// `IFACE-AUTO-LIMITS` п.3, ради чего всё: после смены адреса анонс обязан
    /// нести hash НОВОГО адреса. Со старым получатель считает ожидаемый hash
    /// из адреса нашей же датаграммы, не сходится — и молча нас выбрасывает.
    #[tokio::test]
    async fn the_announce_token_follows_the_current_link_local_address() {
        let (receiver, addr_tx, task) =
            spawn_announce_to_loopback(Duration::from_millis(20), "fe80::1".parse().unwrap()).await;

        assert_eq!(
            next_token(&receiver).await,
            token_of("fe80::1"),
            "первый анонс — hash стартового адреса"
        );

        addr_tx
            .send("fe80::2".parse().unwrap())
            .expect("watch send");

        // Ждём ПЕРЕХОДА, но чужих значений не допускаем. Считать анонсы до
        // перехода нельзя: пока тест не читает сокет, в его буфере копится
        // произвольное число старых датаграмм (под нагрузкой — десятки), и
        // счётчик дал бы ложное падение. Ограничиваем временем.
        let new_token = token_of("fe80::2");
        let old_token = token_of("fe80::1");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let token = next_token(&receiver).await;
            if token == new_token {
                break;
            }
            assert_eq!(token, old_token, "анонс не от одного из двух адресов");
            assert!(
                tokio::time::Instant::now() < deadline,
                "анонс так и не переключился на новый адрес"
            );
        }
        task.abort();
    }

    /// Контрольная рука. Без неё «анонс всегда пересчитывается» и «анонс
    /// каждый раз другой» неразличимы: первый тест зеленел бы и на генераторе
    /// случайных 32 байт.
    #[tokio::test]
    async fn the_announce_token_stays_put_while_the_address_does() {
        let (receiver, _addr_tx, task) =
            spawn_announce_to_loopback(Duration::from_millis(20), "fe80::1".parse().unwrap()).await;

        let expected = token_of("fe80::1");
        for i in 0..3 {
            assert_eq!(next_token(&receiver).await, expected, "анонс {i}");
        }
        task.abort();
    }

    /// Что именно приёмник требует от токена — на настоящем UDP.
    ///
    /// Это контрфакт к правке реверс-анонса в `supervisor`: тот годами слал
    /// токен ПОЛУЧАТЕЛЯ, а приёмная сторона (и наша, и `rnsd` —
    /// `AutoInterface.py:365`) сверяет hash адреса ОТПРАВИТЕЛЯ. Первая половина
    /// теста — как надо, вторая — ровно тот кадр, что слал старый реверс.
    #[tokio::test]
    async fn a_peering_token_is_accepted_only_when_it_names_its_own_sender() {
        let listener = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind listener"));
        let port = listener.local_addr().unwrap().port();
        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let dest = format!("[::1]:{port}");

        let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
        let (tx, mut rx) = mpsc::channel(4);
        let group_id = super::super::group::DEFAULT_GROUP_ID.to_vec();
        let task = tokio::spawn(recv_loop(listener, group_id, addr_rx, tx));

        // Токен нашего собственного адреса — то, что шлёт и анонс, и реверс.
        let loopback: Ipv6Addr = "::1".parse().unwrap();
        let mine = own_announce_token(super::super::group::DEFAULT_GROUP_ID, loopback);
        sender.send_to(&mine, &dest).await.expect("send own token");
        let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("токен собственного адреса обязан приниматься")
            .expect("канал жив");
        assert!(
            matches!(event, DiscoveryEvent::PeerAlive { addr, .. } if addr == loopback),
            "получили {event:?}"
        );

        // Токен ЧУЖОГО адреса — ровно то, что слал старый `reverse_hash_for`.
        let theirs = own_announce_token(
            super::super::group::DEFAULT_GROUP_ID,
            "fe80::2".parse().unwrap(),
        );
        sender
            .send_to(&theirs, &dest)
            .await
            .expect("send peer token");
        let outcome = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(
            outcome.is_err(),
            "токен адреса получателя обязан отбрасываться, получили {outcome:?}"
        );
        task.abort();
    }
}
