//! Discovery socket: IPv6 multicast peer detection через peering hash.
//!
//! Multicast-сокет делает и send (announce наш peering_hash на multicast group каждые
//! ANNOUNCE_INTERVAL), и recv (валидация incoming hash'ей от пиров на том же mcast group).
//! Рядом с ним — unicast-сокет на `discovery_port + 1`, единственная задача
//! которого принимать реверс-анонсы (`IFACE-AUTO-REVERSE-PORT`). Валидация у
//! обоих одна и та же ([`recv_loop`]) — ровно как в эталоне, где оба сокета
//! кормят один `discovery_handler` (`AutoInterface.py:300-305`).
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

use super::group::{
    descope_link_local, is_link_neighbour_source, peering_hash, scope_matches_interface,
    unicast_discovery_port, PEERING_HASH_LEN, PEER_JOB_INTERVAL,
};
use super::iface::{spawn_address_refresh, InterfaceLabel};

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

/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: наш собственный (адрес, ifindex) на
/// КАЖДОМ принятом интерфейсе. Общему реверс-приёму ([`shared_reverse_recv_loop`])
/// нужно множество — self-echo и scope-фильтр раньше сверялись с одним
/// значением, потому что интерфейс был один.
pub type OwnIdentities = Vec<(Ipv6Addr, u32)>;

/// Handle вокруг запущенного discovery: rx-канал событий + join-handles на background задачи.
/// `sock` экспонирован чтобы supervisor мог слать unicast реверс-announce'ы через тот же сокет.
pub struct DiscoveryHandle {
    pub events: mpsc::Receiver<DiscoveryEvent>,
    pub sock: Arc<UdpSocket>,
    /// `IFACE-AUTO-LIMITS` п.3: наш link-local, который МОЖЕТ смениться под
    /// нами. Клонируется в data-плечо (фильтр self-echo) — оно должно судить
    /// о «своём» по тому же адресу, что и анонс.
    pub own_addr: watch::Receiver<Ipv6Addr>,
    /// `IFACE-AUTO-CARRY-2b`: ОДНА задача вместо прежних двух. Она владеет
    /// парой циклов multicast-плеча и пересобирает их при смене `ifindex`;
    /// гашение её гасит и их (`McastLeg::drop`).
    pub mcast_leg_task: JoinHandle<()>,
    pub address_task: JoinHandle<()>,
    /// `IFACE-AUTO-REVERSE-PORT`: recv-цикл unicast-сокета на
    /// `discovery_port + 1`. Без него реверсы эталона не слышны: он шлёт их
    /// только туда (`AutoInterface.py:482`).
    pub unicast_recv_task: JoinHandle<()>,
}

/// Handle на ОДНО multicast-плечо discovery — `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// Как [`DiscoveryHandle`], но без unicast-реверса: у N принятых интерфейсов
/// он один общий, и живёт отдельно (см. [`start_shared_reverse`]) — доказано
/// безопасным по-другому: multicast SO_REUSEPORT доставляет КАЖДОМУ члену
/// группы (netns-сцена `two_discovery_legs_hold_group_membership_on_both_ifindexes`),
/// а unicast SO_REUSEPORT хэширует на ОДНОГО (`DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`)
/// — поэтому mcast-плечи остаются N независимыми, а реверс-приём нет.
pub struct McastLegHandle {
    pub sock: Arc<UdpSocket>,
    pub own_addr: watch::Receiver<Ipv6Addr>,
    /// В отличие от [`DiscoveryHandle`] экспонирован явно: агрегатору в
    /// `mod.rs` он нужен, чтобы собрать [`OwnIdentities`] для общего
    /// реверс-приёма — там `own_ifindex` не внутренняя деталь одного плеча, а
    /// вход в состояние, разделяемое между N плечами.
    pub own_ifindex: watch::Receiver<u32>,
    pub mcast_leg_task: JoinHandle<()>,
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

/// Построить unicast-сокет реверс-анонсов на `discovery_port + 1`.
///
/// `IFACE-AUTO-REVERSE-PORT`. Отличий от [`build_socket`] два, и оба по делу:
/// никакого multicast (join/loop/if этому сокету не нужны — на него приходят
/// только адресованные нам датаграммы) и другой порт.
///
/// Бинд на `[::]`, а не на `link_local%ifname` как в эталоне
/// (`AutoInterface.py:268`) — сознательно: наш link-local меняется под нами
/// (`IFACE-AUTO-LIMITS` п.3), и сокет, прибитый к конкретному адресу, после
/// смены оглох бы молча. `[::]` — надмножество, оно переживает смену адреса.
pub fn build_unicast_socket(discovery_port: u16) -> io::Result<UdpSocket> {
    let port = unicast_discovery_port(discovery_port).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("discovery_port={discovery_port}: порта discovery_port+1 не существует"),
        )
    })?;

    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    sock.bind(&bind_addr.into())?;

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
    own_ifindex: watch::Receiver<u32>,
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

        // `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: сокет слушает `[::]` (причина
        // — в `build_unicast_socket`: наш link-local меняется под нами, и
        // сокет, прибитый к адресу, оглох бы молча), поэтому граница сегмента
        // живёт ЗДЕСЬ. Эталон получает её от bind'а
        // (`AutoInterface.py:292-296`, `:268-269`), мы — от источника.
        //
        // Гейт стоит ПЕРЕД self-echo намеренно: «эхо» с чужого интерфейса —
        // это не наше эхо, а чужая датаграмма с нашим адресом источника, и
        // кормить ею детектор несущей нельзя.
        if !is_link_neighbour_source(sender_addr)
            || !scope_matches_interface(sender_addr, src_v6.scope_id(), *own_ifindex.borrow())
        {
            trace!(
                %sender_addr,
                scope_id = src_v6.scope_id(),
                own_ifindex = *own_ifindex.borrow(),
                "drop: источник не сосед по нашему L2"
            );
            continue;
        }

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

/// Оба цикла multicast-плеча, живущие и гаснущие ОДНОЙ вещью.
///
/// `IFACE-AUTO-CARRY-2b`. Пересборка сокета обязана погасить ровно те задачи,
/// что держат старый, и ни одной чужой. Держать их россыпью `JoinHandle`'ов
/// значит однажды забыть одну: аборт задачи-владельца детей НЕ убивает —
/// дропнутый `JoinHandle` отцепляет, а не отменяет (`IFACE-AUTO-CARRY-FOUR`
/// п.3, тот же урок). Здесь владение явное, а `Drop` — страж на языке, а не
/// на внимательности.
struct McastLeg {
    announce: JoinHandle<()>,
    recv: JoinHandle<()>,
}

impl Drop for McastLeg {
    fn drop(&mut self) {
        self.announce.abort();
        self.recv.abort();
    }
}

/// Поднять оба цикла поверх готового сокета.
fn spawn_mcast_leg(
    sock: Arc<UdpSocket>,
    cfg: &DiscoveryConfig,
    own_addr: watch::Receiver<Ipv6Addr>,
    own_ifindex: watch::Receiver<u32>,
    tx: mpsc::Sender<DiscoveryEvent>,
) -> McastLeg {
    let announce = tokio::spawn(announce_loop(
        Arc::clone(&sock),
        multicast_dest(cfg),
        cfg.group_id.clone(),
        own_addr.clone(),
        cfg.announce_interval,
    ));
    let recv = tokio::spawn(recv_loop(
        sock,
        cfg.group_id.clone(),
        own_addr,
        own_ifindex,
        tx,
    ));
    McastLeg { announce, recv }
}

/// `IFACE-AUTO-CARRY-2b`: пересобрать multicast-плечо, когда интерфейс сменил
/// ifindex.
///
/// Что при этом ломается — замерено в netns, а не выведено: членство в группе
/// уходит вместе с устройством (`/proc/net/igmp6` пуст), а отправка на
/// устаревший индекс отдаёт `ENETUNREACH`. Лечится только новым сокетом:
/// `IPV6_MULTICAST_IF` и `IPV6_JOIN_GROUP` берут индекс при создании, менять
/// их у живущего сокета нечем.
///
/// Порядок «сначала построить, потом гасить» держится на `SO_REUSEADDR` +
/// `SO_REUSEPORT` в [`build_socket`]: порт занимать некому, конфликта нет.
/// Обратный порядок оставил бы узел совсем без плеча, если сборка не удалась.
async fn rebuild_mcast_leg_on_ifindex_change(
    mut cfg: DiscoveryConfig,
    mut ifindex_rx: watch::Receiver<u32>,
    own_addr: watch::Receiver<Ipv6Addr>,
    tx: mpsc::Sender<DiscoveryEvent>,
    mut leg: McastLeg,
) {
    while ifindex_rx.changed().await.is_ok() {
        let new_index = *ifindex_rx.borrow_and_update();
        // Ноль сюда не доезжает: его отвергает `ifindex_change`, и там же
        // стоит рука. Второй страж здесь был бы недостижим — а недостижимый
        // страж не сторожит ничего, зато читается как защита.
        cfg.ifindex = new_index;
        match build_socket(&cfg) {
            Ok(sock) => {
                // Гашение старого плеча — отдельным `drop`, а не побочным
                // эффектом присваивания: порядок «новое поднято, потом старое
                // погашено» тут единственное, что держит отсутствие окна
                // немоты, и он обязан быть виден.
                let previous = std::mem::replace(
                    &mut leg,
                    spawn_mcast_leg(
                        Arc::new(sock),
                        &cfg,
                        own_addr.clone(),
                        ifindex_rx.clone(),
                        tx.clone(),
                    ),
                );
                drop(previous);
                info!(
                    ifindex = new_index,
                    "auto_iface: multicast-плечо пересобрано на новом ifindex"
                );
            }
            Err(e) => warn!(
                error = ?e,
                ifindex = new_index,
                "auto_iface: пересобрать multicast-сокет не удалось; плечо осталось на \
                 старом индексе и останется глухим до следующей смены"
            ),
        }
    }
}

/// Запустить discovery: построить socket, рассчитать свой peering_hash, заспаунить
/// announce_loop + recv_loop.
pub fn start(cfg: DiscoveryConfig, label: Arc<InterfaceLabel>) -> io::Result<DiscoveryHandle> {
    let sock = Arc::new(build_socket(&cfg)?);
    let unicast_sock = Arc::new(build_unicast_socket(cfg.discovery_port)?);
    info!(
        ifname = %cfg.ifname,
        ifindex = cfg.ifindex,
        mcast = %cfg.mcast_addr,
        port = cfg.discovery_port,
        unicast_port = unicast_sock.local_addr().map(|a| a.port()).unwrap_or(0),
        own_addr = %cfg.own_link_local,
        "discovery started"
    );

    let (tx, rx) = mpsc::channel(64);

    // `IFACE-AUTO-LIMITS` п.3: адрес перестаёт быть константой запуска.
    let (own_addr, own_ifindex, address_task) = spawn_address_refresh(
        cfg.ifname.clone(),
        cfg.own_link_local,
        cfg.ifindex,
        PEER_JOB_INTERVAL,
        label,
    );

    let leg = spawn_mcast_leg(
        Arc::clone(&sock),
        &cfg,
        own_addr.clone(),
        own_ifindex.clone(),
        tx.clone(),
    );
    let mcast_leg_task = tokio::spawn(rebuild_mcast_leg_on_ifindex_change(
        cfg.clone(),
        own_ifindex.clone(),
        own_addr.clone(),
        tx.clone(),
        leg,
    ));
    // Второе приёмное плечо: тот же `recv_loop`, тот же канал событий, другой
    // сокет. Эталон делает ровно это (`discovery_handler(unicast_socket, ...,
    // announce=False)`), и по той же причине: валидация у реверса и у анонса
    // одна, различается только порт, на который они приходят.
    let unicast_recv_task = {
        let group_id = cfg.group_id.clone();
        let own = own_addr.clone();
        tokio::spawn(recv_loop(unicast_sock, group_id, own, own_ifindex, tx))
    };

    Ok(DiscoveryHandle {
        events: rx,
        sock,
        own_addr,
        mcast_leg_task,
        address_task,
        unicast_recv_task,
    })
}

/// Запустить ОДНО multicast-плечо discovery — `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// mcast-часть [`start`], вынесенная для случая N принятых интерфейсов: без
/// unicast-сокета реверса (тот один общий на все плечи, см.
/// [`start_shared_reverse`]) и без собственного канала событий — `tx` даёт
/// вызывающий, и это КАНАЛ, ОБЩИЙ на все N плеч (мод. `mod.rs` заводит один
/// `mpsc::channel`, клонирует `Sender` на каждое плечо). Так каждое плечо
/// шлёт события напрямую в общую точку, и отдельный слой
/// задач-пересыльщиков не нужен вовсе.
///
/// [`start`] этот код не переиспользует и не трогает: его тело уже проверено
/// сценами `netns_two_ifaces.rs` и
/// `start_listens_for_reverse_announces_on_the_unicast_port` — параметризовать
/// его под общий/раздельный реверс значило бы рисковать уже проверенным
/// путём ради кода, которым в проде теперь никто не пользуется (единственный
/// вызывающий — этот файл, тесты `start` по-прежнему нужны как sanity-сцена
/// на одном интерфейсе).
pub fn start_mcast_leg(
    cfg: DiscoveryConfig,
    label: Arc<InterfaceLabel>,
    tx: mpsc::Sender<DiscoveryEvent>,
) -> io::Result<McastLegHandle> {
    let sock = Arc::new(build_socket(&cfg)?);
    info!(
        ifname = %cfg.ifname,
        ifindex = cfg.ifindex,
        mcast = %cfg.mcast_addr,
        own_addr = %cfg.own_link_local,
        "discovery mcast leg started"
    );

    let (own_addr, own_ifindex, address_task) = spawn_address_refresh(
        cfg.ifname.clone(),
        cfg.own_link_local,
        cfg.ifindex,
        PEER_JOB_INTERVAL,
        label,
    );

    let leg = spawn_mcast_leg(
        Arc::clone(&sock),
        &cfg,
        own_addr.clone(),
        own_ifindex.clone(),
        tx.clone(),
    );
    let mcast_leg_task = tokio::spawn(rebuild_mcast_leg_on_ifindex_change(
        cfg.clone(),
        own_ifindex.clone(),
        own_addr.clone(),
        tx,
        leg,
    ));

    Ok(McastLegHandle {
        sock,
        own_addr,
        own_ifindex,
        mcast_leg_task,
        address_task,
    })
}

/// Как [`recv_loop`], но приёмное плечо ОБЩЕЕ на N интерфейсов —
/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// Разница ровно в одном: self-echo и scope-фильтр сверяются с МНОЖЕСТВОМ
/// `(адрес, ifindex)` — по паре на каждый принятый интерфейс, — а не с одним
/// значением. Group-hash-валидация и разбор пакета не меняются: они уже были
/// свойством отправителя, а не получателя, и множество получателя на них не
/// влияет.
///
/// Не переиспользует [`recv_loop`] (тело продублировано) — по той же причине,
/// что и [`start_mcast_leg`]: `recv_loop` уже покрыт тестами на одном
/// значении, параметризовать его под множество — риск для уже проверенного
/// одноинтерфейсного пути ради кода, специфичного для N-интерфейсного.
pub(super) async fn shared_reverse_recv_loop(
    sock: Arc<UdpSocket>,
    group_id: Vec<u8>,
    own_identities: watch::Receiver<OwnIdentities>,
    tx: mpsc::Sender<DiscoveryEvent>,
) {
    let mut buf = [0u8; 128];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                warn!(error=?e, "shared reverse recv failed");
                continue;
            }
        };

        let SocketAddr::V6(src_v6) = src else {
            continue; // не v6 — игнорим
        };

        let sender_addr = *src_v6.ip();
        let scope_id = src_v6.scope_id();
        // Клонируем ЗНАЧЕНИЕ и сразу отпускаем `Ref` — тем же приёмом, что
        // `announce_loop` берёт `*own_addr.borrow()` до await: держать guard
        // watch-канала через `.await` ниже нельзя.
        let identities = own_identities.borrow().clone();

        if !is_link_neighbour_source(sender_addr)
            || !identities
                .iter()
                .any(|(_, ifindex)| scope_matches_interface(sender_addr, scope_id, *ifindex))
        {
            trace!(
                %sender_addr,
                scope_id,
                "drop: источник не сосед ни по одному из наших интерфейсов"
            );
            continue;
        }

        if identities.iter().any(|(addr, _)| *addr == sender_addr) {
            let _ = tx
                .send(DiscoveryEvent::SelfEcho { at: Instant::now() })
                .await;
            continue;
        }

        if n != PEERING_HASH_LEN {
            trace!(received = n, expected = PEERING_HASH_LEN, %sender_addr, "drop: wrong size");
            continue;
        }

        let addr_str = descope_link_local(&sender_addr.to_string());
        let expected = peering_hash(&group_id, &addr_str);
        if buf[..PEERING_HASH_LEN] != expected[..] {
            trace!(%sender_addr, "drop: peering hash mismatch");
            continue;
        }

        debug!(%sender_addr, scope_id, "shared reverse: peer alive");
        let _ = tx
            .send(DiscoveryEvent::PeerAlive {
                addr: sender_addr,
                scope_id,
                at: Instant::now(),
            })
            .await;
    }
}

/// Поднять общий unicast-сокет реверс-анонсов и приём на нём —
/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`. Один экземпляр на ВСЕ принятые
/// интерфейсы; `sock` возвращается отдельно, потому что supervisor'у он нужен
/// и для отправки реверсов (та же схема, что [`DiscoveryHandle::sock`]).
pub fn start_shared_reverse(
    discovery_port: u16,
    group_id: Vec<u8>,
    own_identities: watch::Receiver<OwnIdentities>,
    tx: mpsc::Sender<DiscoveryEvent>,
) -> io::Result<(Arc<UdpSocket>, JoinHandle<()>)> {
    let sock = Arc::new(build_unicast_socket(discovery_port)?);
    let recv_task = tokio::spawn(shared_reverse_recv_loop(
        Arc::clone(&sock),
        group_id,
        own_identities,
        tx,
    ));
    Ok((sock, recv_task))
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

    /// `IFACE-AUTO-REVERSE-PORT`, входное плечо целиком: `start` обязан не
    /// только ПОСТРОИТЬ unicast-сокет, но и повесить на него приём.
    ///
    /// Сцена бьёт по `discovery_port + 1` настоящей датаграммой и ждёт
    /// `PeerAlive` из канала событий. Различитель ловит именно приём на
    /// unicast-порту: та же датаграмма на `discovery_port` — вторая половина
    /// теста — обязана дойти тоже (там multicast-сокет слушает `[::]`), а
    /// снятый `unicast_recv_task` гасит первую и не трогает вторую.
    ///
    /// `lo` вместо боевого интерфейса и эфемерный порт вместо 29716: тест не
    /// имеет права драться за 29716 с работающим на машине узлом.
    #[tokio::test]
    async fn start_listens_for_reverse_announces_on_the_unicast_port() {
        let ifindex = match if_nametoindex("lo").or_else(|_| if_nametoindex("lo0")) {
            Ok(i) => i,
            Err(e) => panic!("нет loopback-интерфейса: {e}"),
        };

        // Свободная пара соседних портов: `start` займёт оба сам, поэтому
        // здесь только проверяем доступность и сразу отпускаем.
        let mut base = None;
        for _ in 0..64 {
            let probe = UdpSocket::bind("[::]:0").await.expect("bind probe");
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let pair = (
                UdpSocket::bind(format!("[::]:{port}")).await,
                UdpSocket::bind(format!("[::]:{}", port + 1)).await,
            );
            if pair.0.is_ok() && pair.1.is_ok() {
                base = Some(port);
                break;
            }
        }
        let base = base.expect("не нашли свободную пару соседних портов");

        let cfg = DiscoveryConfig {
            group_id: super::super::group::DEFAULT_GROUP_ID.to_vec(),
            mcast_addr: "ff12:0:0:0:0:0:0:1".parse().unwrap(),
            ifname: "lo".to_string(),
            ifindex,
            // НЕ `::1`: иначе датаграмма с loopback опознается как self-echo
            // и `PeerAlive` не наступит по совершенно другой причине.
            own_link_local: "fe80::dead".parse().unwrap(),
            discovery_port: base,
            announce_interval: Duration::from_secs(3600),
        };
        let mut handle = match start(cfg, Arc::new(InterfaceLabel::probe("lo"))) {
            Ok(h) => h,
            Err(e) => panic!("discovery не поднялся на lo: {e}"),
        };

        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let token = own_announce_token(super::super::group::DEFAULT_GROUP_ID, Ipv6Addr::LOCALHOST);

        // Половина первая: реверс на `base + 1` обязан быть услышан.
        sender
            .send_to(&token, format!("[::1]:{}", base + 1))
            .await
            .expect("send reverse");
        let event = tokio::time::timeout(Duration::from_secs(2), handle.events.recv())
            .await
            .expect("реверс на discovery_port+1 не был услышан вовсе")
            .expect("канал событий жив");
        assert!(
            matches!(event, DiscoveryEvent::PeerAlive { addr, .. } if addr == Ipv6Addr::LOCALHOST),
            "получили {event:?}"
        );

        // Половина вторая, контрольная: mcast-порт при этом не оглох. Без неё
        // «слушаем +1» было бы неотличимо от «переехали на +1».
        sender
            .send_to(&token, format!("[::1]:{base}"))
            .await
            .expect("send on discovery_port");
        let event = tokio::time::timeout(Duration::from_secs(2), handle.events.recv())
            .await
            .expect("discovery_port перестал слышать")
            .expect("канал событий жив");
        assert!(
            matches!(event, DiscoveryEvent::PeerAlive { addr, .. } if addr == Ipv6Addr::LOCALHOST),
            "получили {event:?}"
        );

        handle.mcast_leg_task.abort();
        handle.unicast_recv_task.abort();
        handle.address_task.abort();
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
        let (_index_tx, index_rx) = watch::channel(0u32);
        let task = tokio::spawn(recv_loop(listener, group_id, addr_rx, index_rx, tx));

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

    /// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: то же, что и
    /// [`a_peering_token_is_accepted_only_when_it_names_its_own_sender`], но
    /// для ОБЩЕГО приёма — валидация hash'а от `OwnIdentities` не зависит, и
    /// это обязано остаться так при множестве из нескольких записей, а не
    /// только при одной.
    #[tokio::test]
    async fn shared_reverse_accepts_a_token_that_names_its_own_sender() {
        let listener = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind listener"));
        let port = listener.local_addr().unwrap().port();
        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let dest = format!("[::1]:{port}");

        // Множество из ДВУХ записей — ни одна не совпадает с loopback-адресом
        // по значению, но и не обязана: `scope_matches_interface` пропускает
        // не-link-local источник независимо от ifindex (см. `group.rs`), а
        // self-echo здесь не при чём — сверяем hash, а не адрес.
        let identities: OwnIdentities = vec![
            ("fe80::dead".parse().unwrap(), 7),
            ("fe80::beef".parse().unwrap(), 9),
        ];
        let (_id_tx, id_rx) = watch::channel(identities);
        let (tx, mut rx) = mpsc::channel(4);
        let group_id = super::super::group::DEFAULT_GROUP_ID.to_vec();
        let task = tokio::spawn(shared_reverse_recv_loop(listener, group_id, id_rx, tx));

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

    /// Self-echo на ОБЩЕМ приёме срабатывает по МНОЖЕСТВУ адресов — не
    /// только по единственному, как у [`recv_loop`]. Без этого второе плечо
    /// слышало бы своё собственное эхо как чужого пира.
    #[tokio::test]
    async fn shared_reverse_recognizes_self_echo_from_any_identity_in_the_set() {
        let listener = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind listener"));
        let port = listener.local_addr().unwrap().port();
        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let dest = format!("[::1]:{port}");

        // Loopback дважды: под разными именами он один и тот же адрес, но
        // множество из двух записей проверяет, что поиск не тормозит на
        // первом элементе, вернувшем `false`.
        let identities: OwnIdentities = vec![
            ("fe80::dead".parse().unwrap(), 7),
            ("::1".parse().unwrap(), 0),
        ];
        let (_id_tx, id_rx) = watch::channel(identities);
        let (tx, mut rx) = mpsc::channel(4);
        let group_id = super::super::group::DEFAULT_GROUP_ID.to_vec();
        let task = tokio::spawn(shared_reverse_recv_loop(listener, group_id, id_rx, tx));

        // Длина не важна: self-echo проверяется раньше проверки размера.
        sender
            .send_to(b"any bytes, self-echo is checked before size", &dest)
            .await
            .expect("send self echo");
        let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("self-echo обязан быть услышан")
            .expect("канал жив");
        assert!(
            matches!(event, DiscoveryEvent::SelfEcho { .. }),
            "получили {event:?}"
        );
        task.abort();
    }
}
