// SPDX-License-Identifier: Apache-2.0
//! AutoInterface: IPv6 link-local multicast peer discovery + UDP data plane.
//!
//! Wire-compat с reference `RNS/Interfaces/AutoInterface.py`. Шаг 3d MVP покрывает:
//! - multicast group address вычисление,
//! - peering hash + descope link-local,
//! - discovery socket (join/send/recv) + peer table + peer_jobs (timeout + reverse_announce),
//! - data UDP socket (порт 42671, unicast, raw Reticulum packets без HDLC).
//!
//! `IFACE-AUTO-LIMITS` — четыре пробела, записанные как out-of-scope 3d.
//! Состояние на 2026-08-10 (канонический статус этих строк ведётся во
//! внутреннем трекере задач, здесь пины на код):
//! - п.1 IFAC (`ifac_netname`/`ifac_netkey`) — **закрыт**: `data::send_to` /
//!   `data::recv_loop` зовут `ifac::apply_outbound`/`apply_inbound` ровно как
//!   TCP-плечо. Дефолт `None` — узел с IFAC и узел без него иначе перестают
//!   слышать друг друга. Discovery-плечо (peering hash) IFAC'ом НЕ оборачивается
//!   — так же в reference: там оборачивается `Transport`, а не peering-протокол
//!   интерфейса (`Transport.py:1042-1069` vs `AutoInterface.py:477-494`).
//! - п.2 Auto-detect — **закрыт** 2026-08-14: `iface::select_all_auto_interfaces` +
//!   `iface::find_all_auto_interfaces`, `--device` стал необязательным. Правило
//!   выбора — чистая функция над списком кандидатов (тестируется на
//!   синтетическом списке, а не только на машине автора). Отличие от эталона
//!   осознанное: добавлен отсев `IFF_POINTOPOINT` (у эталона его нет, а VPN
//!   называется как угодно — фильтр по именам его не ловит) и списки имён
//!   сделаны префиксами (`rmnet` вместо `rmnet0`..`rmnet7`).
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
//! - п.3 Link-local address refresh — **закрыт**: `iface::LinkLocalWatcher` +
//!   `iface::spawn_address_refresh`, адрес раздаётся через `watch`.
//! - п.4 Multicast echo carrier-loss detection — **закрыт** 2026-08-07:
//!   `peer_table::CarrierEvent`, потребитель — `supervisor`.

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
    /// `IFACE-AUTO-LIMITS` п.1: IFAC-сегмент data-плеча. `None` — байты как
    /// есть; см. `start_auto_interface`.
    ifac: Option<IfacContext>,
    pub(crate) live_peers: LivePeers,

    // background tasks — храним handle'ы чтобы они не дропались.
    /// Receive loop of the shared multicast discovery socket.
    _mcast_recv_task: JoinHandle<()>,
    /// `IFACE-AUTO-CARRY-2b` per adopted interface: each owns its interface's
    /// announce loop and rebuilds it on an ifindex change.
    _announce_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-LIMITS` п.3 per adopted interface.
    _address_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-REVERSE-PORT`: приём реверсов на `discovery_port + 1`.
    _unicast_recv_task: JoinHandle<()>,
    _coordinator_task: JoinHandle<()>,
    _peer_event_forwarder: JoinHandle<()>,
    _data_recv_task: JoinHandle<()>,
    /// `IFAC-DROP-SILENT`. Публичного доступа сознательно НЕТ: числа здесь —
    /// не телеметрия, а способ проверить одноразовость предупреждения тестом.
    /// Отдать их наружу значило бы завести четвёртый прибор, в который никто
    /// не смотрит, — ровно то, чем уже стали `dropped` у TCP и BLE.
    _data_drops: Arc<data::DataDropCounts>,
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
        let framed = apply_outbound(self.ifac.as_ref(), bytes);
        data::send_to(&self.data_sock, addr, scope_id, self.data_port, &framed).await
    }

    /// Послать `bytes` всем живым пирам (N unicast'ов). Возвращает список ошибок per-peer.
    /// Если все ушли успешно — пустой Vec.
    pub async fn broadcast(&self, bytes: &[u8]) -> Vec<(Ipv6Addr, io::Error)> {
        let snapshot: Vec<(Ipv6Addr, u32)> = {
            let map = self.live_peers.read().await;
            map.iter().map(|(a, s)| (*a, *s)).collect()
        };
        // IFAC-обёртка одна на весь broadcast: она детерминирована от (байты,
        // ключ), а подпись стоит дороже самой отправки.
        let framed = apply_outbound(self.ifac.as_ref(), bytes);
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
        let framed = apply_outbound(self.ifac.as_ref(), bytes);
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

    /// Сколько пиров в live-cache.
    pub async fn live_peer_count(&self) -> usize {
        self.live_peers.read().await.len()
    }
}

/// `IFACE-AUTO-CARRY-FOUR` п.3: фоновые задачи гасятся вместе с handle.
///
/// Дропнутый `JoinHandle` задачу ОТЦЕПЛЯЕТ, а не отменяет, и выйти сами оба
/// discovery-цикла не умеют: ошибка сокета уводит их в `continue`, закрытый
/// канал они глотают через `let _ = tx.send(..)`, а сам сокет лежит в `Arc`
/// внутри задачи — закрыть его снаружи нечем. Без явного гашения они крутятся
/// до конца процесса. (`data::recv_loop` — исключение, он выходит по
/// `is_err()`; гасим и его, чтобы правило было одно.)
impl Drop for AutoInterfaceHandle {
    fn drop(&mut self) {
        self.abort_all();
    }
}

impl AutoInterfaceHandle {
    /// Погасить все фоновые задачи.
    ///
    /// Разбор `self` поимённо и БЕЗ `..` — намеренно. Восьмая фоновая задача
    /// обязана уронить сборку **здесь**: непривязанное поле — ошибка образца,
    /// привязанное и не погашенное — неиспользованная переменная, а `clippy
    /// -D warnings` в гейте делает её ошибкой. Страж на компиляторе, а не на
    /// тесте: тест ловит только те задачи, что уже перечислены.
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

/// Собрать [`DiscoveryConfig`] для интерфейса по peering-группе узла.
///
/// `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: группа определяет ДВЕ вещи разом —
/// multicast-адрес ([`compute_multicast_group`]) и peering hash, которым
/// discovery валидирует чужую датаграмму. Пока сборка конфига копировалась в
/// двух местах (`min-cli` `run_auto`, `min-ffi` `start_combined` —
/// `start_auto`/`start_ble_auto` в коде не существуют, прежняя фраза их
/// называла ошибочно), обе половины приходилось держать согласованными
/// руками, и обе были зашиты на [`DEFAULT_GROUP_ID`] — то есть на
/// **публичную константу RNS**. Здесь они выводятся из одного входа, и
/// разойтись больше не могут.
///
/// Порт discovery остаётся [`DEFAULT_DISCOVERY_PORT`]: он часть совместимости
/// с эталоном, а не сегментация.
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

/// Запустить полный AutoInterface: discovery + supervisor + data plane.
///
/// `cfgs` — one [`DiscoveryConfig`] per interface to adopt
/// (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`); all of them share the group and the
/// port. An empty list is the caller's error, not a panic: building a `Vec` of
/// zero interfaces unnoticed is easy, and there is nothing to listen on.
///
/// `ifac` (`IFACE-AUTO-LIMITS` п.1) — IFAC-сегмент DATA-плеча; резолвится
/// вызывающим из `Config::resolve_ifac()`. `None` — дефолт, и это не
/// стилистика: `apply_outbound` дописывает к кадру байты токена, а
/// `apply_inbound` отбрасывает всё, что токеном не подписано, поэтому узел с
/// IFAC и узел без него перестают слышать друг друга. Включение обязано быть
/// опт-ином, ровно как на TCP (`tcp_server::serve`).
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

    // `SINGLE-IFACE-CHOICE-NOT-REVISITED`: метку снимаем ОДИН раз, здесь, где
    // выбор уже сделан. Дальше она только рендерит фразы — см. `InterfaceLabel`.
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
    // `IFACE-AUTO-LIMITS` п.3: адрес больше не константа запуска — data-плечо
    // должно фильтровать своё эхо по тем же значениям, что и discovery.
    let own_addrs: Vec<_> = discovery.own.iter().map(|own| own.addr.clone()).collect();
    let supervisor = start_supervisor(discovery, group_id, discovery_port, label);

    let data_sock = Arc::new(data::build_data_socket(data_port)?);
    // `ifac` в логе — по образцу `tcp_server::serve` (:260). Без него включённый
    // IFAC был бы невидим, а его симптом коварен: discovery-плечо НЕ обёрнуто,
    // поэтому соседи видны в пир-таблице, а данные молча не доезжают.
    info!(
        port = data_port,
        ifac = ifac.is_some(),
        ifaces = ?served_names,
        "auto_iface data socket bound"
    );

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
    // `IFAC-DROP-SILENT`: счётчики держим здесь, чтобы они жили ровно столько
    // же, сколько сам цикл. Прибор при этом — `warn!` в цикле, а не эти числа;
    // см. докблок `data::DataDropCounts`.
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Сколько фоновых задач держит handle при `N_LEGS` принятых
    /// интерфейсах. Перечислены поимённо в [`AutoInterfaceHandle::abort_all`];
    /// здесь — только их число. Two interfaces, not one: the test must hit the
    /// `Vec` fields past their first element too.
    const N_LEGS: usize = 2;
    const BACKGROUND_TASKS: usize = N_LEGS * 2 // _announce_tasks + _address_tasks
        + 5; // _mcast_recv_task, _unicast_recv_task, _coordinator_task, _peer_event_forwarder, _data_recv_task

    /// Handle из `BACKGROUND_TASKS` задач, каждая из которых держит клон
    /// `alive` и сама никогда не завершается. Живость задачи наблюдаема
    /// снаружи через `Arc::strong_count`: снятая задача роняет свой клон.
    async fn handle_with_pending_tasks(alive: &Arc<()>) -> AutoInterfaceHandle {
        let spawn_pending = || {
            let held = Arc::clone(alive);
            tokio::spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            })
        };
        let (_peer_tx, peer_events) = mpsc::channel(1);
        let (_data_tx, incoming) = mpsc::channel(1);
        AutoInterfaceHandle {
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
        }
    }

    /// `IFACE-AUTO-CARRY-FOUR` п.3. Проверяется не «`abort` вызван», а
    /// «задачи перестали существовать»: каждая держит клон `Arc`, и снятая
    /// задача роняет его. Отцепленная (сегодняшнее поведение без `Drop`)
    /// держит клон вечно, и рука краснеет по таймауту.
    ///
    /// Контрольная рука — `strong_count` ДО дропа. Без неё «клонов не
    /// осталось» зеленело бы и на задачах, которые не запускались вовсе:
    /// нулевая живость неотличима от погашенной.
    #[tokio::test]
    async fn dropping_the_handle_stops_every_background_task() {
        let alive = Arc::new(());
        let handle = handle_with_pending_tasks(&alive).await;

        assert_eq!(
            Arc::strong_count(&alive),
            BACKGROUND_TASKS + 1,
            "контроль: все {BACKGROUND_TASKS} задач обязаны быть живы ДО дропа"
        );

        drop(handle);

        // `abort` асинхронен — задача снимается на ближайшей точке
        // планирования. Ждём СХОЖДЕНИЯ с потолком, а не спим фиксированно:
        // фиксированный сон превращает медленную машину во флаки.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&alive) > 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "через 5 с после дропа живы ещё {} задач(и) — handle их отцепил, а не погасил",
                Arc::strong_count(&alive) - 1
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
