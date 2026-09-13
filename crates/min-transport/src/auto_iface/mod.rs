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
//! - п.2 Auto-detect — **закрыт** 2026-08-14: `iface::select_auto_interface` +
//!   `iface::find_auto_interface`, `--device` стал необязательным. Правило
//!   выбора — чистая функция над списком кандидатов (тестируется на
//!   синтетическом списке, а не только на машине автора). Отличие от эталона
//!   осознанное: добавлен отсев `IFF_POINTOPOINT` (у эталона его нет, а VPN
//!   называется как угодно — фильтр по именам его не ловит) и списки имён
//!   сделаны префиксами (`rmnet` вместо `rmnet0`..`rmnet7`).
//!   Остаток («multi» — эталон адаптирует ВСЕ пригодные интерфейсы сразу,
//!   `AutoInterface.py:215-250`) закрыт `IFACE-AUTO-SINGLE-INTERFACE-ONLY`:
//!   [`start_auto_interface`] берёт `Vec<DiscoveryConfig>`, discovery-плечо на
//!   каждый интерфейс своё (доказано безопасным без общего сокета — netns
//!   `two_discovery_legs_hold_group_membership_on_both_ifindexes`), а
//!   unicast-приём реверс-анонсов и координатор (`PeerTable`) — один общий на
//!   все плечи. Раскрытый компромисс: carrier-детектор несущей теперь тоже
//!   общий и не различает, у какого именно интерфейса пропало эхо.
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
use tokio::sync::{mpsc, watch, RwLock};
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
    /// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: по одной задаче на КАЖДЫЙ принятый
    /// интерфейс — прежнее поле-одиночка (`IFACE-AUTO-CARRY-2b`) стало
    /// вектором, смысл тот же: владеет плечом и пересобирает его при смене
    /// `ifindex`.
    _mcast_leg_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-LIMITS` п.3 на N плеч: обновление link-local у каждого
    /// принятого интерфейса — своя задача.
    _address_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: сводит `own_addr`/`own_ifindex`
    /// каждого плеча в один `OwnIdentities`, который читают общий
    /// реверс-приём (self-echo/scope) и координатор (какой адрес чей).
    _identities_task: JoinHandle<()>,
    /// `IFACE-AUTO-REVERSE-PORT` + `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: приём
    /// реверсов на `discovery_port + 1` — один сокет на все N плеч (unicast
    /// SO_REUSEPORT делит трафик МЕЖДУ сокетами, а не копирует его в каждый,
    /// см. `DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`; N раздельных здесь
    /// теряли бы реверсы).
    _reverse_recv_task: JoinHandle<()>,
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
            _mcast_leg_tasks: mcast_legs,
            _address_tasks: addresses,
            _identities_task: identities,
            _reverse_recv_task: reverse_recv,
            _coordinator_task: coordinator,
            _peer_event_forwarder: forwarder,
            _data_recv_task: data_recv,
            _data_drops: _,
        } = self;
        for task in mcast_legs.iter() {
            task.abort();
        }
        for task in addresses.iter() {
            task.abort();
        }
        identities.abort();
        reverse_recv.abort();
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

/// Запустить полный AutoInterface: discovery (N плеч) + supervisor + data plane.
///
/// `cfgs` — все интерфейсы, которые нужно адаптировать
/// (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`): один `DiscoveryConfig` на каждый.
/// Пустой список — ошибка вызывающего, а не паника: собрать `Vec` из нуля
/// интерфейсов и не заметить этого легко, а слушать в итоге нечего.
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
            "start_auto_interface: пустой список интерфейсов — адаптировать нечего",
        ));
    };
    let group_id = first.group_id.clone();
    let discovery_port = first.discovery_port;
    let data_port = DEFAULT_DATA_PORT;
    let n = cfgs.len();
    let adopted_names: Vec<String> = cfgs.iter().map(|c| c.ifname.clone()).collect();

    // Метка для carrier-фразы (`supervisor::start_shared`) — АГРЕГАТ по всем
    // принятым именам, потому что carrier-детектор теперь тоже агрегат
    // (раскрытый компромисс, см. докблок модуля).
    let shared_label = Arc::new(iface::InterfaceLabel {
        chosen: adopted_names.join(", "),
        others: Vec::new(),
    });

    // Общий канал событий discovery: у каждого плеча свой `Sender`-клон,
    // общий приёмник читает координатор в `supervisor::start_shared`. Так,
    // а не `tokio::select!` по N плечам — тот требует статически известного
    // числа рукавов, а N здесь — из системы.
    let (events_tx, events_rx) = mpsc::channel::<DiscoveryEvent>(64);

    let mut legs = Vec::with_capacity(n);
    for cfg in cfgs {
        // `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: у каждого плеча СВОЯ метка с
        // ПУСТЫМ `others`. В мире "адаптируем всех пригодных" сказать "рядом
        // есть пригодные, которых мы НЕ слушаем" уже нельзя — не слушаем мы
        // ровно никого из пригодных, и старый хвост фразы (`InterfaceLabel::
        // others_clause`) соврал бы. Список остальных ПРИНЯТЫХ (не пропущенных)
        // интерфейсов в per-leg фразу класть тоже не стали: `address_vanished`/
        // `ifindex_changed` — диагноз ОБ ЭТОМ плече, а не сводка по всем.
        let leg_label = Arc::new(iface::InterfaceLabel {
            chosen: cfg.ifname.clone(),
            others: Vec::new(),
        });
        legs.push(discovery::start_mcast_leg(
            cfg,
            leg_label,
            events_tx.clone(),
        )?);
    }

    let mut mcast_leg_tasks = Vec::with_capacity(n);
    let mut address_tasks = Vec::with_capacity(n);
    let mut own_addr_watches = Vec::with_capacity(n);
    let mut own_ifindex_watches = Vec::with_capacity(n);
    for leg in legs {
        let discovery::McastLegHandle {
            sock: _leg_sock,
            own_addr,
            own_ifindex,
            mcast_leg_task,
            address_task,
        } = leg;
        own_addr_watches.push(own_addr);
        own_ifindex_watches.push(own_ifindex);
        mcast_leg_tasks.push(mcast_leg_task);
        address_tasks.push(address_task);
    }

    // `IFACE-AUTO-LIMITS` п.3 на N плеч, для data-сокета: `data::recv_loop`
    // фильтрует своё эхо по ОДНОМУ адресу (dev-workflow edge-case — два Min
    // на одной машине; см. его докблок), поэтому берём адрес ПЕРВОГО
    // принятого интерфейса. Раскрытый, не расширенный этой задачей пробел:
    // self-echo на data-плече прочих интерфейсов не фильтруется отдельно.
    let primary_own_addr = own_addr_watches[0].clone();

    // Сводим `own_addr`/`own_ifindex` каждого плеча в один `OwnIdentities`,
    // который читают общий реверс-приём (self-echo/scope) и координатор
    // (какой адрес чей). Периодический опрос вместо `select!`/`select_all`
    // по N ватчам — проще и достаточно: identities не в горячем пути (только
    // тик `PEER_JOB_INTERVAL` и редкие реверс-приёмы), а перестраивать N-арный
    // select под изменяющееся N — риск ради выгоды, которой здесь нет.
    let initial_identities: discovery::OwnIdentities = own_addr_watches
        .iter()
        .zip(own_ifindex_watches.iter())
        .map(|(a, i)| (*a.borrow(), *i.borrow()))
        .collect();
    let (identities_tx, identities_rx) = watch::channel(initial_identities);
    let identities_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PEER_JOB_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let snapshot: discovery::OwnIdentities = own_addr_watches
                .iter()
                .zip(own_ifindex_watches.iter())
                .map(|(a, i)| (*a.borrow(), *i.borrow()))
                .collect();
            if identities_tx.send(snapshot).is_err() {
                return; // все получатели ушли — реверс-приём и координатор погашены
            }
        }
    });

    let (reverse_sock, reverse_recv_task) = discovery::start_shared_reverse(
        discovery_port,
        group_id.clone(),
        identities_rx.clone(),
        events_tx,
    )?;

    let (supervisor_peer_events, coordinator_task) = supervisor::start_shared(
        events_rx,
        reverse_sock,
        identities_rx,
        group_id,
        discovery_port,
        shared_label,
    );

    let data_sock = Arc::new(data::build_data_socket(data_port)?);
    // `ifac` в логе — по образцу `tcp_server::serve` (:260). Без него включённый
    // IFAC был бы невидим, а его симптом коварен: discovery-плечо НЕ обёрнуто,
    // поэтому соседи видны в пир-таблице, а данные молча не доезжают.
    info!(
        port = data_port,
        ifac = ifac.is_some(),
        ifaces = ?adopted_names,
        "auto_iface data socket bound"
    );

    // Middleware: пишет в live_peers cache И форвардит наружу.
    let live_peers: LivePeers = Arc::new(RwLock::new(HashMap::new()));
    let (user_peer_tx, user_peer_rx) = mpsc::channel::<PeerEvent>(64);
    let live_for_forwarder = Arc::clone(&live_peers);
    let mut supervisor_events = supervisor_peer_events;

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
        primary_own_addr,
        Arc::clone(&live_peers),
        ifac.clone(),
        data_tx,
        Arc::clone(&data_drops),
    ));

    Ok(AutoInterfaceHandle {
        peer_events: user_peer_rx,
        incoming: data_rx,
        data_sock,
        data_port,
        ifac,
        live_peers,
        _mcast_leg_tasks: mcast_leg_tasks,
        _address_tasks: address_tasks,
        _identities_task: identities_task,
        _reverse_recv_task: reverse_recv_task,
        _coordinator_task: coordinator_task,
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
    /// здесь — только их число. Два плеча, а не одно: тест обязан бить и по
    /// `Vec`-полям (`_mcast_leg_tasks`/`_address_tasks`), не только по
    /// одиночным — иначе он проверял бы старую, однорукую форму, забыв
    /// продлить цикл `abort` на второй элемент.
    const N_LEGS: usize = 2;
    const BACKGROUND_TASKS: usize = N_LEGS * 2 // _mcast_leg_tasks + _address_tasks
        + 5; // _identities_task, _reverse_recv_task, _coordinator_task, _peer_event_forwarder, _data_recv_task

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
            _mcast_leg_tasks: (0..N_LEGS).map(|_| spawn_pending()).collect(),
            _address_tasks: (0..N_LEGS).map(|_| spawn_pending()).collect(),
            _identities_task: spawn_pending(),
            _reverse_recv_task: spawn_pending(),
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
    /// нулевая живость неотличима от погашенной, ср. `feedback_no_instrument`.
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
