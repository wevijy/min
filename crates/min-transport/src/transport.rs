// SPDX-License-Identifier: Apache-2.0
//! Абстракция транспорта для `min-node::node_loop`.
//!
//! Объединяет [`tcp_server::ServerHandle`] и [`auto_iface::AutoInterfaceHandle`]
//! (а в Шаге 6 — BLE) под единым trait'ом, чтобы event-loop не дублировался
//! по числу транспортов.
//!
//! [`tcp_server::ServerHandle`]: crate::tcp_server::ServerHandle
//! [`auto_iface::AutoInterfaceHandle`]: crate::auto_iface::AutoInterfaceHandle

use min_identity::ADDRESS_LEN;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::IncomingPacket;

/// Потолок ожидания места в per-peer outbound-очереди на **адресном**
/// пути ([`Transport::send_to`]). Единственная точка правды по этому
/// числу для всех транспортов.
///
/// `F12-TX-STALL-UNBOUNDED-AWAIT`: writer task стоит в `write_all` ровно
/// столько, сколько пир не читает; очередь bounded, поэтому
/// `send().await` без потолка — это неограниченное ожидание внутри арма
/// `select!` в `node_loop`, то есть stall ВСЕГО узла (announce,
/// path-request, delivery, keepalive) из-за одного half-open пира.
///
/// Величина: полная очередь на 64 кадра на самом медленном поддерживаемом
/// линке (BLE, ~5 КБ/с; 64 фрагмента ≈ 12 КБ) сливается за ~2.5 с ⇒ 5 с
/// это двукратный запас над легитимной backpressure. Всё, что дольше, —
/// пир перестал потреблять, а не «медленный».
///
/// Broadcast-путь потолка не использует вовсе: у него best-effort
/// семантика `try_send` + drop (см. `ServerSender::broadcast`).
pub const SEND_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// Адрес peer'а внутри одного транспорта. Opaque для caller'а — сравнивается на
/// equality для anti-loop (broadcast_except) и адресной отправки.
///
/// `Udp` хранит `scope_id` (ifindex), потому что link-local IPv6 `fe80::*` без
/// scope не маршрутизируется.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportAddr {
    Tcp(SocketAddr),
    Udp {
        addr: Ipv6Addr,
        scope_id: u32,
    },
    /// BLE-пир (Шаг 6). Ключ = 16-байтовый identity-hash, НЕ MAC/RPA
    /// (D2: ble-reticulum ключует `spawned_interfaces[id_hash]`;
    /// MAC-ротация решается Kotlin-стороной, в Rust не протекает).
    Ble([u8; ADDRESS_LEN]),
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

    /// Лежит ли `addr` в адресном пространстве этого транспорта.
    ///
    /// Правило «`except` не мой ⇒ полный broadcast» было переписано вручную в
    /// каждом impl'е; здесь оно названо один раз. Гранулярность у impl'ов
    /// РАЗНАЯ и это намеренно: `ServerHandle` владеет любым `Tcp`,
    /// `TcpClientHandle` — только своим пиром. Поэтому один адрес может
    /// принадлежать двум транспортам, и [`crate::multi::MultiTransport`]
    /// перебирает всех владельцев, а не берёт первого.
    ///
    /// Дефолт `true` — для тест-заглушек с одним адресным пространством.
    fn owns(&self, addr: &TransportAddr) -> bool {
        let _ = addr;
        true
    }

    /// Следующее событие. `None` = транспорт закрылся.
    async fn recv(&mut self) -> Option<TransportEvent>;

    /// `F12-BROADCAST-DROP-UNCOUNTED`: сколько кадров транспорт отбросил на
    /// переполненных очередях за всё время жизни. Монотонно растёт.
    ///
    /// Дроп намеренный (`try_send` вместо `send().await` —
    /// `F12-TX-STALL-UNBOUNDED-AWAIT`), но до этого наружу шло только
    /// уменьшенное число успешных отправок, и «трое из пяти» было
    /// неотличимо от «пиров всего трое». Ноль без различителя читается как
    /// «потерь не было», а значит инструмента не было вовсе.
    ///
    /// Дефолт `0` — для тест-заглушек, у которых очереди нет вовсе.
    ///
    /// `QUEUE-2`: продакшн-транспорт обязан реализовать этот метод ЯВНО, даже
    /// когда ответ — ноль (см. `impl` для `AutoInterfaceHandle`). Дефолт,
    /// доставшийся по умолчанию, неотличим от измеренного нуля, и именно так
    /// BLE полгода отвечал `0` при живых дропах: разбивка `MultiTransport` на
    /// Android была `[0, 0]` — то самое число, ради которого её и заводили.
    fn dropped_frames(&self) -> u64 {
        0
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: пропускная способность интерфейса, бит/с,
    /// если транспорт её знает. `None` — не знает.
    ///
    /// Нужна лимитеру announce'ов: его бюджет — процент от полосы, и до этого
    /// метода полоса бралась ТОЛЬКО из конфига узла
    /// (`announce.capacity_bps`, дефолт 1 Мбит/с). На медленном интерфейсе
    /// такой бюджет завышен на порядки, то есть лимитера там фактически нет,
    /// — а знает полосу именно транспорт, не конфиг.
    ///
    /// `None`, а не «дефолт 1 Мбит/с»: неизвестную полосу нельзя выдавать за
    /// измеренную (тот же довод, что у [`Transport::dropped_frames`], где
    /// доставшийся по умолчанию ноль был неотличим от измеренного). Выбор
    /// между ответом транспорта и значением конфига делает вызывающий, и он
    /// же обязан этот выбор назвать в логе.
    ///
    /// Продакшн-транспорт реализует метод ЯВНО — включая случай «не знаю»,
    /// чтобы «не реализовано» и «измерено: неизвестно» не сливались.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    /// `RELAY-DOES-NOT-CHECK-MTU`: самый крупный wire-кадр, который это плечо
    /// несёт ЦЕЛИКОМ. `None` — не знаем.
    ///
    /// **Зачем отдельный метод, а не константа.** Потолок, которым релей
    /// сегодня меряет негабарит, — глобальная RNS-константа
    /// `min_packet::mtu::RELAYED_WIRE_MAX` = 499 Б, и она про ЧУЖОЙ провод.
    /// Дословный дроп по ней 2026-09-01 положил групповую доставку целиком:
    /// под потолок попал штатный PQ-трафик (MLS Welcome ≈4040 Б, Commit
    /// ≈575 Б), который наши собственные плечи несут без единой потери. То
    /// есть 499 — не консервативная оценка, а неверное число: MTU принадлежит
    /// ПЛЕЧУ, и спрашивать его надо у плеча.
    ///
    /// **`None` — это ответ, а не пропуск** (тот же довод, что у
    /// [`Transport::capacity_bps`]). Плечо, на другом конце которого может
    /// оказаться посторонний RNS-узел, своего потолка не знает: у нас
    /// 64 КиБ, у него 500 Б, а кто там сегодня — из типа плеча не следует.
    /// Выдать в такой ситуации своё число значило бы повторить ошибку 499 в
    /// обратную сторону.
    ///
    /// **Композиция у `MultiTransport` НЕ такая, как у `capacity_bps`**, и это
    /// не мелочь: там неизвестное выпадает из минимума, здесь — обнуляет
    /// ответ. Релейный fan-out уходит на ВСЕ плечи разом, поэтому одно плечо
    /// с неизвестным потолком делает неизвестным общий.
    ///
    /// Потребителя у метода пока нет — решение о дропе на релее живёт в
    /// `min-node` (`relay::oversize_for_relay`), и переводить его на per-leg
    /// потолок отдельным ходом.
    fn mtu(&self) -> Option<usize> {
        None
    }
}

// ---- impls ----

use crate::auto_iface::{AutoInterfaceHandle, PeerEvent};
use crate::tcp_client::{ClientEvent, TcpClientHandle};
use crate::tcp_server::{SendError, ServerEvent, ServerHandle};

impl Transport for ServerHandle {
    fn dropped_frames(&self) -> u64 {
        self.sender().dropped_frames()
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **не знаем.** У IP-сокета нет полосы — она
    /// у среды под ним, а её сокет не видит (Wi-Fi, сотовая, туннель поверх
    /// LoRa — всё это один и тот же `TcpStream`). Отвечать «1 Гбит/с, ведь
    /// это Ethernet» значило бы выдать догадку за измерение; полосу здесь
    /// задаёт оператор через `announce.capacity_bps`.
    ///
    /// Метод реализован ЯВНО, хотя ответ совпадает с дефолтом трейта: иначе
    /// «не реализовано» и «измерено: неизвестно» стали бы одним ответом.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sender().broadcast(bytes).await
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Tcp(_))
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Tcp(addr) => self.sender().broadcast_except(addr, bytes).await,
            // Не наше адресное пространство → полный broadcast всем
            // TCP-пирам (корректный relay fan-out на другой iface).
            _ => self.sender().broadcast(bytes).await,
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
            .map_err(SendError::into_io)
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

/// `QUEUE-2`: UDP-отправка отказала конкретным пирам.
///
/// `AutoInterfaceHandle::broadcast` возвращает `Vec<(addr, io::Error)>`, а
/// `impl Transport` брал из него **только длину** и вычитал её из `sent`.
/// То есть «сеть отказала пятерым» приезжало наверх как просто меньшее число,
/// неотличимое от «пиров было меньше», а сама ошибка не печаталась нигде.
fn log_send_errors(site: &str, errors: &[(std::net::Ipv6Addr, io::Error)]) {
    for (addr, e) in errors {
        tracing::debug!(
            peer = %addr,
            site,
            error = %e,
            "auto_iface: UDP-отправка отказала — кадр этому пиру не ушёл"
        );
    }
}

impl Transport for AutoInterfaceHandle {
    /// `QUEUE-2`: ноль здесь — **утверждение, а не умолчание**, и потому
    /// написан явно. `AutoInterface` пишет прямо в UDP-сокет
    /// (`auto_iface::data::send_to`): bounded-очереди, на которой можно
    /// переполниться, у него нет ни одной, так что дропа этого класса не
    /// бывает по построению.
    ///
    /// Не путать с ошибками `send_to` — те реальны и теперь логируются
    /// (см. [`log_send_errors`]), но это отказ сокета, а не отброшенный кадр:
    /// лечится он сменой сети, а не разгрузкой линка.
    fn dropped_frames(&self) -> u64 {
        0
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **не знаем.** `AutoInterface` — UDP поверх
    /// произвольного link-local интерфейса (Wi-Fi, Ethernet, USB-tether); имя
    /// интерфейса о полосе не говорит ничего, а ядро её не сообщает
    /// переносимо. Догадка по имени была бы хуже честного «не знаю»: на ней
    /// лимитер посчитал бы бюджет от несуществующей полосы.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let total = self.live_peer_count().await;
        let errors = AutoInterfaceHandle::broadcast(self, &bytes).await;
        log_send_errors("broadcast", &errors);
        total.saturating_sub(errors.len())
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Udp { .. })
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        match except {
            TransportAddr::Udp { addr, .. } => {
                let total = self.live_peer_count().await.saturating_sub(1);
                let errors = AutoInterfaceHandle::broadcast_except(self, addr, &bytes).await;
                log_send_errors("broadcast_except", &errors);
                total.saturating_sub(errors.len())
            }
            // Не наше адресное пространство → полный broadcast всем
            // UDP-пирам (корректный relay fan-out на другой iface).
            _ => {
                let total = self.live_peer_count().await;
                let errors = AutoInterfaceHandle::broadcast(self, &bytes).await;
                log_send_errors("broadcast(relay fan-out)", &errors);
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
        // BUG-2: tokio::select! cancel-safety — после select-резолва оба
        // арма СТРОГО synchronous (никаких `.await`). scope_id для packet-
        // арма приходит в самом tuple от `data::recv_loop` (= точный ifindex
        // источника датаграммы), не через `live_peers.read().await`-lookup.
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
                let (from, scope_id, pkt) = packet?;
                Some(TransportEvent::Packet {
                    from: TransportAddr::Udp { addr: from, scope_id },
                    packet: Box::new(pkt),
                })
            }
        }
    }
}

impl Transport for TcpClientHandle {
    fn dropped_frames(&self) -> u64 {
        self.sender().dropped_frames()
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: **не знаем** — та же причина, что у
    /// [`ServerHandle::capacity_bps`]: полоса принадлежит среде под сокетом,
    /// а сокет её не видит.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        // У client'а только один peer → broadcast ≡ send_to_peer.
        //
        // `try_send` + drop, а не `send().await`: семантика broadcast'а
        // best-effort (зеркало `ServerSender::broadcast`), а ожидание
        // здесь вешало `node_loop` навсегда на пире, который перестал
        // читать (`F12-TX-STALL-UNBOUNDED-AWAIT`).
        usize::from(self.sender().try_send(bytes))
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Tcp(a) if *a == self.peer_addr())
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        if self.owns(&except) {
            0 // единственный пир и есть исключённый
        } else {
            self.broadcast(bytes).await
        }
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        match addr {
            TransportAddr::Tcp(a) if a == self.peer_addr() => {
                self.sender().send(bytes).await.map_err(io::Error::other)
            }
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
