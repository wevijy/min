//! `SimNet` — граф узлов симулятора + доставка пакетов по [`crate::LinkModel`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use min_transport::{TransportAddr, TransportEvent};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::mpsc;

use crate::clock::VirtualClock;
use crate::interface::SimInterface;
use crate::link::{LinkModel, MtuPolicy};
use crate::report::SimReport;
use crate::trace::{PktOutcome, TraceEvent, TraceRecord, TraceSink};

/// Первый синтетический TCP-порт, используемый для кодирования [`NodeId`] в
/// [`TransportAddr::Tcp`] (см. `synth_addr`/`id_of_addr`).
const SYNTH_PORT_BASE: u16 = 20_000;

/// Идентификатор узла внутри одного [`SimNet`]. Присваивается по порядку
/// регистрации (`SimNet::add_node`), 0-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

/// Синтетический адрес узла на "wire" симулятора.
///
/// `min_transport::TransportAddr` не имеет варианта под симулятор (его нельзя
/// добавить без правки `min-transport`, что вне периметра SIM-1 S1) —
/// переиспользуем `TransportAddr::Tcp`, тот же opaque-по-equality паттерн,
/// которым уже ключуют peer'ов `ServerHandle`/`node_loop`. `node_loop` не
/// знает и не должен знать, что адрес не настоящий сокет.
fn synth_addr(id: NodeId) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SYNTH_PORT_BASE.wrapping_add(id.0 as u16),
    )
}

fn id_of_addr(addr: TransportAddr) -> Option<NodeId> {
    match addr {
        TransportAddr::Tcp(sock) if sock.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
            let port = sock.port();
            (port >= SYNTH_PORT_BASE).then(|| NodeId((port - SYNTH_PORT_BASE) as u32))
        }
        _ => None,
    }
}

/// Нормализует пару узлов для симметричного ключа `links` (неориентированное ребро).
pub(crate) fn edge_key(a: NodeId, b: NodeId) -> (NodeId, NodeId) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

struct SimNetInner {
    inboxes: HashMap<NodeId, mpsc::UnboundedSender<TransportEvent>>,
    /// Adjacency: кто с кем соединён (симметрично заполняется в `connect`).
    peers: HashMap<NodeId, Vec<NodeId>>,
    links: HashMap<(NodeId, NodeId), LinkModel>,
    rng: StdRng,
    clock: VirtualClock,
    report: SimReport,
    /// S4: опциональный sink NDJSON-трейса (link_up/link_down/pkt).
    trace: Option<TraceSink>,
}

impl SimNetInner {
    fn emit_trace(&self, event: TraceEvent) {
        if let Some(sink) = &self.trace {
            let _ = sink.send(TraceRecord {
                t: self.clock.now_ms(),
                event,
            });
        }
    }
}

/// Детерминированная сеть симулятора: граф узлов + модель каждого ребра.
///
/// Дешёвый `Clone` (`Arc`-хэндл вокруг `Mutex<SimNetInner>`) — раздаётся
/// каждому [`SimInterface`], который держит свою копию для исходящих
/// операций (`Transport::broadcast`/`send_to` берут `&self`, поэтому вся
/// мутируемая часть спрятана за `Mutex`).
///
/// Блокировка — `std::sync::Mutex`: критические секции никогда не держат
/// lock через `.await` (RNG-roll + расчёт задержки — чистая синхронная
/// работа), поэтому async `tokio::sync::Mutex` был бы избыточен (KISS).
#[derive(Clone)]
pub struct SimNet {
    inner: Arc<Mutex<SimNetInner>>,
}

impl SimNet {
    /// Новая пустая сеть с seeded RNG — фиксированный `seed` даёт
    /// воспроизводимый прогон (потери/дубли/reorder детерминированы).
    pub fn new(seed: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimNetInner {
                inboxes: HashMap::new(),
                peers: HashMap::new(),
                links: HashMap::new(),
                rng: StdRng::seed_from_u64(seed),
                clock: VirtualClock::start(),
                report: SimReport::default(),
                trace: None,
            })),
        }
    }

    /// Подключить sink NDJSON-трейса (S4). События до вызова не буферятся.
    pub fn set_trace(&self, sink: TraceSink) {
        self.inner.lock().expect("SimNet mutex poisoned").trace = Some(sink);
    }

    /// Зарегистрировать новый узел, вернуть его [`NodeId`] и подключённый
    /// [`SimInterface`] (реализует `min_transport::Transport` — подставляется
    /// в `min_node::node_loop` без изменений на его стороне).
    pub fn add_node(&self) -> (NodeId, SimInterface) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let id = NodeId(inner.inboxes.len() as u32);
        let (tx, rx) = mpsc::unbounded_channel();
        inner.inboxes.insert(id, tx);
        inner.peers.insert(id, Vec::new());
        drop(inner);
        (id, SimInterface::new(id, self.clone(), rx))
    }

    /// Связать два узла двунаправленным каналом `link`. Оба видят друг друга
    /// как peer'а для `broadcast`/`broadcast_except`. Эмитит
    /// `TransportEvent::PeerConnected` в обе стороны (зеркалит поведение
    /// реальных транспортов при установлении соединения).
    pub fn connect(&self, a: NodeId, b: NodeId, link: LinkModel) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner.peers.entry(a).or_default().push(b);
        inner.peers.entry(b).or_default().push(a);
        inner.links.insert(edge_key(a, b), link);
        inner.emit_trace(TraceEvent::LinkUp { a: a.0, b: b.0 });
        if let Some(tx) = inner.inboxes.get(&a) {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_transport(b)));
        }
        if let Some(tx) = inner.inboxes.get(&b) {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_transport(a)));
        }
    }

    /// Разорвать ребро `a`—`b`: снять adjacency в обе стороны, убрать
    /// `LinkModel`, эмитить `TransportEvent::PeerDisconnected` обоим
    /// (зеркалит `connect`). Пакеты, уже запланированные к доставке
    /// (`schedule_delivery` до разрыва), долетают — «в полёте» их разрыв
    /// канала не отменяет (физическая семантика). Ребра нет — no-op.
    pub fn disconnect(&self, a: NodeId, b: NodeId) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        if inner.links.remove(&edge_key(a, b)).is_none() {
            return;
        }
        inner.emit_trace(TraceEvent::LinkDown { a: a.0, b: b.0 });
        if let Some(peers) = inner.peers.get_mut(&a) {
            peers.retain(|p| *p != b);
        }
        if let Some(peers) = inner.peers.get_mut(&b) {
            peers.retain(|p| *p != a);
        }
        if let Some(tx) = inner.inboxes.get(&a) {
            let _ = tx.send(TransportEvent::PeerDisconnected(synth_addr_transport(b)));
        }
        if let Some(tx) = inner.inboxes.get(&b) {
            let _ = tx.send(TransportEvent::PeerDisconnected(synth_addr_transport(a)));
        }
    }

    pub(crate) fn addr_of(&self, id: NodeId) -> TransportAddr {
        synth_addr_transport(id)
    }

    pub(crate) fn resolve_addr(&self, addr: TransportAddr) -> Option<NodeId> {
        id_of_addr(addr)
    }

    /// Виртуальное время сети (мс с момента `SimNet::new`).
    pub fn now_ms(&self) -> u64 {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .clock
            .now_ms()
    }

    /// Снимок метрик, накопленных на текущий момент.
    pub fn report(&self) -> SimReport {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .report
            .clone()
    }

    /// `from` шлёт `bytes` всем peer'ам, кроме `except` (если задан).
    /// Возвращает число адресатов, которым доставка **запланирована**
    /// (зеркалит `ServerHandle`/`AutoInterfaceHandle`-семантику возврата:
    /// "скольким начали слать", не "сколько реально дошло" — реальная
    /// доставка асинхронна и подчиняется `LinkModel`).
    pub(crate) async fn broadcast(
        &self,
        from: NodeId,
        except: Option<NodeId>,
        bytes: Vec<u8>,
    ) -> usize {
        let targets: Vec<NodeId> = {
            let inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner
                .peers
                .get(&from)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|p| Some(*p) != except)
                .collect()
        };
        for &target in &targets {
            self.schedule_delivery(from, target, bytes.clone());
        }
        targets.len()
    }

    pub(crate) async fn send_to(
        &self,
        from: NodeId,
        target: NodeId,
        bytes: Vec<u8>,
    ) -> io::Result<()> {
        let connected = {
            let inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner
                .peers
                .get(&from)
                .map(|v| v.contains(&target))
                .unwrap_or(false)
        };
        if !connected {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "min-sim: peer не подключён (нет ребра в SimNet)",
            ));
        }
        self.schedule_delivery(from, target, bytes);
        Ok(())
    }

    /// Прокатать RNG за loss/dup/reorder, посчитать задержку по `LinkModel`
    /// ребра `from-target`, заспавнить доставляющую tokio-задачу. Под
    /// `#[tokio::test(start_paused = true)]` `tokio::time::sleep` внутри неё
    /// виртуализирована — реального ожидания нет, но относительный порядок
    /// доставки и накопленные `latency_ms` в отчёте соответствуют модели.
    fn schedule_delivery(&self, from: NodeId, target: NodeId, bytes: Vec<u8>) {
        let (drop_pkt, delay_ms, copies) = {
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            let link = inner
                .links
                .get(&edge_key(from, target))
                .copied()
                .unwrap_or_else(LinkModel::ideal);
            if bytes.len() > link.mtu && link.mtu_policy == MtuPolicy::Drop {
                // Датаграммный канал: пакет больше MTU теряется. При
                // `MtuPolicy::Fragment` пакет проходит — цену платит
                // `LossModel::PerFragment` + serialization по полному объёму.
                inner.report.lost += 1;
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes.len() as u64,
                    outcome: PktOutcome::MtuDrop,
                    delay_ms: 0,
                });
                return;
            }
            let loss_p = link.loss.packet_loss_p(bytes.len());
            let drop_pkt = inner.rng.gen_bool(loss_p.clamp(0.0, 1.0));
            if drop_pkt {
                inner.report.lost += 1;
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes.len() as u64,
                    outcome: PktOutcome::Loss,
                    delay_ms: 0,
                });
                (true, 0, 0)
            } else {
                let base_delay = link.base_delay_ms(bytes.len());
                let jitter = if inner.rng.gen_bool(link.reorder_p.clamp(0.0, 1.0)) {
                    inner.rng.gen_range(0..=base_delay.max(1))
                } else {
                    0
                };
                let dup = inner.rng.gen_bool(link.dup_p.clamp(0.0, 1.0));
                (
                    false,
                    base_delay.saturating_add(jitter),
                    if dup { 2 } else { 1 },
                )
            }
        };
        if drop_pkt {
            return;
        }
        for copy_idx in 0..copies {
            let net = self.clone();
            let payload = bytes.clone();
            let is_dup = copy_idx > 0;
            tokio::spawn(async move {
                if delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
                net.deliver(from, target, payload, delay_ms, is_dup);
            });
        }
    }

    /// Распарсить сырые wire-байты в `IncomingPacket` (тот же парсер, что
    /// использует `tcp_client`/`tcp_server` — SimNet не HDLC-кадрирует,
    /// `Transport::broadcast` контракт и так принимает уже-un-framed байты,
    /// см. `min-transport/src/tcp_client.rs:send_raw` vs `try_parse_packet`)
    /// и положить в inbox адресата.
    fn deliver(&self, from: NodeId, target: NodeId, bytes: Vec<u8>, latency_ms: u64, is_dup: bool) {
        let Some(packet) = min_transport::tcp_client::try_parse_packet(&bytes) else {
            tracing::warn!("min-sim: неразобранный пакет на доставке, drop");
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            inner.report.lost += 1;
            inner.emit_trace(TraceEvent::Pkt {
                from: from.0,
                to: target.0,
                bytes: bytes.len() as u64,
                outcome: PktOutcome::ParseDrop,
                delay_ms: latency_ms,
            });
            return;
        };
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        if let Some(tx) = inner.inboxes.get(&target) {
            let ev = TransportEvent::Packet {
                from: synth_addr_transport(from),
                packet: Box::new(packet),
            };
            if tx.send(ev).is_ok() {
                inner.report.delivered += 1;
                inner.report.bytes_on_wire += bytes.len() as u64;
                inner.report.latency_ms.push(latency_ms);
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes.len() as u64,
                    outcome: if is_dup {
                        PktOutcome::Dup
                    } else {
                        PktOutcome::Ok
                    },
                    delay_ms: latency_ms,
                });
            }
        }
    }
}

fn synth_addr_transport(id: NodeId) -> TransportAddr {
    TransportAddr::Tcp(synth_addr(id))
}
