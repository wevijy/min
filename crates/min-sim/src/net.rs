// SPDX-License-Identifier: Apache-2.0
//! `SimNet` — граф узлов симулятора + доставка пакетов по [`crate::LinkModel`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_transport::{TransportAddr, TransportEvent};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::sync::mpsc;

use crate::clock::VirtualClock;
use crate::interface::SimInterface;
use crate::link::{LinkModel, MtuPolicy};
use crate::medium::{Frame, MediumModel, MediumReport, RadioState};
use crate::report::{LatencyStats, SimReport};
use crate::trace::{PktClass, PktCtx, PktOutcome, TraceEvent, TraceRecord, TraceSink};

/// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: соль RNG модели среды.
///
/// До 2026-09-01 один `StdRng` кормил и CSMA-backoff, и потери/reorder/дубли.
/// Число заборов за передачу зависит от числа соседей, наличия `[medium]` и
/// числа кадров ⇒ **любая правка, меняющая счёт передач, пере-фазировала
/// поток потерь**, и «до/после» на одном seed'е переставало быть парной
/// выборкой — то есть контрфактный метод проекта бил мимо. Соль разводит
/// потоки тем же приёмом, что уже применён рядом: `WORKLOAD_SEED_SALT`
/// (`harness.rs`) и `LAYOUT_SEED_SALT` (`geo.rs`).
const MEDIUM_SEED_SALT: u64 = 0x5349_4d31_4d45_4449; // "SIM1MEDI"

/// P0: класс и hop-счётчик одной передачи — то, чего трейсу не хватало,
/// чтобы отделить служебный трафик от полезного и ретрансляцию флуда от
/// исходной отправки.
///
/// `Copy` и считается один раз на передачу (не на адресата): разбор на
/// каждого соседа стоил бы O(degree) на широковещание, а именно
/// широковещание нас и интересует по стоимости.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PktMeta {
    pub(crate) class: PktClass,
    pub(crate) hops: Option<u8>,
    /// `SIM-COVERAGE-MATRIX`: механизм внутри класса, из открытого
    /// context-байта заголовка. `None` — класс без контекста.
    pub(crate) ctx: Option<PktCtx>,
}

impl PktMeta {
    fn classify(bytes: &[u8]) -> Self {
        use min_packet::ProofKind;
        use min_transport::tcp_client::IncomingPacket as P;
        let (class, hops, ctx) = match min_transport::tcp_client::try_parse_packet(bytes) {
            Some(P::Announce(p)) => {
                let ctx = if p.is_path_response {
                    PktCtx::PathResponse
                } else {
                    PktCtx::Announce
                };
                (PktClass::Announce, Some(p.hops), Some(ctx))
            }
            Some(P::Data(p)) => (
                PktClass::Data,
                Some(p.hops),
                Some(PktCtx::from_data_context(p.context)),
            ),
            Some(P::PathRequest(p)) => (
                PktClass::PathRequest,
                Some(p.hops),
                Some(PktCtx::PathRequest),
            ),
            Some(P::LinkRequest(p)) => (
                PktClass::LinkRequest,
                Some(p.hops),
                Some(PktCtx::LinkRequest),
            ),
            Some(P::LinkProof(p)) => (PktClass::LinkProof, Some(p.hops), Some(PktCtx::LinkProof)),
            Some(P::Proof(p)) => {
                let ctx = match p.kind {
                    ProofKind::Packet => PktCtx::ProofPacket,
                    ProofKind::Lxmf => PktCtx::ProofLxmf,
                };
                (PktClass::Proof, Some(p.hops), Some(ctx))
            }
            Some(P::PreauthFragment(_)) => (PktClass::Preauth, None, Some(PktCtx::Preauth)),
            None => (PktClass::Unparsed, None, Some(PktCtx::Unparsed)),
        };
        Self { class, hops, ctx }
    }
}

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
///
/// Each node is its own loopback host (`127.1.x.y`), not a port of one:
/// a node narrows a TCP hop to its host (TASK-145, `anon_key`), and on one
/// host the whole simulated crowd shared every per-hop budget — measured on
/// TASK-170 4в-3, where `ble_crowd_capacity` fell to 0.577 on the shared
/// "answers about itself" budget and passed with a host per node.
fn synth_addr(id: NodeId) -> SocketAddr {
    let [_, _, hi, lo] = id.0.to_be_bytes();
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 1, hi, lo)),
        SYNTH_PORT_BASE.wrapping_add(id.0 as u16),
    )
}

fn id_of_addr(addr: TransportAddr) -> Option<NodeId> {
    match addr {
        TransportAddr::Tcp(sock) if sock.ip().is_loopback() => {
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
    /// Поток случайности КАНАЛА: потери, reorder-джиттер, дубли.
    rng: StdRng,
    /// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: отдельный поток
    /// случайности СРЕДЫ (CSMA-backoff). Отдельный именно затем, чтобы
    /// правка, меняющая число передач, не сдвигала фазу потока потерь.
    backoff_rng: StdRng,
    clock: VirtualClock,
    report: SimReport,
    /// S4: опциональный sink NDJSON-трейса (link_up/link_down/pkt).
    trace: Option<TraceSink>,
    /// P1: параметры общей среды. `None` — модель до P1 (бесконечная
    /// ёмкость): каждая пара «отправитель-адресат» получает свою полосу.
    medium: Option<MediumModel>,
    /// P1: состояние радио каждого узла (очередь, занятость, приёмы).
    /// Пусто, пока среда выключена.
    radios: HashMap<NodeId, RadioState>,
    /// `SYNC-IDENTIFY-RETRY`: тестовый хук точечной потери — см. [`DropHook`].
    /// Нужен, чтобы контрфактом смоделировать потерю конкретного пакета без
    /// общей потери канала (`Scenario`/`LinkModel.loss` бьёт по всем пакетам
    /// сразу и не даёт различить «потеряли identify» от «потеряли что
    /// угодно»). `None` — хук выключен, обычный прогон.
    drop_hook: Option<DropHook>,
}

/// Точечная потеря для тестов: следующие `remaining` пакетов с этим `ctx` —
/// к `to`, если он задан, иначе к кому угодно. Исчерпавшись, хук снимается.
///
/// Адресат и счёт добавлены 2026-09-18 вместе с паритетом нарезки групповой
/// меты: одна потерянная часть теперь восстанавливается, поэтому сцене,
/// которой нужно действительно ПОТЕРЯТЬ сообщение, надо стереть две части
/// одному получателю. Без адресата «первые два пакета» широковещательной
/// части в полной сетке — это одна и та же часть к двум соседям, и паритет
/// её чинит.
#[derive(Debug, Clone, Copy)]
struct DropHook {
    ctx: PktCtx,
    to: Option<NodeId>,
    remaining: usize,
}

impl SimNetInner {
    /// Съесть один пакет хуком, если он под него подходит.
    fn take_injected_drop(&mut self, ctx: Option<PktCtx>, target: NodeId) -> bool {
        let Some(hook) = self.drop_hook.as_mut() else {
            return false;
        };
        if ctx != Some(hook.ctx) || hook.to.is_some_and(|to| to != target) {
            return false;
        }
        hook.remaining -= 1;
        if hook.remaining == 0 {
            self.drop_hook = None;
        }
        true
    }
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
                backoff_rng: StdRng::seed_from_u64(seed ^ MEDIUM_SEED_SALT),
                clock: VirtualClock::start(),
                report: SimReport::default(),
                trace: None,
                medium: None,
                radios: HashMap::new(),
                drop_hook: None,
            })),
        }
    }

    /// `SYNC-IDENTIFY-RETRY` тестовый хук: дропнуть первый попавшийся пакет с
    /// заданным `ctx`, остальные (включая последующие с тем же `ctx`)
    /// пропустить как обычно. Однократный — второй вызов взводит хук заново.
    pub fn drop_first_pkt_with_ctx(&self, ctx: PktCtx) {
        self.inner.lock().expect("SimNet mutex poisoned").drop_hook = Some(DropHook {
            ctx,
            to: None,
            remaining: 1,
        });
    }

    /// Дропнуть следующие `count` пакетов с этим `ctx`, адресованных `to`;
    /// пакеты к другим узлам хук не трогает и не считает.
    pub fn drop_pkts_to_with_ctx(&self, to: NodeId, ctx: PktCtx, count: usize) {
        assert!(count > 0, "хук на ноль пакетов — это не хук");
        self.inner.lock().expect("SimNet mutex poisoned").drop_hook = Some(DropHook {
            ctx,
            to: Some(to),
            remaining: count,
        });
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`: самая УЗКАЯ полоса среди рёбер узла, бит/с.
    ///
    /// `None`, если у узла нет ни одного ребра — «не знаю», а не ноль:
    /// нулевая полоса означала бы «канала нет», и лимитер посчитал бы бюджет
    /// нулевым, то есть запретил бы announce вовсе.
    ///
    /// Почему минимум, а не сумма и не среднее: announce уходит
    /// **широковещательно**, он занимает эфир каждого плеча, и бюджет обязан
    /// уважать самое тесное из них. Тот же довод, по которому `MultiTransport`
    /// берёт минимум из известных полос.
    pub fn narrowest_bandwidth_bps(&self, id: NodeId) -> Option<u64> {
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner
            .links
            .iter()
            .filter(|((a, b), _)| *a == id || *b == id)
            .map(|(_, link)| link.bandwidth_bps)
            .min()
    }

    /// `SIM-INTERFACE-NO-DROPPED-FRAMES`: frames the transmitter queue of `id`
    /// has cut since the start, the per-node share of
    /// [`MediumReport::queue_drops`].
    ///
    /// `0` without a medium is a fact, not a default: the pre-P1 model has no
    /// transmitter queue, so there is nothing to overflow.
    pub(crate) fn queue_drops(&self, id: NodeId) -> u64 {
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner.radios.get(&id).map_or(0, |radio| radio.queue_drops)
    }

    /// Подключить sink NDJSON-трейса (S4). События до вызова не буферятся.
    pub fn set_trace(&self, sink: TraceSink) {
        self.inner.lock().expect("SimNet mutex poisoned").trace = Some(sink);
    }

    /// P1: включить модель общей среды. Без вызова сеть работает как до P1 —
    /// с бесконечной ёмкостью канала.
    ///
    /// Со включённой средой источником времени сериализации становится
    /// [`MediumModel::bitrate_bps`], а `LinkModel::bandwidth_bps` из расчёта
    /// выпадает: полоса общая, а не «своя на каждое ребро». `LinkModel`
    /// продолжает отвечать за задержку стека, потери, дубли и MTU.
    pub fn set_medium(&self, model: MediumModel) {
        self.inner.lock().expect("SimNet mutex poisoned").medium = Some(model);
    }

    /// Сводка модели среды; `None` — среда выключена.
    pub fn medium_report(&self) -> Option<MediumReport> {
        let inner = self.inner.lock().expect("SimNet mutex poisoned");
        let model = inner.medium?;
        let elapsed_us = inner.clock.now_us().max(1);

        let mut report = MediumReport {
            model,
            tx_frames: 0,
            offered_frames: 0,
            queue_drops: 0,
            collisions: 0,
            collision_rate: 0.0,
            contention_below_clock_tick: model.contention_below_clock_tick(),
            airtime_ms: 0,
            busy_fraction_mean: 0.0,
            busy_fraction_max: 0.0,
            deferral_ms: 0,
            airtime_share_pct: Default::default(),
            airtime_share_by_ctx_pct: Default::default(),
            queue_depth: None,
        };
        let mut airtime_us = 0u64;
        let mut deferral_us = 0u64;
        let mut by_class: std::collections::BTreeMap<PktClass, u64> = Default::default();
        let mut by_ctx: std::collections::BTreeMap<PktCtx, u64> = Default::default();
        let mut busy_sum = 0.0;
        let mut depth_samples: Vec<u64> = Vec::new();

        for radio in inner.radios.values() {
            report.tx_frames += radio.tx_frames;
            report.offered_frames += radio.offered_frames;
            report.queue_drops += radio.queue_drops;
            report.collisions += radio.collisions;
            airtime_us += radio.tx_airtime_us;
            deferral_us += radio.deferral_us;
            // Объединение уже посчитано (`RadioState::note_heard`), поэтому
            // доля не может превысить единицу иначе как хвостом передачи,
            // которая на момент снятия отчёта ещё идёт.
            let busy = (radio.heard_union_us as f64 / elapsed_us as f64).min(1.0);
            busy_sum += busy;
            report.busy_fraction_max = report.busy_fraction_max.max(busy);
            depth_samples.extend_from_slice(&radio.queue_depth_samples);
            for (class, us) in &radio.airtime_by_class {
                *by_class.entry(*class).or_insert(0) += us;
            }
            for (ctx, us) in &radio.airtime_by_ctx {
                *by_ctx.entry(*ctx).or_insert(0) += us;
            }
        }
        if airtime_us > 0 {
            report.airtime_share_pct = by_class
                .into_iter()
                .map(|(class, us)| (class, 100.0 * us as f64 / airtime_us as f64))
                .collect();
            report.airtime_share_by_ctx_pct = by_ctx
                .into_iter()
                .map(|(ctx, us)| (ctx, 100.0 * us as f64 / airtime_us as f64))
                .collect();
        }

        let node_count = inner.radios.len().max(1) as f64;
        report.busy_fraction_mean = busy_sum / node_count;
        report.airtime_ms = airtime_us / 1_000;
        report.deferral_ms = deferral_us / 1_000;
        let received = report.collisions + inner.report.delivered;
        if received > 0 {
            report.collision_rate = report.collisions as f64 / received as f64;
        }
        report.queue_depth = LatencyStats::from_samples(&depth_samples);
        Some(report)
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
        inner.radios.insert(id, RadioState::default());
        drop(inner);
        (id, SimInterface::new(id, self.clone(), rx))
    }

    /// TASK-170: the interface of node `id` started again (`node_restart`).
    /// The old inbox went with the old loop, so what was in flight to the
    /// node is lost, as on a device that went down. The node hears
    /// `PeerConnected` for each of its edges, as at its first start, and
    /// the trace gets `node_up`.
    pub fn reattach(&self, id: NodeId) -> SimInterface {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let (tx, rx) = mpsc::unbounded_channel();
        for peer in inner.peers.get(&id).cloned().unwrap_or_default() {
            let _ = tx.send(TransportEvent::PeerConnected(synth_addr_transport(peer)));
        }
        inner.inboxes.insert(id, tx);
        inner.emit_trace(TraceEvent::NodeUp { node: id.0 });
        drop(inner);
        SimInterface::new(id, self.clone(), rx)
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
        // P0: классифицируем один раз на широковещание, а не на адресата.
        let meta = PktMeta::classify(&bytes);
        // `NOTE-TX-SKIPPED-FOR-ISOLATED-BROADCASTER`: считаем ВСЕГДА, в том
        // числе когда соседей нет. Прежняя редакция стояла под
        // `!targets.is_empty()` и тем противоречила контракту [`Self::note_tx`]
        // («исполняет ли сцена механизм», а не «услышал ли кто-то»): узел,
        // оставшийся без рёбер, механизм исполняет, а в `tx_by_ctx` не
        // попадал — то есть давал ровно тот ноль, который читается как
        // «механизма нет».
        self.note_tx(meta);
        // P1: со средой широковещание — ОДНА передача, сколько бы соседей ни
        // слушало. Без неё (модель до P1) — k независимых доставок, каждая со
        // своей полосой; отсюда и брались ложно-оптимистичные цифры ёмкости.
        if self.medium_enabled() {
            return self.enqueue_frame(
                from,
                Frame {
                    bytes,
                    meta,
                    targets: targets.clone(),
                },
            );
        }
        for &target in &targets {
            self.schedule_delivery(from, target, bytes.clone(), meta);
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
        let meta = PktMeta::classify(&bytes);
        self.note_tx(meta);
        if self.medium_enabled() {
            // Адресная отправка на радио — та же занятость эфира, что и
            // широковещание: соседи всё равно слышат, просто адресат один.
            self.enqueue_frame(
                from,
                Frame {
                    bytes,
                    meta,
                    targets: vec![target],
                },
            );
            return Ok(());
        }
        self.schedule_delivery(from, target, bytes, meta);
        Ok(())
    }

    /// `SIM-COVERAGE-MATRIX`: учесть ПЕРЕДАЧУ (не приём) в разрезе механизма.
    ///
    /// Зовётся один раз на передачу, до розыгрыша потерь и до очереди
    /// передатчика: вопрос таблицы покрытия — «исполняет ли сцена механизм»,
    /// а не «доехал ли пакет». Иначе клетка гасла бы на сцене с потерями и
    /// читалась бы как «механизма нет».
    fn note_tx(&self, meta: PktMeta) {
        let Some(ctx) = meta.ctx else { return };
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        *inner.report.tx_by_ctx.entry(ctx).or_insert(0) += 1;
        if meta.hops.is_some_and(|h| h > 0) {
            *inner.report.tx_relayed_by_ctx.entry(ctx).or_insert(0) += 1;
        }
    }

    fn medium_enabled(&self) -> bool {
        self.inner
            .lock()
            .expect("SimNet mutex poisoned")
            .medium
            .is_some()
    }

    /// Поставить кадр в очередь передатчика. Возвращает число адресатов,
    /// которым передача запланирована (`0` при переполнении очереди —
    /// зеркалит семантику `broadcast`: «скольким начали слать»).
    ///
    /// Переполнение — drop-tail и ВИДИМАЯ потеря
    /// ([`PktOutcome::QueueDrop`]): именно она отделяет «сеть перегружена»
    /// от «сеть потеряла пакет в эфире».
    fn enqueue_frame(&self, from: NodeId, frame: Frame) -> usize {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let Some(model) = inner.medium else {
            return 0;
        };
        let radio = inner.radios.entry(from).or_default();
        radio.offered_frames += 1;

        if radio.queue.len() >= model.queue_depth {
            radio.queue_drops += 1;
            let (targets, bytes_len, meta) = (frame.targets, frame.bytes.len() as u64, frame.meta);
            inner.report.lost += targets.len() as u64;
            for target in targets {
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes_len,
                    outcome: PktOutcome::QueueDrop,
                    delay_ms: 0,
                    class: meta.class,
                    hops: meta.hops,
                    ctx: meta.ctx,
                });
            }
            return 0;
        }

        let accepted = frame.targets.len();
        // `QUEUE-DEPTH-SAMPLE-SATURATES`: замер берётся ПОСЛЕ отсечки
        // переполнения, то есть только у кадров, которые в очередь реально
        // встали. Прежняя редакция писала его до отсечки, и каждый
        // отброшенный кадр добавлял ещё один замер, равный потолку: на
        // сцене «40 предложено, 4 влезли» 36 замеров из 40 были потолком,
        // так что распределение глубины описывало не занятость очереди, а
        // число отказов — величину, у которой уже есть свой счётчик
        // ([`RadioState::queue_drops`]). Диапазон замера теперь
        // `[0, queue_depth)`: потолок недостижим по построению, и «очередь
        // полна» больше не выглядит так же, как «переполнена вдесятеро».
        radio.queue_depth_samples.push(radio.queue.len() as u64);
        radio.queue.push_back(frame);
        let need_spawn = !radio.tx_running;
        if need_spawn {
            radio.tx_running = true;
        }
        drop(inner);

        if need_spawn {
            let net = self.clone();
            tokio::spawn(async move { net.run_tx(from).await });
        }
        accepted
    }

    /// Передатчик одного узла: пока в очереди есть кадры — слушает эфир,
    /// отступает при занятости, занимает среду на время кадра, раздаёт приёмы
    /// адресатам. Один кадр за раз — это и есть half-duplex-передатчик.
    async fn run_tx(self, node: NodeId) {
        loop {
            let (frame, model) = {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                let Some(model) = inner.medium else { return };
                let Some(radio) = inner.radios.get_mut(&node) else {
                    return;
                };
                match radio.queue.pop_front() {
                    Some(frame) => (frame, model),
                    None => {
                        radio.tx_running = false;
                        return;
                    }
                }
            };

            self.carrier_sense(node, &model).await;
            let airtime_us = self.begin_transmission(node, &frame, &model);
            tokio::time::sleep(Duration::from_micros(airtime_us)).await;
        }
    }

    /// Listen-before-talk: пока слышно чужую передачу — ждать её конца плюс
    /// случайную отсрочку из растущего окна конкуренции. После
    /// `max_backoff` попыток узел передаёт всё равно — реальные радио не
    /// откладывают кадр вечно, и получившаяся коллизия должна быть видна.
    ///
    /// Перед первой же попыткой станция ВСЕГДА отсиживает случайное число
    /// слотов, даже если эфир свободен. Это не украшение: под виртуальными
    /// часами события массово попадают в один и тот же момент времени, и без
    /// начального разброса узлы стартуют строго синхронно — модель
    /// показывала бы коллизии там, где их порождает дискретность времени, а
    /// не физика. В реальном DCF ту же роль играет обязательный backoff.
    async fn carrier_sense(&self, node: NodeId, model: &MediumModel) {
        let initial_us = {
            let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
            let backoff = model.backoff_us(0, &mut inner.backoff_rng);
            if let Some(radio) = inner.radios.get_mut(&node) {
                radio.deferral_us += backoff;
            }
            backoff
        };
        if initial_us > 0 {
            tokio::time::sleep(Duration::from_micros(initial_us)).await;
        }

        for attempt in 0..model.max_backoff {
            let wait_us = {
                let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
                let now_us = inner.clock.now_us();
                let busy_until = Self::neighbour_busy_until_us(&inner, node);
                if busy_until <= now_us {
                    return;
                }
                let backoff = model.backoff_us(attempt, &mut inner.backoff_rng);
                // Ждём конца чужой передачи + отсрочка. Слагаемое `busy_until
                // − now` гарантирует продвижение виртуального времени даже
                // при нулевом розыгрыше отсрочки — иначе цикл завис бы.
                let wait = (busy_until - now_us) + backoff;
                if let Some(radio) = inner.radios.get_mut(&node) {
                    radio.deferral_us += wait;
                }
                wait
            };
            tokio::time::sleep(Duration::from_micros(wait_us)).await;
        }
    }

    /// До какого момента передаёт хоть кто-то из соседей `node`.
    fn neighbour_busy_until_us(inner: &SimNetInner, node: NodeId) -> u64 {
        inner
            .peers
            .get(&node)
            .map(|peers| {
                peers
                    .iter()
                    .filter_map(|p| inner.radios.get(p))
                    .map(|r| r.tx_busy_until_us)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// Занять эфир под кадр и раздать приёмы адресатам. Возвращает эфирное
    /// время кадра (мкс) — на него передатчик засыпает.
    fn begin_transmission(&self, from: NodeId, frame: &Frame, model: &MediumModel) -> u64 {
        let airtime_us = model.airtime_us(frame.bytes.len());
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        let now_us = inner.clock.now_us();
        let end_us = now_us + airtime_us;

        if let Some(radio) = inner.radios.get_mut(&from) {
            radio.tx_busy_until_us = end_us;
            radio.tx_frames += 1;
            radio.tx_airtime_us += airtime_us;
            radio.note_heard(now_us, end_us);
            *radio.airtime_by_class.entry(frame.meta.class).or_insert(0) += airtime_us;
            // Кадр БЕЗ контекста всё равно обязан попасть в разбор: он уже в
            // знаменателе (`tx_airtime_us`), и молчаливый пропуск дал бы сумму
            // долей меньше 100% без ключа, объясняющего недостачу. Это ровно то
            // «ноль без различителя», ради снятия которого разбор и заведён,
            // поэтому такие кадры складываются в `Unparsed`.
            let ctx = frame.meta.ctx.unwrap_or(PktCtx::Unparsed);
            *radio.airtime_by_ctx.entry(ctx).or_insert(0) += airtime_us;
        }
        // Занятость канала — свойство окрестности: соседи «слышат» эфир,
        // даже если кадр адресован не им.
        let neighbours = inner.peers.get(&from).cloned().unwrap_or_default();
        for nb in &neighbours {
            if let Some(radio) = inner.radios.get_mut(nb) {
                radio.note_heard(now_us, end_us);
            }
        }

        for &target in &frame.targets {
            self.start_reception(&mut inner, from, target, frame, now_us, end_us, airtime_us);
        }
        airtime_us
    }

    /// Начать приём кадра у одного адресата: MTU, розыгрыш потери, регистрация
    /// приёма (для обнаружения коллизий) и отложенная доставка.
    ///
    /// Окно приёма берётся равным окну передачи `[now_us, end_us)`, то есть
    /// задержка стека (`LinkModel::latency_ms`) на геометрию коллизий не
    /// влияет — она добавляется уже к моменту доставки. Настоящая задержка
    /// распространения в радиусе действия радио пренебрежимо мала по
    /// сравнению с эфирным временем кадра, а `latency_ms` в пресетах
    /// описывает стек, а не полёт сигнала.
    #[allow(clippy::too_many_arguments)]
    fn start_reception(
        &self,
        inner: &mut SimNetInner,
        from: NodeId,
        target: NodeId,
        frame: &Frame,
        now_us: u64,
        end_us: u64,
        airtime_us: u64,
    ) {
        // Ребро могло исчезнуть, пока кадр стоял в очереди, — принимать некому.
        let Some(link) = inner.links.get(&edge_key(from, target)).copied() else {
            return;
        };
        let len = frame.bytes.len();
        let meta = frame.meta;
        let drop_with = |inner: &mut SimNetInner, outcome: PktOutcome| {
            inner.report.lost += 1;
            inner.emit_trace(TraceEvent::Pkt {
                from: from.0,
                to: target.0,
                bytes: len as u64,
                outcome,
                delay_ms: 0,
                class: meta.class,
                hops: meta.hops,
                ctx: meta.ctx,
            });
        };

        if len > link.mtu && link.mtu_policy == MtuPolicy::Drop {
            drop_with(inner, PktOutcome::MtuDrop);
            return;
        }
        // `SYNC-IDENTIFY-RETRY`: точечный дроп, не завязанный на `LinkModel.loss`.
        if inner.take_injected_drop(meta.ctx, target) {
            drop_with(inner, PktOutcome::Loss);
            return;
        }
        let loss_p = link.loss.packet_loss_p(len);
        if inner.rng.random_bool(loss_p.clamp(0.0, 1.0)) {
            drop_with(inner, PktOutcome::Loss);
            return;
        }

        let jitter_ms = if inner.rng.random_bool(link.reorder_p.clamp(0.0, 1.0)) {
            inner.rng.random_range(0..=link.latency_ms.max(1))
        } else {
            0
        };
        let dup = inner.rng.random_bool(link.dup_p.clamp(0.0, 1.0));
        let collided = inner
            .radios
            .entry(target)
            .or_default()
            .begin_rx(now_us, end_us);

        let prop_us = link
            .latency_ms
            .saturating_add(jitter_ms)
            .saturating_mul(1_000);
        let total_us = airtime_us.saturating_add(prop_us);
        let delay_ms = total_us / 1_000;

        for copy_idx in 0..if dup { 2 } else { 1 } {
            let net = self.clone();
            let payload = frame.bytes.clone();
            let flag = Arc::clone(&collided);
            let is_dup = copy_idx > 0;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_micros(total_us)).await;
                if flag.load(Ordering::Relaxed) {
                    net.report_collision(from, target, payload.len() as u64, delay_ms, meta);
                    return;
                }
                net.deliver(from, target, payload, delay_ms, is_dup, meta);
            });
        }
    }

    /// Кадр погиб в эфире: наложилась чужая передача либо получатель в этот
    /// момент передавал сам.
    fn report_collision(
        &self,
        from: NodeId,
        target: NodeId,
        bytes: u64,
        delay_ms: u64,
        meta: PktMeta,
    ) {
        let mut inner = self.inner.lock().expect("SimNet mutex poisoned");
        inner.report.lost += 1;
        if let Some(radio) = inner.radios.get_mut(&target) {
            radio.collisions += 1;
        }
        inner.emit_trace(TraceEvent::Pkt {
            from: from.0,
            to: target.0,
            bytes,
            outcome: PktOutcome::Collision,
            delay_ms,
            class: meta.class,
            hops: meta.hops,
            ctx: meta.ctx,
        });
    }

    /// Прокатать RNG за loss/dup/reorder, посчитать задержку по `LinkModel`
    /// ребра `from-target`, заспавнить доставляющую tokio-задачу. Под
    /// `#[tokio::test(start_paused = true)]` `tokio::time::sleep` внутри неё
    /// виртуализирована — реального ожидания нет, но относительный порядок
    /// доставки и накопленные `latency_ms` в отчёте соответствуют модели.
    fn schedule_delivery(&self, from: NodeId, target: NodeId, bytes: Vec<u8>, meta: PktMeta) {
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
                    class: meta.class,
                    hops: meta.hops,
                    ctx: meta.ctx,
                });
                return;
            }
            // `SYNC-IDENTIFY-RETRY`: точечный дроп, не завязанный на `LinkModel.loss`.
            let injected_drop = inner.take_injected_drop(meta.ctx, target);
            let loss_p = link.loss.packet_loss_p(bytes.len());
            let drop_pkt = injected_drop || inner.rng.random_bool(loss_p.clamp(0.0, 1.0));
            if drop_pkt {
                inner.report.lost += 1;
                inner.emit_trace(TraceEvent::Pkt {
                    from: from.0,
                    to: target.0,
                    bytes: bytes.len() as u64,
                    outcome: PktOutcome::Loss,
                    delay_ms: 0,
                    class: meta.class,
                    hops: meta.hops,
                    ctx: meta.ctx,
                });
                (true, 0, 0)
            } else {
                let base_delay = link.base_delay_ms(bytes.len());
                let jitter = if inner.rng.random_bool(link.reorder_p.clamp(0.0, 1.0)) {
                    inner.rng.random_range(0..=base_delay.max(1))
                } else {
                    0
                };
                let dup = inner.rng.random_bool(link.dup_p.clamp(0.0, 1.0));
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
                net.deliver(from, target, payload, delay_ms, is_dup, meta);
            });
        }
    }

    /// Распарсить сырые wire-байты в `IncomingPacket` (тот же парсер, что
    /// использует `tcp_client`/`tcp_server` — SimNet не HDLC-кадрирует,
    /// `Transport::broadcast` контракт и так принимает уже-un-framed байты,
    /// см. `min-transport/src/tcp_client.rs:send_raw` vs `try_parse_packet`)
    /// и положить в inbox адресата.
    fn deliver(
        &self,
        from: NodeId,
        target: NodeId,
        bytes: Vec<u8>,
        latency_ms: u64,
        is_dup: bool,
        meta: PktMeta,
    ) {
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
                class: meta.class,
                hops: meta.hops,
                ctx: meta.ctx,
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
                    class: meta.class,
                    hops: meta.hops,
                    ctx: meta.ctx,
                });
            }
        }
    }
}

fn synth_addr_transport(id: NodeId) -> TransportAddr {
    TransportAddr::Tcp(synth_addr(id))
}

#[cfg(test)]
mod addr_tests {
    use super::*;

    /// Every node is a host of its own, so no per-host budget of a node is
    /// shared by the crowd, and its address still names it.
    #[test]
    fn each_node_is_its_own_host_and_its_address_names_it() {
        let ids = [NodeId(0), NodeId(1), NodeId(255), NodeId(256)];
        for (i, a) in ids.iter().enumerate() {
            assert_eq!(id_of_addr(synth_addr_transport(*a)), Some(*a));
            for b in &ids[i + 1..] {
                assert_ne!(synth_addr(*a).ip(), synth_addr(*b).ip());
            }
        }
    }
}

#[cfg(test)]
mod medium_tests {
    use super::*;
    use crate::interface::SimInterface;

    /// Кадр произвольных байт. Слой среды (эфир, очередь, коллизии) считает
    /// их ДО разбора пакета, поэтому валидный wire-формат здесь не нужен: на
    /// доставке такой кадр станет `ParseDrop`, что для проверок ёмкости
    /// безразлично. Так тест не тянет зависимость на `min-packet` и не
    /// платит за генерацию PQ-ключей.
    fn frame(len: usize) -> Vec<u8> {
        vec![0xA5; len]
    }

    /// Рёбра — `LinkModel::ideal()` намеренно: эти тесты проверяют СРЕДУ, и
    /// розыгрыш потерь на радио-линке (BLE даёт ~21% на 2 КБ) маскировал бы
    /// коллизии случайными пропаданиями. Эфирное время всё равно берётся из
    /// [`MediumModel`], а не из `LinkModel::bandwidth_bps`.
    fn clean_link() -> LinkModel {
        LinkModel::ideal()
    }

    /// Сеть-звезда со включённой средой. Интерфейсы возвращаются, чтобы их
    /// не уронил `drop` — иначе закроются inbox'ы адресатов.
    fn star_net(
        medium: MediumModel,
        leaves: u32,
    ) -> (SimNet, NodeId, Vec<NodeId>, Vec<SimInterface>) {
        let net = SimNet::new(1);
        net.set_medium(medium);
        let mut ifaces = Vec::new();
        let (hub, hub_iface) = net.add_node();
        ifaces.push(hub_iface);
        let mut leaf_ids = Vec::new();
        for _ in 0..leaves {
            let (leaf, iface) = net.add_node();
            ifaces.push(iface);
            net.connect(hub, leaf, clean_link());
            leaf_ids.push(leaf);
        }
        (net, hub, leaf_ids, ifaces)
    }

    /// Модель обязана УМЕТЬ ДЕГРАДИРОВАТЬ. До P1 предложенная нагрузка любой
    /// величины проходила молча — именно поэтому цифры ёмкости были
    /// ложно-оптимистичными. Здесь перегруз обязан упереться в очередь и
    /// вынести часть кадров как видимую потерю.
    #[tokio::test(start_paused = true)]
    async fn offered_load_above_capacity_drops_tail_and_carries_less() {
        let mut model = MediumModel::preset_ble();
        model.queue_depth = 4;
        let (net, hub, _leaves, _ifaces) = star_net(model, 1);

        // 40 кадров подряд без единого await: передатчик не успевает вытолкнуть
        // ни одного, очередь переполняется на пятом.
        for _ in 0..40 {
            net.broadcast(hub, None, frame(512)).await;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;

        let report = net.medium_report().expect("среда включена");
        assert_eq!(report.offered_frames, 40);
        assert_eq!(report.tx_frames, 4, "в эфир уходит ровно глубина очереди");
        assert_eq!(report.queue_drops, 36);
        assert!(
            report.tx_frames < report.offered_frames,
            "carried load обязан быть НИЖЕ offered при перегрузе"
        );
        let depth = report.queue_depth.expect("были замеры глубины");
        // `QUEUE-DEPTH-SAMPLE-SATURATES`, замер до/после на ЭТОЙ сцене:
        // было `count = 40`, `max = 4` (потолок), стало
        // `count = 4`, `p50 = 1`, `max = 3`. Разница — 36 замеров,
        // которые писались за отвергнутые кадры и все до одного равнялись
        // потолку.
        assert_eq!(
            depth.count, 4,
            "замер глубины берётся только у ВСТАВШИХ в очередь кадров \
             (их 4 из 40 предложенных): {depth:?}"
        );
        assert_eq!(
            depth.max_ms,
            model.queue_depth as u64 - 1,
            "потолок глубины недостижим по построению — кадр, нашедший \
             очередь полной, отбрасывается и замера не пишет: {depth:?}"
        );
    }

    /// Различитель, ради которого замер и переехал за отсечку
    /// (`QUEUE-DEPTH-SAMPLE-SATURATES`): «очередь полна» и «очередь
    /// переполнена вдесятеро» обязаны читаться РАЗНЫМИ числами.
    ///
    /// Обе руки — одна и та же сцена, отличается только предложенная
    /// нагрузка (40 кадров против 400). До правки распределение глубины у них
    /// совпадало полностью (обе выборки на 90+% состояли из замеров-потолков),
    /// то есть перегруз в десять раз был по этой метрике невидим. После —
    /// глубина у обеих одинакова ПО СМЫСЛУ (очередь одна и та же), а
    /// различает руки счётчик отказов, у которого для этого и есть своя
    /// клетка.
    ///
    /// Справка об исполнении: рука утверждает, что обе сцены реально прошли
    /// переполнение (`queue_drops > 0` у каждой), — иначе она сравнивала бы
    /// две недогруженные очереди и зеленела бы на чём угодно.
    #[tokio::test(start_paused = true)]
    async fn queue_depth_no_longer_hides_a_tenfold_overload() {
        async fn offer(frames: usize) -> MediumReport {
            let mut model = MediumModel::preset_ble();
            model.queue_depth = 4;
            let (net, hub, _leaves, _ifaces) = star_net(model, 1);
            for _ in 0..frames {
                net.broadcast(hub, None, frame(512)).await;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
            net.medium_report().expect("среда включена")
        }

        let full = offer(40).await;
        let tenfold = offer(400).await;

        assert!(
            full.queue_drops > 0 && tenfold.queue_drops > 0,
            "ни одна рука не дошла до переполнения — сравнивать нечего: \
             {} против {}",
            full.queue_drops,
            tenfold.queue_drops
        );
        assert_eq!(
            (full.offered_frames, tenfold.offered_frames),
            (40, 400),
            "предложенная нагрузка руками не различается"
        );
        // Единственное число, которое обязано различать руки, — отказы.
        assert_eq!((full.queue_drops, tenfold.queue_drops), (36, 396));

        // А глубина обязана перестать зависеть от числа отказов: одна и та же
        // очередь на одном и том же потолке.
        let (d_full, d_ten) = (
            full.queue_depth.expect("замеры глубины"),
            tenfold.queue_depth.expect("замеры глубины"),
        );
        assert_eq!(
            (d_full.count, d_ten.count),
            (4, 4),
            "в выборку глубины просочились отвергнутые кадры: {d_full:?} / {d_ten:?}"
        );
        assert_eq!(
            d_full, d_ten,
            "распределение глубины поехало от десятикратного перегруза, \
             хотя очередь та же: {d_full:?} против {d_ten:?}"
        );
    }

    /// Обратная сторона: при нагрузке НИЖЕ ёмкости не теряется ничего.
    /// Без этого предыдущий тест не отличал бы модель от сломанной.
    #[tokio::test(start_paused = true)]
    async fn load_below_capacity_is_carried_in_full() {
        let (net, hub, _leaves, _ifaces) = star_net(MediumModel::preset_ble(), 1);
        for _ in 0..5 {
            net.broadcast(hub, None, frame(512)).await;
            // 512 Б на 700 кбит/с ≈ 6.9 мс эфира — 50 мс с запасом хватает.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let report = net.medium_report().expect("среда включена");
        assert_eq!(report.tx_frames, 5);
        assert_eq!(report.queue_drops, 0);
        assert_eq!(report.collisions, 0);
    }

    /// `SIM-INTERFACE-NO-DROPPED-FRAMES`: a node learns that its transmitter
    /// queue cut a frame only through [`Transport::dropped_frames`]. With the
    /// trait default of `0` the group-meta fragment retry in `min-node` (gated
    /// on that counter growing) never ran in any sim scene, while the BLE
    /// queue cut most fragments of `group_air_cost` and no one retried them.
    ///
    /// The count belongs to the node's own radio: a leaf whose queue never
    /// overflowed reports zero even though the hub next to it dropped.
    #[tokio::test(start_paused = true)]
    async fn sim_interface_reports_its_own_queue_drops_as_dropped_frames() {
        use min_transport::Transport;

        let mut model = MediumModel::preset_ble();
        model.queue_depth = 4;
        let (net, _hub, _leaves, ifaces) = star_net(model, 1);
        let (hub_iface, leaf_iface) = (&ifaces[0], &ifaces[1]);

        for _ in 0..40 {
            hub_iface.broadcast(frame(512)).await;
        }

        let report = net.medium_report().expect("medium is enabled");
        assert_eq!(
            report.queue_drops, 36,
            "precondition: the hub queue has to cut the tail of the burst"
        );
        assert_eq!(
            hub_iface.dropped_frames(),
            report.queue_drops,
            "the hub transport must report every frame its queue cut"
        );
        assert_eq!(
            leaf_iface.dropped_frames(),
            0,
            "the leaf never offered a frame, so its queue cut nothing"
        );
    }

    /// `BANDWIDTH-BPS-HALF-DEAD-UNDER-MEDIUM`: со включённой средой
    /// `LinkModel::bandwidth_bps` не участвует в эфирном времени — и остаётся
    /// живым для бюджета announce.
    ///
    /// Знать это надо ровно потому, что развёртка по `--set
    /// link.bandwidth_bps=…` на сцене с `[medium]` выглядит исполненной:
    /// прогоны идут, числа ёмкости стоят на месте, и это читается как
    /// «полоса ни на что не влияет». На самом деле источник
    /// serialization-времени там — [`MediumModel::bitrate_bps`]
    /// (докблок [`SimNet::set_medium`]), а `bandwidth_bps` кормит
    /// [`SimNet::narrowest_bandwidth_bps`], то есть потолок announce-бюджета
    /// узла.
    ///
    /// Обе половины нужны вместе: одна половина «эфир не изменился» зеленела
    /// бы и на поле, которое вообще никем не читается, — тогда это была бы
    /// другая находка и другая правка.
    #[tokio::test(start_paused = true)]
    async fn bandwidth_bps_is_inert_for_airtime_and_live_for_the_announce_budget() {
        let mut airtimes = Vec::new();
        let mut narrowest = Vec::new();
        for bandwidth_bps in [700_000u64, 7_000_000] {
            let net = SimNet::new(1);
            net.set_medium(MediumModel::preset_ble());
            let mut ifaces = Vec::new();
            let (hub, hub_iface) = net.add_node();
            ifaces.push(hub_iface);
            let (leaf, leaf_iface) = net.add_node();
            ifaces.push(leaf_iface);
            let mut link = clean_link();
            link.bandwidth_bps = bandwidth_bps;
            net.connect(hub, leaf, link);

            net.broadcast(hub, None, frame(1_024)).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let report = net.medium_report().expect("среда включена");
            assert_eq!(report.tx_frames, 1, "кадр не ушёл — мерить нечего");
            assert!(report.airtime_ms > 0, "эфирное время нулевое: {report:?}");
            airtimes.push(report.airtime_ms);
            narrowest.push(net.narrowest_bandwidth_bps(hub));
        }
        assert_eq!(
            airtimes[0], airtimes[1],
            "эфирное время поехало от link.bandwidth_bps — значит источник \
             serialization-времени под [medium] уже не MediumModel::bitrate_bps"
        );
        assert_eq!(
            narrowest,
            vec![Some(700_000), Some(7_000_000)],
            "вторая половина рычага умерла: announce-бюджет перестал видеть \
             полосу ребра"
        );
    }

    /// `NOTE-TX-SKIPPED-FOR-ISOLATED-BROADCASTER`: узел без соседей механизм
    /// ИСПОЛНЯЕТ, и таблица покрытия обязана это видеть.
    ///
    /// До правки счёт стоял под `!targets.is_empty()`, то есть отвечал на
    /// вопрос «услышал ли кто-нибудь», хотя докблок [`SimNet::note_tx`]
    /// обещает ровно обратное — «исполняет ли сцена механизм». Цена ошибки
    /// не теоретическая: в прямой паре уход адресата оставляет отправителя
    /// без рёбер (`docs/sim-coverage-matrix.md`), и все его дальнейшие
    /// широковещания давали в `tx_by_ctx` ноль — то есть тот самый ноль,
    /// который читается как «механизма нет».
    ///
    /// Асимметрия, которую правка заодно снимает: со включённой средой такой
    /// кадр всё равно уходил в [`SimNet::enqueue_frame`] и занимал эфир, то
    /// есть в `airtime_by_ctx` попадал, а в `tx_by_ctx` — нет.
    ///
    /// Обе половины руки нужны: без второй (узел С соседом) зелёный результат
    /// был бы совместим со счётчиком, который считает вообще всё подряд.
    #[tokio::test(start_paused = true)]
    async fn isolated_broadcaster_is_counted_as_an_executed_mechanism() {
        let net = SimNet::new(1);
        let (lonely, _lonely_iface) = net.add_node();
        let started = net.broadcast(lonely, None, frame(512)).await;
        assert_eq!(started, 0, "у узла нет рёбер — слать некому");
        assert_eq!(
            net.report().tx_by_ctx.get(&PktCtx::Unparsed).copied(),
            Some(1),
            "передача узла без соседей не попала в разбор по механизмам"
        );

        // Вторая половина: с соседом счёт тот же и не задваивается.
        let (peer, _peer_iface) = net.add_node();
        net.connect(lonely, peer, clean_link());
        let started = net.broadcast(lonely, None, frame(512)).await;
        assert_eq!(started, 1, "сосед один — доставка запланирована одному");
        assert_eq!(
            net.report().tx_by_ctx.get(&PktCtx::Unparsed).copied(),
            Some(2),
            "широковещание считается один раз на передачу, а не на адресата"
        );
    }

    /// Главная правка P1: широковещание — ОДНА передача, а не по одной на
    /// соседа. До этого 30 соседей стоили как 30 передач, и плотная толпа в
    /// модели обходилась бесплатно.
    #[tokio::test(start_paused = true)]
    async fn broadcast_airtime_is_independent_of_degree() {
        let model = MediumModel::preset_ble();
        let mut airtimes = Vec::new();
        for leaves in [2u32, 8] {
            let (net, hub, _leaves, _ifaces) = star_net(model, leaves);
            net.broadcast(hub, None, frame(1_024)).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let report = net.medium_report().expect("среда включена");
            assert_eq!(report.tx_frames, 1, "одна передача при {leaves} соседях");
            airtimes.push(report.airtime_ms);
        }
        assert_eq!(
            airtimes[0], airtimes[1],
            "эфирное время не должно зависеть от числа слушателей"
        );
    }

    /// CSMA работает: два узла, которые СЛЫШАТ друг друга, разъезжаются во
    /// времени — оба кадра доходят, ценой отсрочки.
    #[tokio::test(start_paused = true)]
    async fn carrier_sense_defers_the_second_transmitter() {
        let net = SimNet::new(7);
        net.set_medium(MediumModel::preset_ble());
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        net.connect(a, b, clean_link());

        net.broadcast(a, None, frame(2_048)).await;
        net.broadcast(b, None, frame(2_048)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        let report = net.medium_report().expect("среда включена");
        assert_eq!(report.tx_frames, 2, "оба кадра ушли в эфир");
        assert_eq!(report.collisions, 0, "listen-before-talk снял столкновение");
        // 2048 Б на 700 кбит/с ≈ 24 мс эфира. Ожидание больше 20 мс means
        // второй досиживал ЧУЖУЮ передачу, а не только начальный разброс
        // по слотам (тот не превышает cw_min × slot = 2.5 мс).
        assert!(
            report.deferral_ms >= 20,
            "второй передатчик обязан был досидеть чужой кадр, ждал {} мс",
            report.deferral_ms
        );
    }

    /// Скрытый терминал: `a` и `b` не слышат друг друга, но оба слышны `c`.
    /// Carrier sense их не спасает — оба кадра гибнут у общего соседа.
    /// Этот эффект — причина, по которой ёмкость меша падает быстрее, чем
    /// подсказывает арифметика полосы.
    #[tokio::test(start_paused = true)]
    async fn hidden_terminals_collide_at_the_shared_neighbour() {
        let net = SimNet::new(3);
        net.set_medium(MediumModel::preset_ble());
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        let (c, _ic) = net.add_node();
        // Рёбер a—b НЕТ: друг друга они не слышат.
        net.connect(a, c, clean_link());
        net.connect(b, c, clean_link());

        net.broadcast(a, None, frame(2_048)).await;
        net.broadcast(b, None, frame(2_048)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        let report = net.medium_report().expect("среда включена");
        assert_eq!(
            report.collisions, 2,
            "оба кадра обязаны погибнуть у общего соседа"
        );
        // Начальный разброс по слотам (≤ 2.5 мс) есть всегда, но чужой кадр
        // (~24 мс) никто не досиживал — именно этим скрытый терминал и
        // отличается от честной конкуренции в соседнем тесте.
        assert!(
            report.deferral_ms < 20,
            "друг друга они не слышат, досиживать было нечего: {} мс",
            report.deferral_ms
        );
    }

    /// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: две наложившиеся передачи
    /// занимают эфир общего соседа ОДИН раз, по объединению.
    ///
    /// Сцена — скрытый терминал: `a` и `b` друг друга не слышат, carrier
    /// sense их не разводит, и оба кадра приходят к `c` внахлёст. Пока
    /// занятость складывалась, `c` «слышал» вдвое больше эфира, чем прошло
    /// времени; величина не была ограничена единицей, и в публикацию попала
    /// **занятость 113%** — арифметика метрики, а не перегрузка эфира.
    #[tokio::test(start_paused = true)]
    async fn busy_fraction_unions_overlapping_transmissions() {
        const LEN: usize = 2_048;
        let model = MediumModel::preset_ble();
        let net = SimNet::new(3);
        net.set_medium(model);
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        let (c, _ic) = net.add_node();
        // Ребра a—b НЕТ: друг друга они не слышат.
        net.connect(a, c, clean_link());
        net.connect(b, c, clean_link());

        net.broadcast(a, None, frame(LEN)).await;
        net.broadcast(b, None, frame(LEN)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        let report = net.medium_report().expect("среда включена");
        // Справка об исполнении: наложение действительно состоялось. Без неё
        // сравнение ниже прошло бы и на сцене, где передачи разъехались, —
        // то есть сторожило бы пустоту.
        assert_eq!(
            report.collisions, 2,
            "передачи обязаны были наложиться у общего соседа"
        );

        let airtime_us = model.airtime_us(LEN);
        let heard = {
            let inner = net.inner.lock().expect("SimNet mutex poisoned");
            inner.radios[&c].heard_union_us
        };
        assert!(
            heard < 2 * airtime_us,
            "общий сосед насчитал {heard} мкс занятости при двух наложившихся \
             передачах по {airtime_us} мкс — эфир сложен, а не объединён"
        );
        assert!(
            heard >= airtime_us,
            "общий сосед насчитал {heard} мкс при передаче в {airtime_us} мкс — \
             объединение потеряло интервал"
        );
        assert!(
            report.busy_fraction_max <= 1.0,
            "занятость {} > 1: объединение не может превысить прошедшее время",
            report.busy_fraction_max
        );
    }

    /// Аналитическая граница: узел не может передавать дольше, чем идёт
    /// время. Ловит ошибки учёта эфира (двойной счёт, отрицательные окна).
    #[tokio::test(start_paused = true)]
    async fn own_airtime_never_exceeds_elapsed_time() {
        let (net, hub, leaves, _ifaces) = star_net(MediumModel::preset_ble(), 3);
        for i in 0..30 {
            let from = if i % 2 == 0 { hub } else { leaves[0] };
            net.broadcast(from, None, frame(1_024)).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;

        let inner = net.inner.lock().expect("SimNet mutex poisoned");
        let elapsed_us = inner.clock.now_us();
        for (id, radio) in &inner.radios {
            assert!(
                radio.tx_airtime_us <= elapsed_us,
                "узел {id:?} передавал {} мкс за {elapsed_us} мкс времени",
                radio.tx_airtime_us
            );
        }
    }

    /// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: поток случайности
    /// КАНАЛА (потери/reorder/дубли) не имеет права пере-фазироваться от
    /// числа розыгрышей CSMA-backoff.
    ///
    /// Почему это сторожит именно метод, а не косметику: контрфактный метод
    /// проекта («до/после на одном seed'е») предполагает парную выборку. Пока
    /// оба механизма ели один поток, число заборов за передачу зависело от
    /// числа соседей, наличия `[medium]` и числа кадров — и правка, меняющая
    /// счёт передач, сдвигала фазу потерь. «До/после» тогда сравнивало разные
    /// розыгрыши, а не разные механизмы.
    #[test]
    fn medium_backoff_draws_do_not_rephase_the_loss_stream() {
        /// Сколько заборов backoff'а имитирует «правка, изменившая счёт
        /// передач». Число некруглое намеренно: кратное периоду выравнивание
        /// маскировало бы сдвиг фазы.
        const BACKOFF_DRAWS: usize = 37;

        fn streams_after(backoff_draws: usize) -> (Vec<bool>, Vec<u64>) {
            let net = SimNet::new(11);
            let model = MediumModel::preset_wifi_adhoc();
            let mut inner = net.inner.lock().expect("SimNet mutex poisoned");
            for _ in 0..backoff_draws {
                let _ = model.backoff_us(0, &mut inner.backoff_rng);
            }
            let loss: Vec<bool> = (0..24).map(|_| inner.rng.random_bool(0.5)).collect();
            let backoff: Vec<u64> = (0..8)
                .map(|_| model.backoff_us(0, &mut inner.backoff_rng))
                .collect();
            (loss, backoff)
        }

        let (loss_idle, backoff_idle) = streams_after(0);
        let (loss_busy, backoff_busy) = streams_after(BACKOFF_DRAWS);

        // Справка об исполнении: заборы backoff'а действительно состоялись и
        // действительно сдвинули СВОЙ поток. Без этой проверки тест зеленел бы
        // и на мёртвом `backoff_us`, ничего не сторожа.
        assert_ne!(
            backoff_idle, backoff_busy,
            "{BACKOFF_DRAWS} заборов не сдвинули поток среды — забор мёртв, \
             и сравнение потоков канала ниже ничего не доказывает"
        );
        // Положительный контроль на сам поток канала: вырожденный (сплошь
        // true или сплошь false) совпал бы с собой при любом сдвиге фазы.
        assert!(
            loss_idle.iter().any(|b| *b) && loss_idle.iter().any(|b| !*b),
            "поток канала вырожден: {loss_idle:?}"
        );

        assert_eq!(
            loss_idle, loss_busy,
            "поток канала пере-фазирован розыгрышами CSMA-backoff: потоки не \
             разведены солью, и парность выборки «до/после» потеряна"
        );
    }

    /// Без `[medium]` поведение обязано остаться прежним — иначе все
    /// прежние прогоны на проводных пресетах стали бы несопоставимы.
    #[tokio::test(start_paused = true)]
    async fn without_medium_there_is_no_report_and_no_queue() {
        let net = SimNet::new(1);
        let (a, _ia) = net.add_node();
        let (b, _ib) = net.add_node();
        net.connect(a, b, LinkModel::preset_tcp_lan());
        // Все 100 кадров приняты к отправке: очереди передатчика нет, значит
        // и drop-tail'а нет — сколько предложили, столько и запланировано.
        for _ in 0..100 {
            assert_eq!(net.broadcast(a, None, frame(512)).await, 1);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(net.medium_report().is_none());
    }
}
