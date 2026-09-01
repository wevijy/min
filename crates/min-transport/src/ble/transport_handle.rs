//! `BleTransportHandle` — channel-driven `Transport` для BLE (Шаг 6 S2).
//!
//! BLE-радио живёт на Kotlin-стороне (S3 FFI / `MockBleTransport`) —
//! Rust сокеты не открывает (arch-final.md:54). Handle питается
//! каналами: радио → [`BleInbound`] (peer connect/disc, raw GATT-чанк);
//! `send` → [`BleOutbound`] (чанк на пира) → радио драйнит.
//!
//! Зеркало `AutoInterfaceHandle`: mpsc + фоновая converter-task +
//! `peers`-cache. Identity-keyed (D2 — пир = 16B identity-hash, НЕ
//! MAC). Фрагментация = S1 [`crate::ble::fragment`].

use min_identity::ADDRESS_LEN;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tracing::trace;

use crate::ble::fragment::{BleFragmenter, BleReassembler};
use crate::tcp_client::try_parse_packet;
use crate::transport::{Transport, TransportAddr, TransportEvent, SEND_ENQUEUE_TIMEOUT};

/// Дефолтный GATT MTU (ble-reticulum `BLEFragmenter.__init__(mtu=185)`);
/// per-peer negotiated MTU передаётся в [`BleInbound::PeerConnected`].
pub const DEFAULT_BLE_MTU: u16 = 185;

/// Минимальный ATT_MTU по BLE-спеке. Ниже согласование не опускается ни один
/// контроллер, поэтому меньшее значение на входе — не «слабый пир», а мусор.
///
/// `BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`: диапазон живёт здесь, а не у
/// проверяющего, потому что проверяющих двое — Kotlin-радио (`coerceIn`) и
/// FFI-граница, — а пределы у них обязаны быть одни и те же.
pub const MIN_BLE_MTU: u16 = 23;

/// Максимальный ATT_MTU по BLE-спеке (`BluetoothGatt.requestMtu` не примет
/// больше).
pub const MAX_BLE_MTU: u16 = 517;

const _: () = assert!(
    MIN_BLE_MTU as usize > crate::ble::fragment::HEADER_SIZE,
    "MIN_BLE_MTU должен оставлять место под BLE-заголовок фрагмента"
);

/// `BLE-HANDLE-PEER-MAP-UNCAPPED`: потолок одновременно известных BLE-пиров.
///
/// Карта `peers` наполняется по [`BleInbound::PeerConnected`], ключ — пиром
/// **заявленный** identity-hash, а уборка одна — встречный
/// [`BleInbound::PeerDisconnected`]. Без потолка сосед, повторяя connect с
/// новым заявленным id, набивает карту фикциями, и цена не в памяти:
/// [`BleTransportHandle::broadcast`] обходит карту целиком и на каждого зовёт
/// `try_send_chunks_to`, а мест в общей очереди 64 — настоящий сосед начинает
/// получать `BroadcastQueueFull`, то есть announce до него не доходит.
///
/// 32 — с запасом к железу: Android-стек держит порядка семи одновременных
/// GATT-соединений, а BLE-mesh Min'а рассчитан на единицы соседей.
pub const MAX_BLE_PEERS: usize = 32;

/// Глубина очереди «handle → радио». Это же число — потолок фрагментов
/// ОДНОГО пакета на адресном пути: пакет, которому нужно больше чанков, чем
/// вмещает очередь целиком, не уедет даже в пустую очередь, и ждать ему
/// нечего (см. [`BleTransportHandle::send_packet_to`]). Для реальных
/// Reticulum-пакетов (≤500 Б) при минимальном GATT-MTU 23 нужно ≤28
/// фрагментов, то есть потолок недостижим — это граница, не wire-кейс.
pub const BLE_OUTBOUND_QUEUE_DEPTH: usize = 64;

/// Период `sweep`'а незавершённых reassembly-буферов (C3 TTL-очистка).
/// Меньше `fragment::PARTIAL_BUFFER_TTL` ⇒ протухший буфер выселяется
/// максимум через один интервал после истечения TTL.
const BLE_REASM_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Событие/данные ОТ радио (Kotlin/Mock) В handle.
#[derive(Debug)]
pub enum BleInbound {
    /// Пир подключён, GATT-MTU согласован (D2: peer = identity-hash).
    PeerConnected { peer: [u8; ADDRESS_LEN], mtu: u16 },
    /// Пир отключён (все его адреса; identity-level — D2).
    PeerDisconnected { peer: [u8; ADDRESS_LEN] },
    /// Сырой GATT-чанк (после identity-handshake; peer уже известен).
    Chunk {
        from: [u8; ADDRESS_LEN],
        chunk: Vec<u8>,
    },
}

/// Один outbound-чанк ОТ handle К радио (конкретному пиру).
#[derive(Debug, Clone)]
pub struct BleOutbound {
    pub to: [u8; ADDRESS_LEN],
    pub chunk: Vec<u8>,
}

/// Сторона радио: S3 FFI / `MockBleTransport` держат это, чтобы
/// кормить inbound и драйнить outbound.
pub struct BleRadioPort {
    pub inbound_tx: mpsc::Sender<BleInbound>,
    pub outbound_rx: mpsc::Receiver<BleOutbound>,
}

/// identity-hash → negotiated GATT-MTU.
type BlePeers = Arc<RwLock<HashMap<[u8; ADDRESS_LEN], u16>>>;

/// Handle для `node_loop` (через `Iface::Ble`). Send-методы фрагментят
/// и пушат в outbound; `recv` сливает peer/packet-события.
pub struct BleTransportHandle {
    events: mpsc::Receiver<TransportEvent>,
    peers: BlePeers,
    outbound_tx: mpsc::Sender<BleOutbound>,
    /// `QUEUE-2`: кадры, не уехавшие в эфир из-за неслитой outbound-очереди.
    ///
    /// До этого счётчика BLE отвечал на [`Transport::dropped_frames`] дефолтным
    /// нулём, и на Android-конфиге `MultiTransport[Ble, Auto]` **разбивка по
    /// интерфейсам всегда была `[0, 0]`** — ровно то число, ради которого её и
    /// заводили («какой линк захлёбывается»). Дропы при этом были настоящие и
    /// уходили в `trace!`, то есть невидимы даже в debug-логе.
    dropped: Arc<std::sync::atomic::AtomicU64>,
    _converter_task: JoinHandle<()>,
}

/// Запустить BLE-транспорт. Возвращает `(handle для node_loop,
/// radio-port для S3/Mock)`. Converter-task реассемблит чанки →
/// `try_parse_packet` → `TransportEvent` (зеркало `data::recv_loop`).
pub fn start_ble_transport() -> (BleTransportHandle, BleRadioPort) {
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<BleInbound>(64);
    let (outbound_tx, outbound_rx) = mpsc::channel::<BleOutbound>(BLE_OUTBOUND_QUEUE_DEPTH);
    let (events_tx, events_rx) = mpsc::channel::<TransportEvent>(64);
    let peers: BlePeers = Arc::new(RwLock::new(HashMap::new()));
    let peers_conv = Arc::clone(&peers);

    let converter_task = tokio::spawn(async move {
        let mut reasm = BleReassembler::new();
        let mut sweep_tick = tokio::time::interval(BLE_REASM_SWEEP_INTERVAL);
        sweep_tick.tick().await; // пропустить немедленный тик (буферов нет)
        loop {
            let ev = tokio::select! {
                maybe_ev = inbound_rx.recv() => match maybe_ev {
                    Some(ev) => ev,
                    None => break,
                },
                _ = sweep_tick.tick() => {
                    // C3: выселить незавершённые partial-буферы старше TTL,
                    // не дожидаясь PeerDisconnected (slow-drip DoS).
                    reasm.sweep(Instant::now());
                    continue;
                }
            };
            match ev {
                BleInbound::PeerConnected { peer, mtu } => {
                    // `BLE-HANDLE-PEER-MAP-UNCAPPED`: новый пир сверх потолка
                    // отвергается; уже известный обновляет свой MTU как прежде.
                    {
                        let mut m = peers_conv.write().await;
                        if !m.contains_key(&peer) && m.len() >= MAX_BLE_PEERS {
                            tracing::debug!(
                                cap = MAX_BLE_PEERS,
                                "ble: peer cap reached, PeerConnected dropped"
                            );
                            continue;
                        }
                        m.insert(peer, mtu);
                    }
                    if events_tx
                        .send(TransportEvent::PeerConnected(TransportAddr::Ble(peer)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                BleInbound::PeerDisconnected { peer } => {
                    peers_conv.write().await.remove(&peer);
                    // SEC-2: чистим partial-фрагменты дисконнект-нутого
                    // пира, иначе `reasm.buffers` копит мусор для давно
                    // ушедших peer'ов (memory leak).
                    reasm.clear_peer(peer);
                    if events_tx
                        .send(TransportEvent::PeerDisconnected(TransportAddr::Ble(peer)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                BleInbound::Chunk { from, chunk } => match reasm.receive_fragment(&chunk, from) {
                    Ok(Some(packet)) => match try_parse_packet(&packet) {
                        Some(ip) => {
                            if events_tx
                                .send(TransportEvent::Packet {
                                    from: TransportAddr::Ble(from),
                                    packet: Box::new(ip),
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        None => {
                            trace!(len = packet.len(), "ble: unparseable packet dropped")
                        }
                    },
                    Ok(None) => {}
                    Err(e) => trace!(error = %e, "ble: bad fragment dropped"),
                },
            }
        }
    });

    (
        BleTransportHandle {
            events: events_rx,
            peers,
            outbound_tx,
            dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            _converter_task: converter_task,
        },
        BleRadioPort {
            inbound_tx,
            outbound_rx,
        },
    )
}

/// `BLE-SEND-ERROR-REASON-LOST`: почему кадр не уехал. Раньше
/// `send_packet_to` возвращал голый `bool`, и все причины схлопывались у
/// вызывающего в один `ErrorKind::BrokenPipe` — по ошибке было не отличить
/// «повторяй позже» от «повторять бессмысленно», хотя лечатся они по-разному.
///
/// Строки причин живут здесь в единственном экземпляре: их читает и лог
/// (`note_drop`), и текст `io::Error`, поэтому разъехаться они не могут.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendFailure {
    /// Пакет длиннее всей outbound-очереди. Мест больше, чем есть всего, не
    /// освободится никогда ⇒ повтор бессмыслен, это свойство пакета.
    TooLongForQueue,
    /// Канал закрыт — радио отвалилось. До реконнекта повторять нечего.
    RadioGone,
    /// Очередь не слилась за `SEND_ENQUEUE_TIMEOUT`. Затор временный —
    /// **единственная** причина, по которой повтор имеет смысл.
    QueueStalled,
    /// Broadcast: свободных мест не хватает на весь пакет целиком.
    BroadcastQueueFull,
    /// Broadcast: место было на проверке, но его забрали до `try_send`.
    BroadcastRaceLost,
}

impl SendFailure {
    fn why(self) -> &'static str {
        match self {
            Self::TooLongForQueue => "пакет длиннее всей outbound-очереди",
            Self::RadioGone => "outbound-канал закрыт (радио отвалилось)",
            Self::QueueStalled => "outbound-очередь не сливается",
            Self::BroadcastQueueFull => "очередь не вмещает пакет целиком (broadcast)",
            Self::BroadcastRaceLost => "try_send отказал после проверки ёмкости",
        }
    }

    /// Различитель для вызывающего. `TimedOut` — «повторяй», остальное —
    /// «повторять бессмысленно»; `InvalidInput` отделяет отказ по свойству
    /// пакета от отказа по состоянию радио.
    fn kind(self) -> io::ErrorKind {
        match self {
            Self::TooLongForQueue => io::ErrorKind::InvalidInput,
            Self::RadioGone => io::ErrorKind::BrokenPipe,
            Self::QueueStalled | Self::BroadcastQueueFull | Self::BroadcastRaceLost => {
                io::ErrorKind::TimedOut
            }
        }
    }

    fn to_io_error(self) -> io::Error {
        io::Error::new(self.kind(), self.why())
    }
}

impl BleTransportHandle {
    /// Сколько BLE-пиров подключено.
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Фрагментировать пакет под MTU пира и запушить чанки в outbound.
    /// `false` = outbound-канал закрыт (радио отвалилось) либо ожидание
    /// места превысило [`SEND_ENQUEUE_TIMEOUT`].
    ///
    /// Адресный путь. Потолок обязателен: `outbound_rx` драйнит Kotlin-радио,
    /// и если оно перестало забирать, неограниченный `send().await` вешал
    /// `node_loop` целиком (`F12-TX-STALL-UNBOUNDED-AWAIT`, тот же класс,
    /// что `tcp_client`/`tcp_server`).
    ///
    /// **Гарантия — «либо все фрагменты пакета попали в очередь, либо ни
    /// одного»** (`BLE-SEND-PACKET-TO-NOT-ATOMIC`). Раньше метод слал чанки по
    /// одному и на отказе делал `return false` ПОСРЕДИ цикла: префикс пакета
    /// оставался в очереди и уезжал в эфир. Это хуже потери пакета. Приёмный
    /// [`BleReassembler`] ключует буфер парой `(sender, total)` и сбрасывает
    /// состояние только при рассогласовании `total`, поэтому хвост обрезанного
    /// пакета переживает следующий пакет ТОГО ЖЕ размера, и ещё через один
    /// собирается химера из половинок двух разных сообщений — с валидным
    /// заголовком, то есть проходящая `try_parse_packet`.
    ///
    /// Механизм — резервирование ёмкости, а не проверка `capacity()` в начале.
    /// Метод асинхронный и по построению рассчитан на то, что очередь
    /// РАЗГРЕБАЮТ во время отправки (на то и [`SEND_ENQUEUE_TIMEOUT`]);
    /// голая проверка «сейчас мест мало ⇒ отказ» превратила бы «подождать и
    /// уехать» в «отказать сразу» — регресс полезного поведения. Поэтому мы
    /// набираем `chunks.len()` permit'ов [`mpsc::Sender::reserve`] — ждать они
    /// умеют ровно так же, — и только собрав ВСЕ, отдаём данные. Не хватило
    /// хотя бы одного ⇒ `permits` дропаются, места возвращаются в очередь, в
    /// эфир не ушло ничего.
    ///
    /// Побочная выгода: `Permit::send` синхронна, поэтому чанки ложатся в
    /// очередь подряд. Два параллельных `send_to` одному пиру больше не могут
    /// переплести свои фрагменты (для пакетов равного `total` это была та же
    /// химера).
    ///
    /// Цена честно такая: два параллельных отправителя, чьи пакеты вместе в
    /// очередь не влезают, могут удержать по половине резервации и отказать
    /// ОБА. Зависнуть при этом нельзя — ВЕСЬ набор резерваций ограничен одним
    /// [`SEND_ENQUEUE_TIMEOUT`], после которого держатель освобождает места, —
    /// но пока резервация держится, `capacity()` занижена, и broadcast-путь
    /// ([`Self::try_send_chunks_to`]) отказывает чаще. Сегодня это недостижимо:
    /// `node_loop` владеет транспортом единолично и зовёт `send_to` из одной
    /// задачи, то есть это свойство формы API, а не живой баг.
    async fn send_packet_to(
        &self,
        peer: [u8; ADDRESS_LEN],
        mtu: u16,
        bytes: &[u8],
    ) -> Result<(), SendFailure> {
        let chunks = BleFragmenter::new(mtu).fragment_packet(bytes);
        // Пакету, который не влез бы и в пустую очередь, ждать нечего: мест
        // больше, чем есть всего, не освободится никогда. Без этой ветки такой
        // пакет молча висел бы SEND_ENQUEUE_TIMEOUT и только потом отказывал.
        if chunks.len() > self.outbound_tx.max_capacity() {
            return Err(self.note_drop(peer, SendFailure::TooLongForQueue));
        }
        // `BLE-SEND-RESERVE-TIMEOUT-MULTIPLIES-PER-FRAGMENT`: таймаут ОДИН на
        // весь вызов, а не на итерацию. С таймаутом внутри цикла верхняя
        // граница `send_to` была `chunks.len() × SEND_ENQUEUE_TIMEOUT`, и обе
        // ручки держал сосед: число фрагментов задаёт его MTU (28 при
        // минимальном GATT-MTU 23), темп слива — его connection-интервал (до
        // 4 с). При таком темпе каждое отдельное ожидание укладывалось в 5 с,
        // то есть страж не срабатывал ни разу, а сумма вешала `node_loop` на
        // минуты — новый экземпляр `F12-TX-STALL-UNBOUNDED-AWAIT`, ради
        // которого потолок и вводили.
        let reserve_all = async {
            let mut permits = Vec::with_capacity(chunks.len());
            for _ in 0..chunks.len() {
                match self.outbound_tx.reserve().await {
                    Ok(permit) => permits.push(permit),
                    Err(_) => return Err(SendFailure::RadioGone),
                }
            }
            Ok(permits)
        };
        let permits = match tokio::time::timeout(SEND_ENQUEUE_TIMEOUT, reserve_all).await {
            Ok(Ok(permits)) => permits,
            Ok(Err(why)) => return Err(self.note_drop(peer, why)),
            Err(_) => return Err(self.note_drop(peer, SendFailure::QueueStalled)),
        };
        for (permit, chunk) in permits.into_iter().zip(chunks) {
            permit.send(BleOutbound { to: peer, chunk });
        }
        Ok(())
    }

    /// `QUEUE-2`: кадр не уехал в эфир. Считаем и **называем пира** — сумма
    /// отвечает «сколько», но не «кто захлёбывается», а лечится это по-разному.
    ///
    /// Префикс адреса форматируется вручную: `hex` у `min-transport` только в
    /// dev-зависимостях, и тянуть его в продакшн-граф ради строки лога
    /// несоразмерно. Поля `tracing` вычисляются лениво (только если уровень
    /// включён), поэтому аллокация не стоит ничего на горячем пути.
    fn note_drop(&self, peer: [u8; ADDRESS_LEN], why: SendFailure) -> SendFailure {
        self.dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::debug!(
            peer = %peer[..4].iter().fold(String::new(), |mut s, b| {
                use std::fmt::Write;
                let _ = write!(s, "{b:02x}");
                s
            }),
            reason = why.why(),
            "ble: кадр дропнут, в эфир не ушёл"
        );
        why
    }

    /// Best-effort вариант для broadcast'а: ждать writer'а нельзя вовсе.
    ///
    /// Атомарность по пакету: сначала проверяем, что свободных мест хватит
    /// на ВСЕ фрагменты, и только потом пушим. Иначе полупосланный пакет
    /// оставил бы у пира недособранный буфер (`BleReassembler` ключует по
    /// `(sender, total)`, и следующий пакет того же `total` конфликтовал бы
    /// с хвостом предыдущего).
    ///
    /// Фрагменты приходят уже нарезанными: [`Self::fanout`] режет один раз на
    /// различный MTU, а не на каждого пира.
    fn try_send_chunks_to(&self, peer: [u8; ADDRESS_LEN], chunks: Vec<Vec<u8>>) -> bool {
        if self.outbound_tx.capacity() < chunks.len() {
            self.note_drop(peer, SendFailure::BroadcastQueueFull);
            return false;
        }
        for chunk in chunks {
            if self
                .outbound_tx
                .try_send(BleOutbound { to: peer, chunk })
                .is_err()
            {
                self.note_drop(peer, SendFailure::BroadcastRaceLost);
                return false;
            }
        }
        true
    }
    /// Разослать `bytes` всем пирам, кроме `except`.
    ///
    /// `broadcast` и `broadcast_except` были копипастой одного цикла с одной
    /// вариацией — фильтром снимка. Заодно нарезка теперь делается ОДИН раз
    /// на различный MTU, а не заново на каждого пира: у пиров почти всегда
    /// один и тот же `DEFAULT_BLE_MTU`, и при N пирах это были N полных
    /// фрагментаций одного пакета.
    async fn fanout(&self, except: Option<[u8; ADDRESS_LEN]>, bytes: &[u8]) -> usize {
        let snapshot: Vec<([u8; ADDRESS_LEN], u16)> = {
            let m = self.peers.read().await;
            m.iter()
                .filter(|(p, _)| except != Some(**p))
                .map(|(p, mtu)| (*p, *mtu))
                .collect()
        };
        let mut by_mtu: BTreeMap<u16, Vec<Vec<u8>>> = BTreeMap::new();
        let mut sent = 0;
        for (peer, mtu) in snapshot {
            let chunks = by_mtu
                .entry(mtu)
                .or_insert_with(|| BleFragmenter::new(mtu).fragment_packet(bytes))
                .clone();
            if self.try_send_chunks_to(peer, chunks) {
                sent += 1;
            }
        }
        sent
    }
}

impl Transport for BleTransportHandle {
    /// `ANNOUNCE-CAP-BANDWIDTH`: **не знаем**, и это ответ, а не пропуск.
    ///
    /// Соблазн ответить «BLE ≈ столько-то» велик, но полоса GATT-нотификаций
    /// не выводится из того, что здесь есть. Она равна `payload_per_event /
    /// connection_interval`, где payload берётся из согласованного MTU (он у
    /// нас есть, per-peer), а `connection_interval` выбирает контроллер и
    /// наружу его не отдаёт ни один слой, до которого мы дотягиваемся. Разброс
    /// интервала — 7.5 мс…4 с, то есть больше двух порядков: число, собранное
    /// из MTU и предположения об интервале, было бы догадкой с точностью хуже
    /// самого лимитера.
    ///
    /// Пока интервал не приходит с Android-стороны, полосу задаёт оператор
    /// через `announce.capacity_bps`. Появится интервал — здесь и считать.
    fn capacity_bps(&self) -> Option<u64> {
        None
    }

    /// `QUEUE-2`: до этого метода BLE отвечал дефолтным нулём, и разбивка
    /// `MultiTransport` на Android была `[0, 0]` при живых дропах.
    fn dropped_frames(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.fanout(None, &bytes).await
    }

    fn owns(&self, addr: &TransportAddr) -> bool {
        matches!(addr, TransportAddr::Ble(_))
    }

    async fn broadcast_except(&self, except: TransportAddr, bytes: Vec<u8>) -> usize {
        // Ble except → исключаем этого пира; не наш вариант адреса →
        // broadcast всем (корректный relay fan-out на другой iface).
        let except_id = match except {
            TransportAddr::Ble(id) => Some(id),
            _ => None,
        };
        self.fanout(except_id, &bytes).await
    }

    async fn send_to(&self, addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let TransportAddr::Ble(peer) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BleTransportHandle поддерживает только Ble-адреса",
            ));
        };
        let mtu = {
            let m = self.peers.read().await;
            *m.get(&peer)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "BLE peer не найден"))?
        };
        self.send_packet_to(peer, mtu, &bytes)
            .await
            .map_err(SendFailure::to_io_error)
    }

    async fn recv(&mut self) -> Option<TransportEvent> {
        self.events.recv().await
    }
}
