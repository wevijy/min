// SPDX-License-Identifier: Apache-2.0
//! TCP-сервер с HDLC-кадрированием. Listen-сторона peer-to-peer Min.
//!
//! Reference RNS `TCPServerInterface`: один listener, каждый incoming TCP — это
//! отдельный «interface». Мы реализуем минимум для Шага 3a:
//! - accept loop на `tokio::net::TcpListener`,
//! - per-connection task: HDLC-парсинг входящих + per-peer mpsc для исходящих,
//! - `mpsc` наверх для inbound пакетов.
//!
//! **Per-peer mpsc (3e Task #30):** ранее использовался `tokio::sync::broadcast`,
//! который доставлял каждое исходящее сообщение ВСЕМ подключённым peer'ам.
//! Закрывал 3b known limit "LP broadcast'ятся всем". Теперь `ServerSender`
//! экспонирует `send_to_peer(addr, bytes)` (адресный unicast) + `broadcast(bytes)`
//! (фан-аут когда это намеренно).
//!
//! Forwarding **между** подключёнными peer'ами (relay) НЕ делается на 3a.
//! Полноценный transport-relay — Шаг 3e Task #35 (`transport-mode = on`).
//!
//! Wire-формат HDLC и парсинг пакетов идентичны `tcp_client.rs`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_packet::hdlc_encode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use crate::ifac::{apply_outbound, IfacContext};
#[cfg(feature = "tls")]
use crate::obfs::spawn_pump_io;
use crate::obfs::{server_handshake, spawn_pump, ServerObfs};
use crate::tcp_client::{ClientError, IncomingPacket};
use crate::transport::SEND_ENQUEUE_TIMEOUT;

/// Размер read-chunk при чтении с peer-сокета.
const READ_CHUNK: usize = 8192;
/// Защита от malicious peer — frame без FLAG.
const MAX_PENDING_FRAME: usize = 64 * 1024;
/// Глубина mpsc-канала на одного peer'а. Если CLI шлёт быстрее, чем медленный peer
/// успевает — `send().await` блокирует CLI (backpressure).
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: было 64, симметрично
/// `auto_iface::start_discovery`. Число было верным, пока одно сообщение = один
/// кадр: тогда переполнение стоило одного пакета. С сегментацией групповой меты
/// одно сообщение — до `MAX_GROUP_META_FRAG_PARTS` = 255 кадров, и приёмник
/// склеивает его только по полноте, то есть **дроп любого кадра уничтожает
/// сообщение целиком**. Очередь, не вмещающая даже одного сообщения, делает эту
/// потерю штатной, а не краевой.
///
/// Замер на `group_5node_capstone` (нарезки 17–24 части, hub-relay на 4 клиента):
/// при 64 — 100 дропов в непрерывном окне 335 мс, три нарезки потеряны, тест
/// висит до таймаута 60 с; при 512 — **0 дропов, тест зелёный за 2.47 с**.
///
/// 512 = 255 (одно целое сообщение) × 2, чтобы вторая нарезка, приехавшая пока
/// первая сливается, не выбивала первую. Цена названа: 512 × `ORIGINATOR_WIRE_MAX`
/// (475 Б) ≈ 243 КБ на пира, против ≈ 30 КБ раньше.
///
/// ⚠️ `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX` поднял потолок нарезки до
/// 1024 частей (залп на потолках — 877), и правило «сообщение × 2» это число
/// больше не держит. Переполняется ли очередь на такой нарезке, не мерено —
/// `GROUP-META-LONG-CUT-VS-OUTBOUND-QUEUE`.
const OUTBOUND_PEER_CAPACITY: usize = 512;

/// `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: потолок одновременных соединений.
///
/// Капа не было вовсе: замер дал 3000 попыток → 3000 установлено, **0
/// отказов**, RSS 3.9 → 48 МБ. Число — та же политика, что у
/// `auto_iface::group::MAX_PEERS` (256): столько соседей по одному слушающему
/// порту у гражданского узла не бывает, а отказ дешевле, чем задача и очередь
/// на 64 кадра под каждое лишнее соединение.
pub const MAX_TCP_PEERS: usize = 256;

/// Сколько соединение может молчать в ОБЕ стороны, прежде чем мы его закроем.
///
/// Вторая половина той же строки: у `handle_peer` таймаута простоя не было, и
/// 3000 соединений держались после 7.5 с простоя все до одного.
///
/// Число выбрано так, чтобы живое соединение не могло его достичь по
/// построению, а не по удаче: link-слой шлёт keepalive каждые
/// `min_node::link_state::KEEPALIVE` = 360 с, поэтому соединение с любой живой
/// сессией видит байты вдвое чаще потолка. Дедлайн сдвигают ОБА направления —
/// и чтение, и запись, — так что пир, который только слушает наши анонсы,
/// тоже остаётся.
pub const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(720);

/// `TCP-PEER-WRITE-NO-TIMEOUT` (TASK-214): how long one outbound frame may
/// wait for room in the peer's socket. A frame is at most a few hundred bytes
/// past the MTU, so a peer that reads at all frees that much well within it;
/// one that never reads would otherwise hold its `MAX_TCP_PEERS` slot for
/// good, since each outbound frame also pushes [`PEER_IDLE_TIMEOUT`] forward.
pub const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// `PARSE-FAILURE-WARNS-PER-PACKET`, усилители со стороны сервера: переполнение
/// канала событий приходит на КАЖДОЕ соединение, пока consumer не разгребёт,
/// поэтому говорим о нём один раз за процесс, а число оставляем счётчику.
///
/// ⚠️ Раньше сюда же приходил КАЖДЫЙ разобранный кадр. С
/// `TCP-SERVER-SHARED-EVENT-CHANNEL` пакеты больше не дропаются вовсе —
/// [`handle_peer`] ждёт слот, — и остаются только `PeerConnected` /
/// `PeerDisconnected` из accept-задачи: ей ждать нельзя, иначе встанет сам
/// accept. То есть ненулевой счётчик теперь означает потерянное СОБЫТИЕ
/// соединения, а не потерянный пакет.
static EVENTS_FULL: AtomicU64 = AtomicU64::new(0);
static EVENTS_FULL_SPOKEN: AtomicU64 = AtomicU64::new(0);

/// Учесть переполнение канала событий и решить, говорить ли вслух.
fn note_events_full() -> bool {
    if EVENTS_FULL.fetch_add(1, Ordering::Relaxed) != 0 {
        return false;
    }
    EVENTS_FULL_SPOKEN.fetch_add(1, Ordering::Relaxed);
    true
}

/// Сколько событий отброшено переполненным каналом за жизнь процесса.
pub fn events_dropped_on_full() -> u64 {
    EVENTS_FULL.load(Ordering::Relaxed)
}

/// Сколько раз об этом сказано вслух.
pub fn events_dropped_spoken() -> u64 {
    EVENTS_FULL_SPOKEN.load(Ordering::Relaxed)
}

/// Сообщение, приходящее из server-loop'а наверх в CLI.
///
/// `Packet` варианты обёрнут в `Box`, потому что `IncomingPacket` крупный
/// (содержит `AnnouncePacket` ~240 байт), а PeerConnected/Disconnected — маленькие.
#[derive(Debug)]
pub enum ServerEvent {
    /// Новый peer подключился. CLI может (или нет) отправить ему greeting через
    /// `ServerSender::send_to_peer`.
    PeerConnected { from: SocketAddr },
    /// Peer закрыл соединение или мы получили ошибку.
    PeerDisconnected { from: SocketAddr },
    /// Распарсенный пакет от конкретного peer'а.
    Packet {
        from: SocketAddr,
        packet: Box<IncomingPacket>,
    },
}

/// Ошибка точечной отправки одному peer'у.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("no such peer {0}")]
    PeerNotFound(SocketAddr),
    #[error("peer {0} disconnected during send")]
    PeerClosed(SocketAddr),
    #[error("outbound queue for {0} full for {secs}s (peer not reading)", secs = SEND_ENQUEUE_TIMEOUT.as_secs())]
    EnqueueTimeout(SocketAddr),
}

impl SendError {
    /// Перевод в `io::Error` для `Transport::send_to`. `EnqueueTimeout`
    /// сохраняет свой kind — вызывающий отличает «пир завис» от «пира нет».
    pub fn into_io(self) -> std::io::Error {
        match self {
            SendError::PeerNotFound(_) => {
                std::io::Error::new(std::io::ErrorKind::NotConnected, self)
            }
            SendError::PeerClosed(_) => std::io::Error::new(std::io::ErrorKind::BrokenPipe, self),
            SendError::EnqueueTimeout(_) => std::io::Error::new(std::io::ErrorKind::TimedOut, self),
        }
    }
}

type PeerOutbound = mpsc::Sender<Arc<Vec<u8>>>;
type PeerMap = Arc<Mutex<HashMap<SocketAddr, PeerOutbound>>>;

/// Захватить peers-map, восстанавливаясь после poison. Содержимое карты —
/// `HashMap` отправных каналов, не имеющая panic-инвариантов: poison лишь
/// сигнализирует, что поток упал с захваченным lock'ом. Продолжаем с тем же
/// содержимым вместо каскадного аборта всего транспорта (PROD-POLISH).
fn lock_peers(peers: &PeerMap) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, PeerOutbound>> {
    peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Клонируемая часть `ServerHandle`, экспонирующая только send-операции.
///
/// CLI клонирует это в обработчики (например, `handle_incoming_link_request`),
/// чтобы они могли слать `send_to_peer(from, ...)` без займа `&mut` на events.
#[derive(Clone)]
pub struct ServerSender {
    peers: PeerMap,
    /// `F12-BROADCAST-DROP-UNCOUNTED`: сколько кадров broadcast'а не влезло в
    /// очередь пира и было отброшено.
    ///
    /// Дроп сам по себе намеренный (`try_send`, а не `send().await`:
    /// `F12-TX-STALL-UNBOUNDED-AWAIT`), но наружу шло только УМЕНЬШЕННОЕ число
    /// успешных отправок. «Отправлено трём из пяти» и «пиров всего трое»
    /// выглядели одинаково, то есть потери не было видно вообще —
    /// ноль без различителя читается как «не было».
    dropped: Arc<AtomicU64>,
    /// `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: сколько входящих соединений
    /// отвергнуто потолком. Отказ без счётчика неотличим от «никто не
    /// подключался».
    refused: Arc<AtomicU64>,
}

impl ServerSender {
    /// Послать `bytes` ОДНОМУ peer'у. Используется для адресных ответов:
    /// `LinkProof` к автору `LinkRequest`, data к конкретному назначению, и т.п.
    ///
    /// Ожидание места в очереди ограничено [`SEND_ENQUEUE_TIMEOUT`]:
    /// без потолка half-open пир вешал `node_loop` навсегда
    /// (`F12-TX-STALL-UNBOUNDED-AWAIT`) — writer стоит в `write_all`,
    /// очередь на 64 кадра не сливается, `send().await` не возвращается.
    pub async fn send_to_peer(&self, addr: SocketAddr, bytes: Vec<u8>) -> Result<(), SendError> {
        let tx = {
            let map = lock_peers(&self.peers);
            map.get(&addr).cloned()
        };
        let Some(tx) = tx else {
            return Err(SendError::PeerNotFound(addr));
        };
        match tokio::time::timeout(SEND_ENQUEUE_TIMEOUT, tx.send(Arc::new(bytes))).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(SendError::PeerClosed(addr)),
            Err(_) => Err(SendError::EnqueueTimeout(addr)),
        }
    }

    /// Послать `bytes` всем подключённым peer'ам (фан-аут). Семантика "broadcast":
    /// используется для self-announce и path-request (мы НЕ знаем кто релей,
    /// шлём всем кто связан). Возвращает количество peer'ов, которым удалось
    /// положить в очередь (через `try_send` — медленные дропаются, не блокируют).
    pub async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let arc = Arc::new(bytes);
        let snapshot: Vec<PeerOutbound> = {
            let map = lock_peers(&self.peers);
            map.values().cloned().collect()
        };
        let mut sent = 0;
        for tx in snapshot {
            if tx.try_send(Arc::clone(&arc)).is_ok() {
                sent += 1;
            } else {
                self.note_drop(None);
            }
        }
        sent
    }

    /// Broadcast всем КРОМЕ `except` peer'а. Используется transport=on relay-логикой:
    /// не отсылать пакет обратно тому, от кого его получили (anti-loop).
    pub async fn broadcast_except(&self, except: SocketAddr, bytes: Vec<u8>) -> usize {
        let arc = Arc::new(bytes);
        let snapshot: Vec<(SocketAddr, PeerOutbound)> = {
            let map = lock_peers(&self.peers);
            map.iter()
                .filter(|(addr, _)| **addr != except)
                .map(|(a, tx)| (*a, tx.clone()))
                .collect()
        };
        let mut sent = 0;
        for (addr, tx) in snapshot {
            if tx.try_send(Arc::clone(&arc)).is_ok() {
                sent += 1;
            } else {
                self.note_drop(Some(addr));
            }
        }
        sent
    }

    /// `F12-BROADCAST-DROP-UNCOUNTED`: отметить отброшенный кадр. `peer` —
    /// адрес, если известен на этом пути (у полного broadcast'а снимок карты
    /// значений, без ключей).
    fn note_drop(&self, peer: Option<SocketAddr>) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        match peer {
            Some(a) => tracing::debug!(peer = %a, "broadcast: очередь пира полна — кадр отброшен"),
            None => tracing::debug!("broadcast: очередь пира полна — кадр отброшен"),
        }
    }

    /// Сколько кадров broadcast'а отброшено на переполненных очередях за всё
    /// время жизни сервера. Монотонно растёт.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Сколько peer'ов сейчас подключено.
    pub fn peer_count(&self) -> usize {
        lock_peers(&self.peers).len()
    }

    /// Сколько входящих соединений отвергнуто потолком [`MAX_TCP_PEERS`].
    pub fn refused_connections(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// Хендл сервера: отдаёт CLI канал событий и [`ServerSender`].
pub struct ServerHandle {
    /// События со всех подключённых peer'ов.
    pub events: mpsc::Receiver<ServerEvent>,
    /// Адрес, на котором сервер слушает.
    pub local_addr: SocketAddr,
    /// Клонируемый sender (через `.sender()`).
    sender: ServerSender,
}

impl ServerHandle {
    /// Получить клонируемый [`ServerSender`] (cheap Arc clone).
    pub fn sender(&self) -> ServerSender {
        self.sender.clone()
    }
}

/// Запустить TCP-сервер: bind + accept-loop в background task.
pub async fn serve(addr: &str, ifac: Option<IfacContext>) -> Result<ServerHandle, ClientError> {
    serve_obfs(addr, ifac, None).await
}

/// [`serve`], wrapped by the node's `w` profile when `obfs` is given. A
/// wrapped listener speaks only the wrapper: a connection becomes a peer —
/// map entry, `PeerConnected` — only after its hello opens, and one that
/// does not open is held in silence (see [`crate::obfs`]).
pub async fn serve_obfs(
    addr: &str,
    ifac: Option<IfacContext>,
    obfs: Option<ServerObfs>,
) -> Result<ServerHandle, ClientError> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, ifac = ifac.is_some(), wrapped = obfs.is_some(), "TCP server listening");

    // SEC: bounded (зеркало CLIENT_EVENTS_CAPACITY tcp_client) — unbounded
    // канал при медленном consumer'е и флуде пакетов рос бы без предела.
    let (events_tx, events_rx) = mpsc::channel::<ServerEvent>(SERVER_EVENTS_CAPACITY);
    let peers: PeerMap = Arc::new(Mutex::new(HashMap::new()));

    let peers_for_accept = Arc::clone(&peers);
    let refused = Arc::new(AtomicU64::new(0));
    let refused_for_accept = Arc::clone(&refused);
    tokio::spawn(async move {
        accept_loop(
            listener,
            events_tx,
            peers_for_accept,
            refused_for_accept,
            ifac,
            obfs,
        )
        .await;
    });

    Ok(ServerHandle {
        events: events_rx,
        local_addr,
        sender: ServerSender {
            peers,
            dropped: Arc::new(AtomicU64::new(0)),
            refused,
        },
    })
}

/// SEC: ёмкость server-event-канала (backpressure: переполнение = drop
/// пакета с warn, не unbounded-рост памяти).
pub const SERVER_EVENTS_CAPACITY: usize = 1024;

async fn accept_loop(
    listener: TcpListener,
    events_tx: mpsc::Sender<ServerEvent>,
    peers: PeerMap,
    refused: Arc<AtomicU64>,
    ifac: Option<IfacContext>,
    obfs: Option<ServerObfs>,
) {
    loop {
        // `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: the event receiver lives in the
        // `ServerHandle`, so its closing is the handle being dropped (a
        // node's `stop()`). Without this arm the loop learned about it only
        // from the next inbound connection: the listener stayed bound and a
        // restart on the same port failed with `AddrInUse`.
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = events_tx.closed() => {
                debug!("server handle dropped — accept loop ends");
                return;
            }
        };
        let (stream, peer_addr) = match accepted {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "TCP accept error, продолжаем");
                continue;
            }
        };
        // `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`. Отказ ДО `set_nodelay` и
        // до всякого выделения: ни задачи, ни очереди на 64 кадра лишнее
        // соединение не получает. `stream` роняется здесь же, то есть FIN
        // уходит сразу, — отказ виден отправителю, а не выглядит зависанием.
        {
            let taken = lock_peers(&peers).len();
            if taken >= MAX_TCP_PEERS {
                let total = refused.fetch_add(1, Ordering::Relaxed) + 1;
                warn!(
                    %peer_addr,
                    taken,
                    cap = MAX_TCP_PEERS,
                    refused_total = total,
                    "TCP: потолок соединений достигнут, входящее отвергнуто"
                );
                drop(stream);
                continue;
            }
        }
        if let Err(e) = stream.set_nodelay(true) {
            warn!(error = %e, "не удалось set_nodelay на incoming");
        }
        info!(%peer_addr, "TCP peer accepted");

        let Some(obfs) = obfs.clone() else {
            if !start_peer(stream, peer_addr, &events_tx, &peers, ifac.clone()) {
                return;
            }
            continue;
        };
        let events = events_tx.clone();
        let peers = Arc::clone(&peers);
        let ifac = ifac.clone();
        tokio::spawn(async move {
            #[cfg(feature = "tls")]
            if obfs.is_tls() {
                let Some((stream, session)) = crate::tls::server_handshake_tls(stream, &obfs).await
                else {
                    return;
                };
                debug!(%peer_addr, "t1 handshake done");
                let conn = spawn_pump_io(stream, session, obfs.params(), Some(peer_addr));
                start_peer(conn, peer_addr, &events, &peers, ifac);
                return;
            }
            let Some((stream, session)) = server_handshake(stream, &obfs).await else {
                return;
            };
            debug!(%peer_addr, "wrapper handshake done");
            let conn = spawn_pump(stream, session, obfs.params());
            start_peer(conn, peer_addr, &events, &peers, ifac);
        });
    }
}

/// Register a connected peer — map entry, `PeerConnected` — and spawn its
/// handler. `false` — the server handle is gone and the accept loop ends.
fn start_peer<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    peer_addr: SocketAddr,
    events_tx: &mpsc::Sender<ServerEvent>,
    peers: &PeerMap,
    ifac: Option<IfacContext>,
) -> bool {
    let (out_tx, out_rx) = mpsc::channel::<Arc<Vec<u8>>>(OUTBOUND_PEER_CAPACITY);
    {
        // A wrapped connection passes the accept-time cap before its
        // handshake, so the cap is checked again where the peer is counted
        // (TASK-203).
        let mut map = lock_peers(peers);
        if map.len() >= MAX_TCP_PEERS {
            warn!(%peer_addr, cap = MAX_TCP_PEERS, "TCP: потолок соединений достигнут после рукопожатия, пир отброшен");
            return true;
        }
        map.insert(peer_addr, out_tx);
    }

    match events_tx.try_send(ServerEvent::PeerConnected { from: peer_addr }) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            if note_events_full() {
                warn!(%peer_addr, "server events full — PeerConnected dropped (дальше по \
                      этой причине молча, счёт — events_dropped_on_full())");
            } else {
                trace!(%peer_addr, "server events full — PeerConnected dropped");
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            lock_peers(peers).remove(&peer_addr);
            return false;
        }
    }

    let events = events_tx.clone();
    let peers_for_handle = Arc::clone(peers);
    let own_entry = lock_peers(peers).get(&peer_addr).map(|tx| tx.downgrade());
    tokio::spawn(async move {
        let exit = handle_peer(stream, peer_addr, events.clone(), out_rx, ifac).await;
        if let Some(own_entry) = own_entry {
            remove_own_entry(&peers_for_handle, peer_addr, &own_entry);
        }
        match exit {
            Err(e) => debug!(%peer_addr, error = %e, "peer connection ended"),
            Ok(()) => debug!(%peer_addr, "peer connection ended"),
        }
        let _ = events.try_send(ServerEvent::PeerDisconnected { from: peer_addr });
    });
    true
}

/// AUDIT-4: drop `peer_addr` from the map only if the entry is still this
/// connection's. A new connection from the same `SocketAddr` (a NAT or proxy
/// reusing the port) replaces the entry; the old connection ending after that
/// must not take the new one's sender with it.
fn remove_own_entry(peers: &PeerMap, peer_addr: SocketAddr, own: &mpsc::WeakSender<Arc<Vec<u8>>>) {
    let mut map = lock_peers(peers);
    let ours = match (map.get(&peer_addr), own.upgrade()) {
        (Some(current), Some(own)) => current.same_channel(&own),
        _ => false,
    };
    if ours {
        map.remove(&peer_addr);
    }
}

/// Один TCP-peer: select! между чтением входящих, отдачей разобранного
/// наверх и per-peer mpsc исходящих.
///
/// `TCP-SERVER-SHARED-EVENT-CHANNEL`: разобранный пакет больше не кладётся
/// в общий канал через `try_send` с дропом при переполнении. Слоты канала —
/// общий ресурс без доли на источник, и при `try_send` их забирал тот, кто
/// успел первым: замер на сцене «шумный + тихий» показывал, что пакеты
/// тихого пира не доходят вовсе.
///
/// Теперь разобранное копится в `pending` этой задачи, а слот заказывается
/// через `reserve()`. Три следствия:
/// - **очередь ожидающих у `reserve()` — FIFO**, то есть освободившийся слот
///   достаётся тому, кто ждёт дольше, а не тому, кто успел первым;
/// - пока `pending` не пуст, сокет НЕ читается ⇒ шумный пир тормозится
///   TCP-окном, а не молчаливым дропом. У эталона тот же исход достигается
///   потоком на интерфейс (`TCPInterface.py:400-420`);
/// - память ограничена как и была: читаем только с пустым `pending`, а
///   `rx_buf` по-прежнему режется [`MAX_PENDING_FRAME`].
///
/// Дедлайн простоя сдвигает и отдача события: пир, чьи пакеты уходят
/// наверх, работает, а не простаивает.
async fn handle_peer<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_addr: SocketAddr,
    events_tx: mpsc::Sender<ServerEvent>,
    mut out_rx: mpsc::Receiver<Arc<Vec<u8>>>,
    ifac: Option<IfacContext>,
) -> Result<(), ClientError> {
    let mut rx_buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut read_chunk = vec![0u8; READ_CHUNK];
    let mut pending: VecDeque<IncomingPacket> = VecDeque::new();
    // `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: дедлайн простоя. Сдвигают его
    // ОБА направления, поэтому пир, который только слушает наши анонсы, живёт
    // так же долго, как говорящий.
    let mut idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;

    loop {
        tokio::select! {
            // Входящий чанк байт от peer'а. Читаем ТОЛЬКО когда разобранное
            // уже отдано наверх — иначе шумный пир копил бы у себя очередь.
            read_res = stream.read(&mut read_chunk), if pending.is_empty() => {
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
                match read_res {
                    Ok(0) => return Err(ClientError::PeerClosed),
                    Ok(n) => {
                        rx_buf.extend_from_slice(&read_chunk[..n]);
                        trace!(%peer_addr, read = n, buf = rx_buf.len(), "server recv chunk");
                        if rx_buf.len() > MAX_PENDING_FRAME {
                            return Err(ClientError::FrameTooLarge { limit: MAX_PENDING_FRAME });
                        }
                        drain_frames(&mut rx_buf, peer_addr, &mut pending, ifac.as_ref());
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            }

            // Слот в общем канале событий. Ожидание здесь — не простой, а
            // очередь: `reserve()` раздаёт освободившиеся слоты в порядке
            // ожидания, и доля тихого пира от шумного больше не зависит.
            permit = events_tx.reserve(), if !pending.is_empty() => {
                let Ok(permit) = permit else {
                    return Err(ClientError::PeerClosed);
                };
                let packet = pending
                    .pop_front()
                    .expect("ветка включена только при непустой очереди");
                permit.send(ServerEvent::Packet {
                    from: peer_addr,
                    packet: Box::new(packet),
                });
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
            }

            // Исходящий per-peer: отправить раму этому peer'у.
            out_res = out_rx.recv() => {
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
                match out_res {
                    Some(raw) => {
                        let framed = hdlc_encode(&apply_outbound(ifac.as_ref(), &raw));
                        // TASK-214: bounded, or a peer that never reads keeps
                        // this task (and its slot) parked here for good.
                        let write = async {
                            stream.write_all(&framed).await?;
                            stream.flush().await
                        };
                        match tokio::time::timeout(PEER_WRITE_TIMEOUT, write).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err(ClientError::Io(e)),
                            Err(_) => {
                                debug!(%peer_addr, timeout = ?PEER_WRITE_TIMEOUT, "peer write timeout");
                                return Err(ClientError::WriteTimeout { after: PEER_WRITE_TIMEOUT });
                            }
                        }
                        trace!(%peer_addr, bytes = framed.len(), "server forwarded outbound");
                    }
                    None => return Ok(()), // sender side dropped (peer removed from map)
                }
            }

            // `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: the `ServerHandle` is gone. The
            // peer map keeps `out_tx` alive, so the branch above never sees
            // `None`, and a peer that only listened stayed connected to a
            // stopped server until `PEER_IDLE_TIMEOUT`.
            () = events_tx.closed() => return Ok(()),

            // Простой в обе стороны. Без этой ветви соединение держалось
            // сколько угодно: замер дал 3000 висящих после 7.5 с молчания,
            // RSS 3.9 → 48 МБ.
            _ = tokio::time::sleep_until(idle_deadline) => {
                debug!(%peer_addr, timeout = ?PEER_IDLE_TIMEOUT, "peer idle timeout");
                return Err(ClientError::IdleTimeout { after: PEER_IDLE_TIMEOUT });
            }
        }
    }
}

/// Извлечь все законченные frames из `rx_buf`, распарсить и сложить в
/// очередь задачи. Наверх они уходят ветвью `reserve()` в [`handle_peer`] —
/// по слоту за раз и в порядке ожидания.
///
/// `TCP-SERVER-SHARED-EVENT-CHANNEL`: раньше отсюда шёл `try_send` с
/// молчаливым дропом при переполнении, то есть один шумный пир вытеснял
/// пакеты остальных.
fn drain_frames(
    rx_buf: &mut Vec<u8>,
    peer_addr: SocketAddr,
    pending: &mut VecDeque<IncomingPacket>,
    ifac: Option<&IfacContext>,
) {
    pending.extend(crate::tcp_client::parse_frames(
        rx_buf,
        Some(peer_addr),
        ifac,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:4242".parse().unwrap()
    }

    /// AUDIT-4: the old connection's cleanup leaves the newer connection from
    /// the same address in the map.
    #[test]
    fn an_old_connection_does_not_remove_the_new_one_from_the_same_address() {
        let peers: PeerMap = Arc::default();
        let (old_tx, _old_rx) = mpsc::channel::<Arc<Vec<u8>>>(1);
        let old_weak = old_tx.downgrade();
        lock_peers(&peers).insert(addr(), old_tx);
        let (new_tx, _new_rx) = mpsc::channel::<Arc<Vec<u8>>>(1);
        lock_peers(&peers).insert(addr(), new_tx.clone());

        remove_own_entry(&peers, addr(), &old_weak);
        let map = lock_peers(&peers);
        assert!(map.get(&addr()).is_some_and(|tx| tx.same_channel(&new_tx)));
    }

    /// The connection's own entry still goes when it ends.
    #[test]
    fn a_connection_removes_its_own_entry() {
        let peers: PeerMap = Arc::default();
        let (tx, _rx) = mpsc::channel::<Arc<Vec<u8>>>(1);
        let weak = tx.downgrade();
        lock_peers(&peers).insert(addr(), tx);
        remove_own_entry(&peers, addr(), &weak);
        assert!(lock_peers(&peers).is_empty());
    }
}
