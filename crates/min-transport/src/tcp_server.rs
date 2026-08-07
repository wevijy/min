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

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use min_packet::{
    drain_hdlc_frames, hdlc_decode_frame, hdlc_encode, AnnouncePacket, DataPacket, LinkProof,
    PathRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use crate::ifac::{apply_inbound, apply_outbound, IfacContext};
use crate::tcp_client::{try_parse_packet, ClientError, IncomingPacket};
use crate::transport::SEND_ENQUEUE_TIMEOUT;

/// Размер read-chunk при чтении с peer-сокета.
const READ_CHUNK: usize = 8192;
/// Защита от malicious peer — frame без FLAG.
const MAX_PENDING_FRAME: usize = 64 * 1024;
/// Глубина mpsc-канала на одного peer'а. Если CLI шлёт быстрее, чем медленный peer
/// успевает — `send().await` блокирует CLI (backpressure). Симметрично
/// `auto_iface::start_discovery` (64).
const OUTBOUND_PEER_CAPACITY: usize = 64;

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
    #[error("outbound queue for {0} full for {}s (peer not reading)", SEND_ENQUEUE_TIMEOUT.as_secs())]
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

    /// Удобный shortcut для self-announce — broadcast на всех.
    pub async fn broadcast_announce(&self, packet: &AnnouncePacket) -> usize {
        self.sender.broadcast(packet.to_bytes()).await
    }

    /// Удобный shortcut для path-request — broadcast (не знаем кто relay).
    pub async fn broadcast_path_request(&self, packet: &PathRequest) -> usize {
        self.sender.broadcast(packet.to_bytes()).await
    }

    /// Послать data-пакет ОДНОМУ peer'у. Используется в transport=on relay-логике (Task #35).
    pub async fn send_data_to(
        &self,
        addr: SocketAddr,
        packet: &DataPacket,
    ) -> Result<(), SendError> {
        self.sender.send_to_peer(addr, packet.to_bytes()).await
    }

    /// Послать LinkProof автору LinkRequest (точечная доставка).
    /// Закрывает 3b known limit — раньше LP broadcast'ился всем.
    pub async fn send_link_proof_to(
        &self,
        addr: SocketAddr,
        packet: &LinkProof,
    ) -> Result<(), SendError> {
        self.sender.send_to_peer(addr, packet.to_bytes()).await
    }
}

/// Запустить TCP-сервер: bind + accept-loop в background task.
pub async fn serve(addr: &str, ifac: Option<IfacContext>) -> Result<ServerHandle, ClientError> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, ifac = ifac.is_some(), "TCP server listening");

    // SEC: bounded (зеркало CLIENT_EVENTS_CAPACITY tcp_client) — unbounded
    // канал при медленном consumer'е и флуде пакетов рос бы без предела.
    let (events_tx, events_rx) = mpsc::channel::<ServerEvent>(SERVER_EVENTS_CAPACITY);
    let peers: PeerMap = Arc::new(Mutex::new(HashMap::new()));

    let peers_for_accept = Arc::clone(&peers);
    tokio::spawn(async move {
        accept_loop(listener, events_tx, peers_for_accept, ifac).await;
    });

    Ok(ServerHandle {
        events: events_rx,
        local_addr,
        sender: ServerSender {
            peers,
            dropped: Arc::new(AtomicU64::new(0)),
        },
    })
}

/// SEC: ёмкость server-event-канала (backpressure: переполнение = drop
/// пакета с warn, не unbounded-рост памяти).
const SERVER_EVENTS_CAPACITY: usize = 1024;

async fn accept_loop(
    listener: TcpListener,
    events_tx: mpsc::Sender<ServerEvent>,
    peers: PeerMap,
    ifac: Option<IfacContext>,
) {
    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "TCP accept error, продолжаем");
                continue;
            }
        };
        if let Err(e) = stream.set_nodelay(true) {
            warn!(error = %e, "не удалось set_nodelay на incoming");
        }
        info!(%peer_addr, "TCP peer accepted");

        let (out_tx, out_rx) = mpsc::channel::<Arc<Vec<u8>>>(OUTBOUND_PEER_CAPACITY);
        lock_peers(&peers).insert(peer_addr, out_tx);

        match events_tx.try_send(ServerEvent::PeerConnected { from: peer_addr }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!(%peer_addr, "server events full — PeerConnected dropped");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return,
        }

        let events = events_tx.clone();
        let peers_for_handle = Arc::clone(&peers);
        let ifac_for_peer = ifac.clone();
        tokio::spawn(async move {
            let exit = handle_peer(stream, peer_addr, events.clone(), out_rx, ifac_for_peer).await;
            lock_peers(&peers_for_handle).remove(&peer_addr);
            match exit {
                Err(e) => debug!(%peer_addr, error = %e, "peer connection ended"),
                Ok(()) => debug!(%peer_addr, "peer connection ended"),
            }
            let _ = events.try_send(ServerEvent::PeerDisconnected { from: peer_addr });
        });
    }
}

/// Один TCP-peer: select! между чтением входящих и per-peer mpsc исходящих.
async fn handle_peer(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    events_tx: mpsc::Sender<ServerEvent>,
    mut out_rx: mpsc::Receiver<Arc<Vec<u8>>>,
    ifac: Option<IfacContext>,
) -> Result<(), ClientError> {
    let mut rx_buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut read_chunk = vec![0u8; READ_CHUNK];

    loop {
        tokio::select! {
            // Входящий чанк байт от peer'а.
            read_res = stream.read(&mut read_chunk) => {
                match read_res {
                    Ok(0) => return Err(ClientError::PeerClosed),
                    Ok(n) => {
                        rx_buf.extend_from_slice(&read_chunk[..n]);
                        trace!(%peer_addr, read = n, buf = rx_buf.len(), "server recv chunk");
                        if rx_buf.len() > MAX_PENDING_FRAME {
                            return Err(ClientError::FrameTooLarge { limit: MAX_PENDING_FRAME });
                        }
                        drain_frames(&mut rx_buf, peer_addr, &events_tx, ifac.as_ref())?;
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            }

            // Исходящий per-peer: отправить раму этому peer'у.
            out_res = out_rx.recv() => {
                match out_res {
                    Some(raw) => {
                        let framed = hdlc_encode(&apply_outbound(ifac.as_ref(), &raw));
                        if let Err(e) = stream.write_all(&framed).await {
                            return Err(ClientError::Io(e));
                        }
                        if let Err(e) = stream.flush().await {
                            return Err(ClientError::Io(e));
                        }
                        trace!(%peer_addr, bytes = framed.len(), "server forwarded outbound");
                    }
                    None => return Ok(()), // sender side dropped (peer removed from map)
                }
            }
        }
    }
}

/// Извлечь все законченные frames из `rx_buf`, распарсить и отправить наверх.
fn drain_frames(
    rx_buf: &mut Vec<u8>,
    peer_addr: SocketAddr,
    events_tx: &mpsc::Sender<ServerEvent>,
    ifac: Option<&IfacContext>,
) -> Result<(), ClientError> {
    let frames = drain_hdlc_frames(rx_buf);
    if frames.is_empty() {
        return Ok(());
    }

    for frame in frames {
        let decoded = match hdlc_decode_frame(&frame) {
            Ok(b) => b,
            Err(e) => {
                warn!(%peer_addr, error = %e, "битый HDLC frame, пропускаем");
                continue;
            }
        };
        // IFAC: снять обёртку (None ⇒ чужой сегмент/forged/non-IFAC → drop).
        let raw = match apply_inbound(ifac, decoded) {
            Some(r) => r,
            None => {
                trace!(%peer_addr, "IFAC reject (не наш сегмент), пропускаем");
                continue;
            }
        };
        if let Some(packet) = try_parse_packet(&raw) {
            match events_tx.try_send(ServerEvent::Packet {
                from: peer_addr,
                packet: Box::new(packet),
            }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Backpressure: дропаем пакет (RNS best-effort датаграмма;
                    // альтернатива — unbounded-память под флудом).
                    warn!(%peer_addr, "server events full — packet dropped");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(ClientError::PeerClosed);
                }
            }
        } else {
            trace!(%peer_addr, "неизвестный тип пакета, пропускаем");
        }
    }
    Ok(())
}
