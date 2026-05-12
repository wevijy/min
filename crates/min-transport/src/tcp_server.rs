//! TCP-сервер с HDLC-кадрированием. Listen-сторона peer-to-peer Min.
//!
//! Reference RNS `TCPServerInterface`: один listener, каждый incoming TCP — это
//! отдельный «interface». Мы реализуем минимум для Шага 3a:
//! - accept loop на `tokio::net::TcpListener`,
//! - per-connection task: HDLC-парсинг входящих + broadcast исходящих,
//! - `mpsc` наверх для inbound пакетов, `broadcast` вниз для исходящих.
//!
//! Forwarding **между** подключёнными peer'ами (relay) НЕ делается на 3a.
//! Сервер только принимает входящие для себя и рассылает свои исходящие
//! (announce, data, link-пакеты, которые ему передаст CLI) на всех клиентов.
//! Полноценный transport-relay — Шаг 3e (`transport-mode = on`).
//!
//! Wire-формат HDLC и парсинг пакетов идентичны `tcp_client.rs`.

use std::net::SocketAddr;
use std::sync::Arc;

use min_packet::{
    hdlc_decode_frame, hdlc_encode, split_hdlc_frames, AnnouncePacket, DataPacket, LinkProof,
    PathRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, trace, warn};

use crate::tcp_client::{try_parse_packet, ClientError, IncomingPacket};

/// Размер read-chunk при чтении с peer-сокета.
const READ_CHUNK: usize = 8192;
/// Защита от malicious peer — frame без FLAG.
const MAX_PENDING_FRAME: usize = 64 * 1024;
/// Глубина broadcast-канала исходящих. Если CLI шлёт быстрее, чем медленный peer
/// успевает, медленный получит `RecvError::Lagged` и пропустит лаг (это OK для
/// announce — повторится в следующем цикле).
const OUTBOUND_BROADCAST_CAPACITY: usize = 64;

/// Сообщение, приходящее из server-loop'а наверх в CLI.
///
/// `Packet` варианты обёрнут в `Box`, потому что `IncomingPacket` крупный
/// (содержит `AnnouncePacket` ~240 байт), а PeerConnected/Disconnected — маленькие.
#[derive(Debug)]
pub enum ServerEvent {
    /// Новый peer подключился. CLI может (или нет) отправить ему greeting через
    /// `ServerHandle::outbound`.
    PeerConnected { from: SocketAddr },
    /// Peer закрыл соединение или мы получили ошибку.
    PeerDisconnected { from: SocketAddr },
    /// Распарсенный пакет от конкретного peer'а.
    Packet {
        from: SocketAddr,
        packet: Box<IncomingPacket>,
    },
}

/// Хендл сервера: отдаёт CLI канал событий и broadcast-передатчик исходящих.
/// Server-задача (accept loop) уже запущена в `tokio::spawn`.
pub struct ServerHandle {
    /// События со всех подключённых peer'ов.
    pub events: mpsc::UnboundedReceiver<ServerEvent>,
    /// Broadcast: всё, что отправишь сюда, поедет на всех текущих peer'ов
    /// в виде HDLC-кадра.
    pub outbound: broadcast::Sender<Arc<Vec<u8>>>,
    /// Адрес, на котором сервер слушает.
    pub local_addr: SocketAddr,
}

impl ServerHandle {
    /// Отправить announce-пакет всем подключённым peer'ам.
    pub fn broadcast_announce(&self, packet: &AnnouncePacket) -> usize {
        self.broadcast_raw(packet.to_bytes())
    }

    /// Отправить data-пакет всем подключённым peer'ам.
    pub fn broadcast_data(&self, packet: &DataPacket) -> usize {
        self.broadcast_raw(packet.to_bytes())
    }

    /// Отправить LRPROOF всем подключённым peer'ам.
    ///
    /// ⚠️ 3b limit: рассылка идёт всем peer'ам, потому что `broadcast::Sender`
    /// не таргетит конкретного. Initiator (по link_id == свой) принимает LP,
    /// остальные peer'ы видят чужой link_id и игнорируют. Это утечка metadata
    /// (Charlie узнаёт что Alice ответила Bob'у) — закрывается в 3e
    /// (per-peer mpsc вместо broadcast).
    pub fn broadcast_link_proof(&self, packet: &LinkProof) -> usize {
        self.broadcast_raw(packet.to_bytes())
    }

    /// Отправить PATH_REQUEST всем подключённым peer'ам. Используется CLI-отправителем,
    /// который не знает напрямую адрес relay — broadcast по уже открытым соединениям.
    pub fn broadcast_path_request(&self, packet: &PathRequest) -> usize {
        self.broadcast_raw(packet.to_bytes())
    }

    fn broadcast_raw(&self, raw: Vec<u8>) -> usize {
        self.outbound.send(Arc::new(raw)).unwrap_or_default()
    }
}

/// Запустить TCP-сервер: bind + accept-loop в background task.
pub async fn serve(addr: &str) -> Result<ServerHandle, ClientError> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "TCP server listening");

    let (events_tx, events_rx) = mpsc::unbounded_channel::<ServerEvent>();
    let (outbound_tx, _) = broadcast::channel::<Arc<Vec<u8>>>(OUTBOUND_BROADCAST_CAPACITY);

    let outbound_for_loop = outbound_tx.clone();
    tokio::spawn(async move {
        accept_loop(listener, events_tx, outbound_for_loop).await;
    });

    Ok(ServerHandle {
        events: events_rx,
        outbound: outbound_tx,
        local_addr,
    })
}

async fn accept_loop(
    listener: TcpListener,
    events_tx: mpsc::UnboundedSender<ServerEvent>,
    outbound_tx: broadcast::Sender<Arc<Vec<u8>>>,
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

        // Уведомляем CLI о новом peer'е до старта обмена — даёт shot at greeting.
        if events_tx
            .send(ServerEvent::PeerConnected { from: peer_addr })
            .is_err()
        {
            // CLI закрыл receiver — выходим.
            return;
        }

        let events = events_tx.clone();
        let outbound_rx = outbound_tx.subscribe();
        tokio::spawn(async move {
            let exit = handle_peer(stream, peer_addr, events.clone(), outbound_rx).await;
            match exit {
                Err(e) => debug!(%peer_addr, error = %e, "peer connection ended"),
                Ok(()) => debug!(%peer_addr, "peer connection ended"),
            }
            let _ = events.send(ServerEvent::PeerDisconnected { from: peer_addr });
        });
    }
}

/// Один TCP-peer: select! между чтением входящих и рассылкой исходящих.
async fn handle_peer(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    events_tx: mpsc::UnboundedSender<ServerEvent>,
    mut outbound_rx: broadcast::Receiver<Arc<Vec<u8>>>,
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
                        drain_frames(&mut rx_buf, peer_addr, &events_tx)?;
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            }

            // Исходящий broadcast от CLI: отправить раму этому peer'у.
            out_res = outbound_rx.recv() => {
                match out_res {
                    Ok(raw) => {
                        let framed = hdlc_encode(&raw);
                        if let Err(e) = stream.write_all(&framed).await {
                            return Err(ClientError::Io(e));
                        }
                        if let Err(e) = stream.flush().await {
                            return Err(ClientError::Io(e));
                        }
                        trace!(%peer_addr, bytes = framed.len(), "server forwarded outbound");
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!(%peer_addr, skipped = n, "broadcast lagged, slow peer");
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
    }
}

/// Извлечь все законченные frames из `rx_buf`, распарсить и отправить наверх.
fn drain_frames(
    rx_buf: &mut Vec<u8>,
    peer_addr: SocketAddr,
    events_tx: &mpsc::UnboundedSender<ServerEvent>,
) -> Result<(), ClientError> {
    let frames: Vec<Vec<u8>> = split_hdlc_frames(rx_buf)
        .into_iter()
        .map(|f| f.to_vec())
        .collect();
    if frames.is_empty() {
        return Ok(());
    }

    let last_flag = rx_buf
        .iter()
        .rposition(|&b| b == min_packet::hdlc::FLAG)
        .expect("при наличии frames должен быть хотя бы один FLAG");
    rx_buf.drain(..=last_flag);

    for frame in frames {
        let raw = match hdlc_decode_frame(&frame) {
            Ok(b) => b,
            Err(e) => {
                warn!(%peer_addr, error = %e, "битый HDLC frame, пропускаем");
                continue;
            }
        };
        if let Some(packet) = try_parse_packet(&raw) {
            if events_tx
                .send(ServerEvent::Packet {
                    from: peer_addr,
                    packet: Box::new(packet),
                })
                .is_err()
            {
                // CLI закрыл receiver — сворачиваемся.
                return Err(ClientError::PeerClosed);
            }
        } else {
            trace!(%peer_addr, "неизвестный тип пакета, пропускаем");
        }
    }
    Ok(())
}
