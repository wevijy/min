//! Persistent TCP-клиент с HDLC framing'ом для обмена Reticulum announce-пакетами.

use std::time::Duration;

use min_packet::{
    hdlc_decode_frame, hdlc_encode, split_hdlc_frames, AnnouncePacket, AnnounceParseError,
    DataPacket, HdlcError, LinkProof, LinkRequest, PacketDestinationType, PacketFlags, PacketType,
    PathRequest,
};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, trace, warn};

/// Размер буфера приёма за один read. 8192 — компромисс между латентностью и аллокациями.
const READ_CHUNK: usize = 8192;
/// Максимальный размер незавершённого frame в буфере. Защита от malicious peer,
/// который шлёт мегабайты без FLAG. 64 KiB достаточно для любого валидного Reticulum-пакета.
const MAX_PENDING_FRAME: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HDLC framing error: {0}")]
    Hdlc(#[from] HdlcError),
    #[error("announce parse error: {0}")]
    Parse(#[from] AnnounceParseError),
    #[error("peer закрыл соединение")]
    PeerClosed,
    #[error("буфер frame превысил {limit} байт, peer возможно malicious")]
    FrameTooLarge { limit: usize },
}

/// Persistent клиент: устанавливает TCP, держит соединение, шлёт исходящие announce,
/// принимает входящие до явного `close()` или закрытия peer'ом.
pub struct TcpAnnounceClient {
    stream: TcpStream,
    rx_buf: Vec<u8>,
}

impl TcpAnnounceClient {
    /// Подключиться к `addr` (например `127.0.0.1:4242`).
    pub async fn connect(addr: &str) -> Result<Self, ClientError> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        debug!(addr, "TCP connected");
        Ok(Self {
            stream,
            rx_buf: Vec::with_capacity(READ_CHUNK),
        })
    }

    /// Отправить announce-пакет. Сериализуется, оборачивается HDLC, пишется в сокет.
    pub async fn send_announce(&mut self, packet: &AnnouncePacket) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить data-пакет (зашифрованный envelope внутри).
    pub async fn send_data(&mut self, packet: &DataPacket) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить LINK_REQUEST (initiator side).
    pub async fn send_link_request(&mut self, packet: &LinkRequest) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить LRPROOF (responder side).
    pub async fn send_link_proof(&mut self, packet: &LinkProof) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Отправить PATH_REQUEST (PLAIN-data к фиксированному `rnstransport.path.request` адресу).
    pub async fn send_path_request(&mut self, packet: &PathRequest) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    async fn send_raw(&mut self, raw: &[u8]) -> Result<(), ClientError> {
        let framed = hdlc_encode(raw);
        trace!(packet_bytes = raw.len(), framed_bytes = framed.len(), "sending packet");
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Прочитать один входящий announce. Не-announce frame'ы пропускаются.
    pub async fn recv_announce(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<AnnouncePacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            while let Some(pkt) = self.try_extract_packet()? {
                if let IncomingPacket::Announce(a) = pkt {
                    return Ok(Some(a));
                }
                // Data — пропускаем для этого метода.
            }

            if self.rx_buf.len() > MAX_PENDING_FRAME {
                return Err(ClientError::FrameTooLarge {
                    limit: MAX_PENDING_FRAME,
                });
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;

            let mut chunk = vec![0u8; READ_CHUNK];
            let read_fut = self.stream.read(&mut chunk);
            let res = tokio::time::timeout(remaining, read_fut).await;
            match res {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => return Err(ClientError::PeerClosed),
                Ok(Ok(n)) => {
                    self.rx_buf.extend_from_slice(&chunk[..n]);
                    trace!(read = n, buf = self.rx_buf.len(), "recv chunk");
                }
                Ok(Err(e)) => return Err(ClientError::Io(e)),
            }
        }
    }

    /// Прочитать **любой** входящий пакет (Announce или Data).
    pub async fn recv_packet(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<IncomingPacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(pkt) = self.try_extract_packet()? {
                return Ok(Some(pkt));
            }

            if self.rx_buf.len() > MAX_PENDING_FRAME {
                return Err(ClientError::FrameTooLarge { limit: MAX_PENDING_FRAME });
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;

            let mut chunk = vec![0u8; READ_CHUNK];
            let read_fut = self.stream.read(&mut chunk);
            match tokio::time::timeout(remaining, read_fut).await {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => return Err(ClientError::PeerClosed),
                Ok(Ok(n)) => self.rx_buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(ClientError::Io(e)),
            }
        }
    }

    /// Корректно закрыть соединение (half-close write side).
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.stream.shutdown().await?;
        Ok(())
    }

    /// Попытаться выделить и распарсить один пакет (Announce или Data) из буфера.
    fn try_extract_packet(&mut self) -> Result<Option<IncomingPacket>, ClientError> {
        let frames: Vec<Vec<u8>> = split_hdlc_frames(&self.rx_buf)
            .into_iter()
            .map(|f| f.to_vec())
            .collect();
        if frames.is_empty() {
            return Ok(None);
        }

        // Сдвинуть курсор за последний FLAG — всё до него уже выделено как frames.
        let last_flag = self
            .rx_buf
            .iter()
            .rposition(|&b| b == min_packet::hdlc::FLAG)
            .expect("при наличии frames должен быть хотя бы один FLAG");
        let consumed = last_flag + 1;
        self.rx_buf.drain(..consumed);

        for frame in frames {
            let raw = match hdlc_decode_frame(&frame) {
                Ok(b) => b,
                Err(e) => {
                    warn!(error = %e, "битый HDLC frame, пропускаем");
                    continue;
                }
            };
            if let Some(p) = try_parse_packet(&raw) {
                return Ok(Some(p));
            }
            trace!("неизвестный тип пакета, пропускаем");
        }
        Ok(None)
    }
}

#[derive(Debug)]
pub enum IncomingPacket {
    Announce(AnnouncePacket),
    Data(DataPacket),
    LinkRequest(LinkRequest),
    LinkProof(LinkProof),
    PathRequest(PathRequest),
    Proof(min_packet::ProofPacket),
}

/// Попытаться распарсить wire-байты как один из известных пакет-типов.
///
/// Dispatch'ит по байту `flags` (packet_type + destination_type), а затем
/// делегирует конкретному парсеру. Это быстрее и устойчивее, чем
/// каскад "пробуем парсер за парсером" (избегаем TooShort / mismatch'ей).
pub fn try_parse_packet(raw: &[u8]) -> Option<IncomingPacket> {
    if raw.is_empty() {
        return None;
    }
    let flags = PacketFlags::unpack(raw[0]);
    match (flags.packet_type, flags.destination_type) {
        (PacketType::Announce, PacketDestinationType::Single) => match AnnouncePacket::from_bytes(raw) {
            Ok(a) => Some(IncomingPacket::Announce(a)),
            Err(e) => {
                warn!(error = %e, "Announce parse failed");
                None
            }
        },
        (PacketType::Data, PacketDestinationType::Plain) => match PathRequest::from_bytes(raw) {
            Ok(p) => Some(IncomingPacket::PathRequest(p)),
            Err(e) => {
                warn!(error = %e, "PathRequest parse failed");
                None
            }
        },
        (PacketType::Data, _) => match DataPacket::from_bytes(raw) {
            Ok(d) => Some(IncomingPacket::Data(d)),
            Err(e) => {
                warn!(error = %e, "Data parse failed");
                None
            }
        },
        (PacketType::LinkRequest, PacketDestinationType::Single) => {
            match LinkRequest::from_bytes(raw) {
                Ok(lr) => Some(IncomingPacket::LinkRequest(lr)),
                Err(e) => {
                    warn!(error = %e, "LinkRequest parse failed");
                    None
                }
            }
        }
        (PacketType::Proof, PacketDestinationType::Link) => match LinkProof::from_bytes(raw) {
            Ok(lp) => Some(IncomingPacket::LinkProof(lp)),
            Err(e) => {
                warn!(error = %e, "LinkProof parse failed");
                None
            }
        },
        (PacketType::Proof, PacketDestinationType::Single) => {
            match min_packet::ProofPacket::from_bytes(raw) {
                Ok(p) => Some(IncomingPacket::Proof(p)),
                Err(e) => {
                    warn!(error = %e, "ProofPacket parse failed");
                    None
                }
            }
        }
        (pt, dt) => {
            trace!(?pt, ?dt, "пакет неизвестного типа, пропускаем");
            None
        }
    }
}

/// Удобный one-shot: подключиться, отправить один announce, корректно закрыть.
pub async fn send_announce(addr: &str, packet: &AnnouncePacket) -> Result<(), ClientError> {
    let mut client = TcpAnnounceClient::connect(addr).await?;
    client.send_announce(packet).await?;
    client.close().await?;
    Ok(())
}
