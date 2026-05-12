//! Persistent TCP-клиент с HDLC framing'ом для обмена Reticulum announce-пакетами.

use std::time::Duration;

use min_packet::{
    hdlc_decode_frame, hdlc_encode, split_hdlc_frames, AnnouncePacket, AnnounceParseError,
    HdlcError,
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
        let raw = packet.to_bytes();
        let framed = hdlc_encode(&raw);
        trace!(packet_bytes = raw.len(), framed_bytes = framed.len(), "sending announce");
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Прочитать один входящий announce. Блокируется до получения целого frame
    /// или `timeout`. Возвращает `Ok(None)` при таймауте без peer-closed.
    pub async fn recv_announce(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<AnnouncePacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Попробовать выделить frame из текущего буфера.
            if let Some(packet) = self.try_extract_announce()? {
                return Ok(Some(packet));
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

    /// Корректно закрыть соединение (half-close write side).
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.stream.shutdown().await?;
        Ok(())
    }

    /// Попытаться выделить и распарсить один announce из накопленного буфера.
    ///
    /// Если найден завершённый HDLC-frame, который декодируется в announce-пакет —
    /// удаляет его из буфера и возвращает. Если frame не announce — пропускает
    /// (например, входящие DATA-пакеты от rnsd, которых мы пока не понимаем).
    fn try_extract_announce(&mut self) -> Result<Option<AnnouncePacket>, ClientError> {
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
            match AnnouncePacket::from_bytes(&raw) {
                Ok(packet) => return Ok(Some(packet)),
                Err(AnnounceParseError::UnsupportedFlags(flags)) => {
                    trace!(flags = format!("0x{:02x}", flags), "не announce, пропускаем");
                }
                Err(e) => {
                    warn!(error = %e, "не парсится как announce, пропускаем");
                }
            }
        }
        Ok(None)
    }
}

/// Удобный one-shot: подключиться, отправить один announce, корректно закрыть.
pub async fn send_announce(addr: &str, packet: &AnnouncePacket) -> Result<(), ClientError> {
    let mut client = TcpAnnounceClient::connect(addr).await?;
    client.send_announce(packet).await?;
    client.close().await?;
    Ok(())
}
