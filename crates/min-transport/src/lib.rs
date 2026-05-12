//! TCP-транспорт с HDLC-кадрированием поверх tokio.
//!
//! Шаг 1c покрывает только TCPClientInterface — наш узел подключается к серверу
//! (reference rnsd, в будущем — наш собственный transport-узел) и обменивается
//! announce-пакетами. Сервер пока не реализуем (Шаг 3 / Слой 2 защиты).

pub mod tcp_client;

pub use tcp_client::{send_announce, ClientError, IncomingPacket, TcpAnnounceClient};
