//! TCP-транспорт с HDLC-кадрированием поверх tokio.
//!
//! - `tcp_client` — наш узел подключается к удалённому серверу (rnsd или другой Min-инстанс).
//! - `tcp_server` (Шаг 3a) — наш узел сам слушает входящие TCP-подключения,
//!   позволяя peer-to-peer без rnsd.

pub mod auto_iface;
pub mod tcp_client;
pub mod tcp_server;
pub mod transport;

pub use tcp_client::{
    connect_persistent, send_announce, ClientError, ClientEvent, IncomingPacket,
    TcpAnnounceClient, TcpClientHandle, TcpClientSender, TcpClientSendError,
};
pub use tcp_server::{serve, SendError, ServerEvent, ServerHandle, ServerSender};
pub use transport::{Transport, TransportAddr, TransportEvent};
