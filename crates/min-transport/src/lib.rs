//! TCP-транспорт с HDLC-кадрированием поверх tokio.
//!
//! - `tcp_client` — наш узел подключается к удалённому серверу (rnsd или другой Min-инстанс).
//! - `tcp_server` (Шаг 3a) — наш узел сам слушает входящие TCP-подключения,
//!   позволяя peer-to-peer без rnsd.

pub mod auto_iface;
pub mod ble;
pub mod ifac;
pub mod iface;
pub mod multi;
pub mod preauth_frag;
pub mod preauth_guard;
pub mod tcp_client;
pub mod tcp_server;
pub mod transport;

pub use ble::{
    mock_ble_pair, mock_ble_pair_with_mtu, start_ble_transport, BleInbound, BleOutbound,
    BleRadioPort, BleTransportHandle, MockBlePair, DEFAULT_BLE_MTU, MOCK_PEER_A, MOCK_PEER_B,
};
pub use ifac::{
    apply_inbound, apply_outbound, derive_ifac_key, foreign_segment_frames_dropped,
    foreign_segment_frames_spoken, has_ifac_wrapped_bit, unwrap_inbound, wrap_outbound,
    IfacContext, IFAC_SALT, IFAC_WRAPPED_BIT,
};
pub use iface::Iface;
pub use multi::{MultiTransport, TunnelTable};
pub use tcp_client::{
    connect_persistent, send_announce, ClientError, ClientEvent, IncomingPacket, TcpAnnounceClient,
    TcpClientHandle, TcpClientSendError, TcpClientSender, PREAUTH_FRAG_MARKER,
};
pub use tcp_server::{serve, SendError, ServerEvent, ServerHandle, ServerSender};
pub use transport::{Transport, TransportAddr, TransportEvent, SEND_ENQUEUE_TIMEOUT};
