// SPDX-License-Identifier: Apache-2.0
//! TCP-транспорт с HDLC-кадрированием поверх tokio.
//!
//! - `tcp_client` — наш узел подключается к удалённому серверу (rnsd или другой Min-инстанс).
//! - `tcp_server` (Шаг 3a) — наш узел сам слушает входящие TCP-подключения,
//!   позволяя peer-to-peer без rnsd.

pub mod auto_iface;
pub mod ble;
#[cfg(feature = "tls")]
mod http_decoy;
pub mod ifac;
pub(crate) mod iface;
pub(crate) mod multi;
pub mod obfs;
pub mod preauth_frag;
pub mod preauth_guard;
pub mod tcp_client;
pub mod tcp_server;
#[cfg(feature = "tls")]
pub mod tls;
pub mod tls_client;
pub mod transport;

/// `BLE-MOCK-PAIR-IN-PRODUCTION-BUILD`: мок-пара только под `test-support`
/// (см. докблок `ble::mock`-объявления).
#[cfg(any(test, feature = "test-support"))]
pub use ble::{mock_ble_pair, mock_ble_pair_with_mtu, MockBlePair, MOCK_PEER_A, MOCK_PEER_B};
pub use ble::{
    start_ble_transport, BleInbound, BleOutbound, BleRadioPort, BleTransportHandle,
    DEFAULT_BLE_MTU, MAX_BLE_MTU, MAX_BLE_PEERS, MIN_BLE_MTU,
};
pub use ifac::{
    apply_inbound, apply_outbound, derive_ifac_key, foreign_segment_frames_dropped,
    foreign_segment_frames_spoken, has_ifac_wrapped_bit, unwrap_inbound, wrap_outbound,
    IfacContext, IFAC_MAX_FRAME_LEN, IFAC_SALT, IFAC_WRAPPED_BIT,
};
pub use iface::Iface;
pub use multi::{MultiTransport, TunnelTable};
pub use obfs::{ClientObfs, ObfsParams, ServerObfs, TlsTarget, WrapperError};
pub use tcp_client::{
    connect_persistent, connect_supervised, connect_supervised_obfs, note_parse_failure,
    parse_failures, parse_failures_spoken, send_announce, try_parse_packet, ClientError,
    ClientEvent, IncomingPacket, ParseFailure, TcpAnnounceClient, TcpClientHandle,
    TcpClientSendError, TcpClientSender, PARSE_FAILURE_KINDS, PREAUTH_FRAG_MARKER,
};
pub use tcp_server::{
    events_dropped_on_full, events_dropped_spoken, serve, serve_obfs, SendError, ServerEvent,
    ServerHandle, ServerSender, MAX_TCP_PEERS, PEER_IDLE_TIMEOUT, PEER_WRITE_TIMEOUT,
};
pub use tls_client::{install_tls_connector, TlsConnector, TlsEngine};
pub use transport::{Transport, TransportAddr, TransportEvent, SEND_ENQUEUE_TIMEOUT};
