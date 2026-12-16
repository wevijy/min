// SPDX-License-Identifier: Apache-2.0
//! TCP transport with HDLC framing on top of tokio.
//!
//! - `tcp_client` — our node connects to a remote server (rnsd or another Min instance).
//! - `tcp_server` (Step 3a) — our node itself listens for incoming TCP connections,
//!   allowing peer-to-peer operation without rnsd.

#![warn(missing_docs)]

pub mod auto_iface;
pub mod ble;
#[cfg(feature = "tls")]
mod http_decoy;
pub mod ifac;
pub(crate) mod iface;
pub mod interface_kind;
pub mod lanes;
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

/// `BLE-MOCK-PAIR-IN-PRODUCTION-BUILD`: mock pair only under `test-support`
/// (see the doc block of the `ble::mock` declaration).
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
pub use interface_kind::{InterfaceKind, InterfaceSet};
pub use lanes::Lane;
pub use multi::{Applied, IfaceSwitch, MultiTransport, TransportGone};
pub use obfs::{ClientObfs, ObfsParams, ServerObfs, TlsTarget, WrapperError};
pub use tcp_client::{
    connect_persistent, connect_supervised, connect_supervised_obfs, connect_supervised_profiles,
    note_parse_failure, parse_failures, parse_failures_spoken, send_announce, try_parse_packet,
    ClientError, ClientEvent, ClientProfile, IncomingPacket, OpenConnection, ParseFailure,
    TcpAnnounceClient, TcpClientHandle, TcpClientSendError, TcpClientSender, WorkingProfile,
    PARSE_FAILURE_KINDS, PREAUTH_FRAG_MARKER,
};
pub use tcp_server::{
    events_dropped_on_full, events_dropped_spoken, serve, serve_obfs, SendError, ServerEvent,
    ServerHandle, ServerSender, MAX_TCP_PEERS, MAX_TCP_PEERS_PER_IP, PEER_IDLE_TIMEOUT,
    PEER_WRITE_TIMEOUT,
};
pub use tls_client::{install_tls_connector, TlsConnector, TlsEngine, PQ_TLS_GROUP};
pub use transport::{Transport, TransportAddr, TransportEvent, SEND_ENQUEUE_TIMEOUT};
