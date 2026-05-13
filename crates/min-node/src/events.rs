//! События, эмитируемые `node_loop` наверх caller'у (CLI или FFI).
//!
//! `NodeEvent` несёт сырые байты (`Vec<u8>`) — UTF-8 lossy decode делает caller
//! (FFI слой при сериализации в Kotlin `String`).

use min_transport::TransportAddr;

/// Адресная информация peer'а, привязанная к транспорту (TCP socket, UDP fe80::*).
pub type PeerAddr = TransportAddr;

/// Высокоуровневое событие узла.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// Полученный verified announce.
    AnnounceReceived {
        destination_hash: [u8; 16],
        identity_hash: [u8; 16],
        /// Reference RNS app_data — обычно имя узла в UTF-8.
        app_data: Vec<u8>,
    },
    /// Полученный LXMF-message (для нас). `verified=true` означает подтверждённую
    /// Ed25519 подпись отправителя через known PathTable.
    LxmfReceived {
        source_hash: [u8; 16],
        timestamp: f64,
        title: Vec<u8>,
        content: Vec<u8>,
        verified: bool,
    },
    /// Peer подключился к транспорту.
    PeerConnected { addr: PeerAddr },
    /// Peer отвалился.
    PeerDisconnected { addr: PeerAddr },
}

/// Результат `handle_incoming_announce`. `Some` — announce прошёл verify и
/// записан в `PathTable`/store; `None` — announce отвергнут.
#[derive(Debug, Clone)]
pub struct AnnounceOutcome {
    pub destination_hash: [u8; 16],
    pub identity_hash: [u8; 16],
    pub app_data: Vec<u8>,
}

/// Результат `handle_incoming_data`. Содержит PROOF-байты для отправки обратно
/// + опциональный LXMF outcome (если payload оказался LXMF-сообщением).
#[derive(Debug, Default)]
pub struct DataOutcome {
    pub proofs: Vec<Vec<u8>>,
    pub lxmf: Option<LxmfOutcome>,
}

#[derive(Debug, Clone)]
pub struct LxmfOutcome {
    pub source_hash: [u8; 16],
    pub timestamp: f64,
    pub title: Vec<u8>,
    pub content: Vec<u8>,
    pub verified: bool,
}
