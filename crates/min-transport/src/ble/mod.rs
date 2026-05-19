//! BLE-транспорт (Шаг 6) — clean-room порт `torlando-tech/ble-reticulum`
//! (MIT) на Rust. Структурный шаблон = `auto_iface/`.
//!
//! Слайсы: **S1 `fragment`** (codec, byte-exact golden) → S2
//! `BleTransportHandle`+`Iface::Ble`+`MockBleTransport` → S3 FFI-шов.
//! Лиценз-граница / GATT-константы → memory `project_ble_reference_license`,
//! `docs/ble-transport-design.md`.

pub mod fragment;
pub mod mock;
pub mod transport_handle;

pub use fragment::{
    BleFragmenter, BleReassembler, FragError, SenderId, HEADER_SIZE, MAX_FRAGMENTS, TYPE_CONTINUE,
    TYPE_END, TYPE_START,
};
pub use mock::{mock_ble_pair, mock_ble_pair_with_mtu, MockBlePair, MOCK_PEER_A, MOCK_PEER_B};
pub use transport_handle::{
    start_ble_transport, BleInbound, BleOutbound, BleRadioPort, BleTransportHandle,
    DEFAULT_BLE_MTU,
};
