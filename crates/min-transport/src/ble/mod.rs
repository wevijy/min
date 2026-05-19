//! BLE-транспорт (Шаг 6) — clean-room порт `torlando-tech/ble-reticulum`
//! (MIT) на Rust. Структурный шаблон = `auto_iface/`.
//!
//! Слайсы: **S1 `fragment`** (codec, byte-exact golden) → S2
//! `BleTransportHandle`+`Iface::Ble`+`MockBleTransport` → S3 FFI-шов.
//! Лиценз-граница / GATT-константы → memory `project_ble_reference_license`,
//! `docs/ble-transport-design.md`.

pub mod fragment;

pub use fragment::{
    BleFragmenter, BleReassembler, FragError, SenderId, HEADER_SIZE, MAX_FRAGMENTS, TYPE_CONTINUE,
    TYPE_END, TYPE_START,
};
