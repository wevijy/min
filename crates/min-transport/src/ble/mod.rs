//! BLE-транспорт (Шаг 6) — clean-room порт `torlando-tech/ble-reticulum`
//! (MIT) на Rust. Структурный шаблон = `auto_iface/`.
//!
//! Слайсы: **S1 `fragment`** (codec, byte-exact golden) → S2
//! `BleTransportHandle`+`Iface::Ble`+`MockBleTransport` → S3 FFI-шов.
//! Лиценз-граница / GATT-константы → memory `project_ble_reference_license`,
//! `docs/archive/ble-transport-design.md`. Документ **в архиве**: он design-record
//! реализованного Шага 6, а не текущая архитектура, и живой статус (в том числе
//! открытая дыра аутентификации) ведётся во внутреннем трекере задач. Прежняя
//! редакция звала тот же файл путём без `archive/`; такого пути в дереве нет
//! с переезда в архив — проверяется `ls` по обоим вариантам.

pub mod fragment;
/// `BLE-MOCK-PAIR-IN-PRODUCTION-BUILD`: мок-пара — тест-инструмент, а не часть
/// транспорта. Без гейта в релизной библиотеке оставалась публичная функция,
/// которая одним вызовом поднимала пару handle'ов и эмитила обеим сторонам
/// `PeerConnected` с фиксированными identity-хешами `MOCK_PEER_A`/`MOCK_PEER_B`,
/// после чего релей-задача доставляла чанки от имени этих личностей. Прод-вызовов
/// не было, достижимость = ошибка разработчика — но дешевле убрать поверхность,
/// чем сторожить её. `#[cfg(test)]` одного не хватает: пользователи мока —
/// интеграционные тесты `min-node`, а это отдельные крейты.
#[cfg(any(test, feature = "test-support"))]
pub mod mock;
pub mod transport_handle;

pub use fragment::{
    BleFragmenter, BleReassembler, FragError, SenderId, HEADER_SIZE, MAX_FRAGMENTS, TYPE_CONTINUE,
    TYPE_END, TYPE_START,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{mock_ble_pair, mock_ble_pair_with_mtu, MockBlePair, MOCK_PEER_A, MOCK_PEER_B};
pub use transport_handle::{
    start_ble_transport, BleInbound, BleOutbound, BleRadioPort, BleTransportHandle,
    DEFAULT_BLE_MTU, MAX_BLE_MTU, MAX_BLE_PEERS, MIN_BLE_MTU,
};
