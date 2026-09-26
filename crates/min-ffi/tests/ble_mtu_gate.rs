// SPDX-License-Identifier: Apache-2.0
//! `BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`: FFI-граница пропускала GATT-MTU
//! соседа внутрь, не посмотрев на него.
//!
//! Исходная гипотеза «MTU ≤ 5 из радио уронит процесс» была ОПРОВЕРГНУТА: оба
//! Kotlin-пути своё значение зажимают (`BleRadioManager.negotiatedMtu` и
//! `onMtuChanged` → `coerceIn(MIN_MTU, MAX_MTU)`). Осталось **место** стража:
//! валидация держалась на дальней половине шва — `assert` в
//! `BleFragmenter::new`, а release тогда стоял на `panic = "abort"`.
//! Экспортированный `ble_peer_connected` зовут не только Kotlin-радио, и
//! страж на входе стоит дешевле, чем доверие к чужому `coerceIn`.
//!
//! Различитель именно на границе: узел здесь не запущен, поэтому непроверенное
//! значение доходит до `push_ble_inbound` и возвращает `NotRunning`. Отказ
//! `InvalidArgument` может прийти ТОЛЬКО от проверки аргумента.

use min_ffi::{FfiError, NodeApi};
use min_identity::ADDRESS_LEN;
use min_transport::{MAX_BLE_MTU, MIN_BLE_MTU};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-ble-mtu-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn the_ffi_border_refuses_an_mtu_outside_the_ble_range() {
    let dir = temp_dir("range");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let peer = vec![0x5A_u8; ADDRESS_LEN];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        // Значения, на которых фрагментер паникует (payload ≤ 0), и соседние.
        let refused: Vec<u16> = vec![0, 1, 5, 6, MIN_BLE_MTU - 1, MAX_BLE_MTU + 1, u16::MAX];
        let mut refusals = 0usize;
        for mtu in &refused {
            match api.ble_peer_connected(peer.clone(), *mtu).await {
                Err(FfiError::InvalidArgument(msg)) => {
                    assert!(msg.contains("mtu"), "причина отказа не названа: {msg}");
                    refusals += 1;
                }
                other => panic!("MTU {mtu} прошёл границу: {other:?}"),
            }
        }
        // Справка об исполнении: перебран весь список, а не первый элемент.
        assert_eq!(refusals, refused.len());

        // Законные значения границу проходят и упираются уже в состояние узла
        // (он не запущен) — то есть страж не «отказывает всем».
        let accepted: Vec<u16> = vec![MIN_BLE_MTU, 185, MAX_BLE_MTU];
        let mut passed = 0usize;
        for mtu in &accepted {
            match api.ble_peer_connected(peer.clone(), *mtu).await {
                Err(FfiError::NotRunning) => passed += 1,
                other => panic!("законный MTU {mtu} получил не тот отказ: {other:?}"),
            }
        }
        assert_eq!(passed, accepted.len());
    });
}

/// Литерал-трипвайр: граница диапазона обязана оставлять место под
/// BLE-заголовок фрагмента. Тест сторожит ЧИСЛО, а не имя константы —
/// иначе он последует за ней и от смены значения не покраснеет.
#[test]
fn the_accepted_floor_leaves_room_for_the_fragment_header() {
    assert_eq!(MIN_BLE_MTU, 23, "минимальный ATT_MTU по BLE-спеке");
    assert_eq!(MAX_BLE_MTU, 517, "максимальный ATT_MTU по BLE-спеке");
    assert!(MIN_BLE_MTU as usize > min_transport::ble::HEADER_SIZE);
}
