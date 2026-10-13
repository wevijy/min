// SPDX-License-Identifier: Apache-2.0
//! WIDTH-DRIFT S2: FFI export of the address width. Non-circular: it is checked against
//! `min_identity::ADDRESS_LEN`, not against a numeric literal.
use super::*;

#[test]
fn address_len_export_matches_identity_constant() {
    assert_eq!(address_len() as usize, ADDRESS_LEN);
}

#[test]
fn ble_peer_id_accepts_exactly_exported_width() {
    // The width Kotlin gets from `address_len()` must be the same
    // as what BLE reception accepts. Previously Kotlin sent 16B → InvalidArgument.
    let n = address_len() as usize;
    assert!(ble_peer_id(&vec![0u8; n]).is_ok());
    assert!(ble_peer_id(&vec![0u8; n - 1]).is_err());
    assert!(ble_peer_id(&vec![0u8; n + 1]).is_err());
}
