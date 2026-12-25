// SPDX-License-Identifier: Apache-2.0
//! `BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`: the FFI boundary let a peer's GATT-MTU
//! through without looking at it.
//!
//! The original hypothesis "an MTU ≤ 5 from the radio will crash the process" was REFUTED: both
//! Kotlin paths clamp their value (`BleRadioManager.negotiatedMtu` and
//! `onMtuChanged` → `coerceIn(MIN_MTU, MAX_MTU)`). What remains is the **place** of the guard:
//! validation relied on the far half of the seam: an `assert` in
//! `BleFragmenter::new`, and release was then built with `panic = "abort"`.
//! The exported `ble_peer_connected` is called not only by the Kotlin radio, and
//! a guard at the entry is cheaper than trusting someone else's `coerceIn`.
//!
//! The discriminator is exactly at the boundary: no node runs here, so an unchecked
//! value reaches `push_ble_inbound` and returns `NotRunning`. A
//! `InvalidArgument` refusal can come ONLY from the argument check.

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
        // Values on which the fragmenter panics (payload ≤ 0), and their neighbours.
        let refused: Vec<u16> = vec![0, 1, 5, 6, MIN_BLE_MTU - 1, MAX_BLE_MTU + 1, u16::MAX];
        let mut refusals = 0usize;
        for mtu in &refused {
            match api.ble_peer_connected(peer.clone(), *mtu).await {
                Err(FfiError::InvalidArgument(msg)) => {
                    assert!(msg.contains("mtu"), "refusal reason not named: {msg}");
                    refusals += 1;
                }
                other => panic!("MTU {mtu} crossed the boundary: {other:?}"),
            }
        }
        // Proof of execution: the whole list was iterated, not just the first element.
        assert_eq!(refusals, refused.len());

        // Legitimate values pass the boundary and hit the node state
        // (it is not running), i.e. the guard does not "refuse everyone".
        let accepted: Vec<u16> = vec![MIN_BLE_MTU, 185, MAX_BLE_MTU];
        let mut passed = 0usize;
        for mtu in &accepted {
            match api.ble_peer_connected(peer.clone(), *mtu).await {
                Err(FfiError::NotRunning) => passed += 1,
                other => panic!("legitimate MTU {mtu} got the wrong refusal: {other:?}"),
            }
        }
        assert_eq!(passed, accepted.len());
    });
}

/// TASK-885: a chunk is what one ATT write or notification carries, not the
/// raw ATT MTU the radio reports: MTU less the 3-byte ATT header, and never
/// over 512, the longest attribute value. Android throws on a longer one.
#[test]
fn a_chunk_to_the_radio_fits_one_att_value() {
    let dir = temp_dir("chunk");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".into(), false).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        api.start_combined("alice".into(), vec![], false, true, None, "delivery".into())
            .await
            .expect("start_combined");
        const ATT_MTU: u16 = 30;
        api.ble_peer_connected(vec![0x5A_u8; ADDRESS_LEN], ATT_MTU)
            .await
            .expect("ble peer up");
        // The node greets a new peer with a packet longer than one chunk: its
        // first chunk is a full one.
        let chunk =
            tokio::time::timeout(std::time::Duration::from_secs(10), api.recv_ble_outbound())
                .await
                .expect("a chunk came")
                .expect("BLE is up");
        assert_eq!(chunk.chunk.len(), usize::from(ATT_MTU) - 3);
        api.stop().await.expect("stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// A literal tripwire: the bounds of the range must leave room for the
/// BLE header of the fragment. The test guards the NUMBER, not the constant's name,
/// otherwise it would follow the constant and would not turn red when the value changes.
#[test]
fn the_accepted_floor_leaves_room_for_the_fragment_header() {
    assert_eq!(MIN_BLE_MTU, 23, "minimum ATT_MTU per the BLE spec");
    assert_eq!(MAX_BLE_MTU, 517, "maximum ATT_MTU per the BLE spec");
    assert!(MIN_BLE_MTU as usize > min_transport::ble::HEADER_SIZE);
}
