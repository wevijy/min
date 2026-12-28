// SPDX-License-Identifier: Apache-2.0
//! TASK-647: a dropped BlueZ radio leaves no task and no connection behind.
//!
//! Needs a Bluetooth adapter and a phone with Min in range, and no other Min
//! radio on this adapter:
//!
//! ```text
//! cargo test -p min-transport --features bluez --test bluez_radio_stop -- --ignored --nocapture
//! ```
#![cfg(all(feature = "bluez", target_os = "linux"))]
#![allow(clippy::print_stdout)]

use std::time::{Duration, Instant};

use min_transport::ble::bluez::{run_bluez_radio, BluezRadioConfig};
use min_transport::ble::profile::SERVICE_UUID;
use min_transport::ble::transport_handle::start_ble_transport;

/// How long the radio may take to find the phone and hold a link.
const LINK_WAIT: Duration = Duration::from_secs(90);
/// How long the dropped radio may take to be gone.
const GONE_WAIT: Duration = Duration::from_secs(10);

fn tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// The connected devices that offer the Min service.
async fn connections(adapter: &bluer::Adapter) -> usize {
    let min = bluer::Uuid::from_u128(SERVICE_UUID);
    let mut count = 0;
    for addr in adapter.device_addresses().await.expect("known devices") {
        let Ok(device) = adapter.device(addr) else {
            continue;
        };
        let offers = matches!(device.uuids().await, Ok(Some(uuids)) if uuids.contains(&min));
        if offers && device.is_connected().await.unwrap_or(false) {
            count += 1;
        }
    }
    count
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Bluetooth adapter and a phone with Min in range"]
async fn a_dropped_radio_leaves_no_task_and_no_connection() {
    let session = bluer::Session::new().await.expect("bluetoothd");
    let adapter = session.default_adapter().await.expect("an adapter");
    let (handle, port) = start_ble_transport();
    let (tasks_before, links_before) = (tasks(), connections(&adapter).await);

    let radio = run_bluez_radio(port, BluezRadioConfig::default())
        .await
        .expect("the radio is up");
    let started = Instant::now();
    while connections(&adapter).await == 0 {
        assert!(started.elapsed() < LINK_WAIT, "no phone with Min in range");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Past the handshake: the link's own tasks run now.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let (tasks_up, links_up) = (tasks(), connections(&adapter).await);

    drop(radio);
    let dropped = Instant::now();
    let (mut tasks_after, mut links_after) = (tasks(), connections(&adapter).await);
    while (tasks_after > tasks_before || links_after > 0) && dropped.elapsed() < GONE_WAIT {
        tokio::time::sleep(Duration::from_millis(200)).await;
        (tasks_after, links_after) = (tasks(), connections(&adapter).await);
    }
    println!(
        "before: tasks {tasks_before}, connections {links_before}\n\
         running: tasks {tasks_up}, connections {links_up}\n\
         after {:?}: tasks {tasks_after}, connections {links_after}",
        dropped.elapsed()
    );
    drop(handle);
    assert!(
        links_up > 0,
        "the link was gone before the stop: no evidence"
    );
    assert!(
        tasks_up > tasks_before,
        "the radio ran no task: no evidence"
    );
    assert!(tasks_after <= tasks_before, "a task of the radio is left");
    assert_eq!(links_after, 0, "a connection of the radio is left");
}
