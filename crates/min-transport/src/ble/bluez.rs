// SPDX-License-Identifier: Apache-2.0
//! The desktop BLE radio over BlueZ (`bluer`), Linux only.
//!
//! TASK-459: the same GATT profile and handshake as `BleRadioManager.kt`, so
//! a Linux PC is a BLE neighbour of the Android app. Behind the `bluez`
//! feature, which only `min-cli` enables: the Android `.so` never links
//! `bluer` or `libdbus`.
//!
//! The protocol lives in the sans-io modules ([`super::peripheral`],
//! [`super::central`], [`super::radio`]); this module only turns BlueZ
//! callbacks and D-Bus calls into calls there.

mod client;
mod server;

use std::time::Duration;

use bluer::Session;
use thiserror::Error;
use tokio::task::JoinHandle;
use tracing::info;

use crate::ble::central::CentralLinkConfig;
use crate::ble::radio::{run_outbound_pump, RadioHub, SharedHub};
use crate::ble::transport_handle::BleRadioPort;

/// Which roles the radio takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BleRole {
    /// GATT server with advertising AND scanning central, as on Android.
    #[default]
    Both,
    /// Only scan and dial.
    Central,
    /// Only advertise and serve.
    Peripheral,
}

impl BleRole {
    fn serves(self) -> bool {
        matches!(self, Self::Both | Self::Peripheral)
    }

    fn dials(self) -> bool {
        matches!(self, Self::Both | Self::Central)
    }
}

/// How the radio runs.
#[derive(Debug, Clone, Default)]
pub struct BluezRadioConfig {
    /// The adapter name (`hci0`); the default adapter when `None`.
    pub adapter: Option<String>,
    /// Which roles to take.
    pub role: BleRole,
    /// How each central link behaves.
    pub link: CentralLinkConfig,
}

/// Why the radio did not come up.
#[derive(Debug, Error)]
pub enum BluezError {
    /// A BlueZ call failed (no `bluetoothd`, no adapter, no permission, …).
    #[error("BlueZ: {0}")]
    Bluer(#[from] bluer::Error),
}

/// How long to wait between redial attempts to the same address.
const REDIAL_BACKOFF: Duration = Duration::from_secs(10);
/// How often the server checks which centrals are still connected.
const CONNECTION_SWEEP: Duration = Duration::from_secs(2);

/// A running radio. Dropping it stops advertising, unregisters the GATT
/// application and stops scanning.
pub struct BluezRadio {
    _server: Option<server::Server>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for BluezRadio {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Bring the radio up on `port`: power the adapter, register the GATT
/// application and advertise (peripheral), scan and dial (central).
pub async fn run_bluez_radio(
    port: BleRadioPort,
    cfg: BluezRadioConfig,
) -> Result<BluezRadio, BluezError> {
    let session = Session::new().await?;
    let adapter = match &cfg.adapter {
        Some(name) => session.adapter(name)?,
        None => session.default_adapter().await?,
    };
    adapter.set_powered(true).await?;
    info!(
        adapter = adapter.name(),
        address = %adapter.address().await?,
        role = ?cfg.role,
        label_order = ?cfg.link.label_order,
        "BLE: BlueZ radio starting"
    );
    let BleRadioPort {
        inbound_tx,
        outbound_rx,
    } = port;
    let hub: SharedHub<bluer::Address> = RadioHub::default().shared();
    let mut tasks = vec![tokio::spawn(run_outbound_pump(outbound_rx, hub.clone()))];

    let server = if cfg.role.serves() {
        let (server, server_tasks) =
            server::start(&adapter, hub.clone(), inbound_tx.clone()).await?;
        tasks.extend(server_tasks);
        Some(server)
    } else {
        None
    };
    if cfg.role.dials() {
        tasks.push(client::start(adapter.clone(), hub, inbound_tx, cfg.link).await?);
    }
    Ok(BluezRadio {
        _server: server,
        tasks,
    })
}
