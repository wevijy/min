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
mod crew;
mod server;

use std::time::Duration;

use bluer::Session;
use thiserror::Error;
use tokio::runtime::Handle;
use tracing::{debug, info};

use crate::ble::central::CentralLinkConfig;
use crate::ble::radio::{lock, run_outbound_pump, RadioHub, SharedHub};
use crate::ble::transport_handle::BleRadioPort;
use client::SharedDialer;
use crew::Crew;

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

/// How long BlueZ may take to close one connection when the radio stops.
const DISCONNECT_WAIT: Duration = Duration::from_secs(3);

/// A running radio. Dropping it stops advertising and scanning, ends every
/// task of the radio and closes its connections; [`Self::stop`] does the same
/// and waits for it, which a process about to exit has to do.
pub struct BluezRadio {
    running: Option<Running>,
}

impl BluezRadio {
    /// Stop the radio and wait until its connections are closed.
    pub async fn stop(mut self) {
        if let Some(running) = self.running.take() {
            running.stop().await;
        }
    }
}

impl Drop for BluezRadio {
    fn drop(&mut self) {
        let Some(running) = self.running.take() else {
            return;
        };
        running.crew.close();
        // Outside a runtime there is nothing to close the connections with.
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(running.stop());
        }
    }
}

/// What a [`BluezRadio`] holds until it stops.
struct Running {
    adapter: bluer::Adapter,
    hub: SharedHub<bluer::Address>,
    dialer: SharedDialer,
    crew: Crew,
    server: Option<server::Server>,
}

impl Running {
    /// TASK-647: BlueZ keeps a connection after the process that made it is
    /// gone, and the phone then holds a link nobody answers on. A connection
    /// the phone made and has not used yet is on no list of ours, so every
    /// connected Min device goes; any other device is left alone.
    async fn stop(self) {
        self.crew.stop().await;
        drop(self.server);
        let mut ours = client::active(&self.dialer);
        ours.extend(lock(&self.hub).peripheral.addresses());
        for addr in self.adapter.device_addresses().await.unwrap_or_default() {
            let Ok(device) = self.adapter.device(addr) else {
                continue;
            };
            if !device.is_connected().await.unwrap_or(false)
                || !(ours.contains(&addr) || client::advertises_min(&device).await)
            {
                continue;
            }
            match tokio::time::timeout(DISCONNECT_WAIT, device.disconnect()).await {
                Ok(Ok(())) => info!(%addr, "BLE: radio stopped, connection closed"),
                Ok(Err(e)) => debug!(%addr, error = %e, "BLE: disconnect at the stop"),
                Err(_) => debug!(%addr, "BLE: disconnect at the stop timed out"),
            }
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
    let crew = Crew::default();
    crew.spawn(run_outbound_pump(outbound_rx, hub.clone()));
    let dialer = SharedDialer::default();
    // From here on a failure drops this, which ends what already runs.
    let mut radio = BluezRadio {
        running: Some(Running {
            adapter: adapter.clone(),
            hub: hub.clone(),
            dialer: dialer.clone(),
            crew: crew.clone(),
            server: None,
        }),
    };

    if cfg.role.serves() {
        let server = server::start(&adapter, hub.clone(), inbound_tx.clone(), &crew).await?;
        if let Some(running) = radio.running.as_mut() {
            running.server = Some(server);
        }
    }
    if cfg.role.dials() {
        client::start(adapter, hub, inbound_tx, cfg.link, dialer, &crew).await?;
    }
    Ok(radio)
}
