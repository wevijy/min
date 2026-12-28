// SPDX-License-Identifier: Apache-2.0
//! The scanning, dialing central: discovery filtered on the Min service,
//! one [`run_central_link`] per peripheral, at most
//! [`MAX_CENTRAL_LINKS`] at a time.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bluer::gatt::remote::{Characteristic, CharacteristicWriteRequest};
use bluer::gatt::{CharacteristicWriter, WriteOp};
use bluer::{Adapter, AdapterEvent, Address, Device, DiscoveryFilter, DiscoveryTransport, Uuid};
use futures::{Stream, StreamExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::crew::Crew;
use super::{BluezError, CONNECTION_SWEEP, REDIAL_BACKOFF};
use crate::ble::central::{
    run_central_link, CentralGatt, CentralLinkConfig, CentralLinkError, GattError,
};
use crate::ble::handshake::SystemCrypto;
use crate::ble::link_policy::{should_dial_peer, MAX_CENTRAL_LINKS};
use crate::ble::profile::{GattChar, SERVICE_UUID};
use crate::ble::radio::{lock, SharedHub};
use crate::ble::transport_handle::BleInbound;

/// bluer reports a characteristic's MTU as `ATT_MTU − 5` (`mtu_workaround`).
const BLUER_MTU_OFFSET: usize = 5;
/// Connecting and resolving services must fit this.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

fn gatt_err(e: bluer::Error) -> GattError {
    GattError(e.to_string())
}

/// The remote GATT of one connected Min peripheral.
struct BluezGatt {
    device: Device,
    chars: HashMap<GattChar, Characteristic>,
    att_mtu: u16,
    data: Option<CharacteristicWriter>,
    crew: Crew,
}

impl BluezGatt {
    /// Connect, wait for the services, and find the Min characteristics.
    async fn open(device: Device, crew: Crew) -> Result<Self, GattError> {
        if !device.is_connected().await.map_err(gatt_err)? {
            device.connect().await.map_err(gatt_err)?;
        }
        while !device.is_services_resolved().await.map_err(gatt_err)? {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut chars = HashMap::new();
        for service in device.services().await.map_err(gatt_err)? {
            if service.uuid().await.map_err(gatt_err)? != Uuid::from_u128(SERVICE_UUID) {
                continue;
            }
            for ch in service.characteristics().await.map_err(gatt_err)? {
                if let Some(which) =
                    GattChar::from_uuid(ch.uuid().await.map_err(gatt_err)?.as_u128())
                {
                    chars.insert(which, ch);
                }
            }
        }
        if let Some(missing) = GattChar::ALL.iter().find(|c| !chars.contains_key(c)) {
            return Err(GattError(format!("the Min service lacks {missing:?}")));
        }
        let mtu = chars[&GattChar::Rx].mtu().await.map_err(gatt_err)?;
        let att_mtu = u16::try_from(mtu + BLUER_MTU_OFFSET).unwrap_or(u16::MAX);
        Ok(Self {
            device,
            chars,
            att_mtu,
            data: None,
            crew,
        })
    }

    fn ch(&self, ch: GattChar) -> &Characteristic {
        &self.chars[&ch]
    }
}

/// Forward a notification stream to a channel that closes with the link:
/// at the end of the stream, or once BlueZ reports the device disconnected.
fn forward(
    crew: &Crew,
    device: Device,
    stream: impl Stream<Item = Vec<u8>> + Send + 'static,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(16);
    crew.spawn(async move {
        let mut stream = Box::pin(stream);
        let mut tick = tokio::time::interval(CONNECTION_SWEEP);
        loop {
            tokio::select! {
                value = stream.next() => match value {
                    Some(value) => if tx.send(value).await.is_err() { break },
                    None => break,
                },
                _ = tick.tick() => {
                    if !device.is_connected().await.unwrap_or(false) {
                        break;
                    }
                }
            }
        }
    });
    rx
}

impl CentralGatt for BluezGatt {
    fn att_mtu(&self) -> u16 {
        self.att_mtu
    }

    async fn read(&mut self, ch: GattChar) -> Result<Vec<u8>, GattError> {
        self.ch(ch).read().await.map_err(gatt_err)
    }

    async fn write(&mut self, ch: GattChar, value: &[u8]) -> Result<(), GattError> {
        let req = CharacteristicWriteRequest {
            op_type: WriteOp::Request,
            ..Default::default()
        };
        self.ch(ch).write_ext(value, &req).await.map_err(gatt_err)
    }

    async fn subscribe(&mut self, ch: GattChar) -> Result<mpsc::Receiver<Vec<u8>>, GattError> {
        let stream = self.ch(ch).notify().await.map_err(gatt_err)?;
        Ok(forward(&self.crew, self.device.clone(), stream))
    }

    async fn open_data(&mut self) -> Result<usize, GattError> {
        let writer = self.ch(GattChar::Rx).write_io().await.map_err(gatt_err)?;
        let limit = writer.mtu();
        self.data = Some(writer);
        Ok(limit)
    }

    async fn write_data(&mut self, chunk: &[u8]) -> Result<(), GattError> {
        let writer = self
            .data
            .as_ref()
            .ok_or_else(|| GattError("data path not open".into()))?;
        writer
            .send(chunk)
            .await
            .map_err(|e| GattError(e.to_string()))
    }

    async fn is_up(&mut self) -> bool {
        self.device.is_connected().await.unwrap_or(false)
    }
}

/// The addresses with a link (dialing or established), and when each was
/// last let go.
#[derive(Default)]
pub(super) struct Dialer {
    active: HashSet<Address>,
    released: HashMap<Address, Instant>,
}

pub(super) type SharedDialer = Arc<Mutex<Dialer>>;

fn dialer(d: &SharedDialer) -> std::sync::MutexGuard<'_, Dialer> {
    d.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The addresses with a link now, dialing or established.
pub(super) fn active(d: &SharedDialer) -> HashSet<Address> {
    dialer(d).active.clone()
}

/// Start scanning, and dialing on `crew`; the links are listed in `state`.
pub(super) async fn start(
    adapter: Adapter,
    hub: SharedHub<Address>,
    inbound: mpsc::Sender<BleInbound>,
    link: CentralLinkConfig,
    state: SharedDialer,
    crew: &Crew,
) -> Result<(), BluezError> {
    let events = scan(&adapter).await?;
    let dialing = dial_loop(adapter, events, hub, inbound, link, state, crew.clone());
    crew.spawn(dialing);
    Ok(())
}

/// The LE discovery filter: by transport only. A service-UUID filter makes
/// BlueZ 5.87 `bluetoothd` die of SIGSEGV (TASK-459 field run); the Min
/// peripherals are picked by [`advertises_min`] instead.
fn discovery_filter() -> DiscoveryFilter {
    DiscoveryFilter {
        transport: DiscoveryTransport::Le,
        ..Default::default()
    }
}

async fn scan(adapter: &Adapter) -> Result<impl Stream<Item = AdapterEvent>, BluezError> {
    adapter.set_discovery_filter(discovery_filter()).await?;
    let events = adapter.discover_devices().await?;
    info!(
        adapter = adapter.name(),
        "BLE central: scanning for the Min service"
    );
    Ok(events)
}

async fn dial_loop(
    adapter: Adapter,
    events: impl Stream<Item = AdapterEvent> + Send + 'static,
    hub: SharedHub<Address>,
    inbound: mpsc::Sender<BleInbound>,
    link: CentralLinkConfig,
    state: SharedDialer,
    crew: Crew,
) {
    let mut events: Pin<Box<dyn Stream<Item = AdapterEvent> + Send>> = Box::pin(events);
    let mut redial = tokio::time::interval(REDIAL_BACKOFF);
    loop {
        let candidates = tokio::select! {
            ev = events.next() => match ev {
                Some(AdapterEvent::DeviceAdded(addr)) => vec![addr],
                Some(_) => continue,
                None => {
                    // Discovery stops when BlueZ does (a restart of
                    // `bluetoothd`, the adapter powered off): start it again.
                    warn!("BLE central: discovery stopped, restarting");
                    tokio::time::sleep(REDIAL_BACKOFF).await;
                    match scan(&adapter).await {
                        Ok(again) => events = Box::pin(again),
                        Err(e) => warn!(error = %e, "BLE central: discovery restart failed"),
                    }
                    continue;
                }
            },
            // A device BlueZ already knows raises no new `DeviceAdded`
            // after its link ends, so known Min devices are reconsidered.
            _ = redial.tick() => adapter.device_addresses().await.unwrap_or_default(),
        };
        for addr in candidates {
            let Ok(device) = adapter.device(addr) else {
                continue;
            };
            if !advertises_min(&device).await {
                continue;
            }
            // Parked connections (TASK-476) have their own pool and do not
            // spend the dial budget.
            let parked = lock(&hub).parked_count();
            let go = {
                let mut d = dialer(&state);
                let cooling = d
                    .released
                    .get(&addr)
                    .is_some_and(|t| t.elapsed() < REDIAL_BACKOFF);
                let go = !cooling
                    && should_dial_peer(
                        d.active.contains(&addr),
                        d.active.len().saturating_sub(parked),
                        MAX_CENTRAL_LINKS,
                    );
                if go {
                    d.active.insert(addr);
                }
                go
            };
            if go {
                crew.spawn(dial(
                    crew.clone(),
                    adapter.clone(),
                    device,
                    Arc::clone(&state),
                    hub.clone(),
                    inbound.clone(),
                    link,
                ));
            }
        }
    }
}

pub(super) async fn advertises_min(device: &Device) -> bool {
    match device.uuids().await {
        Ok(Some(uuids)) => uuids.contains(&Uuid::from_u128(SERVICE_UUID)),
        _ => false,
    }
}

async fn dial(
    crew: Crew,
    adapter: Adapter,
    device: Device,
    state: SharedDialer,
    hub: SharedHub<Address>,
    inbound: mpsc::Sender<BleInbound>,
    link: CentralLinkConfig,
) {
    let addr = device.address();
    info!(%addr, "BLE central: dialing");
    // A connection we did not make — left by an earlier run, which BlueZ
    // keeps after the process is gone — carries the peer's state of the old
    // link: the Android peripheral reads our label as data and never answers
    // the challenge. Start clean, unless the device is a central of our own
    // server on that same connection.
    let stale = device.is_connected().await.unwrap_or(false) && !lock(&hub).peripheral.knows(&addr);
    if stale {
        info!(%addr, "BLE central: dropping a connection left from before");
        if let Err(e) = device.disconnect().await {
            debug!(%addr, error = %e, "BLE central: disconnect");
        }
    }
    let mut forgotten = false;
    let connected =
        match tokio::time::timeout(CONNECT_TIMEOUT, BluezGatt::open(device.clone(), crew)).await {
            Ok(Ok(gatt)) => {
                info!(%addr, att_mtu = gatt.att_mtu, "BLE central: connected, services resolved");
                match run_central_link(gatt, addr, SystemCrypto, link, inbound, hub.clone()).await {
                    Ok(()) => info!(%addr, "BLE central: link ended"),
                    Err(e) => {
                        forgotten = matches!(e, CentralLinkError::Forgotten);
                        warn!(%addr, error = %e, "BLE central: link failed");
                    }
                }
                true
            }
            Ok(Err(e)) => {
                warn!(%addr, error = %e, "BLE central: connect failed");
                false
            }
            Err(_) => {
                warn!(%addr, "BLE central: connect timed out");
                false
            }
        };
    // One LE connection carries both GATT roles: while the device is also a
    // central of our server, dropping the connection would cut that link too.
    // Unless the peer forgot us (TASK-472): it dropped that link as well, and
    // over a connection left up the next dial would find the same dead state.
    let serves_it = lock(&hub).peripheral.knows(&addr);
    if !serves_it || forgotten {
        if let Err(e) = device.disconnect().await {
            debug!(%addr, error = %e, "BLE central: disconnect");
        }
        if !connected {
            // A rotated random address stays cached in BlueZ and would be
            // redialed forever; a device that still advertises is found again.
            let _ = adapter.remove_device(addr).await;
        }
    }
    lock(&hub).doubt_centrals();
    let mut d = dialer(&state);
    d.active.remove(&addr);
    d.released.insert(addr, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BlueZ 5.87 `bluetoothd` dies of SIGSEGV on an LE discovery filtered by
    /// service UUID (TASK-459 field run, 2026-10-25: five of five central
    /// runs, and plain `bluetoothctl` with `uuids <Min>` too; the same scan
    /// without the UUID filter survives). The filter is by transport only.
    #[test]
    fn the_discovery_filter_names_no_uuid() {
        let filter = discovery_filter();
        assert!(filter.uuids.is_empty(), "{:?}", filter.uuids);
        assert_eq!(filter.transport, DiscoveryTransport::Le);
    }
}
