// SPDX-License-Identifier: Apache-2.0
//! The GATT server and the advertisement.
//!
//! Writes and the IDENTITY read go through `Fun` callbacks, which carry the
//! device address, the offset and the ATT MTU of every request. TX notifies
//! through `Io`, one socket per subscribed device: a `Fun` notifier is a
//! broadcast, and one central's fragments would reach every other.
//!
//! AUTH_RESPONSE notifies through `Fun` instead. TASK-459 field run against
//! the Redmi as central: over `Io` the 160-byte response was handed to BlueZ
//! and the phone never answered with its proof (0 proofs in the 2 runs that
//! reached the challenge); over `Fun` it proved itself in 4 runs of 4, within
//! 0.5 s. Why `Io` did not reach the phone is not known
//! (BlueZ 5.87, no `btmon` without root). The broadcast costs availability,
//! not safety: a central handshaking at the same moment receives a response
//! signed over another nonce, fails it and redials.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use bluer::adv::{Advertisement, AdvertisementHandle, Type};
use bluer::gatt::local::{
    characteristic_control, Application, ApplicationHandle, Characteristic, CharacteristicControl,
    CharacteristicControlEvent, CharacteristicNotifier, CharacteristicNotify,
    CharacteristicNotifyMethod, CharacteristicRead, CharacteristicWrite, CharacteristicWriteMethod,
    CharacteristicWriteRequest, ReqError, Service,
};
use bluer::gatt::{CharacteristicWriter, WriteOp};
use bluer::{Adapter, Address, Uuid};
use futures::{FutureExt, StreamExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::crew::Crew;
use super::{BluezError, CONNECTION_SWEEP};
use crate::ble::peripheral::{AttError, WriteOutcome, HANDSHAKE_DEADLINE};
use crate::ble::profile::{GattChar, SERVICE_UUID};
use crate::ble::radio::{chunk_fits, lock, SharedHub, LINK_LANE_DEPTH};
use crate::ble::transport_handle::{BleInbound, BleOutbound};

/// bluer reports a notify socket's MTU as `ATT_MTU − 5` (`mtu_workaround`).
const BLUER_MTU_OFFSET: usize = 5;

/// What keeps the server registered and advertised.
pub(super) struct Server {
    _app: ApplicationHandle,
    _adv: AdvertisementHandle,
}

fn uuid(ch: GattChar) -> Uuid {
    Uuid::from_u128(ch.uuid())
}

fn req_err(e: AttError) -> ReqError {
    match e {
        AttError::NotSupported => ReqError::NotSupported,
        AttError::InvalidOffset => ReqError::InvalidOffset,
    }
}

/// The AUTH_RESPONSE notification session (one for the characteristic, as
/// BlueZ runs it), and the per-central sinks that feed it.
#[derive(Clone, Default)]
struct AuthNotify {
    session: Arc<tokio::sync::Mutex<Option<CharacteristicNotifier>>>,
    crew: Crew,
}

impl AuthNotify {
    fn characteristic(&self) -> CharacteristicNotify {
        let session = Arc::clone(&self.session);
        CharacteristicNotify {
            notify: true,
            method: CharacteristicNotifyMethod::Fun(Box::new(move |notifier| {
                let session = Arc::clone(&session);
                async move {
                    debug!("BLE peripheral: AUTH_RESPONSE notification session started");
                    *session.lock().await = Some(notifier);
                }
                .boxed()
            })),
            ..Default::default()
        }
    }

    /// Route this central's response to the session. Called on its
    /// challenge: a `Fun` session names no device.
    fn register(&self, hub: &SharedHub<Address>, addr: Address, att_mtu: u16) {
        let (sink, mut responses) = mpsc::channel::<Vec<u8>>(2);
        lock(hub).peripheral.subscribe_auth(&addr, sink, att_mtu);
        let session = Arc::clone(&self.session);
        self.crew.spawn(async move {
            while let Some(response) = responses.recv().await {
                let len = response.len();
                let mut session = session.lock().await;
                let Some(notifier) = session.as_mut().filter(|n| !n.is_stopped()) else {
                    warn!(%addr, "BLE peripheral: AUTH_RESPONSE has no subscriber");
                    break;
                };
                match notifier.notify(response).await {
                    Ok(()) => info!(%addr, len, "BLE peripheral: AUTH_RESPONSE handed to BlueZ"),
                    Err(e) => {
                        warn!(%addr, error = %e, "BLE peripheral: AUTH_RESPONSE notify failed")
                    }
                }
            }
        });
    }
}

fn writable(
    ch: GattChar,
    hub: &SharedHub<Address>,
    inbound: &mpsc::Sender<BleInbound>,
    adapter: &Adapter,
    auth: &AuthNotify,
) -> CharacteristicWrite {
    let hub = hub.clone();
    let inbound = inbound.clone();
    let adapter = adapter.clone();
    let auth = auth.clone();
    CharacteristicWrite {
        write: true,
        // RX also takes write-without-response (data); the handshake
        // characteristics take only write-with-response, as on Android.
        write_without_response: ch == GattChar::Rx,
        method: CharacteristicWriteMethod::Fun(Box::new(
            move |value, req: CharacteristicWriteRequest| {
                let hub = hub.clone();
                let inbound = inbound.clone();
                let adapter = adapter.clone();
                let auth = auth.clone();
                async move {
                    if ch == GattChar::AuthChallenge {
                        auth.register(&hub, req.device_address, req.mtu);
                    }
                    let prepared = req.prepare_authorize || req.op_type == WriteOp::Reliable;
                    let outcome: WriteOutcome = lock(&hub).peripheral.write(
                        &req.device_address,
                        ch,
                        &value,
                        req.offset,
                        prepared,
                        req.mtu,
                    );
                    for ev in outcome.inbound {
                        if inbound.send(ev).await.is_err() {
                            return Err(ReqError::Failed);
                        }
                    }
                    if outcome.disconnect {
                        let addr = req.device_address;
                        auth.crew.spawn(async move {
                            if let Ok(device) = adapter.device(addr) {
                                let _ = device.disconnect().await;
                            }
                        });
                    }
                    outcome.result.map_err(req_err)
                }
                .boxed()
            },
        )),
        ..Default::default()
    }
}

fn identity_read(hub: &SharedHub<Address>) -> CharacteristicRead {
    let hub = hub.clone();
    CharacteristicRead {
        read: true,
        fun: Box::new(move |req| {
            let hub = hub.clone();
            async move {
                lock(&hub)
                    .peripheral
                    .read_identity(&req.device_address, req.offset, req.mtu)
                    .map_err(req_err)
            }
            .boxed()
        }),
        ..Default::default()
    }
}

fn notify_io() -> CharacteristicNotify {
    CharacteristicNotify {
        notify: true,
        method: CharacteristicNotifyMethod::Io,
        ..Default::default()
    }
}

/// Register the application, advertise, and start the tasks that serve the
/// notification sockets and notice disconnected centrals.
pub(super) async fn start(
    adapter: &Adapter,
    hub: SharedHub<Address>,
    inbound: mpsc::Sender<BleInbound>,
    crew: &Crew,
) -> Result<Server, BluezError> {
    let (tx_control, tx_handle) = characteristic_control();
    let auth = AuthNotify {
        crew: crew.clone(),
        ..Default::default()
    };
    let characteristics = vec![
        Characteristic {
            uuid: uuid(GattChar::Tx),
            notify: Some(notify_io()),
            control_handle: tx_handle,
            ..Default::default()
        },
        Characteristic {
            uuid: uuid(GattChar::Rx),
            write: Some(writable(GattChar::Rx, &hub, &inbound, adapter, &auth)),
            ..Default::default()
        },
        Characteristic {
            uuid: uuid(GattChar::Identity),
            read: Some(identity_read(&hub)),
            ..Default::default()
        },
        Characteristic {
            uuid: uuid(GattChar::AuthChallenge),
            write: Some(writable(
                GattChar::AuthChallenge,
                &hub,
                &inbound,
                adapter,
                &auth,
            )),
            ..Default::default()
        },
        Characteristic {
            uuid: uuid(GattChar::AuthResponse),
            notify: Some(auth.characteristic()),
            ..Default::default()
        },
        Characteristic {
            uuid: uuid(GattChar::AuthPeerResponse),
            write: Some(writable(
                GattChar::AuthPeerResponse,
                &hub,
                &inbound,
                adapter,
                &auth,
            )),
            ..Default::default()
        },
    ];
    let app = Application {
        services: vec![Service {
            uuid: Uuid::from_u128(SERVICE_UUID),
            primary: true,
            characteristics,
            ..Default::default()
        }],
        ..Default::default()
    };
    let app = adapter.serve_gatt_application(app).await?;
    info!(
        adapter = adapter.name(),
        "BLE peripheral: GATT application registered"
    );
    let adv = adapter
        .advertise(Advertisement {
            advertisement_type: Type::Peripheral,
            service_uuids: BTreeSet::from([Uuid::from_u128(SERVICE_UUID)]),
            discoverable: Some(true),
            ..Default::default()
        })
        .await?;
    info!(
        adapter = adapter.name(),
        "BLE peripheral: advertising the Min service"
    );

    crew.spawn(serve_tx(
        tx_control,
        hub.clone(),
        inbound.clone(),
        crew.clone(),
    ));
    crew.spawn(sweep_connections(adapter.clone(), hub, inbound));
    Ok(Server {
        _app: app,
        _adv: adv,
    })
}

fn att_of(writer: &CharacteristicWriter) -> u16 {
    u16::try_from(writer.mtu() + BLUER_MTU_OFFSET).unwrap_or(u16::MAX)
}

/// TX subscriptions: one writer task per central, fed by the hub's routing.
async fn serve_tx(
    control: CharacteristicControl,
    hub: SharedHub<Address>,
    inbound: mpsc::Sender<BleInbound>,
    crew: Crew,
) {
    let mut control = Box::pin(control);
    while let Some(event) = control.next().await {
        let CharacteristicControlEvent::Notify(writer) = event else {
            continue;
        };
        let addr = writer.device_address();
        let limit = writer.mtu();
        let (sink, mut lane) = mpsc::channel::<BleOutbound>(LINK_LANE_DEPTH);
        let announce = lock(&hub)
            .peripheral
            .subscribe_tx(&addr, sink, limit, att_of(&writer));
        crew.spawn(async move {
            loop {
                tokio::select! {
                    out = lane.recv() => {
                        let Some(out) = out else { break };
                        if !chunk_fits(&out.chunk, limit) {
                            warn!(%addr, len = out.chunk.len(), limit, "BLE peripheral: TX chunk larger than one notification, dropped");
                            continue;
                        }
                        if let Err(e) = writer.send(&out.chunk).await {
                            warn!(%addr, error = %e, "BLE peripheral: TX notify failed");
                            break;
                        }
                    }
                    _ = writer.closed() => {
                        debug!(%addr, "BLE peripheral: TX notify socket closed");
                        break;
                    }
                }
            }
        });
        if let Some(ev) = announce {
            if inbound.send(ev).await.is_err() {
                return;
            }
        }
    }
}

/// Forget the centrals BlueZ no longer reports as connected.
async fn sweep_connections(
    adapter: Adapter,
    hub: SharedHub<Address>,
    inbound: mpsc::Sender<BleInbound>,
) {
    let mut tick = tokio::time::interval(CONNECTION_SWEEP);
    loop {
        tick.tick().await;
        let known = lock(&hub).peripheral.addresses();
        for addr in known {
            let connected = match adapter.device(addr) {
                Ok(device) => device.is_connected().await.unwrap_or(false),
                Err(_) => false,
            };
            if connected {
                continue;
            }
            let gone = lock(&hub).peripheral.disconnect(&addr);
            if let Some(ev) = gone {
                if inbound.send(ev).await.is_err() {
                    return;
                }
            }
        }
        // TASK-494: a central that never proves its pair gives its slot back.
        let overdue = lock(&hub)
            .peripheral
            .overdue_handshakes(Instant::now(), HANDSHAKE_DEADLINE);
        for addr in overdue {
            warn!(%addr, deadline = ?HANDSHAKE_DEADLINE, "BLE peripheral: no proof by the deadline, disconnect");
            if let Ok(device) = adapter.device(addr) {
                let _ = device.disconnect().await;
            }
            // Never announced, so no event to send.
            let _ = lock(&hub).peripheral.disconnect(&addr);
        }
    }
}
