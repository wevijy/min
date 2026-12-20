// SPDX-License-Identifier: Apache-2.0
//! Lifecycle exports of `NodeApi`: starting the node over TCP listen, TCP client, BLE or all of them, the BLE power mode, stopping, and reading events.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::*;

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// Start a TCP-listener node. `addr` — `host:port`, `port=0` = ephemeral.
    /// Returns the actual local address (important with `:0` for tests).
    pub async fn start_listen(
        &self,
        identity: String,
        addr: String,
        aspect: String,
    ) -> Result<String, FfiError> {
        // Hold the guard through the whole body — without this there is a TOCTOU between
        // check and spawn.
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking read_identity+Store::open+load_config
        // moved into spawn_blocking (the worker does not starve; guard intact = TOCTOU).
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let ifac = config
            .resolve_ifac()
            .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
        let server = min_transport::tcp_server::serve(&addr, ifac)
            .await
            .map_err(|e| FfiError::Transport(e.to_string()))?;
        let local_addr = server.local_addr.to_string();

        let transport = MultiTransport::new(vec![Iface::Server(server)]);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            None,
        )
        .await?;
        Ok(local_addr)
    }

    /// Start a TCP-client node: connect to a remote persistent listener.
    /// `peer_addr` — `host:port` of the known server. Returns the actual
    /// peer address (after DNS resolve, important for tests with loopback `:0`).
    pub async fn start_client(
        &self,
        identity: String,
        peer_addr: String,
        aspect: String,
    ) -> Result<String, FfiError> {
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking read_identity+Store::open+load_config
        // moved into spawn_blocking (the worker does not starve; guard intact = TOCTOU).
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let ifac = config
            .resolve_ifac()
            .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
        let client = min_transport::tcp_client::connect_persistent(&peer_addr, ifac)
            .await
            .map_err(|e| FfiError::Transport(e.to_string()))?;
        let resolved_peer = client.peer_addr().to_string();

        let transport = MultiTransport::new(vec![Iface::Client(client)]);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            None,
        )
        .await?;
        Ok(resolved_peer)
    }

    /// Step 6 S3: start the node on top of the BLE transport. The BLE radio lives
    /// on the Kotlin side — Rust does not open sockets.
    /// Transport = [`start_ble_transport`].
    ///
    /// Kotlin after `start_ble`: advertises its own identity (returns
    /// `ble://<hex>`, ADDRESS_LEN bytes), on connect → [`Self::ble_peer_connected`], raw
    /// GATT notifications → [`Self::ingest_ble_chunk`], and outgoing ones are pulled by
    /// long-poll [`Self::recv_ble_outbound`] and written via GATT.
    pub async fn start_ble(&self, identity: String, aspect: String) -> Result<String, FfiError> {
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking prep moved into spawn_blocking.
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let own_id_hex = hex::encode(me.public().hash());

        let (handle, port) = start_ble_transport();

        let transport = MultiTransport::new(vec![Iface::Ble(handle)]);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            Some(port),
        )
        .await?;
        Ok(format!("ble://{own_id_hex}"))
    }

    /// ANDROID-TCP-CLIENT (additive): start the node with an ARBITRARY combination of
    /// transports in ONE `node_loop` — TCP-client `and` Wi-Fi(AutoInterface) `and`
    /// BLE at the same time (`MultiTransport[Iface::Client?, Iface::Auto?, Iface::Ble?]`).
    /// Removes the mutual exclusion TCP↔Wi-Fi/BLE: connecting to a fixed node no longer
    /// shuts down the local mesh — a packet from any iface is relayed to the others
    /// (loops are cut by the node's `PacketDedup` on `hops`, TASK-643).
    ///
    /// Generalizes [`start_client`]/[`start_ble`]:
    /// `tcp_peers`/`wifi`/`ble` are independent. `wifi=true` requires `device` (interface
    /// name). The fallible halves (TCP connect, Wi-Fi link-local) start
    /// BEFORE the infallible BLE — an error does not leave a half-started node_loop.
    /// An empty combination (all false, no live server) = `InvalidArgument` (the off-
    /// branch Kotlin does not call the FFI at all). Returns `ble://<hex>` (ADDRESS_LEN bytes):
    /// Kotlin `spawnBleRadio` uses it only when `ble`.
    ///
    /// Several servers, all work in parallel; how each one
    /// connects and why an unavailable one does not break the start — [`connect_tcp_peer`].
    ///
    /// NET-RENDEZVOUS item 3: [`TcpPeer::expect_id_hex`] — `id=` from the link `min://node?…`
    /// (Kotlin `NodeUri.id`), if it was given. Fail-closed, the same
    /// mechanism as `min-cli run --expect-id`
    /// (`resolve_via_path_request_with_retries`, [`min_node::pathfinder`]):
    /// the address is checked against part A of the PQ bundle over the Link (TASK-207), so
    /// a MITM who substituted the IP without private keys cannot forge the address.
    ///
    /// Hook point: `Iface::Client` wraps [`TcpClientHandle`] (a connection with a
    /// background handler task inside), not `TcpAnnounceClient` — which
    /// `resolve_via_path_request_with_retries` cannot control (it needs a
    /// `&mut TcpAnnounceClient` with direct `send`/`recv`). Therefore the check goes through a
    /// SEPARATE short-lived `TcpAnnounceClient` probe BEFORE
    /// `connect_supervised`: if not confirmed within [`NODE_ID_VERIFY_TIMEOUT`] —
    /// the probe closes, `connect_supervised` is not called at all, and the error is
    /// returned earlier than [`Self::finalize_start`] — by the same route that
    /// the fallible halves of TCP/Wi-Fi already use (see above): no half-started
    /// `node_loop` is left behind.
    ///
    /// [`start_client`]: NodeApi::start_client
    /// [`start_ble`]: NodeApi::start_ble
    /// [`TcpClientHandle`]: min_transport::tcp_client::TcpClientHandle
    #[allow(clippy::too_many_arguments)]
    pub async fn start_combined(
        &self,
        identity: String,
        tcp_peers: Vec<TcpPeer>,
        wifi: bool,
        ble: bool,
        device: Option<String>,
        aspect: String,
    ) -> Result<String, FfiError> {
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking prep moved into spawn_blocking.
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let own_id_hex = hex::encode(me.public().hash());

        // Assemble the ifaces conditionally. Order: fallible (TCP connect, Wi-Fi
        // link-local) BEFORE the infallible BLE — an early Err does not leak a dangling port.
        let mut ifaces: Vec<Iface> = Vec::new();

        // TASK-517: a node that does not confirm its `id=` refuses only itself.
        let mut refused: Vec<(TcpPeer, FfiError)> = Vec::new();
        let mut tcp_up = std::collections::HashMap::new();
        let mut tcp_roads = std::collections::HashMap::new();
        for peer in &tcp_peers {
            match connect_tcp_peer(peer, &config).await? {
                TcpPeerStart::Up(client, roads) => {
                    tcp_up.insert(peer.addr.clone(), client.peer_addr());
                    tcp_roads.insert(peer.addr.clone(), roads);
                    ifaces.push(Iface::Client(client));
                }
                TcpPeerStart::Skipped => {}
                TcpPeerStart::Refused(e) => refused.push((peer.clone(), e)),
            }
        }
        self.set_refused_tcp_peers(refused.iter().map(|(peer, _)| peer.clone()).collect());

        let mut wifi_carrier = None;
        if wifi {
            let handle = start_wifi(device.as_deref(), &config)?;
            wifi_carrier = Some(handle.carrier());
            ifaces.push(Iface::Auto(handle));
        }

        // BLE (infallible) — last, so that the port is created only on success.
        let ble_port = if ble {
            let (handle, port) = start_ble_transport();
            ifaces.push(Iface::Ble(handle));
            Some(port)
        } else {
            None
        };

        if ifaces.is_empty() {
            // Nothing else to run on: the refusal is the start's error, as
            // before TASK-517 for a TCP-only start.
            if let Some((_, e)) = refused.into_iter().next() {
                return Err(e);
            }
            return Err(FfiError::InvalidArgument(
                "start_combined: no transport selected".into(),
            ));
        }

        let transport = MultiTransport::new(ifaces);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            ble_port,
        )
        .await?;
        if let Some(local) = guard.as_mut().and_then(|run| run.local.as_mut()) {
            local.tcp = tcp_up;
            local.roads = tcp_roads;
            local.wifi_carrier = wifi_carrier;
        }
        Ok(format!("ble://{own_id_hex}"))
    }

    /// TASK-857: whether the node listens over Wi-Fi now — its
    /// AutoInterface is up and hears its own multicast back (the carrier,
    /// as of the last peer-job tick, every 4 s). `false` with no node or no
    /// Wi-Fi interface. The phone's Wi-Fi turned off reads `false` once the
    /// core has called the carrier lost (two silent ticks, about 10 s).
    pub async fn wifi_carrier(&self) -> bool {
        let guard = self.state.lock().await;
        guard
            .as_ref()
            .and_then(|run| run.local.as_ref())
            .and_then(|local| local.wifi_carrier.as_ref())
            .is_some_and(|carrier| carrier.is_up())
    }

    /// TASK-517: the TCP nodes the last [`Self::start_combined`] refused: each
    /// answered but did not confirm the `id=` of its link, so it was not
    /// connected while the rest of the node started. Empty when none.
    pub fn refused_tcp_peers(&self) -> Vec<TcpPeer> {
        match self.refused_tcp_peers.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// TASK-477: switch Wi-Fi (AutoInterface) and BLE on the running node,
    /// without a stop and a start. `wifi`/`ble` are the wanted set;
    /// `device` names the Wi-Fi interface, needed when Wi-Fi comes up. TCP
    /// is left as it is.
    ///
    /// The start reads the sealed identity and opens the store, so it needs
    /// the device key; this call does neither — it takes only the config the
    /// node started with — and works with the key locked. An interface that
    /// goes reports each of its peers down once (`PeerDisconnected`); the
    /// node's other interfaces and their links are not touched.
    ///
    /// Both off leaves the node running with no local interface (TCP aside):
    /// it waits for a later attach rather than ending (TASK-479).
    ///
    /// Wi-Fi that does not come up (`device` missing, no link-local
    /// address) is refused before anything changes. `NotRunning` without a
    /// node. Each change is recorded the moment it is handed to the node
    /// loop, so a caller cancelled midway leaves the record true.
    pub async fn set_local_transports(
        &self,
        wifi: bool,
        ble: bool,
        device: Option<String>,
    ) -> Result<(), FfiError> {
        let mut guard = self.state.lock().await;
        let local = guard
            .as_mut()
            .and_then(|run| run.local.as_mut())
            .ok_or(FfiError::NotRunning)?;
        let gone = |_| FfiError::NotRunning;

        // The fallible part first: a Wi-Fi that does not start changes nothing.
        let wifi_up = if wifi && !local.wifi {
            Some(start_wifi(device.as_deref(), &local.config)?)
        } else {
            None
        };

        if !wifi && local.wifi {
            let applied = local.switch.detach(InterfaceKind::Auto);
            local.wifi = false;
            local.wifi_carrier = None;
            applied.wait().await.map_err(gone)?;
        }
        if let Some(handle) = wifi_up {
            local.wifi_carrier = Some(handle.carrier());
            let applied = local.switch.attach(Iface::Auto(handle));
            local.wifi = true;
            applied.wait().await.map_err(gone)?;
        }

        if !ble && local.ble {
            let applied = local.switch.detach(InterfaceKind::Ble);
            local.ble = false;
            // The radio's reports are refused from here on.
            *self.ble_inbound.lock().await = None;
            applied.wait().await.map_err(gone)?;
            // The handle is dropped, so the radio's outbound long-poll has
            // had its `None` and let go of the receiver.
            *self.ble_outbound.lock().await = None;
        }
        if ble && !local.ble {
            let (handle, port) = start_ble_transport();
            // The port before the interface: the radio Kotlin starts after
            // this call finds its outbound in place.
            *self.ble_inbound.lock().await = Some(port.inbound_tx);
            *self.ble_outbound.lock().await = Some(port.outbound_rx);
            let applied = local.switch.attach(Iface::Ble(handle));
            local.ble = true;
            applied.wait().await.map_err(gone)?;
        }
        tracing::info!(
            wifi = local.wifi,
            ble = local.ble,
            "local transports switched"
        );
        Ok(())
    }

    /// TASK-613: connect more TCP nodes to the running node, without a stop
    /// and a start: the interfaces it already runs on, and their links, are
    /// not touched. Like [`Self::set_local_transports`] it reads no key and
    /// works with the device key locked.
    ///
    /// Each node connects as in [`Self::start_combined`]
    /// ([`connect_tcp_peer`]): one that is down is skipped or retried in the
    /// background, one that does not confirm the `id=` of its link is not
    /// connected and comes back in the returned list. `NotRunning` without
    /// a node, or if it stopped meanwhile. A node the running node already
    /// has is left as it is.
    pub async fn add_tcp_peers(&self, peers: Vec<TcpPeer>) -> Result<Vec<TcpPeer>, FfiError> {
        // The lock is not held over the connects: a node's `id=` probe
        // waits up to `NODE_ID_VERIFY_TIMEOUT`, and a stop must not wait
        // behind it. A node stopped meanwhile leaves a closed switch.
        let (switch, config, have) = {
            let guard = self.state.lock().await;
            let local = guard
                .as_ref()
                .and_then(|run| run.local.as_ref())
                .ok_or(FfiError::NotRunning)?;
            let have: Vec<String> = local.tcp.keys().cloned().collect();
            (local.switch.clone(), local.config.clone(), have)
        };
        let mut refused = Vec::new();
        for peer in peers.iter().filter(|peer| !have.contains(&peer.addr)) {
            match connect_tcp_peer(peer, &config).await? {
                TcpPeerStart::Up(client, roads) => {
                    let resolved = client.peer_addr();
                    switch
                        .attach(Iface::Client(client))
                        .wait()
                        .await
                        .map_err(|_| FfiError::NotRunning)?;
                    // The same node still runs: its switch took the attach.
                    let mut guard = self.state.lock().await;
                    if let Some(local) = guard.as_mut().and_then(|run| run.local.as_mut()) {
                        local.tcp.insert(peer.addr.clone(), resolved);
                        local.roads.insert(peer.addr.clone(), roads);
                    }
                }
                TcpPeerStart::Skipped => {}
                TcpPeerStart::Refused(_) => refused.push(peer.clone()),
            }
        }
        tracing::info!(
            asked = peers.len(),
            refused = refused.len(),
            "TCP nodes added"
        );
        Ok(refused)
    }

    /// TASK-776: the `host:port` of the profile that carried the last
    /// connection to the TCP node asked for as `addr` ([`TcpPeer::addr`]),
    /// for the app to remember it for the network it is on. `None` when the
    /// node is not connected yet, not asked for, or nothing runs.
    pub async fn tcp_working_endpoint(&self, addr: String) -> Option<String> {
        let guard = self.state.lock().await;
        guard
            .as_ref()
            .and_then(|run| run.local.as_ref())
            .and_then(|local| local.roads.get(&addr))
            .and_then(PeerRoads::working_addr)
    }

    /// TASK-616: take TCP nodes away from the running node, without a stop
    /// and a start: each one's connection closes and its peer is reported
    /// down once; the other nodes, Wi-Fi and BLE and their links are not
    /// touched. Reads no key. A node the running node does not have
    /// (skipped or refused when it was asked for) changes nothing.
    /// `NotRunning` without a node.
    ///
    /// The last node gone leaves the node running, with no interface if
    /// Wi-Fi and BLE are off too, as [`Self::set_local_transports`] does.
    pub async fn remove_tcp_peers(&self, peers: Vec<TcpPeer>) -> Result<(), FfiError> {
        let mut guard = self.state.lock().await;
        let local = guard
            .as_mut()
            .and_then(|run| run.local.as_mut())
            .ok_or(FfiError::NotRunning)?;
        let mut removed = 0usize;
        for peer in &peers {
            local.roads.remove(&peer.addr);
            let Some(resolved) = local.tcp.remove(&peer.addr) else {
                continue;
            };
            local
                .switch
                .detach_tcp_client(resolved)
                .wait()
                .await
                .map_err(|_| FfiError::NotRunning)?;
            removed += 1;
        }
        tracing::info!(asked = peers.len(), removed, "TCP nodes removed");
        Ok(())
    }

    /// Step 6 S5 (D7): BLE battery profile from the config
    /// (`[ble] power_mode`, default `balanced`). Kotlin
    /// `BleRadioManager` maps it to Scan/AdvertiseSettings modes.
    /// Sync — a pure config read, without node state.
    pub fn ble_power_mode(&self) -> String {
        self.load_config().ble.power_mode.as_str().to_string()
    }

    /// Request a stop. If the node is not running — `NotRunning`. Waits for the
    /// task to finish via `JoinHandle`. Dropping `RunState` closes the
    /// broadcast channel — all `recv_event` calls get `None`.
    ///
    /// `node_loop` has no failure exit (`Infallible`); only its panic is an
    /// error here.
    pub async fn stop(&self) -> Result<(), FfiError> {
        let state = self.state.lock().await.take().ok_or(FfiError::NotRunning)?;
        state.cancel.cancel();
        match state.join.await {
            Ok(Ok(())) => Ok(()),
            Err(e) => Err(FfiError::Transport(format!("node_loop panicked: {e}"))),
        }
    }

    /// Long-poll of events from the channel. `Ok(None)` — the node is not running (channel not yet
    /// opened) or was stopped normally via `stop()`. `Err` — the
    /// `node_loop` finished ON ITS OWN, before `stop()` (a panic or an internal
    /// error) — `PANIC-IN-BACKGROUND-TASK-IS-SILENT`. The Kotlin Flow calls it
    /// in a loop; `Err` here is the only signal to the caller that the node died
    /// unrequested (without it `Ok(None)` is indistinguishable from "no events yet").
    ///
    /// **Single-consumer contract.** Internally it holds the receiver lock via a
    /// `Mutex` — two simultaneous `recv_event()` calls would deadlock (the second waits for the
    /// first). The caller must guarantee a single listener (one Kotlin Flow). For fan-out —
    /// multicast it already on the Kotlin side (`SharedFlow`).
    ///
    /// The lock on `events_rx`/`receipts_rx` is held the whole time of the call; on
    /// `state` only `try_lock` is taken inside [`Self::event_channel_closed`]
    /// — non-blocking, so a hanging `recv_event` does not deadlock `stop()`.
    pub async fn recv_event(&self) -> Result<Option<NodeEvent>, FfiError> {
        let mut eguard = self.events_rx.lock().await;
        let mut rguard = self.receipts_rx.lock().await;
        let (erx, rrx) = match (eguard.as_mut(), rguard.as_mut()) {
            (Some(e), Some(r)) => (e, r),
            _ => return Ok(None),
        };
        // PROD-FFI-DROP-PATHS #2: we drain two lanes. `biased` gives
        // priority to the reliable receipts lane (delivery statuses/spool do not
        // lag behind a burst of droppable events). Both lanes are closed
        // synchronously — `node_loop` holds the only clone of each sender
        // (`finalize_start`) and drops both clones together when it
        // finishes, for any reason. Loop: skip the `None`s from
        // `convert_core_event` (a core event without an FFI mirror, e.g.
        // `SessionDesyncDetected`). Cancel-safety: `recv` cancel-safe;
        // select! does not lose a message.
        loop {
            let core = tokio::select! {
                biased;
                r = rrx.recv() => r,
                e = erx.recv() => e,
            };
            match core {
                Some(core) => {
                    if let Some(ev) = convert_core_event(core) {
                        return Ok(Some(ev));
                    }
                }
                None => return self.event_channel_closed().await,
            }
        }
    }

    /// Both mpsc event channels have closed (0 senders). Distinguishes WHY:
    /// `stop()` synchronously takes `RunState` (`state.take()`) BEFORE
    /// `cancel()`/`join`, so by the time its own drop of `RunState` and the later exit of
    /// `node_loop` close the channel, `self.state` is already `None`. If, at the moment of closing,
    /// `self.state` still holds `RunState` — then `stop()` was not called, and `node_loop` closed
    /// the channel itself: a panic (unwind drops `ctx`) or an `Err` return from inside the
    /// loop. `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: previously both cases
    /// gave an indistinguishable `None`.
    ///
    /// `try_lock`, not `lock().await`: if `stop()` is holding `state` right now, the closing
    /// is its job, there is nothing to wait for.
    async fn event_channel_closed(&self) -> Result<Option<NodeEvent>, FfiError> {
        let Ok(mut guard) = self.state.try_lock() else {
            return Ok(None);
        };
        let Some(state) = guard.take() else {
            return Ok(None);
        };
        drop(guard);
        match state.join.await {
            Ok(Ok(())) => Ok(None),
            Err(e) => Err(FfiError::Transport(format!("node_loop panicked: {e}"))),
        }
    }
}

/// Start the AutoInterface (Wi-Fi) on `device` with the peering group and
/// IFAC of `config`: the start and the hot switch (TASK-477) bring it up
/// the same way.
fn start_wifi(
    device: Option<&str>,
    config: &min_node::config::Config,
) -> Result<min_transport::auto_iface::AutoInterfaceHandle, FfiError> {
    use min_transport::auto_iface::{discovery_config_for, find_link_local, start_auto_interface};

    let device = device.ok_or_else(|| {
        FfiError::InvalidArgument("start_combined: wifi=true requires device".into())
    })?;
    let (own_addr, ifindex) = find_link_local(device)
        .map_err(|e| FfiError::Transport(format!("link-local on {device}: {e}")))?;
    // `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: the group from `[auto_iface]`.
    let cfg = discovery_config_for(
        &config.auto_iface_group_id(),
        device.to_string(),
        ifindex,
        own_addr,
    );
    let ifac = config
        .resolve_ifac()
        .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
    // `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: `start_auto_interface` takes
    // `Vec<DiscoveryConfig>`, but `device` here is ALWAYS explicit (see the guard
    // above) — auto-detection of all suitable ones, unlike `run_auto`
    // (min-cli), is not part of this path: the FFI caller (Android UI)
    // names the interface itself, and one explicit `cfg` remains one.
    start_auto_interface(vec![cfg], ifac)
        .map_err(|e| FfiError::Transport(format!("start_auto_interface: {e}")))
}
