// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.node.pickWifiInterface
import org.min.android.uri.nodeKeyOf
import org.min.android.uri.nodeMovedTo
import org.min.android.uri.nodePinOf
import org.min.android.uri.nodeSniOf
import org.min.android.uri.nodeWrapperOf
import timber.log.Timber
import uniffi.min_ffi.EndpointHint
import uniffi.min_ffi.TcpPeer
import uniffi.min_ffi.probeNode

/**
 * The errors [TransportActions.setTransport] leaves in [NodeUiState.error];
 * a screen with transport switches shows these and not the failures of
 * other actions that share the slot (TASK-462).
 */
val SET_TRANSPORT_ERRORS = setOf(R.string.err_service_connecting, R.string.err_wifi_iface_missing)

/**
 * Transport actions of [NodeViewModel] (TASK-323, the row-K pattern): the
 * Wi-Fi, BLE and TCP node set sent to [MinService], and the endpoint hints
 * a saved node announces. The state they change is the view model's
 * [NodeUiState].
 */
class TransportActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    private val nearbyRoster: NearbyRoster,
    // Seams for tests: whether the service is bound with an identity, and
    // the Wi-Fi interface lookup (a blocking syscall, hence IO).
    private val ready: () -> Boolean = { AppContainer.binder.value != null && app.activeIdentity != null },
    private val wifiInterface: suspend () -> String? = { withContext(Dispatchers.IO) { pickWifiInterface() } },
) {
    // Endpoint hints already probed, as `key@host:port`.
    private val triedHints = mutableSetOf<String>()

    // TASK-641 14c: the number of the latest transport intent. An intent that
    // waited for the Wi-Fi lookup while a later one was made is dropped, so
    // the last tap wins. Read and written on the main thread.
    private var latestIntent = 0L

    /**
     * ANDROID-TCP-CLIENT: connect to a node at host:port via an outgoing
     * persistent TCP client. Previously `startClient` was called directly via the
     * binder — it worked, but the TCP mode was not persisted: the START_STICKY
     * service restart did not re-arm it (only wifi/ble), and it was lost on the next
     * wifi/ble flip (a bare node stop). Now it goes the same path as
     * [setTransport]: ACTION_SET_TRANSPORT with EXTRA_TCP_NODES → [MinService]
     * persists tcpOn + activeNodes and applies the mode in the FGS (together
     * with wifi/ble, surviving a restart). Liveness/error — via events/log
     * (mirrors the toggles); the optimistic state is set at once.
     */
    fun connect(entry: String) {
        // ANDROID-TCP-CLIENT (additive): TCP connects ON TOP of the current
        // wifi/ble (one node_loop via start_combined) — it does not turn off the mesh.
        // The node joins the active set, the others stay; `entry`
        // is the saved link or host:port, its `id` goes along with it.
        val s = state.value
        if (entry in s.activeNodes) return
        applyTransportIntent(wifi = s.wifiOn, ble = s.bleOn, tcpNodes = s.activeNodes + entry)
    }

    /**
     * ANDROID-TCP-CLIENT (additive): the single point of sending the target SET
     * of transports to [MinService]. The VM sends the FULL combination (wifi/ble/tcp);
     * the service is a stateless mirror (persists the set + start_combined in one
     * node_loop). `device` (the Wi-Fi interface name) is derived on IO (NetworkInterface
     * — a potentially blocking syscall, otherwise an ANR). Optimistic state is set
     * right away; liveness/error will arrive via events/log.
     *
     * `tcpNodes` — the saved entries the TCP client holds at once;
     * each carries its own `id` (NET-RENDEZVOUS item 3), [MinService] persists
     * the set as [MinApp.activeNodes].
     */
    private fun applyTransportIntent(
        wifi: Boolean,
        ble: Boolean,
        tcpNodes: List<String>,
    ) {
        if (!ready()) {
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        val ticket = ++latestIntent
        scope.launch {
            val device: String? = if (wifi) wifiInterface() else null
            if (ticket != latestIntent) return@launch
            if (wifi && device == null) {
                state.update { it.copy(error = R.string.err_wifi_iface_missing) }
                return@launch
            }
            // MulticastLock is held by MinService (FGS), not by this VM (FT-net2).
            app.startService(
                Intent(app, MinService::class.java)
                    .setAction(MinService.ACTION_SET_TRANSPORT)
                    .putExtra(MinService.EXTRA_WIFI, wifi)
                    .putExtra(MinService.EXTRA_BLE, ble)
                    .putExtra(MinService.EXTRA_DEVICE, device)
                    .putExtra(MinService.EXTRA_TCP_NODES, tcpNodes.toTypedArray()),
            )
            state.update {
                it.copy(
                    wifiOn = wifi,
                    bleOn = ble,
                    tcpOn = tcpNodes.isNotEmpty(),
                    activeNodes = tcpNodes,
                    nodeRunning = wifi || ble || tcpNodes.isNotEmpty(),
                    error = null,
                )
            }
        }
    }

    /**
     * FT-net bug-2: independent on/off of the Wi-Fi and BLE transports. Any
     * combination (off/wifi/ble/both) goes to [MinService] via
     * [MinService.ACTION_SET_TRANSPORT]; the service (the owner of [BleRadioManager],
     * lives in the FGS) does a bare stop of the current mode and starts the target one —
     * one FFI node_loop at a time (start_combined with the tcp/wifi/ble flags).
     *
     * We hold the multicast lock here (process-global; otherwise Wi-Fi link-local
     * multicast is hardware-filtered by the Wi-Fi chip without a held
     * [WifiManager.MulticastLock]): we take it when wifi is in the target set,
     * and release it when wifi leaves it. Liveness will arrive via events;
     * we set the optimistic state.
     */
    fun setTransport(wifi: Boolean, ble: Boolean) {
        // FT-net bug-2 / ANDROID-TCP-CLIENT (additive): the Wi-Fi/BLE toggle KEEPS the
        // current TCP mode (all three in one node_loop). All active
        // nodes stay, each with its own `id`, so the fail-closed check of a
        // node survives the restart of node_loop.
        applyTransportIntent(wifi = wifi, ble = ble, tcpNodes = state.value.activeNodes)
    }

    /**
     * TASK-456: a notification button set [applied] in [MinService]; the
     * pills and the network screen show it as their own [setTransport].
     */
    internal fun onShadeApplied(applied: ShadeTransport.Applied) {
        state.update {
            val nodes = applied.tcpNodes ?: it.activeNodes
            it.copy(
                wifiOn = applied.wifi,
                bleOn = applied.ble,
                tcpOn = if (applied.tcpNodes == null) it.tcpOn else nodes.isNotEmpty(),
                activeNodes = nodes,
                nodeRunning = applied.wifi || applied.ble || nodes.isNotEmpty(),
            ).let { s ->
                // TASK-517: a settle follows a refusal whose reason is in the
                // slot, so it keeps it; a shade tap clears it.
                if (applied.tcpNodes == null) s.copy(error = null) else s
            }
        }
    }

    /**
     * A node announced where it listens now. The saved link
     * with that key moves there only after [probeNode] shows the key answers
     * at the new address, so a forged hint costs one probe, not the node.
     * Each key@address is tried once per process: announces repeat.
     */
    internal fun onEndpointHint(hint: EndpointHint) {
        val saved = app.nodeAddresses.firstOrNull { nodeKeyOf(it) == hint.nodeKeyHex } ?: return
        val moved = nodeMovedTo(saved, hint.addr) ?: return
        if (!triedHints.add("${hint.nodeKeyHex}@${hint.addr}")) return
        scope.launch {
            val peer = TcpPeer(
                addr = hint.addr,
                expectIdHex = null,
                wrapper = nodeWrapperOf(saved),
                pin = nodePinOf(saved),
                sni = nodeSniOf(saved),
            )
            if (!probeNode(peer)) {
                Timber.i("endpoint hint not confirmed by the node key")
                return@launch
            }
            val nodes = app.nodeAddresses
            if (saved !in nodes) return@launch
            app.nodeAddresses = nodes.map { if (it == saved) moved else it }
            Timber.i("saved node moved to its hinted endpoint")
            val s = state.value
            if (saved in s.activeNodes) {
                applyTransportIntent(
                    wifi = s.wifiOn,
                    ble = s.bleOn,
                    tcpNodes = s.activeNodes.map { if (it == saved) moved else it },
                )
            }
        }
    }

    fun disconnect(entry: String) {
        // ANDROID-TCP-CLIENT (additive): "disconnect node" removes ONLY this
        // TCP node (the other active nodes stay); wifi/ble (if
        // enabled) keep working in the same node_loop. The full combination is
        // re-applied via [applyTransportIntent] through a bare stop+restart of the service
        // (the owner of BleRadioManager/MulticastLock).
        val s = state.value
        val left = s.activeNodes - entry
        applyTransportIntent(wifi = s.wifiOn, ble = s.bleOn, tcpNodes = left)
        // If no transport remains after the removal, the node stops and the
        // announce list becomes stale: we clear it (as the former full teardown did).
        // chatMap/msgMap are NOT touched — the conversation is persistent.
        if (!s.wifiOn && !s.bleOn && left.isEmpty()) {
            nearbyRoster.clear()
            state.update {
                it.copy(running = false, peers = emptySet(), nearby = emptyList(), farContacts = emptySet())
            }
        }
    }
}
